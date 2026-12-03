"""Store split-tunnel rules and reconcile them with live WireGuard peers."""

import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import time
import uuid
from bisect import bisect_right
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path
from shutil import which

import sqlalchemy as db

from .DatabaseConnection import ConnectionString
from .SplitTunnelPorts import (IP_MATCH, MATCH_FIELDS, conflicts, merge_ranges, parse_ports, port_priority,
                               port_protocols, port_table, port_text, reservation_table, validate_match)
from .SplitTunnelRouting import (MARK_PREFIX, MASK, SLOTS, TABLE_BASE, RoutingError, SplitTunnelRouting,
                                 collapse, ip_json, mark, run)
from .SplitTunnelWildcard import (ALIASES, DIRECT, LABEL, TRIAL_SECONDS, WILDCARD, WildcardState,
                                  overlaps_ids, source_networks, trial_table)


MAX_IMPORT = 10000
INTERFACE = re.compile(r"[A-Za-z0-9_=+.-]{1,15}", re.ASCII)
BLOCKED = tuple(map(ipaddress.ip_network, (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
    "::/128", "::1/128", "::ffff:0:0/96", "fc00::/7", "fe80::/10", "ff00::/8",
)))
RULE_FIELDS = {"ingress", "target", "scope", "peers", "note", "enabled"}


class RuleError(ValueError):
    pass


def destination(value):
    try:
        if not isinstance(value, str) or "%" in value or not value.isascii():
            raise ValueError()
        if "/" in value:
            if not re.fullmatch(r"[0-9]{1,3}", value.rsplit("/", 1)[1]):
                raise ValueError()
            return ipaddress.ip_network(value, strict=True)
        return ipaddress.ip_network(ipaddress.ip_address(value))
    except ValueError as error:
        raise RuleError("Enter a valid IP address or a CIDR with its network address.") from error


def family_networks(values, version):
    return [value for value in values if value.version == version]


def overlapping(network, routes):
    index = bisect_right(routes, network.broadcast_address, key=lambda route: route.network_address) - 1
    return routes[index] if index >= 0 and network.overlaps(routes[index]) else None


def usable_networks(routes, version):
    family = [(network, usable) for network, usable in routes if network.version == version]
    if all(usable for _, usable in family):
        return tuple(ipaddress.collapse_addresses(network for network, _ in family))

    # WireGuard uses the most specific prefix even when its peer has no endpoint.
    reachable = []
    for network, usable in sorted(family, key=lambda route: route[0].prefixlen):
        if usable:
            reachable.append(network)
        else:
            remainder = []
            for existing in reachable:
                if network.subnet_of(existing):
                    remainder.extend(existing.address_exclude(network))
                elif not existing.subnet_of(network):
                    remainder.append(existing)
            reachable = remainder
    return tuple(ipaddress.collapse_addresses(reachable))


def endpoint_host(endpoint):
    if endpoint.startswith("["):
        return endpoint[1:].partition("]")[0]
    if endpoint.count(":") == 1:
        return endpoint.partition(":")[0]
    return endpoint


class SplitTunnelRules:
    def __init__(self, configurations, config):
        self.configurations = configurations
        self.config = config
        self.engine = db.create_engine(ConnectionString("wgdashboard"))
        metadata = db.MetaData()
        self.targets = db.Table(
            "SplitTunnelTargets", metadata,
            db.Column("slot", db.Integer, primary_key=True, autoincrement=False),
            db.Column("name", db.String(15), unique=True, nullable=False),
        )
        self.rules = db.Table(
            "SplitTunnelRules", metadata,
            db.Column("id", db.String(36), primary_key=True),
            db.Column("destination", db.String(43), nullable=False),
            db.Column("ingress", db.String(15), nullable=False),
            db.Column("target", db.String(15), db.ForeignKey(self.targets.c.name), nullable=False),
            db.Column("scope", db.String(8), nullable=False),
            db.Column("peers", db.JSON, nullable=False),
            db.Column("note", db.Text, nullable=False),
            db.Column("enabled", db.Boolean, nullable=False),
        )
        self.port_matches = port_table(metadata, self.rules)
        self.wildcard_trials = trial_table(metadata, self.rules)
        self.port_reservations = reservation_table(metadata, self.targets)
        try:
            self.boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        except OSError:
            self.boot_id = ""
        self.tags = db.Table(
            "SplitTunnelTags", metadata,
            db.Column("id", db.String(36), primary_key=True),
            db.Column("name", db.String(32), unique=True, nullable=False),
            db.Column("color", db.String(7), nullable=True),
            db.Column("note", db.Text, nullable=True),
            db.Column("created_at", db.BigInteger, nullable=False),
        )
        self.tag_members = db.Table(
            "SplitTunnelTagMembers", metadata,
            db.Column("rule_id", db.String(36), db.ForeignKey(self.rules.c.id, ondelete="CASCADE"), primary_key=True),
            db.Column("tag_id", db.String(36), db.ForeignKey(self.tags.c.id, ondelete="CASCADE"),
                      index=True, nullable=False),
        )
        metadata.create_all(self.engine)
        self.state_path = Path("db/wgdsplit")
        self.routing = SplitTunnelRouting(self.state_path)
        self.error = None
        self.resolved_endpoints = {}
        self.wildcard = WildcardState(self)

    @contextmanager
    def lock(self):
        self.state_path.mkdir(mode=0o700, exist_ok=True)
        with (self.state_path / "lock").open("a") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            yield

    def rule_query(self):
        match = self.port_matches
        return db.select(self.rules, self.tag_members.c.tag_id, self.wildcard_trials.c.expires.label("trialExpires"),
                         *(match.c[key] for key in IP_MATCH)).outerjoin_from(
            self.rules, self.tag_members, self.rules.c.id == self.tag_members.c.rule_id
        ).outerjoin_from(self.rules, match, self.rules.c.id == match.c.rule_id).outerjoin_from(
            self.rules, self.wildcard_trials, self.rules.c.id == self.wildcard_trials.c.rule_id)

    @staticmethod
    def rule_values(row):
        return {key: IP_MATCH[key] if key in IP_MATCH and value is None else value for key, value in row.items()}

    def rows(self, connection):
        query = self.rule_query().order_by(self.rules.c.ingress, self.rules.c.target, self.rules.c.id)
        return [self.rule_values(row) for row in connection.execute(query).mappings()]

    def get_rule(self, connection, rule_id):
        row = connection.execute(self.rule_query().where(self.rules.c.id == rule_id)).mappings().one_or_none()
        return self.rule_values(row) if row is not None else None

    @staticmethod
    def tag_values(data):
        if not isinstance(data, dict) or data.keys() - {"name", "color", "note"}:
            raise RuleError("Provide tag name, color and note.")
        name, color, note = data.get("name"), data.get("color"), data.get("note")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name):
            raise RuleError("Tag names must contain 1–32 letters, digits, dashes or underscores.")
        if color is not None and (not isinstance(color, str) or not re.fullmatch(r"#[0-9A-Fa-f]{6}", color)):
            raise RuleError("Tag color must be a six-digit hex color.")
        if note is not None and (not isinstance(note, str) or len(note) > 1024):
            raise RuleError("Tag note must contain at most 1024 characters.")
        return {"name": name.lower(), "color": color.lower() if color else None, "note": note or None}

    def tag(self, connection, tag_id):
        if not isinstance(tag_id, str) or not re.fullmatch(r"[0-9a-f-]{36}", tag_id):
            raise RuleError("Choose a valid tag.")
        row = connection.execute(self.tags.select().where(self.tags.c.id == tag_id)).mappings().one_or_none()
        if row is None:
            raise RuleError("Tag does not exist.")
        return row

    def save_tag(self, connection, values, tag_id=None, reuse=False):
        if tag_id is not None:
            self.tag(connection, tag_id)
        existing = connection.execute(self.tags.select().where(
            self.tags.c.name == values["name"]
        )).mappings().one_or_none()
        if existing and existing["id"] != tag_id:
            if reuse and all(existing[key] == value for key, value in values.items()):
                return existing["id"]
            raise RuleError("A tag with this name already exists.")
        if tag_id is None:
            tag_id = str(uuid.uuid4())
            connection.execute(self.tags.insert().values(id=tag_id, created_at=int(time.time()), **values))
        else:
            connection.execute(self.tags.update().where(self.tags.c.id == tag_id).values(**values))
        return tag_id

    def get_tags(self, connection, rows, interfaces):
        summaries = defaultdict(lambda: {"rule_count": 0, "enabled_count": 0, "wildcard_count": 0, "targets": {}})
        for row in rows:
            summary = summaries[row["tag_id"]]
            summary["rule_count"] += 1
            summary["enabled_count"] += int(row["enabled"])
            summary["wildcard_count"] += int(row["type"] == "wildcard")
            summary["targets"][row["target"]] = (
                None if interfaces is None else row["target"] == DIRECT or bool(interfaces.get(row["target"], {}).get("up"))
            )
        return [{**tag, **summaries[tag["id"]]} for tag in connection.execute(
            self.tags.select().order_by(self.tags.c.name)
        ).mappings()]

    def protected(self, addresses, endpoints):
        protected = list(BLOCKED)
        for link in addresses:
            for info in link.get("addr_info", []):
                protected.append(destination(info["local"]))
                if info.get("broadcast"):
                    protected.append(destination(info["broadcast"]))
        for host in endpoints.values():
            if host and host != "(none)":
                protected.append(destination(endpoint_host(host).split("%", 1)[0]))
        extra = os.environ.get("WGD_SPLIT_PROTECTED", "").replace(",", " ").split()
        protected.extend(destination(value) for value in extra)
        configured = (self.config.GetConfig("Server", "app_ip")[1],
                      self.config.GetConfig("Peers", "remote_endpoint")[1])
        hosts = {endpoint_host(value).split("%", 1)[0] for value in configured if value}
        self.resolved_endpoints = {host: cached for host, cached in self.resolved_endpoints.items() if host in hosts}
        for host in hosts:
            try:
                protected.append(destination(host))
            except RuleError:
                expires, cached = self.resolved_endpoints.get(host, (0, ()))
                if expires <= time.monotonic():
                    try:
                        resolved = socket.getaddrinfo(host, None, type=socket.SOCK_DGRAM)
                    except OSError as error:
                        raise RoutingError(f"Cannot resolve the protected host {host}.") from error
                    cached = tuple(destination(item[4][0].split("%", 1)[0]) for item in resolved)
                    self.resolved_endpoints[host] = (time.monotonic() + 60, cached)
                protected.extend(cached)
        return {version: tuple(ipaddress.collapse_addresses(family_networks(protected, version)))
                for version in (4, 6)}

    def network_state(self, targets, protect=True):
        addresses = ip_json("address", "show")
        links = {item["ifname"]: item for item in addresses}
        devices, allowed, endpoints = {}, defaultdict(list), {}
        for protocol in ("wg", "awg"):
            if not which(protocol):
                continue
            devices.update((name, protocol) for name in run(protocol, "show", "interfaces").split()
                           if INTERFACE.fullmatch(name) and name in links)
            for entry in run(protocol, "show", "all", "allowed-ips").splitlines():
                name, peer, *networks = entry.split()
                for value in networks:
                    value = value.rstrip(",")
                    if value != "(none)":
                        allowed[name, peer].append(destination(value))
                allowed.setdefault((name, peer), [])
            name = None
            for entry in run(protocol, "show", "all", "endpoints").splitlines():
                fields = entry.split()
                if len(fields) == 3:
                    name, peer, address = fields
                elif len(fields) == 2 and name is not None:
                    # Older wg versions print the interface once for each group of endpoints.
                    peer, address = fields
                else:
                    raise RoutingError(f"Unexpected {protocol} endpoint output.")
                endpoints[name, peer] = address

        interfaces = {}
        for name, configuration in tuple(self.configurations.copy().items()):
            if not INTERFACE.fullmatch(name) or not Path(configuration.configPath).is_file():
                continue
            interfaces[name] = {
                "managed": True,
                "peers": {peer.id: {"id": peer.id, "name": peer.name or peer.id,
                                    "addresses": [str(net.network_address) for net in allowed.get((name, peer.id), [])
                                                  if net.prefixlen == net.max_prefixlen]}
                          for peer in configuration.Peers},
            }

        routes = defaultdict(list)
        for (name, peer), networks in allowed.items():
            endpoint = endpoints.get((name, peer))
            usable = bool(endpoint and endpoint != "(none)")
            routes[name].extend((network, usable) for network in networks)

        endpoint_peers = defaultdict(set)
        for (name, peer), endpoint in endpoints.items():
            if endpoint and endpoint != "(none)":
                endpoint_peers[name].add(peer)
        for name in interfaces.keys() | devices.keys():
            info = interfaces.setdefault(name, {"managed": False, "peers": {}})
            live = links.get(name, {})
            info["up"] = name in devices and "UP" in live.get("flags", []) and "master" not in live
            info["mtu"] = live.get("mtu", 0)
            info["protocol"] = devices.get(name)
            info["endpoint_peers"] = endpoint_peers[name]
            addresses_on_link = [address for address in live.get("addr_info", [])
                                 if address["family"] in ("inet", "inet6") and address["scope"] in (0, "0", "global")
                                 and not (address.get("tentative") or address.get("dadfailed"))]
            info["families"] = {4 if address["family"] == "inet" else 6 for address in addresses_on_link}
            info["local_addresses"] = [str(ipaddress.ip_address(address["local"])) for address in addresses_on_link]
            info["local_networks"] = [str(ipaddress.ip_network((address["local"], address["prefixlen"]), strict=False))
                                      for address in addresses_on_link]
            if name in targets:
                info["reachable"] = {version: usable_networks(routes[name], version) for version in (4, 6)}
        return interfaces, allowed, self.protected(addresses, endpoints) if protect else None

    def validate(self, data, interfaces):
        ingress, target = data.get("ingress"), data.get("target")
        if not isinstance(ingress, str) or not INTERFACE.fullmatch(ingress) or not interfaces.get(ingress, {}).get("managed"):
            raise RuleError("Choose a WireGuard client interface managed by the panel.")
        if target != DIRECT and (not isinstance(target, str) or not INTERFACE.fullmatch(target)
                                 or target not in interfaces or target == ingress):
            raise RuleError("Choose Direct or a different, existing WireGuard target interface.")
        scope, peers = data.get("scope"), data.get("peers")
        if scope not in ("all", "selected") or not isinstance(peers, list) or type(data.get("enabled")) is not bool:
            raise RuleError("Provide a valid scope, client list and enabled status.")
        if (scope == "all" and peers) or (scope == "selected" and not peers):
            raise RuleError("Select one or more clients for a selected-clients rule.")
        if any(not isinstance(peer, str) or peer not in interfaces[ingress]["peers"] for peer in peers):
            raise RuleError("A selected client does not exist on the client interface.")
        note = data.get("note")
        if not isinstance(note, str) or len(note) > 1024:
            raise RuleError("The note must contain at most 1024 characters.")
        return {"ingress": ingress, "target": target, "scope": scope, "peers": sorted(set(peers)),
                "note": note, "enabled": data["enabled"]}

    @staticmethod
    def available_target(info, version):
        return (info and info["up"] and version in info["families"]
                and info["mtu"] >= (68 if version == 4 else 1280) and info["reachable"][version])

    def protected_ports(self):
        ports = {22}
        try:
            panel = self.config.GetConfig("Server", "app_port")[1]
        except KeyError:
            panel = None
        values = [panel or 10086]
        values.extend(getattr(config, "ListenPort", "") for config in self.configurations.copy().values())
        for protocol in ("wg", "awg"):
            if which(protocol):
                values.extend(line.split()[-1] for line in run(protocol, "show", "all", "listen-port").splitlines()
                              if line.split())
        if which("ss"):
            for line in run("ss", "-H", "-ltnp").splitlines():
                if any(f'"{name}"' in line for name in ("sshd", "dropbear")):
                    values.append(line.split()[3].rsplit(":", 1)[-1])
        for value in values:
            if str(value).isascii() and str(value).isdecimal() and 1 <= int(value) <= 65535:
                ports.add(int(value))
        extra = os.getenv("WGD_SPLIT_PROTECTED_PORTS", "").strip()
        if extra:
            for lo, hi in parse_ports(extra):
                ports.update(range(lo, hi + 1))
        return ports

    def desired(self, rows, slots, network, assume_healthy=False):
        interfaces, allowed, protected = network
        groups = defaultdict(list)
        clients = defaultdict(dict)
        for (ingress, peer), networks in allowed.items():
            clients[ingress][peer] = networks
        wildcards = [row for row in rows if row["enabled"] and row.get("type") == "wildcard"
                     and (not row.get("trialExpires") or row["trialExpires"] > time.time())]
        port_rows = [row for row in rows if row["enabled"] and row.get("type") in ("port", "ip-port")]
        tracking = port_rows or wildcards or any(row.get("type") == "wildcard" for row in rows)
        hard_ports = self.protected_ports() if tracking else set()
        endpoint_errors = []
        if wildcards:
            protected, endpoint_errors = self.wildcard.protections(interfaces, protected)
        for row in rows:
            if not row["enabled"] or row.get("type") == "wildcard":
                continue
            kind = row.get("type", "ip")
            net = destination(row["destination"]) if kind != "port" else None
            peers = tuple(row["peers"])
            if kind != "ip":
                try:
                    match = validate_match({key: row[key] for key in MATCH_FIELDS}, hard_ports)
                except RuleError:
                    # A newly protected port disables the saved match until it is edited.
                    continue
                ranges = parse_ports(match["ports"])
                priority = port_priority(kind, net, peers, ranges, match["protocol"])
            else:
                ranges = ()
                priority = (1, 0, 0, 0, 0)
            if row["target"] == DIRECT:
                priority = (-1, *priority)
            for family in ((net.version,) if net else (4, 6)):
                key = (priority, row["ingress"], row["target"], family, row["scope"], peers,
                       kind, row.get("protocol", ""), ranges)
                groups[key].append(net)
        if not groups and not wildcards:
            return set(), {}, {}

        active, sets, chains = set(), {}, {}
        prerouting = ["ct direction reply return", "ct status dnat return",
                      "tcp dport 22 return", f"meta mark & {MASK:#x} != 0 return"]
        forwarding, nat, classifiers, direct, direct6 = [], [], [], [], []
        port_predicates = defaultdict(list)
        keep_bits = (~MASK & 0xffffffff)
        hard_guard = "meta l4proto { tcp, udp } th dport @hard_ports return"
        if tracking:
            ranges = merge_ranges((number, number) for number in hard_ports)
            sets["hard_ports"] = ("port", True, tuple(port_text(ranges).split(",")))
        for version in (4, 6):
            protocol = "ip" if version == 4 else "ip6"
            values = tuple(map(str, protected[version]))
            sets[f"protected_{version}"] = (version, True, values)
            prerouting.append(f"{protocol} daddr @protected_{version} return")

        def setup_egress(target, version):
            protocol = "ip" if version == 4 else "ip6"
            slot = slots[target]
            chain = f"egress_{slot}_{version}"
            if chain in chains:
                return
            chains[chain] = ("", [])
            info = interfaces.get(target)
            if not self.available_target(info, version):
                return
            active.add((target, version))
            allowed_set = f"allowed_{slot}_{version}"
            sets[allowed_set] = (version, True, tuple(map(str, info["reachable"][version])))
            bits = mark(slot)
            chains[chain][1].append(f"{protocol} daddr @{allowed_set} meta mark set meta mark | {bits:#x}")
            marked = f"meta nfproto ipv{version} meta mark & {MASK:#x} == {bits:#x}"
            match = f'{marked} oifname "{target}"'
            forwarding.append(f'{marked} oifname != "{target}" meta mark set meta mark & {keep_bits:#x}')
            mss = info["mtu"] - (40 if version == 4 else 60)
            forwarding.append(f"{match} tcp flags & syn == syn tcp option maxseg size > {mss} "
                              f"tcp option maxseg size set {mss}")
            nat.append(f"{match} counter masquerade")


        for (priority, ingress, target, version, scope, peers, kind, transport, ranges), networks in sorted(groups.items()):
            if not interfaces.get(ingress, {}).get("up"):
                continue
            members = clients[ingress].values() if scope == "all" else (
                clients[ingress].get(peer, []) for peer in peers
            )
            if target == DIRECT:
                sources = source_networks(allowed, ingress, peers if scope == "selected" else None, version)
            else:
                addresses = {net.network_address for member in members for net in member
                             if net.version == version and net.prefixlen == net.max_prefixlen}
                sources = tuple(map(str, sorted(addresses)))
            if not sources:
                continue
            protocol = "ip" if version == 4 else "ip6"
            key = json.dumps([ingress, target, version, scope, peers, kind, transport, ranges, priority[1]],
                             separators=(",", ":"))
            token = hashlib.sha256(key.encode()).hexdigest()[:24]
            sets[f"s_{token}"] = (version, target == DIRECT, sources)
            predicate = f'iifname "{ingress}" {protocol} saddr @s_{token}'
            if kind != "port":
                sets[f"d_{token}"] = (version, True, collapse(networks))
                predicate += f" {protocol} daddr @d_{token}"
            pinned = kind != "ip"
            if pinned:
                sets[f"p_{token}"] = ("port", True, tuple(port_text(ranges).split(",")))
                transports = "{" + ", ".join(port_protocols(transport)) + "}"
                predicate += f" meta l4proto {transports} th dport @p_{token}"
            if target == DIRECT:
                direct.append(f"{predicate} counter return")
                if version == 6:
                    direct6.append(f"{predicate} return")
                continue
            setup_egress(target, version)
            chain = f"egress_{slots[target]}_{version}"
            if pinned:
                port_predicates[target, version].append(predicate)
                predicate += f" ct state new ct status & confirmed == 0 ct mark & {MASK:#x} == 0"
            classifiers.append(f"{predicate} counter goto {chain + '_port' if pinned else chain}")

        if wildcards:
            prerouting.append(hard_guard)
        prerouting.extend(direct)
        wildcard_new, wildcard_restore = [], defaultdict(list)
        block_v6 = []
        if wildcards:
            sets["wildcard_switch"] = ("nf_proto", False, ("ipv4", "ipv6"))
            overlaps = overlaps_ids(rows)
            for row in sorted(wildcards, key=lambda rule: rule["id"]):
                ingress, target = row["ingress"], row["target"]
                if row["id"] in overlaps or not interfaces.get(ingress, {}).get("up"):
                    continue
                state = self.wildcard.observe(target, network, endpoint_errors) if not assume_healthy else {
                    "state": "unhealthy" if endpoint_errors or self.wildcard.prerequisite(target, network) else "healthy",
                    "ipv6": "tunnel" if self.wildcard.candidates(interfaces, allowed, target, 6) else "block"}
                if state["state"] != "healthy":
                    continue
                token = row["id"].replace("-", "")
                gate = "meta nfproto @wildcard_switch"
                if row.get("trialExpires"):
                    trial = f"trial_{token}"
                    sets[trial] = ("trial", False, (row["trialExpires"],))
                    gate += f" meta nfproto @{trial}"
                peer_list = row["peers"] if row["scope"] == "selected" else None
                for version, protocol in ((4, "ip"), (6, "ip6")):
                    sources = source_networks(allowed, ingress, peer_list, version)
                    if not sources:
                        continue
                    source = f"ws_{version}_{token}"
                    sets[source] = (version, True, sources)
                    predicate = f'iifname "{ingress}" {protocol} saddr @{source} {gate}'
                    if version == 6 and state["ipv6"] == "block":
                        block_v6.append(f"{predicate} jump wildcard6_guard")
                        continue
                    setup_egress(target, version)
                    wildcard_restore[target, version].append(predicate)
                    chain = f"egress_{slots[target]}_{version}_wild"
                    fresh = f"ct state new ct status & confirmed == 0 ct mark & {MASK:#x} == 0 ct label & {LABEL} == (0 & 1)"
                    wildcard_new.append(f"{predicate} {fresh} counter goto {chain}")

        if tracking:
            tuple_matches = {}
            for version, protocol in ((4, "ip"), (6, "ip6")):
                name = f"fallback_{version}"
                sets[name] = (f"fallback{version}", False, ())
                key = f"meta iif . {protocol} saddr . {protocol} daddr . meta l4proto . th sport . th dport"
                transport = f"meta nfproto ipv{version} meta l4proto {{ tcp, udp }}"
                refresh = f"update @{name} {{ {key} timeout 180s }}"
                # The tuple survives a kernel NAT binding deletion and still uses normal routing.
                tuple_matches[version] = (transport, refresh)
                match = f"{transport} {key} @{name}"
                prerouting.append(f"{match} ct mark & {MASK:#x} == 0 ct mark set ct mark | {MARK_PREFIX:#x}")
                prerouting.append(f"{match} {refresh} return")
            prerouting.append(f"ct mark & {MASK:#x} == {MARK_PREFIX:#x} return")
            for target, slot in sorted(slots.items(), key=lambda item: item[1]):
                if target == DIRECT:
                    continue
                bits = mark(slot)
                for version in (4, 6):
                    protocol = "ip" if version == 4 else "ip6"
                    chain = f"egress_{slot}_{version}_port"
                    fallback = f"ct mark set ct mark & {keep_bits:#x} | {MARK_PREFIX:#x}"
                    rules = [hard_guard]
                    transport, refresh = tuple_matches[version]
                    wild = f"egress_{slot}_{version}_wild"
                    wild_rules = []
                    for predicate in wildcard_restore[target, version]:
                        wild_rules.append(f"{predicate} ct label set ct label | {LABEL}"
                                          f" ct mark set ct mark & {keep_bits:#x} | {bits:#x}"
                                          f" meta mark set meta mark | {bits:#x} return")
                    wild_rules.extend([f"{transport} {refresh}", fallback])
                    chains[wild] = ("", wild_rules)
                    prerouting.append(f"meta nfproto ipv{version} ct mark & {MASK:#x} == {bits:#x}"
                                      f" ct label & {LABEL} != (0 & 1) goto {wild}")
                    if (target, version) in port_predicates and (target, version) in active:
                        for predicate in port_predicates[target, version]:
                            rules.append(f"{predicate} {protocol} daddr @allowed_{slot}_{version}"
                                         f" ct mark set ct mark & {keep_bits:#x} | {bits:#x}"
                                         f" meta mark set meta mark | {bits:#x} return")
                    if (target, version) in active and (
                            (target, version) in port_predicates or wildcard_restore[target, version]):
                        # Restore replies only after routing to avoid steering them out again.
                        forwarding.insert(0, f'ct direction reply iifname "{target}" meta nfproto ipv{version}'
                                          f" ct mark & {MASK:#x} == {bits:#x} meta mark & {MASK:#x} == 0"
                                          f" meta mark set meta mark | {bits:#x} return")
                        # If policy routing fell through before reconciliation, pin the flow to main.
                        forwarding.insert(0, f'ct direction original {transport} oifname != "{target}"'
                                          f" meta mark & {MASK:#x} == {bits:#x} ct mark & {MASK:#x} == {bits:#x}"
                                          f" {refresh} {fallback}")
                    rules.extend([f"{transport} {refresh}", fallback])
                    chains[chain] = ("", rules)
                    prerouting.append(f"meta nfproto ipv{version} ct mark & {MASK:#x} == {bits:#x} goto {chain}")
        prerouting.extend(classifiers)
        prerouting.extend(wildcard_new)
        if block_v6:
            # Check all scoped IPv6 packets after routing, even old or fail-open flows.
            # An actually routed specific rule or an explicit Direct rule still wins.
            allowed = [f'meta mark & {MASK:#x} == {mark(slots[target]):#x} oifname "{target}" return'
                       for target, family in sorted(active) if family == 6]
            chains["wildcard6_guard"] = ("", [
                "ct status dnat return", "ip6 daddr @protected_6 return", hard_guard,
                *direct6, *allowed, "counter drop",
            ])
            forwarding[0:0] = block_v6
        chains.update({
            "prerouting": ("{ type filter hook prerouting priority -90; policy accept; }", prerouting),
            "forward": ("{ type filter hook forward priority -150; policy accept; }", forwarding),
            "postrouting": ("{ type nat hook postrouting priority 90; policy accept; }", nat),
        })
        return active, sets, chains

    def apply(self, connection, network=None):
        slots = {name: slot for slot, name in connection.execute(self.targets.select())}
        if not slots:
            return
        rows = self.rows(connection)
        reservations = self.port_reservations
        reserved = dict(connection.execute(db.select(reservations.c.target, reservations.c.boot_id)).all())
        port_targets = {row["target"] for row in rows if row["type"] != "ip"}
        refresh = {name for name in port_targets & reserved.keys() if reserved[name] != self.boot_id}
        if self.boot_id and refresh:
            connection.execute(reservations.update().where(reservations.c.target.in_(refresh)).values(boot_id=self.boot_id))
        if any(row["enabled"] for row in rows):
            network = self.network_state(slots) if network is None else network
            active, sets, chains = self.desired(rows, slots, network)
        else:
            active, sets, chains = set(), {}, {}
        self.routing.apply(slots, active, sets, chains)
        stale = {name for name, boot in reserved.items() if self.boot_id and boot not in ("", self.boot_id)
                 and name not in port_targets}
        if stale:
            connection.execute(reservations.delete().where(reservations.c.target.in_(stale)))
        inactive = slots.keys() - {row["target"] for row in rows} - (reserved.keys() - stale)
        if inactive:
            connection.execute(self.targets.delete().where(self.targets.c.name.in_(inactive)))

    def expire_trials(self):
        trials = self.wildcard_trials
        with self.engine.begin() as connection:
            ids = connection.scalars(db.select(trials.c.rule_id).where(trials.c.expires <= int(time.time()))).all()
            if ids:
                connection.execute(self.rules.update().where(self.rules.c.id.in_(ids)).values(enabled=False))
                connection.execute(trials.delete().where(trials.c.rule_id.in_(ids)))
                logging.getLogger(__name__).warning("Expired wildcard safety trials: %s", ", ".join(ids))

    def reconcile(self):
        with self.lock():
            try:
                self.expire_trials()
                with self.engine.begin() as connection:
                    self.apply(connection)
            except Exception:
                self.cut_wildcard_gate()
                raise
        self.error = None

    def cut_wildcard_gate(self):
        try:
            live = run("nft", "-j", "-t", "list", "table", "inet", self.routing.table)
            from .SplitTunnelRouting import nft_objects
            if (any(item["name"] == self.routing.owner for item in nft_objects(live, "chain"))
                    and any(item["name"] == "wildcard_switch" for item in nft_objects(live, "set"))):
                run("nft", "flush", "set", "inet", self.routing.table, "wildcard_switch")
                self.routing.table_handle = None
        except RoutingError as error:
            if "No such file or directory" not in str(error):
                logging.getLogger(__name__).warning("Could not disarm the wildcard gate: %s", error)
                return str(error)
        return None

    def disable_wildcards(self, reconcile=True):
        with self.lock():
            warning = self.cut_wildcard_gate()
            with self.engine.begin() as connection:
                change = connection.execute(self.rules.update().where(
                    self.rules.c.destination == WILDCARD, self.rules.c.enabled.is_(True)).values(enabled=False))
                connection.execute(self.wildcard_trials.delete())
            result = {"disabled": change.rowcount}
            if reconcile:
                try:
                    with self.engine.begin() as connection:
                        self.apply(connection)
                    warning = None
                except (RuleError, RoutingError) as error:
                    self.error = warning = str(error)
            if warning:
                result["warning"] = warning
            return result

    def confirm_wildcard(self, rule_id):
        with self.lock():
            self.expire_trials()
            with self.routing_transaction() as connection:
                row = self.get_rule(connection, rule_id) if isinstance(rule_id, str) else None
                if not row or row["type"] != "wildcard" or not row["enabled"]:
                    raise RuleError("This wildcard is disabled or its trial has expired.")
                if not row["trialExpires"]:
                    return
                if self.wildcard.health.get(row["target"], {}).get("state") != "healthy":
                    raise RuleError("Wait until the wildcard target is healthy before confirming.")
                network = self.network_state((row["target"],))
                interfaces, allowed, protected = network
                _, errors = self.wildcard.protections(interfaces, protected)
                if self.wildcard.prerequisite(row["target"], network) or errors or not interfaces.get(row["ingress"], {}).get("up"):
                    raise RuleError("The wildcard is currently in fail-open. Check the target or endpoint warnings.")
                peers = row["peers"] if row["scope"] == "selected" else None
                if not source_networks(allowed, row["ingress"], peers):
                    raise RuleError("The wildcard has no active IPv4 client sources to test.")
                t = self.wildcard_trials
                connection.execute(t.delete().where(t.c.rule_id == rule_id))

    def disconnect_wildcard(self, rule_id):
        if not which("conntrack"):
            raise RuleError("Install conntrack-tools to disconnect client flows.")
        with self.lock(), self.engine.connect() as connection:
            row = self.get_rule(connection, rule_id) if isinstance(rule_id, str) else None
            if not row or row["type"] != "wildcard":
                raise RuleError("Choose a wildcard rule.")
            _, allowed, _ = self.network_state((), protect=False)
            selected = {(ingress, peer) for ingress, peer in allowed if ingress == row["ingress"]
                        and (row["scope"] == "all" or peer in row["peers"])}
            outside = [net for sender, nets in allowed.items() if sender not in selected for net in nets]
            own_addresses = {ipaddress.ip_address(info["local"]) for link in ip_json("address", "show")
                             for info in link.get("addr_info", [])}
            safe = sorted({net.network_address for sender in selected for net in allowed[sender]
                           if net.prefixlen == net.max_prefixlen and net.network_address not in own_addresses
                           and not any(net.version == peer_net.version and net.overlaps(peer_net) for peer_net in outside)},
                          key=lambda ip: (ip.version, int(ip)))
        if not safe:
            raise RuleError("There are no unambiguous individual client addresses to disconnect.")
        errors = []
        for address in safe:
            try:
                result = subprocess.run(["conntrack", "-D", "-f", f"ipv{address.version}", "--orig-src", str(address)],
                                        capture_output=True, text=True, timeout=5)
            except (OSError, subprocess.TimeoutExpired) as exc:
                logging.getLogger(__name__).warning("Unable to disconnect wildcard client %s: %s", address, exc)
                errors.append(str(address))
                continue
            if result.returncode and not re.search(r"\b0 flow entries", result.stderr + result.stdout):
                errors.append(str(address))
        return {"clients": len(safe), "failed": errors}

    def wildcard_preview(self, data):
        if not isinstance(data, dict) or data.keys() - (RULE_FIELDS | MATCH_FIELDS | {"id", "destination", "tag_id", "new_tag"}):
            raise RuleError("Provide a wildcard draft.")
        with self.lock(), self.engine.connect() as connection:
            tx = connection.begin()
            try:
                network, values, matches = self.prepare_change(connection, "save", data)
                if len(matches) != 1 or matches[0]["type"] != "wildcard" or not values["enabled"]:
                    raise RuleError("Preview an enabled wildcard draft.")
                self.reserve_slot(connection, values["target"], True)
                ids = self.update_rows(connection, "save", data, values, matches)
                if ids:
                    connection.execute(self.wildcard_trials.insert(), [
                        {"rule_id": rule_id, "expires": int(time.time()) + TRIAL_SECONDS} for rule_id in ids])
                rows = self.rows(connection)
                if overlaps_ids(rows):
                    raise RuleError("Only one enabled wildcard may apply to each client on an interface.")
                slots = {name: slot for slot, name in connection.execute(self.targets.select())}
                active, sets, chains = self.desired(rows, slots, network, assume_healthy=True)
                before, after = self.routing.routing_changes(slots, active)
                batch = self.routing.firewall_batch(sets, chains)
                if batch:
                    run("nft", "-c", "-f", "-", input="\n".join(batch) + "\n")
                interfaces, _, protected = network
                _, endpoint_errors = self.wildcard.protections(interfaces, protected)
                return {"before": before, "nft": "\n".join(batch), "after": after,
                        "warnings": [*endpoint_errors, *self.wildcard.network_warnings(values["ingress"], values["target"])]}
            finally:
                tx.rollback()

    def effective(self, data):
        if not isinstance(data, dict) or data.keys() - {"ingress", "peer", "destination", "protocol", "port"}:
            raise RuleError("Provide a client and a test destination.")
        ingress, peer = data.get("ingress"), data.get("peer")
        if not isinstance(ingress, str) or not isinstance(peer, str):
            raise RuleError("Choose a client and interface.")
        net = destination(data.get("destination"))
        if net.prefixlen != net.max_prefixlen:
            raise RuleError("Provide one destination IP.")
        proto = data.get("protocol", "")
        port = data.get("port", 0)
        if proto not in ("", "tcp", "udp") or type(port) is not int or not 0 <= port <= 65535:
            raise RuleError("Provide a valid protocol and port.")
        with self.lock(), self.engine.connect() as connection:
            slots = {name: slot for slot, name in connection.execute(self.targets.select())}
            network = self.network_state(slots)
            interfaces, allowed, protected = network
            if peer not in interfaces.get(ingress, {}).get("peers", {}):
                raise RuleError("Choose an existing client.")
            rows = [row for row in self.rows(connection) if row["enabled"] and (
                not row["trialExpires"] or row["trialExpires"] > time.time())]
            wilds = [row for row in rows if row["type"] == "wildcard"]
            hard = self.protected_ports() if wilds or any(row["type"] != "ip" for row in rows) else {22}
            errors = []
            if wilds:
                protected, errors = self.wildcard.protections(interfaces, protected)
            if overlapping(net, protected[net.version]) or (proto == "tcp" and port == 22) or (wilds and port in hard):
                return {"path": "main", "reason": "Protected exception.", "rule": None}
            if not interfaces[ingress]["up"] or not any(cidr.version == net.version for cidr in allowed.get((ingress, peer), ())):
                return {"path": "main", "reason": "No active client source for this address family.", "rule": None}

            def order(row):
                kind = row["type"]
                if kind == "wildcard":
                    rank = (3,)
                elif kind == "ip":
                    rank = (1, 0, 0, 0, 0)
                else:
                    cidr = destination(row["destination"]) if kind == "ip-port" else None
                    rank = port_priority(kind, cidr, row["peers"], parse_ports(row["ports"]), row["protocol"])
                return ((*((-1,) if row["target"] == DIRECT else (0,)), *rank), row["target"],
                        row["scope"], row["peers"], kind, row["protocol"], row["ports"], row["id"])

            overlap = overlaps_ids(rows)
            ipv6_guarded = net.version == 6 and not errors and any(
                row["id"] not in overlap and row["ingress"] == ingress
                and (row["scope"] == "all" or peer in row["peers"])
                and self.wildcard.health.get(row["target"], {}).get("state") == "healthy"
                and not self.wildcard.prerequisite(row["target"], network)
                and not self.wildcard.candidates(interfaces, allowed, row["target"], 6)
                for row in wilds)
            for row in sorted(rows, key=order):
                if row["ingress"] != ingress or row["scope"] == "selected" and peer not in row["peers"]:
                    continue
                kind, target = row["type"], row["target"]
                if kind != "wildcard" and target != DIRECT and not any(
                        cidr.version == net.version and cidr.prefixlen == cidr.max_prefixlen
                        for cidr in allowed.get((ingress, peer), ())):
                    continue
                if kind in ("ip", "ip-port"):
                    cidr = destination(row["destination"])
                    if net.version != cidr.version or not net.subnet_of(cidr):
                        continue
                if kind in ("port", "ip-port"):
                    try:
                        validate_match(row, hard)
                    except RuleError:
                        continue
                    if proto not in port_protocols(row["protocol"]) or not any(
                            start <= port <= end for start, end in parse_ports(row["ports"])):
                        continue
                if target == DIRECT:
                    return {"path": "main", "reason": "Direct rule.", "rule": row["id"]}
                if kind == "wildcard":
                    health = self.wildcard.health.get(target, {})
                    if (row["id"] in overlap or errors or self.wildcard.prerequisite(target, network)
                            or health.get("state") != "healthy"):
                        return {"path": "main", "reason": "Wildcard fail-open or health checks pending.", "rule": row["id"]}
                    if net.version == 6 and not self.wildcard.candidates(interfaces, allowed, target, 6):
                        return {"path": "blocked", "reason": "Healthy wildcard target has no complete IPv6 route.", "rule": row["id"]}
                routes = self.available_target(interfaces.get(target), net.version)
                if routes and overlapping(net, routes):
                    return {"path": target, "rule": row["id"], "mark": f"{mark(slots[target]):#x}",
                            "table": TABLE_BASE + slots[target], "reason": "Winning rule for a new flow."}
                if ipv6_guarded:
                    return {"path": "blocked", "reason": "No specific IPv6 tunnel path and the wildcard blocks IPv6.",
                            "rule": row["id"]}
                return {"path": "main", "reason": "Winning rule has no available target route.", "rule": row["id"]}
        return {"path": "main", "reason": "No matching rule.", "rule": None}

    def background(self):
        logger = logging.getLogger(__name__)
        while True:
            try:
                self.reconcile()
            except Exception as error:
                if self.error != str(error):
                    logger.exception("Split tunnel reconciliation failed")
                self.error = str(error)
            time.sleep(2)

    def status(self):
        with self.lock(), self.engine.connect() as connection:
            rows = self.rows(connection)
            slots = {name: slot for slot, name in connection.execute(self.targets.select())}
            try:
                interfaces, allowed, protected = self.network_state(slots)
            except (RuleError, RoutingError) as error:
                return {"rules": rows, "tags": self.get_tags(connection, rows, None),
                        "interfaces": {}, "error": self.error or str(error)}

            source_families = defaultdict(set)
            for (ingress, peer), networks in allowed.items():
                for net in networks:
                    if net.prefixlen == net.max_prefixlen:
                        source_families[ingress, peer].add(net.version)
                        source_families[ingress, None].add(net.version)
            hard_ports = self.protected_ports() if any(row["type"] in ("port", "ip-port") for row in rows) else set()
            overlaps = conflicts(rows)
            rows.sort(key=lambda row: row["type"] != "wildcard")
            for row in rows:
                target = interfaces.get(row["target"])
                row["conflicts"] = overlaps.get(row["id"], [])
                if row["target"] == DIRECT:
                    row.update(targetUp=True, mark=None, table=None)
                    continue
                if row["type"] == "wildcard":
                    health = self.wildcard.health.get(row["target"], {})
                    row.update(targetUp=bool(target and target["up"]),
                               mark=f"{mark(slots[row['target']]):#x}", table=TABLE_BASE + slots[row["target"]],
                               health=health.get("state", "checking") if row["enabled"] else "disabled",
                               healthReason=health.get("reason", "") if row["enabled"] else "",
                               lastHealthChange=health.get("lastChange"),
                               ipv6="tunnel" if self.wildcard.candidates(interfaces, allowed, row["target"], 6) else "block",
                               handshakeAge=health.get("handshakeAge"),
                               recommendedMss=(target["mtu"] - 40) if target and target["mtu"] >= 68 else None,
                               systemWarnings=self.wildcard.network_warnings(row["ingress"], row["target"]))
                    continue
                net = destination(row["destination"]) if row["type"] != "port" else None
                families = (net.version,) if net else (4, 6)
                row["targetUp"] = bool(target and target["up"])
                routes = {family: self.available_target(target, family) for family in families}
                matched = overlapping(net, routes[net.version]) if net and routes[net.version] else None
                row["conflicts"] = overlaps.get(row["id"], [])
                row["mark"] = f"{mark(slots[row['target']]):#x}"
                row["table"] = TABLE_BASE + slots[row["target"]]
                if row["type"] in ("port", "ip-port"):
                    try:
                        validate_match({key: row[key] for key in MATCH_FIELDS}, hard_ports)
                    except RuleError as error:
                        row["warning"] = str(error)
                if "warning" in row:
                    continue
                if not row["targetUp"]:
                    row["warning"] = "Target is down or missing. Traffic uses normal routing."
                elif not (matched if net else any(routes.values())):
                    row["warning"] = "Target has no usable route for this match. Traffic uses normal routing."
                elif net and overlapping(net, protected[net.version]):
                    row["warning"] = "Protected addresses in this rule use normal routing."
                elif net and not net.subnet_of(matched):
                    row["warning"] = "Part of this destination has no usable tunnel route and uses normal routing."
                elif not interfaces.get(row["ingress"], {}).get("up"):
                    row["warning"] = "Client interface is down or missing."
                elif not any(family in source_families.get((row["ingress"], peer), ())
                             for family in families
                             for peer in ([None] if row["scope"] == "all" else row["peers"])):
                    row["warning"] = "No matching client tunnel addresses are active."

            options = {name: {**{key: info[key] for key in ("up", "managed", "peers")},
                              "mtu": info.get("mtu", 0)}
                       for name, info in sorted(interfaces.items())}
            return {"rules": rows, "tags": self.get_tags(connection, rows, interfaces),
                    "interfaces": options, "error": self.error, "healthSettings": self.wildcard.thresholds(),
                    "wildcardBackup": str((self.state_path / "before-first-wildcard.json").resolve())}

    def change(self, action, data):
        if not isinstance(data, dict):
            raise RuleError("Request body must be a JSON object.")
        extra_fields = {"save": {"id", "destination", "tag_id", "new_tag", "safe_enable"},
                        "import": {"destinations", "matches", "tag_id", "new_tag"},
                        "delete": {"id"}, "toggle": {"id", "enabled", "safe_enable"}}
        fields = extra_fields[action] | ((RULE_FIELDS | MATCH_FIELDS) if action in ("save", "import") else set())
        if data.keys() - fields or ("safe_enable" in data and type(data["safe_enable"]) is not bool):
            raise RuleError("Request contains unknown fields or an invalid safety confirmation.")
        with self.lock():
            self.expire_trials()
            with self.engine.connect() as connection:
                network, values, matches = self.prepare_change(connection, action, data)
                existing = self.get_rule(connection, data["id"]) if data.get("id") else None
                other_rules = self.rows(connection) if matches and matches[0]["type"] == "wildcard" else []
                tag_id = data.get("tag_id")
                if other_rules and "new_tag" in data:
                    tag_values = self.tag_values(data["new_tag"])
                    tag_id = connection.scalar(db.select(self.tags.c.id).where(
                        *(self.tags.c[key] == value for key, value in tag_values.items())))
            wildcard = bool(matches and any(match["type"] == "wildcard" for match in matches))
            if action == "toggle" and existing and existing["enabled"] == data["enabled"]:
                return None
            activating = wildcard and values["enabled"] and (not existing or not existing["enabled"])
            if activating and data.get("safe_enable") is not True:
                raise RuleError("Acknowledge the wildcard protection and 60-second trial before enabling.")
            if activating:
                same = lambda row: all(row[key] == value for key, value in values.items())
                if not existing and ("new_tag" not in data or tag_id is not None) and any(
                        row["type"] == "wildcard" and same(row) and row["tag_id"] == tag_id for row in other_rules):
                    return None
                candidate = {**values, "id": data.get("id", "draft"), "type": "wildcard"}
                conflicts_found = overlaps_ids([row for row in other_rules if not existing or row["id"] != existing["id"]]
                                              + [candidate])
                if conflicts_found:
                    raise RuleError("Only one enabled wildcard may apply to each client on an interface.")
            if values is not None:
                # Reserve the slot before kernel changes so rollback can always find it.
                with self.engine.begin() as connection:
                    self.reserve_slot(connection, values["target"], any(match["type"] != "ip" for match in matches))
            deadline = None
            ids = []
            with self.routing_transaction(network) as connection:
                ids = self.update_rows(connection, action, data, values, matches)
                if activating and ids:
                    backup = self.state_path / "before-first-wildcard.json"
                    if not backup.is_file():
                        self.routing.snapshot(first_name=backup.name)
                    deadline = int(time.time()) + TRIAL_SECONDS
                    connection.execute(self.wildcard_trials.insert(), [
                        {"rule_id": rule_id, "expires": deadline} for rule_id in ids])
            return {"id": ids[0], "trialExpires": deadline} if deadline else None

    @contextmanager
    def routing_transaction(self, network=None):
        applying = False
        try:
            with self.engine.begin() as connection:
                yield connection
                if overlaps_ids(self.rows(connection)):
                    raise RuleError("Only one enabled wildcard may apply to each client on an interface.")
                applying = True
                self.apply(connection, network)
        except Exception:
            if applying:
                try:
                    with self.engine.begin() as connection:
                        self.apply(connection)
                except Exception as error:
                    self.error = str(error)
                    logging.getLogger(__name__).exception("Split tunnel rollback failed")
                    self.cut_wildcard_gate()
            raise
        self.error = None

    @staticmethod
    def validate_destination(value, protected):
        net = destination(value)
        if overlapping(net, protected[net.version]):
            raise RuleError(f"{net} overlaps a protected address or network.")
        return str(net)

    def validate_tag_selection(self, connection, data):
        if "new_tag" in data:
            if "tag_id" in data:
                raise RuleError("Choose an existing tag or create a tag.")
            self.tag_values(data["new_tag"])
        elif data.get("tag_id") is not None:
            self.tag(connection, data["tag_id"])

    def prepare_change(self, connection, action, data):
        rule_id = data.get("id")
        existing = None
        if rule_id is not None or action in ("delete", "toggle"):
            if not isinstance(rule_id, str) or not re.fullmatch(r"[0-9a-f-]{36}", rule_id):
                raise RuleError("Invalid rule ID.")
            existing = self.get_rule(connection, rule_id)
            if existing is None:
                raise RuleError("Rule does not exist.")
        if action == "delete":
            return None, None, None
        if action == "save" and existing and existing["type"] == "wildcard" and existing["enabled"]:
            raise RuleError("Disable the active wildcard before editing its match or scope.")
        if action == "toggle":
            if type(data.get("enabled")) is not bool:
                raise RuleError("Provide a valid enabled status.")
            if not data["enabled"] or existing["enabled"]:
                return None, None, None
            data = {**existing, "enabled": True}
        elif existing and existing["type"] != "ip" and "type" not in data:
            # An older API client editing metadata should not widen a port match.
            stored = {key: existing[key] for key in MATCH_FIELDS}
            if "ports" in data or "protocol" in data:
                stored["confirm_ports"] = False
            data = {**stored, **data}

        self.validate_tag_selection(connection, data)
        targets = set(connection.execute(db.select(self.targets.c.name)).scalars())
        if isinstance(data.get("target"), str):
            targets.add(data["target"])
        network = self.network_state(targets)
        interfaces, _, protected = network
        values = self.validate(data, interfaces)
        if action == "import" and "matches" in data:
            items = data["matches"]
            if "destinations" in data or MATCH_FIELDS & data.keys():
                raise RuleError("Provide either individual matches or shared import settings.")
            if not isinstance(items, list) or not 1 <= len(items) <= MAX_IMPORT:
                raise RuleError(f"Import between 1 and {MAX_IMPORT} matches.")
            if any(not isinstance(item, dict) or item.keys() - (MATCH_FIELDS | {"destination"})
                   for item in items):
                raise RuleError("Provide valid destination and port matches.")
        elif action == "import":
            text = data.get("destinations")
            if not isinstance(text, str) or len(text) > MAX_IMPORT * 48:
                raise RuleError(f"Import at most {MAX_IMPORT} IP addresses or CIDRs at a time.")
            lines = [line.strip() for line in text.splitlines() if line.strip()]
            if not 0 < len(lines) <= MAX_IMPORT or data.get("type") == "port":
                raise RuleError(f"Import between 1 and {MAX_IMPORT} IP addresses or CIDRs.")
            items = [{**{key: data[key] for key in MATCH_FIELDS if key in data}, "destination": line}
                     for line in lines]
        else:
            items = [data]
        hard = self.protected_ports() if any(item.get("type", "ip") in ("port", "ip-port") for item in items) else ()
        matches = []
        for item in items:
            address = item.get("destination")
            wildcard = address in ALIASES or item.get("type") == "wildcard"
            if wildcard:
                if (action == "import" or address not in ALIASES or item.get("type", "ip") not in ("ip", "wildcard")
                        or values["target"] == DIRECT):
                    raise RuleError("Create wildcard rules individually without a port match or Direct target.")
                item = {**item, "type": "wildcard"}
                if values["enabled"]:
                    if action == "save" and existing and existing["enabled"]:
                        raise RuleError("Disable the existing rule before converting it to a wildcard.")
                    problem = self.wildcard.prerequisite(values["target"], network)
                    if problem:
                        raise RuleError(problem)
                address = WILDCARD
            elif values["target"] == DIRECT and item.get("type") == "port":
                item = {**item, "confirm_ports": True}
            match = validate_match(item, hard)
            if match["type"] == "wildcard":
                pass
            elif match["type"] == "port":
                if address not in (None, ""):
                    raise RuleError("A port-only rule cannot contain a destination.")
                address = ""
            else:
                address = self.validate_destination(address, protected)
            matches.append({"destination": address, **match})
        return network, values, matches

    def reserve_slot(self, connection, target, reserve_mark=False):
        slots = {name: slot for slot, name in connection.execute(self.targets.select())}
        if target not in slots:
            slot = next((index for index in range(SLOTS) if index not in slots.values()), None)
            if slot is None:
                raise RuleError("All split-tunnel routing tables are in use.")
            connection.execute(self.targets.insert().values(slot=slot, name=target))
        if reserve_mark and target != DIRECT:
            table = self.port_reservations
            predicate = table.c.target == target
            previous = connection.scalar(db.select(table.c.boot_id).where(predicate))
            if previous is None:
                connection.execute(table.insert().values(target=target, boot_id=self.boot_id))
            elif previous != self.boot_id:
                connection.execute(table.update().where(predicate).values(boot_id=self.boot_id))

    def update_rows(self, connection, action, data, values, matches):
        rule_id = data.get("id")
        predicate = self.rules.c.id == rule_id
        membership = self.tag_members.c.rule_id == rule_id
        ports = self.port_matches
        trials = self.wildcard_trials
        if rule_id is not None:
            connection.execute(trials.delete().where(trials.c.rule_id == rule_id))
        if action == "delete":
            connection.execute(self.tag_members.delete().where(membership))
            connection.execute(ports.delete().where(ports.c.rule_id == rule_id))
            connection.execute(self.rules.delete().where(predicate))
            return
        if action == "toggle" and not data["enabled"]:
            connection.execute(self.rules.update().where(predicate).values(enabled=False))
            return
        tag_id = data.get("tag_id")
        if "new_tag" in data:
            tag_id = self.save_tag(connection, self.tag_values(data["new_tag"]), reuse=True)
        if rule_id is not None:
            match = matches[0]
            connection.execute(self.rules.update().where(predicate).values(destination=match["destination"], **values))
            connection.execute(ports.delete().where(ports.c.rule_id == rule_id))
            if match["type"] != "ip":
                connection.execute(ports.insert().values(rule_id=rule_id, **{key: match[key] for key in MATCH_FIELDS}))
            if "tag_id" in data or "new_tag" in data:
                connection.execute(self.tag_members.delete().where(membership))
                if tag_id is not None:
                    connection.execute(self.tag_members.insert().values(rule_id=rule_id, tag_id=tag_id))
            return [rule_id]

        def identity(match):
            return tuple(match[key] for key in ("destination", "type", "protocol", "ports"))

        existing = {identity(row) for row in self.rows(connection)
                    if row["tag_id"] == tag_id and all(row[key] == value for key, value in values.items())}
        new, port_rows = [], []
        for match in matches:
            key = identity(match)
            if key in existing:
                continue
            existing.add(key)
            if match["type"] == "wildcard":
                # A dry run and its subsequent save project the same nftables identifiers.
                choice = data.get("new_tag", tag_id)
                seed = json.dumps([values, choice], sort_keys=True)
                nonce = 0
                while True:
                    rule_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"wgdsplit-wildcard:{seed}:{nonce}"))
                    if connection.scalar(db.select(self.rules.c.id).where(self.rules.c.id == rule_id)) is None:
                        break
                    nonce += 1
            else:
                rule_id = str(uuid.uuid4())
            new.append({"id": rule_id, "destination": match["destination"], **values})
            if match["type"] != "ip":
                port_rows.append({"rule_id": rule_id, **{key: match[key] for key in MATCH_FIELDS}})
        if new:
            connection.execute(self.rules.insert(), new)
            if port_rows:
                connection.execute(ports.insert(), port_rows)
            if tag_id is not None:
                connection.execute(self.tag_members.insert(), [
                    {"rule_id": row["id"], "tag_id": tag_id} for row in new
                ])
        return [row["id"] for row in new]

    def change_tag(self, action, data):
        if not isinstance(data, dict):
            raise RuleError("Request body must be a JSON object.")
        if action == "save":
            values = self.tag_values({key: value for key, value in data.items() if key != "id"})
            with self.lock(), self.engine.begin() as connection:
                return self.save_tag(connection, values, data.get("id"))
        if action == "delete":
            return self.delete_tags(data)

        operations = {"enable": {"enabled"}, "target": {"target"}, "scope": {"scope", "peers_by_ingress"},
                      "move": {"tag_id"}, "delete_rules": set()}
        operation = data.get("operation")
        if not isinstance(operation, str) or operation not in operations:
            raise RuleError("Choose a tag operation.")
        if data.keys() != {"id", "operation"} | operations[operation]:
            raise RuleError("Provide all settings for the tag operation.")
        if operation == "enable" and type(data["enabled"]) is not bool:
            raise RuleError("Provide a Boolean choice.")

        tag_id = data["id"]
        group = self.tag_members.c.tag_id == tag_id
        members = db.select(self.tag_members.c.rule_id).where(group)
        with self.lock():
            with self.engine.connect() as connection:
                self.tag(connection, tag_id)
                if operation == "move":
                    if data["tag_id"] is not None:
                        self.tag(connection, data["tag_id"])
                elif operation in ("enable", "target", "scope"):
                    rows = [self.rule_values(row) for row in connection.execute(
                        self.rule_query().where(self.rules.c.id.in_(members))).mappings()]

            if operation == "move":
                with self.engine.begin() as connection:
                    if data["tag_id"] is not None:
                        if data["tag_id"] != tag_id:
                            connection.execute(self.tag_members.update().where(group).values(tag_id=data["tag_id"]))
                    else:
                        connection.execute(self.tag_members.delete().where(group))
                return

            if operation == "delete_rules":
                with self.routing_transaction() as connection:
                    self.remove_tag_members(connection, group, delete_rules=True)
                return

            changes, network = self.prepare_tag_rule_changes(operation, data, rows)
            if not changes:
                return
            if operation == "target":
                with self.engine.begin() as connection:
                    self.reserve_slot(connection, data["target"], any(row["type"] != "ip" for row in rows))
            with self.routing_transaction(network) as connection:
                connection.execute(self.rules.update().where(self.rules.c.id == db.bindparam("rule_id")),
                                   changes)
                if operation == "enable" and not data["enabled"]:
                    trials = self.wildcard_trials
                    connection.execute(trials.delete().where(trials.c.rule_id.in_(
                        [row["rule_id"] for row in changes])))

    def remove_tag_members(self, connection, group, delete_rules):
        # SQLite deployments may run with foreign key enforcement disabled.
        ids = connection.scalars(db.select(self.tag_members.c.rule_id).where(group)).all() if delete_rules else []
        connection.execute(self.tag_members.delete().where(group))
        for offset in range(0, len(ids), 400):
            batch = ids[offset:offset + 400]
            connection.execute(self.wildcard_trials.delete().where(self.wildcard_trials.c.rule_id.in_(batch)))
            connection.execute(self.port_matches.delete().where(self.port_matches.c.rule_id.in_(batch)))
            connection.execute(self.rules.delete().where(self.rules.c.id.in_(batch)))

    def delete_tags(self, data):
        if data.keys() == {"id", "delete_rules"}:
            ids = [data["id"]]
        elif data.keys() == {"ids", "delete_rules"}:
            ids = data["ids"]
        else:
            raise RuleError("Choose the tags to delete and what to do with their rules.")
        if not isinstance(ids, list) or not ids or any(
                not isinstance(tag_id, str) or not re.fullmatch(r"[0-9a-f-]{36}", tag_id) for tag_id in ids):
            raise RuleError("Choose one or more valid tags.")
        if type(data["delete_rules"]) is not bool:
            raise RuleError("Provide a Boolean choice.")
        ids = list(dict.fromkeys(ids))
        transaction = self.routing_transaction if data["delete_rules"] else self.engine.begin
        with self.lock(), transaction() as connection:
            for offset in range(0, len(ids), 400):
                group_ids = ids[offset:offset + 400]
                matching_tags = self.tags.c.id.in_(group_ids)
                found = connection.scalars(db.select(self.tags.c.id).where(matching_tags)).all()
                if len(found) != len(group_ids):
                    raise RuleError("One or more selected tags no longer exist.")
                self.remove_tag_members(connection, self.tag_members.c.tag_id.in_(group_ids), data["delete_rules"])
                connection.execute(self.tags.delete().where(matching_tags))

    def prepare_tag_rule_changes(self, operation, data, rows):
        if operation == "enable" and not data["enabled"]:
            return [{"rule_id": row["id"], "enabled": False} for row in rows if row["enabled"]], None
        if any(row["type"] == "wildcard" for row in rows):
            if operation == "enable" and any(row["type"] == "wildcard" and not row["enabled"] for row in rows):
                raise RuleError("Enable each wildcard individually to start its safety trial.")
            if operation in ("scope", "target"):
                raise RuleError("Edit wildcard scopes and targets individually.")
        if operation == "scope":
            scope, peers = data["scope"], data["peers_by_ingress"]
            expected = {row["ingress"] for row in rows} if scope == "selected" else set()
            if scope not in ("all", "selected") or not isinstance(peers, dict) or peers.keys() != expected:
                raise RuleError("Select clients for every client interface in the tag.")
        if operation == "target" and data["target"] != DIRECT and (
                not isinstance(data["target"], str) or not INTERFACE.fullmatch(data["target"])):
            raise RuleError("Choose a valid target interface.")
        with self.engine.connect() as connection:
            slots = set(connection.scalars(db.select(self.targets.c.name)))
        if operation == "target" and data["target"] != DIRECT:
            slots.add(data["target"])
        network = self.network_state(slots)
        interfaces, _, protected = network
        if operation == "target" and data["target"] != DIRECT and data["target"] not in interfaces:
            raise RuleError("Choose an existing WireGuard target interface.")
        changes = []
        hard = self.protected_ports() if any(row["type"] != "ip" for row in rows) else ()
        for row in rows:
            if operation == "scope":
                patch = {"scope": scope, "peers": peers.get(row["ingress"], [])}
            else:
                key = "enabled" if operation == "enable" else "target"
                patch = {key: data[key]}
            values = self.validate({**row, **patch}, interfaces)
            if any(row[key] != values[key] for key in patch):
                validate_match(row, hard)
                if row["type"] != "port":
                    self.validate_destination(row["destination"], protected)
                changes.append({"rule_id": row["id"], **{key: values[key] for key in patch}})
        return changes, network

    def export(self, tag_id=None):
        with self.engine.connect() as connection:
            if tag_id not in (None, "untagged"):
                self.tag(connection, tag_id)
            names = dict(connection.execute(db.select(self.tags.c.id, self.tags.c.name)).all())
            rows = [{**row, "tag_name": names.get(row["tag_id"])} for row in self.rows(connection)
                    if tag_id is None or (row["tag_id"] or "untagged") == tag_id]
        destinations = "".join(f"{net}\n" for net in dict.fromkeys(row["destination"] for row in rows if row["type"] == "ip" and row["target"] != DIRECT))
        return {"rules": rows, "destinations": destinations}
