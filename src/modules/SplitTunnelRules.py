"""Store split-tunnel rules and reconcile them with live WireGuard peers."""

import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import time
import uuid
from bisect import bisect_right
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path
from shutil import which

import sqlalchemy as db

from .DatabaseConnection import ConnectionString
from .SplitTunnelRouting import MASK, SLOTS, TABLE_BASE, RoutingError, SplitTunnelRouting, collapse, ip_json, mark, run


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

    @contextmanager
    def lock(self):
        self.state_path.mkdir(mode=0o700, exist_ok=True)
        with (self.state_path / "lock").open("a") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            yield

    def rows(self, connection):
        query = db.select(self.rules, self.tag_members.c.tag_id).outerjoin_from(
            self.rules, self.tag_members, self.rules.c.id == self.tag_members.c.rule_id
        ).order_by(self.rules.c.ingress, self.rules.c.target, self.rules.c.id)
        return [dict(row) for row in connection.execute(query).mappings()]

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
        summaries = defaultdict(lambda: {"rule_count": 0, "enabled_count": 0, "targets": {}})
        for row in rows:
            summary = summaries[row["tag_id"]]
            summary["rule_count"] += 1
            summary["enabled_count"] += int(row["enabled"])
            summary["targets"][row["target"]] = (
                None if interfaces is None else bool(interfaces.get(row["target"], {}).get("up"))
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

        for name in interfaces.keys() | devices.keys():
            info = interfaces.setdefault(name, {"managed": False, "peers": {}})
            live = links.get(name, {})
            info["up"] = name in devices and "UP" in live.get("flags", []) and "master" not in live
            info["mtu"] = live.get("mtu", 0)
            addresses_on_link = [address for address in live.get("addr_info", [])
                                 if address["family"] in ("inet", "inet6") and address["scope"] in (0, "0", "global")
                                 and not (address.get("tentative") or address.get("dadfailed"))]
            info["families"] = {4 if address["family"] == "inet" else 6 for address in addresses_on_link}
            info["local_addresses"] = [str(ipaddress.ip_address(address["local"])) for address in addresses_on_link]
            if name in targets:
                info["reachable"] = {version: usable_networks(routes[name], version) for version in (4, 6)}
        return interfaces, allowed, self.protected(addresses, endpoints) if protect else None

    def validate(self, data, interfaces):
        ingress, target = data.get("ingress"), data.get("target")
        if not isinstance(ingress, str) or not INTERFACE.fullmatch(ingress) or not interfaces.get(ingress, {}).get("managed"):
            raise RuleError("Choose a WireGuard client interface managed by the panel.")
        if not isinstance(target, str) or not INTERFACE.fullmatch(target) or target not in interfaces or target == ingress:
            raise RuleError("Choose a different, existing WireGuard target interface.")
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

    def desired(self, rows, slots, network):
        interfaces, allowed, protected = network
        groups = defaultdict(list)
        clients = defaultdict(dict)
        for (ingress, peer), networks in allowed.items():
            clients[ingress][peer] = networks
        for row in rows:
            if row["enabled"]:
                net = destination(row["destination"])
                key = (row["ingress"], row["target"], net.version, row["scope"], tuple(row["peers"]))
                groups[key].append(net)
        if not groups:
            return set(), {}, {}

        active, sets, chains = set(), {}, {}
        prerouting = ["ct direction reply return", "ct status dnat return",
                      "tcp dport 22 return", f"meta mark & {MASK:#x} != 0 return"]
        forwarding, nat = [], []
        for version in (4, 6):
            protocol = "ip" if version == 4 else "ip6"
            values = tuple(map(str, protected[version]))
            sets[f"protected_{version}"] = (version, True, values)
            prerouting.append(f"{protocol} daddr @protected_{version} return")
        for (ingress, target, version, scope, peers), networks in sorted(groups.items()):
            if not interfaces.get(ingress, {}).get("up"):
                continue
            sources = set()
            members = clients[ingress].values() if scope == "all" else (
                clients[ingress].get(peer, []) for peer in peers
            )
            for addresses in members:
                sources.update(net.network_address for net in addresses
                               if net.version == version and net.prefixlen == net.max_prefixlen)
            if not sources:
                continue
            protocol = "ip" if version == 4 else "ip6"
            key = json.dumps([ingress, target, version, scope, peers], separators=(",", ":"))
            token = hashlib.sha256(key.encode()).hexdigest()[:24]
            sets[f"s_{token}"] = (version, False, tuple(map(str, sorted(sources))))
            sets[f"d_{token}"] = (version, True, collapse(networks))
            slot = slots[target]
            chain = f"egress_{slot}_{version}"
            prerouting.append(f'iifname "{ingress}" {protocol} saddr @s_{token} '
                              f'{protocol} daddr @d_{token} counter goto {chain}')
            if chain in chains:
                continue
            chains[chain] = ("", [])
            info = interfaces.get(target)
            if not self.available_target(info, version):
                continue
            active.add((target, version))
            allowed_set = f"allowed_{slot}_{version}"
            sets[allowed_set] = (version, True, tuple(map(str, info["reachable"][version])))
            bits = mark(slot)
            chains[chain][1].append(f"{protocol} daddr @{allowed_set} meta mark set meta mark | {bits:#x}")
            marked = f"meta nfproto ipv{version} meta mark & {MASK:#x} == {bits:#x}"
            # A missing target route falls through in the kernel. Clear our bits
            # before the host's forwarding and NAT rules see the fallback packet.
            forwarding.append(f'{marked} oifname != "{target}" meta mark set meta mark & {(~MASK & 0xffffffff):#x}')
            match = f'{marked} oifname "{target}"'
            mss = info["mtu"] - (40 if version == 4 else 60)
            forwarding.append(f"{match} tcp flags & syn == syn tcp option maxseg size > {mss} "
                              f"tcp option maxseg size set {mss}")
            nat.append(f"{match} counter masquerade")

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
        rows = connection.execute(self.rules.select()).mappings().all()
        if any(row["enabled"] for row in rows):
            network = self.network_state(slots) if network is None else network
            active, sets, chains = self.desired(rows, slots, network)
        else:
            active, sets, chains = set(), {}, {}
        self.routing.apply(slots, active, sets, chains)
        inactive = slots.keys() - {row["target"] for row in rows}
        if inactive:
            connection.execute(self.targets.delete().where(self.targets.c.name.in_(inactive)))

    def reconcile(self):
        with self.lock(), self.engine.begin() as connection:
            self.apply(connection)
        self.error = None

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
            for row in rows:
                target = interfaces.get(row["target"])
                net = destination(row["destination"])
                row["targetUp"] = bool(target and target["up"])
                routes = self.available_target(target, net.version)
                matched = overlapping(net, routes) if routes else None
                if not row["targetUp"]:
                    row["warning"] = "Target is down or missing. Traffic uses normal routing."
                elif not matched:
                    row["warning"] = "Target has no usable route for this destination. Traffic uses normal routing."
                elif overlapping(net, protected[net.version]):
                    row["warning"] = "Protected addresses in this rule use normal routing."
                elif not net.subnet_of(matched):
                    row["warning"] = "Part of this destination has no usable tunnel route and uses normal routing."
                elif not interfaces.get(row["ingress"], {}).get("up"):
                    row["warning"] = "Client interface is down or missing."
                elif not any(net.version in source_families.get((row["ingress"], peer), ())
                             for peer in ([None] if row["scope"] == "all" else row["peers"])):
                    row["warning"] = "No matching client tunnel addresses are active."
                row["mark"] = f"{mark(slots[row['target']]):#x}"
                row["table"] = TABLE_BASE + slots[row["target"]]

            options = {name: {key: info[key] for key in ("up", "managed", "peers")}
                       for name, info in sorted(interfaces.items())}
            return {"rules": rows, "tags": self.get_tags(connection, rows, interfaces),
                    "interfaces": options, "error": self.error}

    def change(self, action, data):
        if not isinstance(data, dict):
            raise RuleError("Request body must be a JSON object.")
        extra_fields = {"save": {"id", "destination", "tag_id", "new_tag"},
                        "import": {"destinations", "tag_id", "new_tag"},
                        "delete": {"id"}, "toggle": {"id", "enabled"}}
        fields = extra_fields[action] | (RULE_FIELDS if action in ("save", "import") else set())
        if data.keys() - fields:
            raise RuleError("Request contains unknown fields.")
        with self.lock():
            with self.engine.connect() as connection:
                prepared = self.prepare_change(connection, action, data)
            network, values, networks = prepared
            if values is not None:
                # Persist the slot before touching the kernel so a restart can clean up
                # a partially applied change even if the rules transaction rolls back.
                with self.engine.begin() as connection:
                    self.reserve_slot(connection, values["target"])
            with self.routing_transaction(network) as connection:
                self.update_rows(connection, action, data, values, networks)

    @contextmanager
    def routing_transaction(self, network=None):
        applying = False
        try:
            with self.engine.begin() as connection:
                yield connection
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
        predicate = self.rules.c.id == rule_id
        existing = None
        if rule_id is not None or action in ("delete", "toggle"):
            if not isinstance(rule_id, str) or not re.fullmatch(r"[0-9a-f-]{36}", rule_id):
                raise RuleError("Invalid rule ID.")
            existing = connection.execute(self.rules.select().where(predicate)).mappings().one_or_none()
            if existing is None:
                raise RuleError("Rule does not exist.")
        if action == "delete":
            return None, None, None
        if action == "toggle":
            if type(data.get("enabled")) is not bool:
                raise RuleError("Provide a valid enabled status.")
            if not data["enabled"]:
                return None, None, None
            data = {**existing, "enabled": True}

        self.validate_tag_selection(connection, data)
        targets = set(connection.execute(db.select(self.targets.c.name)).scalars())
        if isinstance(data.get("target"), str):
            targets.add(data["target"])
        network = self.network_state(targets)
        interfaces, _, protected = network
        values = self.validate(data, interfaces)
        if action == "import":
            text = data.get("destinations")
            if not isinstance(text, str) or len(text) > MAX_IMPORT * 48:
                raise RuleError(f"Import at most {MAX_IMPORT} IP addresses or CIDRs at a time.")
            lines = [line.strip() for line in text.splitlines() if line.strip()]
            if not 0 < len(lines) <= MAX_IMPORT:
                raise RuleError(f"Import between 1 and {MAX_IMPORT} IP addresses or CIDRs.")
        else:
            lines = [data.get("destination")]
        return network, values, [self.validate_destination(line, protected) for line in lines]

    def reserve_slot(self, connection, target):
        slots = {name: slot for slot, name in connection.execute(self.targets.select())}
        if target not in slots:
            slot = next((index for index in range(SLOTS) if index not in slots.values()), None)
            if slot is None:
                raise RuleError("All split-tunnel routing tables are in use.")
            connection.execute(self.targets.insert().values(slot=slot, name=target))

    def update_rows(self, connection, action, data, values, networks):
        rule_id = data.get("id")
        predicate = self.rules.c.id == rule_id
        membership = self.tag_members.c.rule_id == rule_id
        if action == "delete":
            connection.execute(self.tag_members.delete().where(membership))
            connection.execute(self.rules.delete().where(predicate))
            return
        if action == "toggle" and not data["enabled"]:
            connection.execute(self.rules.update().where(predicate).values(enabled=False))
            return
        tag_id = data.get("tag_id")
        if "new_tag" in data:
            tag_id = self.save_tag(connection, self.tag_values(data["new_tag"]), reuse=True)
        if rule_id is not None:
            connection.execute(self.rules.update().where(predicate).values(destination=networks[0], **values))
            if "tag_id" in data or "new_tag" in data:
                connection.execute(self.tag_members.delete().where(membership))
                if tag_id is not None:
                    connection.execute(self.tag_members.insert().values(rule_id=rule_id, tag_id=tag_id))
            return

        existing_destinations = {row["destination"] for row in self.rows(connection)
                                 if row["tag_id"] == tag_id and all(row[key] == value for key, value in values.items())}
        new = [{"id": str(uuid.uuid4()), "destination": net, **values}
               for net in dict.fromkeys(networks) if net not in existing_destinations]
        if new:
            connection.execute(self.rules.insert(), new)
            if tag_id is not None:
                connection.execute(self.tag_members.insert(), [
                    {"rule_id": row["id"], "tag_id": tag_id} for row in new
                ])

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
                    rows = connection.execute(self.rules.select().where(self.rules.c.id.in_(members))).mappings().all()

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
                    self.reserve_slot(connection, data["target"])
            with self.routing_transaction(network) as connection:
                connection.execute(self.rules.update().where(self.rules.c.id == db.bindparam("rule_id")),
                                   changes)

    def remove_tag_members(self, connection, group, delete_rules):
        # SQLite deployments may run with foreign key enforcement disabled.
        ids = connection.scalars(db.select(self.tag_members.c.rule_id).where(group)).all() if delete_rules else []
        connection.execute(self.tag_members.delete().where(group))
        for offset in range(0, len(ids), 400):
            connection.execute(self.rules.delete().where(self.rules.c.id.in_(ids[offset:offset + 400])))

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
        if operation == "scope":
            scope, peers = data["scope"], data["peers_by_ingress"]
            expected = {row["ingress"] for row in rows} if scope == "selected" else set()
            if scope not in ("all", "selected") or not isinstance(peers, dict) or peers.keys() != expected:
                raise RuleError("Select clients for every client interface in the tag.")
        if operation == "target" and (not isinstance(data["target"], str) or not INTERFACE.fullmatch(data["target"])):
            raise RuleError("Choose a valid target interface.")
        with self.engine.connect() as connection:
            slots = set(connection.scalars(db.select(self.targets.c.name)))
        if operation == "target":
            slots.add(data["target"])
        network = self.network_state(slots)
        interfaces, _, protected = network
        if operation == "target" and data["target"] not in interfaces:
            raise RuleError("Choose an existing WireGuard target interface.")
        changes = []
        for row in rows:
            if operation == "scope":
                patch = {"scope": scope, "peers": peers.get(row["ingress"], [])}
            else:
                key = "enabled" if operation == "enable" else "target"
                patch = {key: data[key]}
            values = self.validate({**row, **patch}, interfaces)
            if any(row[key] != values[key] for key in patch):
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
        destinations = "".join(f"{net}\n" for net in dict.fromkeys(row["destination"] for row in rows))
        return {"rules": rows, "destinations": destinations}
