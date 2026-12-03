"""Scoped wildcard routing, timed activation, health and emergency control."""

import argparse
import ipaddress
import json
import logging
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from shutil import which
import socket

import sqlalchemy as db

from .SplitTunnelRouting import RoutingError, collapse, ip_json, run

WILDCARD = "*"
DIRECT = "@direct"
ALIASES = ("*", "0.0.0.0/0", "::/0")
TRIAL_SECONDS = 60
LABEL = "(95)"
LOG = logging.getLogger(__name__)


def trial_table(metadata, rules):
    return db.Table(
        "SplitTunnelWildcardTrials", metadata,
        db.Column("rule_id", db.String(36), db.ForeignKey(rules.c.id, ondelete="CASCADE"), primary_key=True),
        db.Column("expires", db.BigInteger, nullable=False),
    )


def field_number(name, default, minimum, maximum):
    try:
        value = int(os.getenv(name, str(default)))
        if minimum <= value <= maximum:
            return value
    except ValueError:
        pass
    LOG.warning("Invalid %s. Using %s.", name, default)
    return default


def scopes_overlap(left, right):
    return (left["ingress"] == right["ingress"]
            and (left["scope"] == "all" or right["scope"] == "all" or bool(set(left["peers"]) & set(right["peers"]))))


def overlaps_ids(rows):
    by_ingress = {}
    conflicts = set()
    for row in rows:
        if row["type"] == "wildcard" and row["enabled"]:
            previous = by_ingress.setdefault(row["ingress"], [])
            for other in previous:
                if scopes_overlap(row, other):
                    conflicts.update((row["id"], other["id"]))
            previous.append(row)
    return conflicts


def source_networks(allowed, ingress, peers=None, family=4):
    own, other = [], []
    for (name, peer), nets in allowed.items():
        if name != ingress:
            continue
        target = own if peers is None or peer in peers else other
        target.extend(net for net in nets if net.version == family)
    if peers is None or not other:
        return collapse(own)
    sources = []
    for net in own:
        # A more specific AllowedIP can belong to a different WireGuard peer.
        excluded = ipaddress.collapse_addresses(
            foreign for foreign in other if foreign.subnet_of(net))
        pieces = [net]
        for foreign in excluded:
            remainder = []
            for piece in pieces:
                if foreign.subnet_of(piece):
                    remainder.extend(piece.address_exclude(foreign))
                elif not piece.subnet_of(foreign):
                    remainder.append(piece)
            pieces = remainder
        sources.extend(pieces)
    return collapse(sources)


class WildcardState:
    def __init__(self, split):
        self.split = split
        self.interval = field_number("WGD_WILDCARD_INTERVAL", 10, 2, 60)
        self.max_age = field_number("WGD_WILDCARD_HANDSHAKE_AGE", 180, 15, 900)
        self.failures = field_number("WGD_WILDCARD_FAILURES", 2, 1, 10)
        self.recoveries = field_number("WGD_WILDCARD_RECOVERIES", 2, 1, 10)
        self.probes = {}
        try:
            values = json.loads(os.getenv("WGD_WILDCARD_PROBES", "{}"))
            self.probes = {name: str(ipaddress.ip_address(ip)) for name, ip in values.items()}
        except (ValueError, AttributeError, TypeError):
            LOG.warning("Invalid WGD_WILDCARD_PROBES. Probes are unavailable.")
        self.health = {}
        self.dns = {}
        self.executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="wgdsplit-endpoints")

    def thresholds(self):
        return {"interval": self.interval, "handshakeAge": self.max_age,
                "failures": self.failures, "recoveries": self.recoveries}

    def configured_endpoints(self):
        from .SplitTunnelRules import endpoint_host

        paths = {Path(c.configPath) for c in self.split.configurations.copy().values()}
        for key in ("wg_conf_path", "awg_conf_path"):
            try:
                root = self.split.config.GetConfig("Server", key)[1]
            except KeyError:
                continue
            if root and Path(root).is_dir():
                paths.update(Path(root).glob("*.conf"))
        hosts, errors = set(), []
        for path in sorted(paths):
            if not path.is_file():
                continue
            try:
                lines = path.read_text().splitlines()
            except (OSError, UnicodeError):
                errors.append(f"Cannot read endpoint configuration for {path.name}.")
                continue
            peer = False
            for line in lines:
                line = line.partition("#")[0].strip()
                if line.startswith("["):
                    peer = line.lower() == "[peer]"
                key, sep, value = line.partition("=")
                if peer and sep and key.strip().lower() == "endpoint":
                    hosts.add(endpoint_host(value.strip()).split("%", 1)[0].lower())
        return hosts, errors

    @staticmethod
    def resolve(host):
        return {ipaddress.ip_network(entry[4][0].split("%", 1)[0])
                for entry in socket.getaddrinfo(host, None, type=socket.SOCK_DGRAM)}

    def protections(self, interfaces, protected):
        networks = {family: list(protected[family]) for family in (4, 6)}
        for info in interfaces.values():
            if info.get("managed"):
                for cidr in info.get("local_networks", ()):
                    net = ipaddress.ip_network(cidr)
                    networks[net.version].append(net)
        hosts, errors = self.configured_endpoints()
        for family in (4, 6):
            for route in ip_json(f"-{family}", "route", "show", "table", "local"):
                if route.get("type") in ("local", "broadcast", "anycast") and route.get("dst") not in (None, "default"):
                    networks[family].append(ipaddress.ip_network(route["dst"], strict=False))
        tick = time.monotonic()
        self.dns = {host: saved for host, saved in self.dns.items()
                    if host in hosts or saved[2] is not None and not saved[2].done()}
        for host in sorted(hosts):
            try:
                net = ipaddress.ip_network(host)
                networks[net.version].append(net)
                continue
            except ValueError:
                pass
            if not re.fullmatch(r"[a-z0-9._-]{1,253}", host, re.ASCII):
                errors.append("A configured tunnel endpoint is invalid.")
                continue
            cached, expires, future, valid = self.dns.get(host, (set(), 0, None, False))
            if future is not None and future.done():
                try:
                    cached = future.result()
                    valid = bool(cached)
                except (OSError, ValueError):
                    valid = False
                expires, future = tick + (60 if valid else 10), None
            if tick >= expires and future is None:
                inflight = sum(f is not None and not f.done() for _, _, f, _ in self.dns.values())
                if inflight < 8:
                    future = self.executor.submit(self.resolve, host)
            self.dns[host] = cached, expires, future, valid
            if not valid or tick >= expires + 10:
                errors.append(f"Tunnel endpoint {host} is unresolved or awaiting DNS verification.")
            for net in cached:
                networks[net.version].append(net)
        return {family: tuple(ipaddress.collapse_addresses(nets)) for family, nets in networks.items()}, errors

    @staticmethod
    def candidates(interfaces, allowed, target, family):
        info = interfaces.get(target)
        if not info or not info["up"] or family not in info["families"]:
            return set()
        if info["mtu"] < (68 if family == 4 else 1280):
            return set()
        if not any(net.prefixlen == 0 for net in info.get("reachable", {}).get(family, ())):
            return set()
        return {peer for (name, peer), nets in allowed.items() if name == target
                and any(net.version == family and net.prefixlen == 0 for net in nets)
                and peer in info.get("endpoint_peers", ())}

    def prerequisite(self, target, network):
        interfaces, allowed, _ = network
        if not interfaces.get(target, {}).get("up"):
            return "Wildcard target must exist and be up."
        if not self.candidates(interfaces, allowed, target, 4):
            return "Wildcard target needs an IPv4 address and an endpoint peer with AllowedIPs 0.0.0.0/0."
        return ""

    def probe(self, target, address):
        if not which("ping"):
            return False
        command = ["ping", "-6" if ":" in address else "-4", "-n", "-I", target, "-c", "1", "-W", "1", address]
        try:
            return subprocess.run(command, capture_output=True, timeout=2).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def observe(self, target, network, endpoint_errors):
        interfaces, allowed, _ = network
        now = time.monotonic()
        entry = self.health.setdefault(target, {"state": "checking", "lastChange": int(time.time()),
                                                "next": 0, "good": 0, "bad": 0})
        v6 = self.candidates(interfaces, allowed, target, 6)
        problem = self.prerequisite(target, network) or (" ".join(endpoint_errors) if endpoint_errors else "")
        if problem:
            entry.update(good=0, bad=0, next=0)
            self.transition(entry, target, "unhealthy", problem)
        elif now >= entry["next"]:
            entry["next"] = now + self.interval
            protocol = interfaces[target].get("protocol", "wg")
            ages = {}
            try:
                for line in run(protocol, "show", target, "latest-handshakes").splitlines():
                    peer, observed = line.split()
                    if int(observed) > 0:
                        ages[peer] = max(0, int(time.time()) - int(observed))
            except (RoutingError, ValueError):
                pass
            required = [self.candidates(interfaces, allowed, target, 4)]
            if v6:
                required.append(v6)
            best = [min((ages[p] for p in peers if p in ages), default=None) for peers in required]
            entry["handshakeAge"] = max(best) if all(age is not None for age in best) else None
            probe = self.probes.get(target)
            probe_ok = self.probe(target, probe) if probe else True
            if entry["handshakeAge"] is not None and entry["handshakeAge"] <= self.max_age and probe_ok:
                entry.update(good=entry["good"] + 1, bad=0)
                if entry["state"] == "checking" or entry["good"] >= self.recoveries:
                    self.transition(entry, target, "healthy", "")
                else:
                    entry["reason"] = "Waiting for consecutive healthy checks."
            else:
                entry.update(good=0, bad=entry["bad"] + 1)
                reason = "Tunnel probe failed." if not probe_ok else "No recent handshake from the default-route peer."
                if entry["bad"] >= self.failures:
                    self.transition(entry, target, "unhealthy", reason)
                else:
                    entry["reason"] = reason
        return {**entry, "ipv6": "tunnel" if v6 else "block", "probe": self.probes.get(target)}

    @staticmethod
    def transition(entry, target, state, reason):
        if entry["state"] != state:
            LOG.warning("Split tunnel wildcard target %s is %s. %s", target, state, reason)
            entry.update(state=state, lastChange=int(time.time()))
        entry["reason"] = reason

    @staticmethod
    def network_warnings(ingress, target):
        warnings = []
        checks = [("net/ipv4/ip_forward", "1", "IPv4 forwarding is disabled."),
                  ("net/ipv6/conf/all/forwarding", "1", "IPv6 forwarding is disabled.")]
        checks.extend((f"net/ipv4/conf/{name}/rp_filter", "0",
                       f"Check reverse-path filtering on {name} for asymmetric traffic.")
                      for name in ("all", ingress, target) if name)
        for key, value, warning in checks:
            try:
                current = (Path("/proc/sys") / key).read_text().strip()
            except OSError:
                continue
            if (key.endswith("rp_filter") and current == "1"
                    or not key.endswith("rp_filter") and current != value):
                warnings.append(warning)
        return warnings


def migrate_down(engine):
    metadata = db.MetaData()
    rules = db.Table("SplitTunnelRules", metadata, db.Column("id", db.String(36), primary_key=True),
                     db.Column("destination", db.String(43)), db.Column("target", db.String(15)))
    trials = trial_table(metadata, rules)
    with engine.begin() as connection:
        if db.inspect(connection).has_table(rules.name) and connection.scalar(
                db.select(rules.c.id).where(db.or_(rules.c.destination == WILDCARD, rules.c.target == DIRECT)).limit(1)):
            raise SystemExit("Remove or convert wildcard and Direct rules before rolling back.")
        trials.drop(connection, checkfirst=True)


if __name__ == "__main__":
    from .DatabaseConnection import ConnectionString

    parser = argparse.ArgumentParser(description="Manage wildcard Split Tunnel rules.")
    command = parser.add_mutually_exclusive_group(required=True)
    command.add_argument("--down", action="store_true")
    command.add_argument("--disable-all", action="store_true")
    args = parser.parse_args()
    if args.down:
        migrate_down(db.create_engine(ConnectionString("wgdashboard")))
    else:
        from flask import Flask
        from .DashboardConfig import DashboardConfig
        from .SplitTunnelRules import SplitTunnelRules
        with Flask(__name__).app_context():
            print(json.dumps(SplitTunnelRules({}, DashboardConfig()).disable_wildcards(reconcile=False)))
