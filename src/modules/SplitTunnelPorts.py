"""Validation, precedence, and reversible storage for port-based split rules."""

import ipaddress
import re
import sys
from collections import defaultdict

import sqlalchemy as db

MATCH_FIELDS = {"type", "protocol", "ports", "confirm_ports"}
IP_MATCH = {"type": "ip", "protocol": "", "ports": "", "confirm_ports": False}
SOFT_PORTS = {53, 80, 443}
MAX_PORT_ENTRIES = 32


def port_table(metadata, rules):
    return db.Table(
        "SplitTunnelPortMatches", metadata,
        db.Column("rule_id", db.String(36), db.ForeignKey(rules.c.id, ondelete="CASCADE"), primary_key=True),
        db.Column("type", db.String(8), nullable=False),
        db.Column("protocol", db.String(4), nullable=False),
        db.Column("ports", db.String(384), nullable=False),
        db.Column("confirm_ports", db.Boolean, nullable=False),
    )


def reservation_table(metadata, targets):
    return db.Table(
        "SplitTunnelPortReservations", metadata,
        db.Column("target", db.String(15), db.ForeignKey(targets.c.name, ondelete="CASCADE"), primary_key=True),
        db.Column("boot_id", db.String(36), nullable=False),
    )


def parse_ports(value):
    from .SplitTunnelRules import RuleError

    if not isinstance(value, str) or not value or len(value) > 384:
        raise RuleError("Enter ports as a comma-separated list of numbers or ranges.")
    entries = value.split(",")
    if len(entries) > MAX_PORT_ENTRIES:
        raise RuleError(f"Enter at most {MAX_PORT_ENTRIES} port entries.")
    ranges = []
    for entry in entries:
        match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", entry.strip(), re.ASCII)
        if not match:
            raise RuleError("Enter ports as a comma-separated list of numbers or ranges.")
        first, last = int(match[1]), int(match[2] or match[1])
        if not 1 <= first <= last <= 65535:
            raise RuleError("Ports must be between 1 and 65535 with each range in ascending order.")
        ranges.append((first, last))
    return merge_ranges(ranges)


def merge_ranges(ranges):
    merged = []
    for first, last in sorted(ranges):
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], last))
        else:
            merged.append((first, last))
    return tuple(merged)


def port_text(ranges):
    return ",".join(str(first) if first == last else f"{first}-{last}" for first, last in ranges)


def port_protocols(protocol):
    return ("tcp", "udp") if protocol == "both" else (protocol,)


def unsafe_ports(ranges, blocked):
    return sorted(port for port in blocked if any(first <= port <= last for first, last in ranges))


def validate_match(data, hard_ports=()):
    from .SplitTunnelRules import RuleError

    kind = data.get("type", "ip")
    confirm = data.get("confirm_ports", False)
    if type(confirm) is not bool:
        raise RuleError("Provide a valid port safety confirmation.")
    if kind in ("ip", "wildcard"):
        if data.get("ports", "") != "" or data.get("protocol", "") != "" or confirm:
            raise RuleError("Choose a specific port-based rule to set a protocol or ports.")
        return {**IP_MATCH, "type": kind}
    if kind not in ("port", "ip-port") or data.get("protocol") not in ("tcp", "udp", "both"):
        raise RuleError("Choose an IP and port rule or a port-only rule with TCP, UDP or both.")
    ranges = parse_ports(data.get("ports"))
    blocked = unsafe_ports(ranges, hard_ports)
    if blocked:
        raise RuleError(f"SSH, panel and WireGuard ports are protected: {', '.join(map(str, blocked))}.")
    sensitive = unsafe_ports(ranges, SOFT_PORTS)
    if kind == "port" and sensitive and not confirm:
        raise RuleError(f"Confirm the port-only warning for ports {', '.join(map(str, sensitive))}.")
    return {"type": kind, "protocol": data["protocol"], "ports": port_text(ranges),
            "confirm_ports": bool(kind == "port" and sensitive and confirm)}


def port_priority(kind, network, peers, ranges, protocol):
    return (0 if kind == "ip-port" else 2, -network.prefixlen if network else 0,
            len(peers) if peers else float("inf"),
            sum(last - first + 1 for first, last in ranges), len(port_protocols(protocol)))


def conflicts(rows):
    """Report each enabled row that overlaps a different egress on its ingress."""
    groups = defaultdict(list)
    for row in rows:
        if not row["enabled"]:
            continue
        kind = row["type"]
        network = ipaddress.ip_network(row["destination"]) if kind not in ("port", "wildcard") else None
        ranges = parse_ports(row["ports"]) if kind in ("port", "ip-port") else ((0, 65535),)
        protocols = set(port_protocols(row["protocol"])) if kind in ("port", "ip-port") else {"tcp", "udp"}
        peers = set(row["peers"]) if row["scope"] == "selected" else None
        for family in ((network.version,) if network else (4, 6)):
            first = int(network.network_address) if network else 0
            last = int(network.broadcast_address) if network else (1 << (32 if family == 4 else 128)) - 1
            groups[row["ingress"], family].append((first, last, row, ranges, protocols, peers))

    warnings = defaultdict(set)
    for matches in groups.values():
        active = defaultdict(list)
        for first, last, row, ranges, protocols, peers in sorted(matches, key=lambda match: match[0]):
            for target, candidates in active.items():
                if target == row["target"]:
                    continue
                candidates[:] = [candidate for candidate in candidates if candidate[0] >= first]
                for _, other, other_ranges, other_protocols, other_peers in candidates:
                    if len(warnings.get(row["id"], ())) >= 5 and len(warnings.get(other["id"], ())) >= 5:
                        continue
                    if (peers is not None and other_peers is not None and not peers & other_peers
                            or not protocols & other_protocols):
                        continue
                    if not any(lo <= end and start <= hi for lo, hi in ranges for start, end in other_ranges):
                        continue
                    if len(warnings[row["id"]]) < 5:
                        warnings[row["id"]].add(other["id"])
                    if len(warnings[other["id"]]) < 5:
                        warnings[other["id"]].add(row["id"])
            lane = active[row["target"]]
            if lane and lane[0][0] < first:
                lane[:] = [candidate for candidate in lane if candidate[0] >= first]
            lane.append((last, row, ranges, protocols, peers))
    return {key: sorted(ids) for key, ids in warnings.items()}


def migrate_down(engine):
    metadata = db.MetaData()
    rules = db.Table("SplitTunnelRules", metadata, db.Column("id", db.String(36), primary_key=True))
    table = port_table(metadata, rules)
    targets = db.Table("SplitTunnelTargets", metadata, db.Column("name", db.String(15), primary_key=True))
    reservations = reservation_table(metadata, targets)
    with engine.begin() as connection:
        if db.inspect(connection).has_table(table.name):
            if connection.scalar(db.select(table.c.rule_id).limit(1)) is not None:
                raise SystemExit("Delete or convert all port-based rules in the panel before rolling back.")
            table.drop(connection)
        reservations.drop(connection, checkfirst=True)


if __name__ == "__main__":
    from .DatabaseConnection import ConnectionString

    if sys.argv[1:] != ["--down"]:
        raise SystemExit("Usage: python -m modules.SplitTunnelPorts --down")
    migrate_down(db.create_engine(ConnectionString("wgdashboard")))
