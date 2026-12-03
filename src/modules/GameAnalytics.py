"""Local analytics owned by the destination collector."""

import hashlib
import ipaddress
import json
import re
import time
import uuid
from pathlib import Path
from shutil import which

import sqlalchemy as db
from sqlalchemy.dialects import mysql, postgresql, sqlite

from .DestinationDomains import domain_name
from .DestinationExplorer import address_fields
from .DestinationStore import integer, row_key
from .GameScoring import WEIGHTS, classify
from .SplitTunnelPorts import validate_match
from .SplitTunnelRules import RuleError

DEFAULT = {"identify": False, "clientGames": False, "rollupDays": 90, "resultDays": 30}
SEED = Path(__file__).resolve().parents[1] / "data/game-signatures.json"


class GameAnalytics:
    def __init__(self, store, explorer, migrate=True):
        self.store, self.explorer = store, explorer
        self.meta = db.MetaData()
        col = db.Column
        self.control = db.Table(
            "WgdAnalyticsSettings",
            self.meta,
            col("id", db.Integer, primary_key=True),
            col("options", db.JSON, nullable=False),
            col("version", db.Integer, nullable=False),
        )
        self.games = db.Table(
            "WgdGameSignatures",
            self.meta,
            col("name", db.String(120), primary_key=True),
            col("category", db.String(12)),
            col("enabled", db.Boolean),
            col("evidence", db.JSON),
        )
        self.hour = db.Table(
            "WgdAnalyticsHourly",
            self.meta,
            col("key", db.String(64), primary_key=True),
            col("hour", db.BigInteger),
            col("ingress", db.String(15)),
            col("peer", db.String(64)),
            col("destination", db.String(39)),
            col("protocol", db.String(4)),
            col("port", db.Integer),
            col("family", db.Integer),
            col("hex", db.String(32)),
            col("subnet", db.String(43)),
            col("minutes", db.BigInteger),
            col("traffic", db.BigInteger),
            col("connections", db.BigInteger),
        )
        self.minute = db.Table(
            "WgdAnalyticsMinuteEdges",
            self.meta,
            *(col(c.name, c.type, primary_key=c.primary_key) for c in self.hour.c),
        )
        db.Index("ix_wgd_analytics_minute", self.minute.c.hour)
        self.results = db.Table(
            "WgdGameClassification",
            self.meta,
            col("key", db.String(64), primary_key=True),
            col("destination", db.String(39)),
            col("protocol", db.String(4)),
            col("port", db.Integer),
            col("game", db.String(120)),
            col("confidence", db.String(12)),
            col("version", db.Integer),
            col("dns_generation", db.String(36)),
            col("last_active", db.BigInteger),
            col("updated", db.BigInteger),
            col("detail", db.JSON),
            col("domain", db.String(253)),
        )
        h = self.hour.c
        db.Index("ix_wgd_analytics_hour", h.hour)
        db.Index("ix_wgd_analytics_client", h.ingress, h.peer, h.hour)
        db.Index("ix_wgd_analytics_endpoint", h.destination, h.protocol, h.port, h.hour)
        r = self.results.c
        db.Index("ix_wgd_game_endpoint", r.destination, r.protocol, r.port, unique=True)
        if migrate:
            with store.engine.begin() as conn:
                store.locked_settings(conn)
                self.meta.create_all(conn)
                if conn.scalar(db.select(self.control.c.id)) is None:
                    conn.execute(
                        self.control.insert().values(id=1, options=DEFAULT, version=1)
                    )
                    seeds = json.loads(SEED.read_text())
                    for seed in seeds:
                        for item in seed["evidence"]:
                            item["created_at"] = int(time.time())
                    conn.execute(self.games.insert(), seeds)
                    history = explorer.history
                    settings = store.settings(conn)
                    excluded = set(map(tuple, settings["excluded"]))
                    cursor = ""
                    while True:
                        batch = (
                            conn.execute(
                                history.select()
                                .where(
                                    history.c.session_id == "",
                                    history.c.key > cursor,
                                    history.c.bucket
                                    >= int(time.time()) - DEFAULT["rollupDays"] * 86400,
                                )
                                .order_by(history.c.key)
                                .limit(1000)
                            )
                            .mappings()
                            .all()
                        )
                        if not batch:
                            break
                        self.record(
                            conn,
                            [
                                (r["bucket"], r)
                                for r in batch
                                if (r["ingress"], r["peer"]) not in excluded
                            ],
                        )
                        cursor = batch[-1]["key"]

    def clear(self, conn):
        conn.execute(self.hour.delete())
        conn.execute(self.minute.delete())
        conn.execute(self.results.delete())

    def exclude(self, conn, excluded):
        for ingress, peer in excluded:
            for table in (self.hour, self.minute):
                conn.execute(
                    table.delete().where(
                        table.c.ingress == ingress, table.c.peer == peer
                    )
                )
        if excluded:
            conn.execute(self.results.delete())

    def record(self, conn, rows):
        for table, seconds in ((self.hour, 3600), (self.minute, 60)):
            self.record_period(conn, rows, table, seconds)

    def record_period(self, conn, rows, table, seconds):
        buckets = {}
        for seen, row in rows:
            hour = seen // seconds * seconds
            key = row_key(
                row["ingress"],
                row["peer"],
                row["destination"],
                row["protocol"],
                [row["port"], hour],
            )
            if key not in buckets:
                buckets[key] = {
                    field: row[field]
                    for field in ("destination", "protocol", "port", "peer", "ingress")
                }
                buckets[key].update(
                    key=key,
                    hour=hour,
                    minutes=0,
                    traffic=0,
                    connections=0,
                    family=address_fields(row["destination"])["family"],
                    hex=address_fields(row["destination"])["hex"],
                    subnet=address_fields(row["destination"])["subnet24"],
                )
            entry = buckets[key]
            entry["traffic"] += row["bytes_up"] + row["bytes_down"]
            entry["connections"] += row["connections"]
            entry["minutes"] |= 1 << (seen % 3600 // 60)
        # Caller holds the collector settings lock and the batch replay guard.
        if not buckets:
            return
        dialect = conn.dialect.name
        insert = {
            "sqlite": sqlite.insert,
            "postgresql": postgresql.insert,
            "mysql": mysql.insert,
        }[dialect](table)
        incoming = insert.inserted if dialect == "mysql" else insert.excluded
        h = table.c
        changes = {
            "traffic": h.traffic + incoming.traffic,
            "connections": h.connections + incoming.connections,
            "minutes": h.minutes.op("|")(incoming.minutes),
        }
        statement = (
            insert.on_duplicate_key_update(**changes)
            if dialect == "mysql"
            else insert.on_conflict_do_update(index_elements=[h.key], set_=changes)
        )
        conn.execute(statement, list(buckets.values()))

    def score(self, games, ip, proto, port, names):
        asn = None
        if (
            any(e["type"] == "asn" for g in games for e in g["evidence"])
            and self.explorer.enrichment
        ):
            asn = self.explorer.enrichment.resolve(ip, "geo").get("asn")
        return classify(games, ip, proto, port, names, asn)

    def settings(self, conn):
        return conn.execute(self.control.select()).mappings().one()

    def signatures(self, conn):
        return [
            dict(row)
            for row in conn.execute(
                self.games.select().order_by(self.games.c.name)
            ).mappings()
        ]

    def names(self, conn, ip, excluded):
        dns = self.explorer.domains
        settings = dns.settings(conn)
        if not settings["enabled"]:
            return []
        t = dns.entries.c
        query = db.select(t.ingress, t.peer, t.domain).where(
            t.address == ip, t.last_seen >= dns.cutoff(settings)
        )
        blocked = set(map(tuple, [*excluded, *settings["excluded"]]))
        return sorted(
            {
                name
                for ingress, peer, name in conn.execute(query)
                if (ingress, peer) not in blocked
            }
        )

    def maintain(self):
        now = int(time.time())
        with self.store.engine.begin() as conn:
            collector = self.store.locked_settings(conn)
            state = self.settings(conn)
            opts = state["options"]
            h, r = self.hour.c, self.results.c
            conn.execute(
                self.hour.delete().where(h.hour < now - opts["rollupDays"] * 86400)
            )
            conn.execute(
                self.minute.delete().where(
                    self.minute.c.hour < now - opts["rollupDays"] * 86400
                )
            )
            cutoff = now - opts["resultDays"] * 86400
            generation = self.explorer.domains.settings(conn)["generation"]
            conn.execute(
                self.results.delete().where(
                    db.or_(r.last_active < cutoff, r.dns_generation != generation)
                )
            )
            if (
                not opts["identify"]
                or not collector["enabled"]
                or 0 < collector["expires"] <= now
            ):
                return
        with self.store.engine.connect() as conn:
            dns_generation = self.explorer.domains.settings(conn)["generation"]
            games = self.signatures(conn)
            join = self.hour.outerjoin(self.results, self.endpoint_join())
            pending = (
                db.select(h.destination, h.protocol, h.port, db.func.max(h.hour))
                .select_from(join)
                .where(
                    h.hour >= cutoff,
                    db.or_(
                        r.key.is_(None),
                        r.version != state["version"],
                        r.dns_generation != dns_generation,
                        r.updated < now - 3600,
                    ),
                )
                .group_by(h.destination, h.protocol, h.port)
                .order_by(db.func.coalesce(db.func.min(r.updated), 0))
                .limit(100)
            )
            work = [
                (
                    ip,
                    proto,
                    port,
                    last_active,
                    self.names(conn, ip, collector["excluded"]),
                )
                for ip, proto, port, last_active in conn.execute(pending).all()
            ]
        # Local ASN lookups and scoring may be slow. Release the database before either.
        results = []
        for ip, proto, port, last_active, names in work:
            detail = self.score(games, ip, proto, port, names)
            results.append(
                {
                    "key": row_key("", "", ip, proto, port),
                    "destination": ip,
                    "protocol": proto,
                    "port": port,
                    "game": detail["game"],
                    "confidence": detail["confidence"],
                    "domain": names[0] if len(names) == 1 else None,
                    "version": state["version"],
                    "updated": now,
                    "last_active": last_active,
                    "dns_generation": dns_generation,
                    "detail": detail,
                }
            )
        if not results:
            return
        with self.store.engine.begin() as conn:
            current = self.store.locked_settings(conn)
            if (
                current["generation"] != collector["generation"]
                or not current["enabled"]
                or (current["expires"] and current["expires"] <= time.time())
                or self.explorer.domains.settings(conn)["generation"] != dns_generation
                or self.settings(conn) != state
            ):
                return
            conn.execute(
                self.results.delete().where(
                    r.key.in_([item["key"] for item in results])
                )
            )
            conn.execute(self.results.insert(), results)

    def endpoint_join(self):
        h, r = self.hour.c, self.results.c
        return db.and_(
            h.destination == r.destination, h.protocol == r.protocol, h.port == r.port
        )

    def validate_game(self, game, admin, protected, hard, previous=()):
        if not isinstance(game, dict):
            raise RuleError("Expected a signature object.")
        name = game.get("name")
        category = game.get("category") or "other"
        if (
            not isinstance(name, str)
            or not name.strip()
            or name.strip() in ("Unclassified", "Ambiguous", "Pending")
            or len(name) > 120
            or not name.isprintable()
        ):
            raise RuleError("Enter a printable game name (1–120 characters).")
        if (
            category not in ("game", "launcher", "anticheat", "voice", "other")
            or type(game.get("enabled")) is not bool
        ):
            raise RuleError("Invalid category or enabled switch.")
        items = game.get("evidence")
        if not isinstance(items, list) or len(items) > 512:
            raise RuleError("Expected up to 512 evidence items.")
        saved = {}
        for item in items:
            if not isinstance(item, dict):
                raise RuleError("Invalid evidence.")
            kind, value = item.get("type"), item.get("value")
            if (
                not isinstance(value, str)
                or not isinstance(kind, str)
                or kind not in WEIGHTS
            ):
                raise RuleError("Invalid evidence type or value.")
            if kind == "port":
                proto, _, ports = value.partition("/")
                match = validate_match(
                    {
                        "type": "port",
                        "protocol": proto,
                        "ports": ports,
                        "confirm_ports": True,
                    },
                    hard,
                )
                if proto not in ("udp", "tcp") or "," in match["ports"]:
                    raise RuleError("Enter a single TCP or UDP port range.")
                value = proto + "/" + match["ports"]
            elif kind == "cidr":
                value = self.store.split.validate_destination(value, protected)
                if not ipaddress.ip_network(value).is_global:
                    raise RuleError("Use a public destination.")
            elif kind == "asn":
                if not Path(
                    "/usr/share/GeoIP/GeoLite2-ASN.mmdb"
                ).is_file() or not which("mmdblookup"):
                    raise RuleError(
                        "ASN evidence requires the local GeoLite2 ASN database and mmdblookup."
                    )
                if (
                    not re.fullmatch(r"AS[1-9][0-9]{0,9}", value)
                    or int(value[2:]) > 4294967295
                ):
                    raise RuleError("Invalid ASN.")
            else:
                wildcard = value.startswith("*.")
                value = domain_name(value[2:] if wildcard else value)
                if not value or "." not in value or value.split(".")[-1].isdigit():
                    raise RuleError("Enter a domain name or wildcard domain.")
                value = ("*." if wildcard else "") + value
            weight = integer(
                item.get("weight", WEIGHTS[kind]), 1, WEIGHTS[kind], "Evidence weight"
            )
            existing = next(
                (p for p in previous if p["type"] == kind and p["value"] == value), None
            )
            saved[kind, value] = {
                **(
                    existing
                    or {
                        "source": "manual",
                        "created_at": int(time.time()),
                        "added_by": admin,
                    }
                ),
                "type": kind,
                "value": value,
                "weight": weight,
            }
        return {
            "name": name.strip(),
            "category": category,
            "enabled": game["enabled"],
            "evidence": list(saved.values()),
        }

    def period(self, start, end):
        first = (start + 3599) // 3600 * 3600
        last = end // 3600 * 3600
        m, h = self.minute, self.hour
        fields = [c.name for c in h.c if c.name != "key"]

        def part(table, where):
            return db.select(*(table.c[k] for k in fields)).where(where)

        edge = db.and_(
            m.c.hour >= start,
            m.c.hour < end,
            db.or_(m.c.hour < first, m.c.hour >= last),
        )
        return db.union_all(
            part(m, edge), part(h, db.and_(h.c.hour >= first, h.c.hour < last))
        ).subquery()

    def ranking(self, conn, data, state):
        end = (
            integer(
                data.get("until", int(time.time()) // 60 * 60 + 60), 60, 2**40, "End"
            )
            // 60
            * 60
        )
        start = integer(data.get("from", end - 86400), 0, end - 1, "Start") // 60 * 60
        if end - start > 366 * 86400:
            raise RuleError("Select up to one year.")
        group = data.get("group", "endpoint")
        metric = data.get("metric", "traffic")
        if metric not in (
            "traffic",
            "connections",
            "clients",
            "minutes",
        ) or group not in ("endpoint", "domain", "subnet", "game", "hour", "port"):
            raise RuleError("Invalid group or metric.")
        client = data.get("client")
        game = data.get("game")
        if (group == "game" or game is not None) and (
            not state["options"]["identify"]
            or client
            and not state["options"]["clientGames"]
        ):
            raise RuleError("Enable the requested game view first.")
        if client and (
            not isinstance(client, list)
            or len(client) != 2
            or not all(isinstance(s, str) for s in client)
        ):
            raise RuleError("Invalid client.")

        dns_generation = self.explorer.domains.settings(conn)["generation"]

        def aggregate(start, end):
            table = self.period(start, end)
            h, r = table.c, self.results.c
            hour = h.hour - h.hour % 3600
            join = table.outerjoin(
                self.results,
                db.and_(
                    h.destination == r.destination,
                    h.protocol == r.protocol,
                    h.port == r.port,
                    r.version == state["version"],
                    r.dns_generation == dns_generation,
                ),
            )
            filters = []
            if group == "domain":
                dns = self.explorer.domains
                ds = dns.settings(conn)
                t = dns.entries.c
                # Only attribute bytes when this peer has exactly one observed name.
                domain = db.select(
                    db.case(
                        (
                            db.func.min(t.domain) == db.func.max(t.domain),
                            db.func.min(t.domain),
                        )
                    )
                ).where(
                    t.address == h.destination,
                    t.peer == h.peer,
                    t.ingress == h.ingress,
                    t.last_seen >= dns.cutoff(ds),
                    db.literal(ds["enabled"]),
                )
                for i, p in ds["excluded"]:
                    domain = domain.where(db.or_(t.ingress != i, t.peer != p))
                domain = domain.scalar_subquery()
            else:
                domain = r.domain
            fields = {
                "endpoint": [h.destination, h.protocol, h.port],
                "game": [
                    db.case(
                        (r.key.is_(None), "Pending"),
                        (r.confidence == "ambiguous", "Ambiguous"),
                        else_=db.func.coalesce(r.game, "Unclassified"),
                    )
                ],
                "domain": [db.func.coalesce(domain, "Unattributed")],
                "subnet": [h.subnet],
                "port": [h.protocol, h.port],
                "hour": [hour],
            }[group]
            if client:
                filters.extend((h.ingress == client[0], h.peer == client[1]))
            if game is not None:
                filters.append(
                    r.confidence == "unknown"
                    if game == "Unclassified"
                    else r.key.is_(None)
                    if game == "Pending"
                    else r.confidence == "ambiguous"
                    if game == "Ambiguous"
                    else r.game == game
                )
            if data.get("endpoint"):
                value = data["endpoint"]
                if not isinstance(value, list) or len(value) != 3:
                    raise RuleError("Invalid destination selection.")
                filters.extend(
                    (
                        h.destination == value[0],
                        h.protocol == value[1],
                        h.port == value[2],
                    )
                )
            if data.get("rule") or data.get("tag"):
                cov = self.explorer.coverage.c
                checks = self.explorer.coverage_predicates(table, table)
                filters.append(
                    db.exists(
                        db.select(1).where(
                            *checks,
                            *(
                                cov[k + "_id"] == data[k]
                                for k in ("rule", "tag")
                                if data.get(k)
                            ),
                        )
                    ).correlate(table)
                )
            keys = [field.label("k" + str(i)) for i, field in enumerate(fields)]
            if metric == "minutes":
                # OR across destinations for each peer-hour, portably across supported databases.
                flags = [
                    db.func.max(db.case((h.minutes.op("&")(1 << i) != 0, 1), else_=0))
                    for i in range(60)
                ]
                hourly = (
                    db.select(*keys, sum(flags).label("n"))
                    .select_from(join)
                    .where(*filters)
                    .group_by(*fields, h.ingress, h.peer, hour)
                    .subquery()
                )
                keys = [hourly.c[k.name] for k in keys]
                return db.select(*keys, db.func.sum(hourly.c.n).label("n")).group_by(
                    *keys
                )
            value = (
                db.func.count(db.distinct(h.ingress + db.literal(":") + h.peer))
                if metric == "clients"
                else db.func.sum(h[metric])
            )
            return (
                db.select(*keys, value.label("n"))
                .select_from(join)
                .where(*filters)
                .group_by(*fields)
            )

        curr = aggregate(start, end).subquery()
        keys = [c for c in curr.c if c.name != "n"]
        query = db.select(*keys, curr.c.n.label("value"))
        if data.get("trending"):
            prev = aggregate(start - (end - start), start).subquery()
            growth = (curr.c.n - db.func.coalesce(prev.c.n, 0)).label("growth")
            query = (
                query.add_columns(growth)
                .select_from(
                    curr.outerjoin(prev, db.and_(*(k == prev.c[k.name] for k in keys)))
                )
                .where(growth > 0)
                .order_by(growth.desc())
            )
        query = (
            query.order_by(*keys)
            if group == "hour"
            else query.order_by(curr.c.n.desc(), *keys)
        )
        limit = (
            integer(data.get("limit", 20), 1, 100, "Limit") if group != "hour" else 8785
        )
        rows = [
            {
                "key": [row[k.name] for k in keys],
                "value": int(row["value"]),
                "growth": int(row.get("growth", 0)),
            }
            for row in conn.execute(query.limit(limit)).mappings()
        ]

        if (
            group == "endpoint"
            and state["options"]["identify"]
            and (not client or state["options"]["clientGames"])
        ):
            by_key = {row_key("", "", *row["key"]): row for row in rows}
            table = self.results
            for key, detail in conn.execute(
                db.select(table.c.key, table.c.detail).where(
                    table.c.key.in_(by_key),
                    table.c.version == state["version"],
                    table.c.dns_generation == dns_generation,
                )
            ):
                by_key[key]["classification"] = detail
        return rows

    def candidates(self, conn, data, admin, excluded):
        session = self.explorer.gaming.get(data.get("session"), conn)
        if (session["ingress"], session["peer"]) in set(map(tuple, excluded)):
            raise RuleError("Client opted out.")
        filters = {
            "baseline": integer(data.get("baseline", 30), 1, 1440, "Baseline minutes"),
            "showIgnored": True,
        }
        found = []
        dns = self.explorer.domains.settings(conn)
        for view, kind in (("domain", "domain"), ("subnet", "cidr"), ("port", "port")):
            if kind == "domain" and (
                not dns["enabled"]
                or [session["ingress"], session["peer"]] in dns["excluded"]
            ):
                continue
            query, _ = self.explorer.query(admin, filters, view, session)
            for row in conn.execute(
                db.select(query).order_by(query.c.traffic.desc()).limit(100)
            ).mappings():
                value = row["k0"]
                if kind == "port":
                    if value not in ("udp", "tcp") or not row["k1"]:
                        continue
                    value += "/" + str(row["k1"])
                found.append(
                    {"type": kind, "value": value, "count": row["connections"]}
                )
        from .SplitTunnelPorts import merge_ranges

        for proto in ("tcp", "udp"):
            counts = {
                int(item["value"].split("/")[1]): item["count"]
                for item in found
                if item["type"] == "port" and item["value"].startswith(proto + "/")
            }
            for lo, hi in merge_ranges((v, v) for v in counts):
                if lo < hi:
                    found.append(
                        {
                            "type": "port",
                            "value": f"{proto}/{lo}-{hi}",
                            "count": sum(counts[v] for v in range(lo, hi + 1)),
                        }
                    )
        return session["game"], found

    def collisions(self, conn, game, items):
        from .SplitTunnelPorts import parse_ports

        signatures = self.signatures(conn)
        for item in items:
            kind, value = item["type"], item["value"]

            def overlaps(other, kind=kind, value=value):
                v = other["value"]
                if other["type"] != kind:
                    return False
                if kind == "cidr":
                    return ipaddress.ip_network(value).overlaps(ipaddress.ip_network(v))
                if kind == "port":
                    a, b = value.split("/")
                    c, d = v.split("/")
                    low, high = parse_ports(b)[0]
                    first, last = parse_ports(d)[0]
                    return a == c and low <= last and first <= high
                return value == v or any(
                    a.startswith("*.") and b.endswith(a[1:])
                    for a, b in ((value, v), (v, value))
                )

            item["otherGames"] = [
                g["name"]
                for g in signatures
                if g["name"] != game and any(overlaps(e) for e in g["evidence"])
            ]
            h = self.hour.c
            if kind == "port":
                proto, bounds = value.split("/")
                low, high = parse_ports(bounds)[0]
                cond = db.and_(h.protocol == proto, h.port.between(low, high))
            elif kind == "cidr":
                net = ipaddress.ip_network(value)
                cond = db.or_(
                    h.destination == str(net.network_address), h.subnet == str(net)
                )
            else:
                t = self.explorer.domains.entries.c
                cond = db.exists(
                    db.select(1).where(
                        t.address == h.destination,
                        t.ingress == h.ingress,
                        t.peer == h.peer,
                        t.domain == value,
                    )
                )
            item["observedClients"], item["observedDestinations"] = conn.execute(
                db.select(
                    db.func.count(db.distinct(h.ingress + db.literal(":") + h.peer)),
                    db.func.count(db.distinct(h.destination)),
                ).where(cond)
            ).one()
        return items

    def api(self, action, data, admin):
        mutating = action in (
            "settings",
            "save",
            "import",
            "delete",
            "clear",
            "approve",
            "assign",
        )
        if action == "rank" and (data.get("rule") or data.get("tag")):
            self.explorer.sync_coverage()
        with self.store.engine.begin() as conn:
            collector = (
                self.store.locked_settings(conn)
                if mutating
                else self.store.settings(conn)
            )
            state = self.settings(conn)
            opts = state["options"]
            if action == "status":
                return {
                    "settings": opts,
                    "version": state["version"],
                    "games": self.signatures(conn),
                }
            if action == "clear":
                if data.get("confirm") is not True:
                    raise RuleError("Confirm deletion.")
                self.clear(conn)
                # Fence off in-flight batches collected before erasure.
                conn.execute(self.store.entries.delete())
                self.explorer.gaming.clear(conn)
                self.explorer.clear(conn)
                dns = self.explorer.domains
                dns.locked_settings(conn)
                conn.execute(dns.control.update().values(generation=str(uuid.uuid4())))
                conn.execute(dns.entries.delete())
                if self.explorer.enrichment:
                    self.explorer.enrichment.clear()
                conn.execute(
                    self.store.control.update().values(generation=str(uuid.uuid4()))
                )
                return True
            if action == "settings":
                if set(data) != set(DEFAULT) or any(
                    type(data[k]) is not bool for k in ("identify", "clientGames")
                ):
                    raise RuleError("Invalid analytics settings.")
                for k in ("rollupDays", "resultDays"):
                    integer(data[k], 1, 365, k)
                conn.execute(self.control.update().values(options=data))
                if not data["identify"]:
                    conn.execute(self.results.delete())
                return data
            if action in ("previewRule", "applyRule"):
                filters = data.get("filters")
                refs = data.get("selection")
                if (
                    not isinstance(filters, dict)
                    or not isinstance(filters.get("game"), str)
                    or not isinstance(refs, list)
                ):
                    raise RuleError("Select game destinations.")
                ranked = self.ranking(conn, {**filters, "group": "endpoint"}, state)
                selected = [tuple(row["key"]) for row in ranked if row["key"] in refs]
                if not selected or len(selected) != len(refs):
                    raise RuleError(
                        "Refresh the game ranking and select the destinations again."
                    )
                token = data.get("token") if action == "applyRule" else None
                if action == "applyRule" and (
                    not isinstance(token, str) or len(token) != 64
                ):
                    raise RuleError("Preview the rule first.")
                conn.commit()
                return self.explorer.workflow(
                    admin, {}, [], None, data.get("options"), token, selected=selected
                )
            if action == "rank":
                return self.ranking(conn, data, state)
            if action == "debug":
                try:
                    ip = str(ipaddress.ip_address(data.get("ip")))
                except ValueError as exc:
                    raise RuleError("Enter an IP address.") from exc
                proto = data.get("protocol")
                port = integer(data.get("port"), 0, 65535, "Port")
                if proto not in ("tcp", "udp", "icmp"):
                    raise RuleError("Invalid protocol.")
                name = data.get("domain", "")
                if not isinstance(name, str) or name and not domain_name(name):
                    raise RuleError("Invalid domain.")
                names = [domain_name(name)] if name else []
                if opts["identify"]:
                    names = sorted(
                        set(names + self.names(conn, ip, collector["excluded"]))
                    )
                return self.score(self.signatures(conn), ip, proto, port, names)
            before = self.signatures(conn) if action != "learn" else []
            if action == "delete":
                conn.execute(
                    self.games.delete().where(self.games.c.name == data.get("name"))
                )
            elif action in ("learn", "approve", "assign", "assignPreview"):
                if not opts["identify"]:
                    raise RuleError("Enable identification first.")
                if action in ("learn", "approve"):
                    game, items = self.candidates(
                        conn, data, admin, collector["excluded"]
                    )
                    source = "learned"
                else:
                    game = data.get("game")
                    values = data.get("addresses")
                    if (
                        not isinstance(values, list)
                        or not 1 <= len(values) <= 100
                        or not all(isinstance(v, str) for v in values)
                    ):
                        raise RuleError("Select up to 100 destinations.")
                    if not any(g["name"] == game for g in before):
                        raise RuleError("Select an existing game.")
                    try:
                        addresses = {str(ipaddress.ip_address(v)) for v in values}
                    except ValueError as exc:
                        raise RuleError("Select valid IP addresses.") from exc
                    h, r = self.hour.c, self.results.c
                    joined = self.hour.outerjoin(
                        self.results,
                        db.and_(self.endpoint_join(), r.version == state["version"]),
                    )
                    eligible = set(
                        conn.scalars(
                            db.select(h.destination)
                            .distinct()
                            .select_from(joined)
                            .where(
                                h.destination.in_(addresses), r.confidence == "unknown"
                            )
                        )
                    )
                    if eligible != addresses:
                        raise RuleError(
                            "Select classified-as-unknown destinations and refresh the preview."
                        )
                    items = [{"type": "cidr", "value": v} for v in sorted(addresses)]
                    source = "manual"
                reviewed = self.collisions(conn, game, items)
                token = hashlib.sha256(
                    json.dumps(
                        [game, reviewed, state["version"]], sort_keys=True
                    ).encode()
                ).hexdigest()
                if action in ("learn", "assignPreview"):
                    return {"game": game, "items": reviewed, "token": token}
                if data.get("token") != token:
                    raise RuleError(
                        "Collision information changed. Refresh the preview."
                    )
                if data.get("confirm") is not True:
                    raise RuleError("Review collisions and confirm approval.")
                selected = data.get("selected")
                if not isinstance(selected, list) or not selected:
                    raise RuleError("Select evidence first.")
                current = next(
                    (g for g in self.signatures(conn) if g["name"] == game),
                    {"name": game, "enabled": True, "category": "game", "evidence": []},
                )
                additions = [i for i in items if [i["type"], i["value"]] in selected]
                if len(additions) != len(selected):
                    raise RuleError("Candidates changed. Refresh the preview.")
                current = {**current, "evidence": current["evidence"] + additions}
                self.write(conn, [current], admin, source, data.get("session"))
            elif action in ("save", "import"):
                self.write(
                    conn,
                    [data] if action == "save" else data.get("games"),
                    admin,
                    "manual" if action == "save" else "imported",
                )
            else:
                raise RuleError("Unknown analytics operation.")
            if before != self.signatures(conn):
                conn.execute(
                    self.control.update().values(version=self.control.c.version + 1)
                )
            return True

    def write(self, conn, games, admin, source, session=None):
        if not isinstance(games, list) or not 1 <= len(games) <= 256:
            raise RuleError("Provide 1–256 signatures.")
        _, _, protected = self.store.split.network_state(())
        hard = self.store.split.protected_ports()
        for game in games:
            if not isinstance(game, dict) or not isinstance(game.get("name"), str):
                raise RuleError("Invalid game.")
            name = game["name"].strip()
            old = (
                conn.scalar(
                    db.select(self.games.c.evidence).where(self.games.c.name == name)
                )
                or []
            )
            clean = self.validate_game(game, admin, protected, hard, old)
            known = {(e["type"], e["value"]) for e in old}
            for item in clean["evidence"]:
                if (item["type"], item["value"]) not in known:
                    item["source"] = source
                    if source == "learned":
                        item["session"] = session
            conn.execute(self.games.delete().where(self.games.c.name == name))
            conn.execute(self.games.insert().values(**clean))


if __name__ == "__main__":
    import sys
    from types import SimpleNamespace

    from .DatabaseConnection import ConnectionString

    if sys.argv[1:] != ["--down"]:
        raise SystemExit("Usage: python -m modules.GameAnalytics --down")
    engine = db.create_engine(ConnectionString("wgdashboard"))
    GameAnalytics(SimpleNamespace(engine=engine), None, False).meta.drop_all(engine)
