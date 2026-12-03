"""SQL-backed views and traffic history for the administrative collector."""

import csv
import hashlib
import ipaddress
import json
import time
from collections import defaultdict
from functools import lru_cache
from io import StringIO
from threading import RLock

import sqlalchemy as db
from sqlalchemy.dialects import mysql, postgresql, sqlite

from .DestinationStore import COUNTERS, integer, row_key
from .SplitTunnelPorts import merge_ranges, parse_ports, port_protocols, validate_match
from .SplitTunnelRules import INTERFACE, MAX_IMPORT, RuleError, destination

VIEWS = ("flat", "domain", "port", "subnet", "client")
SORTS = ("traffic", "connections", "last_seen", "first_seen", "clients", "ip_count")
PAGE_SIZE = 50
HISTORY_LIMIT = 500000
FILTERS = {"client", "from", "until", "minutes", "protocol", "port", "portFrom", "portTo", "domain",
           "ip", "minTraffic", "minConnections", "minClients", "path", "coverage", "tag", "rule",
           "search", "sort", "subnet", "showIgnored", "baseline", "compare"}
PREFERENCES_LIMIT = 100


@lru_cache(maxsize=8192)
def address_fields(address):
    ip = ipaddress.ip_address(address)
    return dict(address=address, family=ip.version, hex=hex_ip(ip),
                subnet24=str(ipaddress.ip_network((ip, 24), strict=False)) if ip.version == 4 else address,
                subnet16=str(ipaddress.ip_network((ip, 16), strict=False)) if ip.version == 4 else address)


def hex_ip(address):
    return f"{int(address):032x}"


def escaped(value):
    return "'" + value if value.startswith(("=", "+", "-", "@", "\t", "\r", "\n")) else value


class DestinationExplorer:
    def __init__(self, store, gaming, domains, migrate=True, enrichment=None):
        self.store, self.gaming, self.domains = store, gaming, domains
        self.engine = store.engine
        self.enrichment = enrichment
        self.lock = RLock()
        self.next_dimension_cleanup = 0
        self.metadata = db.MetaData()
        self.addresses = db.Table(
            "WgdExplorerAddresses", self.metadata,
            db.Column("address", db.String(39), primary_key=True),
            db.Column("family", db.Integer, nullable=False),
            db.Column("hex", db.String(32), nullable=False),
            db.Column("subnet24", db.String(43), nullable=False),
            db.Column("subnet16", db.String(43), nullable=False),
        )
        self.history = db.Table(
            "WgdExplorerTraffic", self.metadata,
            db.Column("bucket", db.BigInteger, nullable=False),
            db.Column("session_id", db.String(32), nullable=False),
            *(db.Column(col.name, col.type, primary_key=col.primary_key, nullable=col.nullable)
              for col in store.entries.columns),
        )
        self.preferences = db.Table(
            "WgdExplorerPreferences", self.metadata,
            db.Column("admin", db.String(64), primary_key=True),
            db.Column("kind", db.String(8), primary_key=True),
            db.Column("name", db.String(120), primary_key=True),
            db.Column("value", db.JSON, nullable=False),
        )
        self.coverage = db.Table(
            "WgdExplorerCoverage", self.metadata,
            db.Column("rule_id", db.String(36), nullable=False),
            db.Column("tag_id", db.String(36)),
            db.Column("ingress", db.String(15), nullable=False),
            db.Column("peer", db.String(64), nullable=False),
            db.Column("family", db.Integer, nullable=False),
            db.Column("low", db.String(32), nullable=False),
            db.Column("high", db.String(32), nullable=False),
            db.Column("protocol", db.String(4), nullable=False),
            db.Column("pmin", db.Integer, nullable=False),
            db.Column("pmax", db.Integer, nullable=False),
            db.Column("note", db.Text, nullable=False),
        )
        self.state = db.Table(
            "WgdExplorerCoverageState", self.metadata,
            db.Column("id", db.Integer, primary_key=True),
            db.Column("digest", db.String(64), nullable=False),
        )
        hist, addr, cov = self.history.c, self.addresses.c, self.coverage.c
        db.Index("ix_wgd_explorer_time", hist.session_id, hist.bucket)
        db.Index("ix_wgd_explorer_peer_time", hist.session_id, hist.ingress, hist.peer, hist.bucket)
        db.Index("ix_wgd_explorer_address_time", hist.destination, hist.session_id, hist.bucket)
        db.Index("ix_wgd_explorer_address_range", addr.family, addr.hex)
        db.Index("ix_wgd_explorer_subnet24", addr.subnet24)
        db.Index("ix_wgd_explorer_subnet16", addr.subnet16)
        db.Index("ix_wgd_explorer_coverage", cov.ingress, cov.family, cov.peer, cov.low, cov.high)
        self.indexes = [
            db.Index("ix_wgd_explorer_ports", store.entries.c.protocol, store.entries.c.port),
            db.Index("ix_wgd_explorer_path_time", store.entries.c.path, store.entries.c.last_seen),
            db.Index("ix_wgd_explorer_session_destination", gaming.destinations.c.destination),
            db.Index("ix_wgd_explorer_domain_address", domains.entries.c.address, domains.entries.c.last_seen),
        ]
        if migrate:
            self.metadata.create_all(self.engine)
            with self.engine.begin() as connection:
                for index in self.indexes:
                    index.create(connection, checkfirst=True)
                for table in (store.entries, gaming.destinations):
                    missing = db.select(table.c.destination).distinct().where(~db.exists(
                        db.select(1).where(self.addresses.c.address == table.c.destination)))
                    values = connection.scalars(missing).all()
                    self.index_addresses(connection, values)

    @staticmethod
    def insert_ignore(connection, table, values, fields):
        if not values:
            return
        backend = connection.dialect.name
        if backend == "mysql":
            statement = mysql.insert(table).prefix_with("IGNORE")
        else:
            dialect = postgresql if backend == "postgresql" else sqlite
            statement = dialect.insert(table).on_conflict_do_nothing(index_elements=fields)
        connection.execute(statement, values)

    def index_addresses(self, connection, addresses):
        self.insert_ignore(connection, self.addresses, [address_fields(a) for a in set(addresses)], ["address"])

    def record(self, connection, rows, session_id=""):
        if not rows:
            return
        if not session_id and self.store.analytics is not None:
            self.store.analytics.record(connection, rows)
        buckets = {}
        for seen, row in rows:
            bucket = seen // 60 * 60
            key = row_key(row["key"], session_id, row["path"], "bucket", bucket)
            if key not in buckets:
                buckets[key] = {**row, "key": key, "bucket": bucket, "session_id": session_id,
                                "first_seen": seen, "last_seen": seen}
            else:
                entry = buckets[key]
                entry["first_seen"] = min(entry["first_seen"], seen)
                entry["last_seen"] = max(entry["last_seen"], seen)
                for name in COUNTERS:
                    entry[name] += row[name]
        self.index_addresses(connection, (row["destination"] for row in buckets.values()))
        self.store.upsert(connection, list(buckets.values()), table=self.history)

    def cleanup(self, connection, threshold):
        table = self.history
        connection.execute(table.delete().where(table.c.bucket < threshold // 60 * 60))
        excess = connection.scalar(db.select(db.func.count()).select_from(table)) - HISTORY_LIMIT
        while excess > 0:
            keys = connection.scalars(db.select(table.c.key).order_by(
                table.c.bucket, table.c.key).limit(min(400, excess))).all()
            connection.execute(table.delete().where(table.c.key.in_(keys)))
            excess -= len(keys)
        if time.monotonic() >= self.next_dimension_cleanup:
            addr = self.addresses
            unused = ~(db.exists(db.select(1).where(self.store.entries.c.destination == addr.c.address))
                       | db.exists(db.select(1).where(self.gaming.destinations.c.destination == addr.c.address))
                       | db.exists(db.select(1).where(table.c.destination == addr.c.address)))
            connection.execute(addr.delete().where(unused))
            self.next_dimension_cleanup = time.monotonic() + 300

    def clear(self, connection):
        connection.execute(self.history.delete())
        connection.execute(self.addresses.delete())
        connection.execute(self.preferences.delete().where(self.preferences.c.kind == "ignore"))

    def sync_coverage(self):
        with self.lock, self.engine.begin() as connection:
            rows = [rule for rule in self.store.split.rows(connection) if rule["enabled"]]
            digest = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()
            current = connection.scalar(db.select(self.state.c.digest))
            if digest == current:
                return
            connection.execute(self.coverage.delete())
            batch = []
            for row in rows:
                kind = row.get("type", "ip")
                nets = (destination("0.0.0.0/0"), destination("::/0")) if kind in ("port", "wildcard") else (destination(row["destination"]),)
                protocols = ("",) if kind in ("ip", "wildcard") else port_protocols(row["protocol"])
                ports = ((0, 65535),) if kind in ("ip", "wildcard") else parse_ports(row["ports"])
                for net in nets:
                    for peer in row["peers"] if row["scope"] == "selected" else [""]:
                        for protocol in protocols:
                            for first, last in ports:
                                batch.append(dict(rule_id=row["id"], tag_id=row.get("tag_id"), ingress=row["ingress"],
                                                  peer=peer, family=net.version, low=hex_ip(net.network_address),
                                                  high=hex_ip(net.broadcast_address), protocol=protocol,
                                                  pmin=first, pmax=last, note=row["note"].lower()))
                                if len(batch) == 2000:
                                    connection.execute(self.coverage.insert(), batch)
                                    batch.clear()
            if batch:
                connection.execute(self.coverage.insert(), batch)
            if current is None:
                connection.execute(self.state.insert().values(id=1, digest=digest))
            else:
                connection.execute(self.state.update().where(self.state.c.id == 1).values(digest=digest))

    def coverage_predicates(self, table, address):
        cov = self.coverage.c
        return (cov.ingress == table.c.ingress, cov.family == address.c.family,
                db.or_(cov.peer == "", cov.peer == table.c.peer),
                cov.low <= address.c.hex, cov.high >= address.c.hex,
                db.or_(cov.protocol == "", cov.protocol == table.c.protocol),
                cov.pmin <= table.c.port, cov.pmax >= table.c.port)

    @staticmethod
    def validate_filters(filters):
        if not isinstance(filters, dict) or filters.keys() - FILTERS:
            raise RuleError("Invalid destination filters.")
        for field in ("from", "until", "minutes", "minTraffic", "minConnections", "minClients", "baseline"):
            if field in filters:
                integer(filters[field], 0, 2**53 - 1 if field not in ("minutes", "baseline") else 129600, field)
        for field in ("port", "portFrom", "portTo"):
            if filters.get(field) is not None:
                integer(filters[field], 0, 65535, field)
        for field in ("domain", "search", "ip", "coverage", "tag", "rule", "path", "compare"):
            if field in filters and (not isinstance(filters[field], str) or len(filters[field]) > 253):
                raise RuleError("Invalid destination filter text.")
        client = filters.get("client")
        if client is not None and (not isinstance(client, list) or len(client) != 2 or
                                   not all(isinstance(part, str) and 0 < len(part) <= 64 for part in client)):
            raise RuleError("Invalid client filter.")
        if (filters.get("protocol", "") not in ("", "tcp", "udp", "icmp")
                or filters.get("sort", "traffic") not in SORTS
                or filters.get("subnet", "24") not in ("24", "16")
                or filters.get("coverage", "") not in ("", "none", "any")
                or type(filters.get("showIgnored", False)) is not bool):
            raise RuleError("Invalid destination filter choice.")
        if filters.get("from") and filters.get("until") and filters["from"] > filters["until"]:
            raise RuleError("The start time must be earlier than the end time.")
        if filters.get("portFrom") is not None and filters.get("portTo") is not None and filters["portFrom"] > filters["portTo"]:
            raise RuleError("The first port must not exceed the last port.")
        return filters

    def prefs(self, admin):
        table = self.preferences
        with self.engine.connect() as connection:
            out = connection.execute(table.select().where(table.c.admin == admin).order_by(
                table.c.kind, table.c.name)).mappings()
            result = {"presets": [], "ignored": []}
            for row in out:
                if row["kind"] == "preset":
                    result["presets"].append({"name": row["name"], **row["value"]})
                else:
                    result["ignored"].append(row["name"])
            return result

    def preference(self, admin, kind, name, value=None, delete=False):
        table = self.preferences
        if not isinstance(name, str) or not name.strip() or len(name) > 120 or not name.isprintable():
            raise RuleError("Enter a valid name.")
        if kind == "ignore":
            name = self.ip_text(name)
            value = {}
        elif not delete:
            if not isinstance(value, dict) or set(value) != {"filters", "view"} or value["view"] not in VIEWS:
                raise RuleError("Invalid filter preset.")
            self.validate_filters(value["filters"])
        predicate = (table.c.admin == admin, table.c.kind == kind)
        with self.engine.begin() as connection:
            row = connection.scalar(db.select(table.c.name).where(*predicate, table.c.name == name))
            if delete:
                connection.execute(table.delete().where(*predicate, table.c.name == name))
            elif row is not None:
                connection.execute(table.update().where(*predicate, table.c.name == name).values(value=value))
            else:
                count = connection.scalar(db.select(db.func.count()).select_from(table).where(*predicate))
                if count >= PREFERENCES_LIMIT:
                    raise RuleError("Remove a saved item before adding more.")
                self.insert_ignore(connection, table, [dict(admin=admin, kind=kind, name=name, value=value)],
                                   ["admin", "kind", "name"])

    @staticmethod
    def ip_text(value):
        net = destination(value)
        return str(net.network_address) if "/" not in value else str(net)

    def fields(self, view, table, addr, name, subnet):
        cols = table.c
        return {"flat": (cols.destination, cols.protocol, cols.port),
                "domain": (name,), "port": (cols.protocol, cols.port),
                "subnet": (addr.c[f"subnet{subnet}"],), "client": (cols.ingress, cols.peer)}[view]

    def selector(self, ref, table, addr, name, subnet):
        if not isinstance(ref, dict) or set(ref) != {"view", "key"} or ref["view"] not in (*VIEWS, "range"):
            raise RuleError("Invalid destination selection.")
        key = ref["key"]
        if ref["view"] == "range":
            if (not isinstance(key, list) or len(key) != 3 or key[0] not in ("tcp", "udp")
                    or any(type(value) is not int for value in key[1:]) or not 1 <= key[1] <= key[2] <= 65535):
                raise RuleError("Invalid port range selection.")
            return db.and_(table.c.protocol == key[0], table.c.port.between(key[1], key[2]))
        fields = self.fields(ref["view"], table, addr, name, subnet)
        if (not isinstance(key, list) or len(key) != len(fields) or any(
                type(value) not in (str, int) or (isinstance(value, str) and len(value) > 253)
                or (type(value) is int and not 0 <= value <= 65535) for value in key)):
            raise RuleError("Invalid destination selection key.")
        if any((column.key == "port") != (type(value) is int) for column, value in zip(fields, key)):
            raise RuleError("Invalid destination selection key.")
        return db.and_(*(column == value for column, value in zip(fields, key)))

    def source(self, filters, admin, view, session=None, within=None, selections=()):
        start = filters.get("from", 0)
        end = filters.get("until", 0)
        if filters.get("minutes"):
            start = max(start, int(time.time()) - filters["minutes"] * 60)
        timed = bool(start or end)
        table = self.gaming.destinations if session else self.history if timed else self.store.entries
        t, addr, dns = table.c, self.addresses, self.domains.entries
        name = dns.c.domain
        current = int(time.time())
        retention = self.domains.settings()["retentionDays"]
        name_match = db.and_(dns.c.address == t.destination, dns.c.ingress == t.ingress, dns.c.peer == t.peer,
                             dns.c.last_seen >= current - retention * 86400)
        uses_domain = view == "domain" or (within and within.get("view") == "domain") or any(
            ref.get("view") == "domain" for ref in selections)
        # When selecting a mixture of groups, an outer join keeps rows with no DNS.
        joins = table.join(addr, t.destination == addr.c.address)
        if uses_domain:
            joins = joins.join(dns, name_match, isouter=view != "domain")
        rules = self.coverage_predicates(table, addr)
        where = []
        if session:
            where.append(t.session_id == session["id"])
        elif timed:
            where.append(t.session_id == "")
        if start:
            where.append((t.bucket if table is self.history else t.last_seen) >= (start // 60 * 60 if table is self.history else start))
        if end:
            where.append((t.bucket if table is self.history else t.last_seen) <= (end // 60 * 60 if table is self.history else end))
        client = [session["ingress"], session["peer"]] if session else filters.get("client")
        if client:
            where.extend((t.ingress == client[0], t.peer == client[1]))
        for field in ("protocol", "path"):
            if filters.get(field):
                where.append(t[field] == filters[field])
        if filters.get("port") is not None:
            where.append(t.port == filters["port"])
        if filters.get("portFrom") is not None:
            where.append(t.port >= filters["portFrom"])
        if filters.get("portTo") is not None:
            where.append(t.port <= filters["portTo"])
        def matching_domain(text):
            observed = db.exists(db.select(1).where(name_match, name.contains(text, autoescape=True)).correlate(table))
            cached = self.enrichment.hostnames() if self.enrichment is not None else {}
            matching_ptr = [ip for ip, hostname in cached.items() if text in hostname]
            if matching_ptr:
                alias = dns.alias()
                has_dns = db.exists(db.select(1).where(alias.c.address == t.destination,
                    alias.c.last_seen >= current - retention * 86400))
                observed = db.or_(observed, db.and_(t.destination.in_(matching_ptr), ~has_dns))
            return observed

        if filters.get("domain"):
            text = filters["domain"].lower().rstrip(".")
            where.append(name.contains(text, autoescape=True) if view == "domain" else matching_domain(text))
        if filters.get("ip"):
            value = filters["ip"].strip()
            if "/" in value:
                net = destination(value)
                where.extend((addr.c.family == net.version, addr.c.hex.between(hex_ip(net.network_address), hex_ip(net.broadcast_address))))
            else:
                where.append(t.destination.contains(value.lower(), autoescape=True))
        if filters.get("search"):
            text = filters["search"].strip().lower()
            where.append(db.or_(t.destination.contains(text, autoescape=True),
                                name.contains(text, autoescape=True) if view == "domain" else matching_domain(text),
                                db.exists(db.select(1).where(*rules, self.coverage.c.note.contains(text, autoescape=True))
                                          .correlate(table, addr))))
        specific = [self.coverage.c[field + "_id"] == filters[field] for field in ("rule", "tag") if filters.get(field)]
        if filters.get("coverage"):
            covered = db.exists(db.select(1).where(*rules).correlate(table, addr))
            where.append(~covered if filters["coverage"] == "none" else covered)
        if specific:
            where.append(db.exists(db.select(1).where(*rules, *specific).correlate(table, addr)))
        if not filters.get("showIgnored"):
            ignored = self.prefs(admin)["ignored"]
            if ignored:
                blocks = []
                addresses = []
                for value in ignored:
                    if "/" in value:
                        net = destination(value)
                        blocks.append(db.and_(addr.c.family == net.version, addr.c.hex.between(
                            hex_ip(net.network_address), hex_ip(net.broadcast_address))))
                    else:
                        addresses.append(value)
                if addresses:
                    where.append(t.destination.not_in(addresses))
                if blocks:
                    where.append(~db.or_(*blocks))
        if session and filters.get("baseline"):
            baseline = self.history.alias("baseline")
            bound = session["started_at"] // 1000
            where.append(~db.exists(db.select(1).where(
                baseline.c.session_id == "", baseline.c.ingress == session["ingress"],
                baseline.c.peer == session["peer"], baseline.c.bucket >= (bound - filters["baseline"] * 60) // 60 * 60,
                baseline.c.first_seen < bound, baseline.c.last_seen >= bound - filters["baseline"] * 60,
                baseline.c.destination == t.destination,
                baseline.c.port == t.port, baseline.c.protocol == t.protocol)))
        if session and filters.get("compare"):
            other_session = self.gaming.get(filters["compare"])
            other = self.gaming.destinations.alias("comparison")
            where.append(~db.exists(db.select(1).where(
                other.c.session_id == other_session["id"], other.c.destination == t.destination,
                other.c.protocol == t.protocol, other.c.port == t.port)))
        subnet = filters.get("subnet", "24")
        if within:
            where.append(self.selector(within, table, addr, name, subnet))
        return table, addr, name, joins, where, uses_domain

    def query(self, admin, filters, view, session=None, within=None):
        self.validate_filters(filters)
        if view not in VIEWS or (within is not None and not isinstance(within, dict)):
            raise RuleError("Invalid destination view.")
        table, addr, name, joins, where, uses_domain = self.source(filters, admin, view, session, within)
        t = table.c
        fields = self.fields(view, table, addr, name, filters.get("subnet", "24"))
        if uses_domain and view != "domain":
            # A specific domain is unique per peer and IP, so a member expansion has one join per observation.
            assert within and within.get("view") == "domain"
        columns = [field.label(f"k{i}") for i, field in enumerate(fields)]
        aggregate = [
            db.func.count(db.distinct(t.ingress + db.literal(":") + t.peer)).label("clients"),
            db.func.count(db.distinct(t.destination)).label("ip_count"),
            db.func.min(t.first_seen).label("first_seen"), db.func.max(t.last_seen).label("last_seen"),
            *(db.func.sum(t[field]).label(field) for field in COUNTERS),
            db.func.sum(t.bytes_up + t.bytes_down).label("traffic"),
        ]
        result = db.select(*columns, *aggregate).select_from(joins).where(*where).group_by(*fields)
        for field, expression in (("minTraffic", aggregate[-1]), ("minConnections", aggregate[4]),
                                  ("minClients", aggregate[0])):
            if not within and filters.get(field):
                result = result.having(expression >= filters[field])
        return result.subquery(), len(fields)

    @staticmethod
    def ordered(query, count, filters):
        return db.select(query).order_by(query.c[filters.get("sort", "traffic")].desc(),
                                         *(query.c[f"k{i}"] for i in range(count)))

    def rows(self, admin, filters, view, session=None, within=None, page=1):
        then = time.perf_counter()
        if filters.get("coverage") or filters.get("rule") or filters.get("tag") or filters.get("search") or view == "flat":
            self.sync_coverage()
        result, count = self.query(admin, filters, view, session, within)
        statement = self.ordered(result, count, filters).limit(PAGE_SIZE).offset((page - 1) * PAGE_SIZE)
        with self.engine.connect() as connection:
            total = connection.scalar(db.select(db.func.count()).select_from(result))
            rows = []
            for mapping in connection.execute(statement).mappings():
                row = dict(mapping)
                row["key"] = [row.pop(f"k{i}") for i in range(count)]
                rows.append(row)
            if view == "flat" and rows:
                self.decorate(connection, rows, filters, session, within, admin, enqueue=True)
        return {"rows": rows, "total": total, "queryMs": round((time.perf_counter() - then) * 1000, 1),
                "pageSize": PAGE_SIZE}

    def decorate(self, connection, rows, filters, session, within=None, admin="", enqueue=False, csv_export=False):
        ips = {row["key"][0] for row in rows}
        table, addr, _, joins, where, _ = self.source(filters, admin, "flat", session, within)
        t, dns, cov = table.c, self.domains.entries.c, self.coverage.c
        wanted = {tuple(row["key"]) for row in rows}
        fields = (t.destination, t.protocol, t.port)
        where.append(db.tuple_(*fields).in_(wanted))
        peer = [session["ingress"], session["peer"]] if session else filters.get("client")
        matches, paths = defaultdict(set), defaultdict(set)
        for ip, proto, port, path in connection.execute(db.select(*fields, t.path).select_from(joins).where(*where).distinct()):
            paths[ip, proto, port].add(path)
        matches_query = db.select(*fields, cov.rule_id).select_from(
            joins.join(self.coverage, db.and_(*self.coverage_predicates(table, addr)))
        ).where(*where).distinct()
        if not csv_export:
            for ip, proto, port, rule in connection.execute(matches_query):
                if len(matches[ip, proto, port]) < 8:
                    matches[ip, proto, port].add(rule)
        domain_where = [dns.address.in_(ips), dns.last_seen >= int(time.time()) - self.domains.settings()["retentionDays"] * 86400]
        if peer:
            domain_where.extend((dns.ingress == peer[0], dns.peer == peer[1]))
        domain_rows = db.select(dns.address, dns.domain).where(*domain_where).group_by(
            dns.address, dns.domain).order_by(db.func.sum(dns.queries).desc(), dns.domain)
        domains, count = defaultdict(list), defaultdict(int)
        for ip, domain in connection.execute(domain_rows):
            count[ip] += 1
            if csv_export or len(domains[ip]) < 3:
                domains[ip].append(domain)
        rich = {}
        if self.enrichment is not None:
            current_dns = set(connection.scalars(db.select(dns.address).where(*domain_where[:2]).distinct()))
            geo = self.store.settings()["enrich"]
            ptr = self.domains.settings()["enabled"] or geo
            if ptr or geo:
                cached = self.enrichment.hostnames()
                rich = {ip: {"destination": ip, "domainKnown": ip in current_dns,
                             "hostname": cached.get(ip) if ip not in current_dns else None} for ip in ips}
                if enqueue:
                    self.enrichment.annotate(list(rich.values()), ptr=ptr, geo=geo)
        for row in rows:
            key = tuple(row["key"])
            extra = rich.get(key[0], {})
            row.update(domains=domains[key[0]], domainCount=count[key[0]],
                       paths=sorted(paths[key]), rules=sorted(matches[key]), ptr=extra.get("hostname"),
                       country=extra.get("country"), asn=extra.get("asn"))

    def selected(self, admin, filters, refs, session=None):
        self.validate_filters(filters)
        if not isinstance(refs, list) or not 1 <= len(refs) <= 2500 or any(not isinstance(ref, dict) for ref in refs):
            raise RuleError("Select one or more rows or groups.")
        table, addr, name, joins, where, _ = self.source(filters, admin, "flat", session, selections=refs)
        groups = defaultdict(list)
        choices = []
        for ref in refs:
            condition = self.selector(ref, table, addr, name, filters.get("subnet", "24"))
            if ref["view"] == "range":
                choices.append(condition)
            else:
                groups[ref["view"]].append(tuple(ref["key"]))
        choices.extend(db.tuple_(*self.fields(view, table, addr, name, filters.get("subnet", "24"))).in_(keys)
                       for view, keys in groups.items())
        query = db.select(table.c.destination, table.c.protocol, table.c.port).select_from(joins).where(
            *where, db.or_(*choices)).distinct().order_by(table.c.destination, table.c.protocol, table.c.port).limit(MAX_IMPORT + 1)
        with self.engine.connect() as connection:
            rows = connection.execute(query).all()
        if len(rows) > MAX_IMPORT:
            raise RuleError("Selection exceeds 10000 destinations. Narrow the filters or select fewer groups.")
        return rows

    def details(self, address, session=None):
        ip = str(destination(address).network_address)
        self.sync_coverage()
        table = self.gaming.destinations if session else self.store.entries
        t, addr, history, dns = table.c, self.addresses, self.history.c, self.domains.entries.c
        where = [t.destination == ip]
        if session:
            where.append(t.session_id == session["id"])
        with self.engine.connect() as connection:
            breakdown = connection.execute(db.select(t.protocol, t.port, db.func.sum(t.connections).label("connections"),
                                                     db.func.sum(t.bytes_up + t.bytes_down).label("traffic")
                                                     ).where(*where).group_by(t.protocol, t.port).order_by(
                                                         db.func.sum(t.bytes_up + t.bytes_down).desc()).limit(100)).mappings().all()
            clients = connection.execute(db.select(t.ingress, t.peer).where(*where).distinct().limit(100)).all()
            paths = connection.scalars(db.select(t.path).where(*where).distinct()).all()
            latest_path = connection.scalar(db.select(t.path).where(*where).order_by(
                t.last_seen.desc(), t.key).limit(1))
            first, last = connection.execute(db.select(db.func.min(t.first_seen), db.func.max(t.last_seen)).where(*where)).one()
            series = connection.execute(db.select(history.bucket, db.func.sum(history.bytes_up + history.bytes_down).label("traffic")
                                                  ).where(history.destination == ip,
                                                          history.session_id == (session["id"] if session else "")
                                                          ).group_by(history.bucket).order_by(history.bucket.desc()).limit(60)).mappings().all()
            rules = connection.execute(db.select(self.coverage.c.rule_id, self.coverage.c.note).select_from(
                table.join(addr, t.destination == addr.c.address).join(self.coverage, db.and_(*self.coverage_predicates(table, addr)))
            ).where(*where).distinct().limit(100)).mappings().all()
            hosts = connection.scalars(db.select(dns.domain).where(
                dns.address == ip, dns.last_seen >= int(time.time()) - self.domains.settings()["retentionDays"] * 86400
            ).distinct().order_by(dns.domain)).all()
        peers = {(row["ingress"], row["peer"]): row["name"] for row in self.store.clients()}
        return dict(ip=ip, domains=hosts, clients=[{"ingress": i, "peer": p, "name": peers.get((i, p), p)} for i, p in clients],
                    paths=paths, latestPath=latest_path, first_seen=first, last_seen=last, breakdown=[dict(row) for row in breakdown],
                    series=[dict(row) for row in reversed(series)], rules=[dict(row) for row in rules])

    def export(self, admin, filters, view, session, format):
        if view not in VIEWS:
            raise RuleError("Invalid destination view.")
        self.validate_filters(filters)
        self.sync_coverage()
        if format == "txt":
            result, count = self.query(admin, filters, view, session)
            if view in ("flat", "subnet"):
                with self.engine.connect() as connection:
                    addresses = connection.scalars(db.select(result.c.k0).distinct().order_by(result.c.k0)).all()
            else:
                table, addr, name, joins, where, _ = self.source(filters, admin, view, session)
                fields = self.fields(view, table, addr, name, filters.get("subnet", "24"))
                joins = joins.join(result, db.and_(*(fields[i] == result.c[f"k{i}"] for i in range(count))))
                statement = db.select(table.c.destination).select_from(joins).where(*where).distinct().order_by(table.c.destination)
                with self.engine.connect() as connection:
                    addresses = connection.scalars(statement).all()
            return "".join(f"{address}\n" for address in addresses)
        if format != "csv":
            raise RuleError("Choose CSV or TXT export.")
        result, count = self.query(admin, filters, view, session)
        output = StringIO()
        writer = csv.writer(output)
        header = {"flat": ("destination", "protocol", "port"), "domain": ("domain",), "port": ("protocol", "port"),
                  "subnet": ("subnet",), "client": ("interface", "peer")}[view]
        fields = ("traffic", "connections", "clients", "ip_count", "first_seen", "last_seen", *COUNTERS[1:])
        writer.writerow((*header, *fields, *(("domains", "ptr", "paths") if view == "flat" else ())))
        with self.engine.connect() as connection, self.engine.connect() as decoration:
            statement = self.ordered(result, count, filters).execution_options(yield_per=200)
            for batch in connection.execute(statement).mappings().partitions():
                rows = [dict(row) for row in batch]
                for row in rows:
                    row["key"] = [row.pop(f"k{i}") for i in range(count)]
                if view == "flat":
                    self.decorate(decoration, rows, filters, session, admin=admin, csv_export=True)
                writer.writerows((*[escaped(str(key)) for key in row["key"]], *(row[field] for field in fields),
                                  *((escaped(", ".join(row["domains"])), escaped(row["ptr"] or ""), escaped(", ".join(row["paths"])))
                                    if view == "flat" else ())) for row in rows)
        return output.getvalue()

    def suggestions(self, admin, filters, session=None):
        self.validate_filters(filters)
        split = self.store.split
        _, _, protected = split.network_state(())
        hard = split.protected_ports()
        suggestions = []
        for view in ("subnet", "port"):
            result = self.rows(admin, filters, view, session)["rows"]
            candidates = [row for row in result if row["ip_count"] >= 3]
            for row in candidates[:6]:
                key = row["key"]
                cidr = key[0] if view == "subnet" else None
                if cidr and "/" not in cidr:
                    continue
                match = ({"type": "ip", "destination": cidr} if cidr else
                         {"type": "port", "protocol": key[0], "ports": str(key[1])})
                reason = ""
                try:
                    if cidr:
                        split.validate_destination(cidr, protected)
                    else:
                        validate_match(match, hard)
                except RuleError as error:
                    reason = str(error)
                # Compare the filtered subnet with traffic from the same time/client context.
                share = None
                if cidr:
                    context = {k: v for k, v in filters.items() if k in
                               ("client", "from", "until", "minutes", "baseline", "compare", "subnet", "showIgnored")}
                    broad, _ = self.query(admin, context, "subnet", session)
                    with self.engine.connect() as connection:
                        traffic = connection.scalar(db.select(broad.c.traffic).where(broad.c.k0 == cidr)) or 0
                    share = min(100, round(100 * row["traffic"] / traffic)) if traffic else 0
                suggestions.append(dict(match=match, ref={"view": view, "key": key}, ipCount=row["ip_count"],
                                        traffic=row["traffic"], share=share, rejected=reason))
        port_rows = self.rows(admin, filters, "port", session)["rows"]
        for protocol in ("tcp", "udp"):
            ranges = merge_ranges((r["key"][1], r["key"][1]) for r in port_rows
                                  if r["key"][0] == protocol and r["key"][1] and r["ip_count"] >= 3)
            for low, high in [bounds for bounds in ranges if bounds[0] < bounds[1]][:3]:
                ref = {"view": "range", "key": [protocol, low, high]}
                match = {"type": "port", "protocol": protocol, "ports": f"{low}-{high}"}
                reason = ""
                try:
                    validate_match(match, hard)
                except RuleError as error:
                    reason = str(error)
                members, _ = self.query(admin, filters, "flat", session, within=ref)
                with self.engine.connect() as connection:
                    count, traffic = connection.execute(db.select(db.func.count(db.distinct(members.c.k0)),
                                                                 db.func.coalesce(db.func.sum(members.c.traffic), 0))).one()
                suggestions.append(dict(match=match, ref=ref, ipCount=count, traffic=traffic, share=None, rejected=reason))
        return suggestions

    def ignore(self, admin, filters, refs, session):
        selections = self.selected(admin, filters, refs, session)
        saved = set(self.prefs(admin)["ignored"])
        addresses = sorted({row[0] for row in selections} - saved)
        if len(saved) + len(addresses) > PREFERENCES_LIMIT:
            raise RuleError("The ignore list allows at most 100 destinations. Select fewer rows or manage the list.")
        with self.engine.begin() as connection:
            self.insert_ignore(connection, self.preferences, [
                dict(admin=admin, kind="ignore", name=ip, value={}) for ip in addresses
            ], ["admin", "kind", "name"])
        return len(addresses)

    def workflow(self, admin, filters, refs, session, options, apply_token=None, selected=None):
        if not isinstance(options, dict) or options.keys() - {
                "type", "protocol", "ports", "confirm_ports", "destination", "existing",
                "ingress", "target", "scope", "peers", "note", "enabled", "tag_id", "new_tag"}:
            raise RuleError("Invalid rule draft.")
        split = self.store.split
        kind = options.get("type", "ip")
        if kind not in ("ip", "ip-port", "port"):
            raise RuleError("Choose a rule type.")
        if selected is None:
            selected = self.selected(admin, filters, refs, session)
        if not selected:
            raise RuleError("The selected rows are no longer available.")
        with split.engine.connect() as connection:
            all_rules = split.rows(connection)
            existing = None
            if options.get("existing"):
                if not isinstance(options["existing"], str):
                    raise RuleError("Choose a valid existing rule.")
                existing = split.get_rule(connection, options["existing"])
                if existing is None:
                    raise RuleError("The existing rule is no longer available.")
            fields = ("ingress", "target", "scope", "peers", "note", "enabled")
            inherited = {key: existing[key] for key in fields} if existing else {}
            values = {**inherited, **{key: options[key] for key in fields if key in options}}
            tags = {key: options[key] for key in ("tag_id", "new_tag") if key in options}
            if not tags and existing:
                tags["tag_id"] = existing["tag_id"]
            split.validate_tag_selection(connection, tags)
            tag_id = tags.get("tag_id")
            if "new_tag" in tags:
                named = split.tag_values(tags["new_tag"])
                stored = connection.execute(split.tags.select().where(split.tags.c.name == named["name"])).mappings().one_or_none()
                if stored:
                    if not all(stored[key] == value for key, value in named.items()):
                        raise RuleError("A tag with this name already exists.")
                    tag_id = stored["id"]
        target = values.get("target")
        interfaces, _, protected = split.network_state((target,) if isinstance(target, str) else ())
        values = split.validate(values, interfaces)
        hard = split.protected_ports() if kind != "ip" else ()
        if kind == "port":
            protocol = options.get("protocol")
            ports = options.get("ports")
            if not protocol or not ports:
                observed = {(proto, port) for _, proto, port in selected if proto in ("tcp", "udp") and port}
                if len({port for _, port in observed}) != 1 or len(observed) == 0:
                    raise RuleError("Select one shared port or enter the intended protocol and ports.")
                protocol = "both" if len(observed) == 2 else next(iter(observed))[0]
                ports = str(next(iter(observed))[1])
            proposed = [{"type": kind, "protocol": protocol, "ports": ports,
                         "confirm_ports": options.get("confirm_ports", False)}]
        elif options.get("destination"):
            if kind != "ip":
                raise RuleError("A shared CIDR is only available for IP rules.")
            cidr = destination(options["destination"])
            if any(ipaddress.ip_address(ip) not in cidr for ip, _, _ in selected):
                raise RuleError("The CIDR does not contain all selected addresses.")
            proposed = [{"type": kind, "destination": str(cidr)}]
        elif kind == "ip":
            proposed = [{"type": kind, "destination": ip} for ip in sorted({ip for ip, _, _ in selected})]
        else:
            proposed = [{"type": kind, "destination": ip, "protocol": proto, "ports": str(port)}
                        for ip, proto, port in selected]
        fields = ("destination", "type", "protocol", "ports")
        known = {tuple(row[key] for key in fields) for row in all_rules
                 if row["tag_id"] == tag_id and all(row[key] == value for key, value in values.items())
                 and ("new_tag" not in tags or tag_id is not None)}
        accepted, rejected = [], []
        duplicates = 0
        for match in proposed:
            try:
                valid = validate_match(match, hard)
                valid["destination"] = (split.validate_destination(match["destination"], protected)
                                        if kind != "port" else "")
                key = tuple(valid[field] for field in fields)
                if key in known:
                    duplicates += 1
                else:
                    known.add(key)
                    accepted.append(valid)
            except RuleError as error:
                rejected.append({"match": match, "reason": str(error)})
        payload = {**values, **tags, "matches": accepted}
        token = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        if apply_token is not None:
            if apply_token != token or not accepted:
                raise RuleError("The accepted matches changed. Run the preview again.")
            split.change("import", payload)
        intervals = defaultdict(list)
        for match in accepted:
            if match["ports"]:
                for protocol in port_protocols(match["protocol"]):
                    intervals[protocol].extend(parse_ports(match["ports"]))
        port_count = sum(high - low + 1 for ranges in intervals.values() for low, high in merge_ranges(ranges))
        return {"token": token, "added": len(accepted), "duplicates": duplicates, "rejected": len(rejected),
                "portCount": port_count, "ipCount": len({r["destination"] for r in accepted if r["destination"]}),
                "portMatches": sum(bool(r["ports"]) for r in accepted), "sample": accepted[:20],
                "reasons": rejected[:100], "observedRows": len(selected)}


if __name__ == "__main__":
    import sys
    from types import SimpleNamespace
    from .DatabaseConnection import ConnectionString
    from .DestinationStore import DestinationStore
    from .DestinationDomains import DestinationDomains
    from .GamingSessions import GamingSessions

    if sys.argv[1:] != ["--down"]:
        raise SystemExit("Usage: python -m modules.DestinationExplorer --down")
    engine = db.create_engine(ConnectionString("wgdashboard"))
    store = DestinationStore(SimpleNamespace(engine=engine), migrate=False)
    explorer = DestinationExplorer(store, GamingSessions(store, migrate=False),
                                   DestinationDomains(engine, migrate=False), migrate=False)
    with engine.begin() as connection:
        for index in explorer.indexes:
            if db.inspect(connection).has_table(index.table.name):
                index.drop(connection, checkfirst=True)
        explorer.metadata.drop_all(connection)
