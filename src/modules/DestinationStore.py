"""SQLAlchemy migration, retention, and queries for collected destinations."""

import hashlib
import ipaddress
import json
import time
import uuid
from collections import Counter, defaultdict

import sqlalchemy as db
from sqlalchemy.dialects import mysql, postgresql, sqlite

from .SplitTunnelRules import INTERFACE, RuleError, destination, overlapping
from .SplitTunnelPorts import parse_ports, port_protocols


DEFAULTS = {"enabled": False, "hours": 0, "flushSeconds": 30, "retentionDays": 7,
            "maxRows": 20000, "excluded": [], "enrich": False}
COUNTERS = ("connections", "bytes_up", "bytes_down", "packets_up", "packets_down")
PROTOCOLS = ("tcp", "udp", "icmp")
BATCH_SIZE = 2048


def address_allowed(address, protected):
    if not address.is_global or address.is_multicast or address.is_reserved:
        return False
    if address.version == 6 and address.is_site_local:
        return False
    return not overlapping(ipaddress.ip_network(address), protected[address.version])


def integer(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise RuleError(f"{label} must be an integer between {low} and {high}.")
    return value


def row_key(ingress, peer, address, protocol, port):
    value = json.dumps([ingress, peer, address, protocol, port])
    return hashlib.sha256(value.encode()).hexdigest()


class DestinationStore:
    def __init__(self, split, migrate=True):
        self.split = split
        self.analytics = None
        self.explorer = None
        self.engine = split.engine
        self.metadata = db.MetaData()
        self.control = db.Table(
            "DestinationCollectorSettings", self.metadata,
            db.Column("id", db.Integer, primary_key=True),
            db.Column("options", db.JSON, nullable=False),
            db.Column("expires", db.BigInteger, nullable=False),
            db.Column("generation", db.String(36), nullable=False),
        )
        self.entries = db.Table(
            "CollectedDestinations", self.metadata,
            db.Column("key", db.String(64), primary_key=True),
            db.Column("ingress", db.String(15), nullable=False),
            db.Column("peer", db.String(64), nullable=False),
            db.Column("source", db.String(39), nullable=False),
            db.Column("destination", db.String(39), nullable=False),
            db.Column("protocol", db.String(4), nullable=False),
            db.Column("port", db.Integer, nullable=False),
            db.Column("first_seen", db.BigInteger, nullable=False),
            db.Column("last_seen", db.BigInteger, nullable=False),
            db.Column("path", db.String(15), nullable=False),
            *(db.Column(name, db.BigInteger, nullable=False) for name in COUNTERS),
        )
        db.Index("ix_collected_last_seen", self.entries.c.last_seen)
        db.Index("ix_collected_peer_seen", self.entries.c.ingress, self.entries.c.peer, self.entries.c.last_seen)
        db.Index("ix_collected_destination", self.entries.c.destination, self.entries.c.protocol, self.entries.c.port)
        if not migrate:
            return
        self.metadata.create_all(self.engine)
        try:
            with self.engine.begin() as connection:
                if connection.execute(self.control.select()).first() is None:
                    connection.execute(self.control.insert().values(
                        id=1, options=DEFAULTS, expires=0, generation=str(uuid.uuid4())))
        except db.exc.IntegrityError:
            # One web worker may have initialized the singleton concurrently.
            with self.engine.connect() as connection:
                connection.execute(self.control.select()).one()

    def settings(self, connection=None):
        if connection is None:
            with self.engine.connect() as connection:
                return self.settings(connection)
        row = connection.execute(self.control.select().where(self.control.c.id == 1)).mappings().one()
        return {**DEFAULTS, **row["options"], "expires": row["expires"], "generation": row["generation"]}

    def locked_settings(self, connection):
        # A write lock serializes changes with flushes on SQLite as well as server databases.
        connection.execute(self.control.update().where(self.control.c.id == 1).
                           values(generation=self.control.c.generation))
        return self.settings(connection)

    def clients(self):
        return [{"ingress": name, "peer": peer.id, "name": peer.name or peer.id}
                for name, config in self.split.configurations.copy().items()
                for peer in config.Peers]

    def configure(self, options, gaming=None):
        if not isinstance(options, dict) or set(options) != DEFAULTS.keys():
            raise RuleError("Provide the collector settings.")
        if type(options["enabled"]) is not bool or type(options["enrich"]) is not bool:
            raise RuleError("Invalid collector switch.")
        integer(options["flushSeconds"], 5, 600, "Flush interval")
        integer(options["retentionDays"], 1, 90, "Retention")
        integer(options["maxRows"], 100, 250000, "Row limit")
        integer(options["hours"], 0, 720, "Collection hours")
        valid = {(row["ingress"], row["peer"]) for row in self.clients()}
        excluded = options["excluded"]
        if not isinstance(excluded, list) or len(excluded) > 50000 or any(
                not isinstance(item, list) or len(item) != 2 or not all(isinstance(part, str) for part in item)
                for item in excluded):
            raise RuleError("An excluded client does not exist.")
        options = {**options, "excluded": sorted({tuple(item) for item in excluded})}
        with self.engine.begin() as connection:
            previous = self.locked_settings(connection)
            saved_exclusions = {tuple(item) for item in previous["excluded"]}
            if set(options["excluded"]) - valid - saved_exclusions:
                raise RuleError("An excluded client does not exist.")
            expires = previous["expires"]
            if not options["enabled"] or not options["hours"]:
                expires = 0
            elif not previous["enabled"] or previous["hours"] != options["hours"] or expires <= time.time():
                expires = int(time.time()) + 3600 * options["hours"]
            generation = previous["generation"] if (
                previous["enabled"] == options["enabled"] and
                saved_exclusions == set(options["excluded"])
            ) else str(uuid.uuid4())
            connection.execute(self.control.update().where(self.control.c.id == 1).
                               values(options={**options, "_lastBatch": previous.get("_lastBatch")},
                                      expires=expires, generation=generation))
            if self.analytics is not None:
                self.analytics.exclude(connection, set(options["excluded"]) - saved_exclusions)
            if gaming is not None:
                gaming.end_excluded(connection, set(options["excluded"]))

    def expire(self, generation):
        with self.engine.begin() as connection:
            settings = self.locked_settings(connection)
            if (settings["generation"] == generation and settings["enabled"]
                    and settings["expires"] and settings["expires"] <= time.time()):
                values = {key: settings[key] for key in DEFAULTS}
                connection.execute(self.control.update().where(self.control.c.id == 1).values(
                    options={**values, "enabled": False}, expires=0, generation=str(uuid.uuid4())))

    def delete_all(self, gaming=None):
        with self.engine.begin() as connection:
            self.locked_settings(connection)
            connection.execute(self.control.update().where(self.control.c.id == 1).
                               values(generation=str(uuid.uuid4())))
            connection.execute(self.entries.delete())
            if self.analytics is not None:
                self.analytics.clear(connection)
            if gaming is not None:
                gaming.clear(connection)
            if self.explorer is not None:
                self.explorer.clear(connection)

    def upsert(self, connection, rows, table=None):
        if table is None:
            table = self.entries
        backend = connection.dialect.name
        if backend == "mysql":
            insert = mysql.insert(table)
            incoming = insert.inserted
        else:
            insert = (postgresql if backend == "postgresql" else sqlite).insert(table)
            incoming = insert.excluded
        earlier, later = (db.func.min, db.func.max) if backend == "sqlite" else (db.func.least, db.func.greatest)
        newer = incoming.last_seen >= table.c.last_seen
        changes = {name: table.c[name] + incoming[name] for name in COUNTERS}
        changes.update(first_seen=earlier(table.c.first_seen, incoming.first_seen),
                       last_seen=later(table.c.last_seen, incoming.last_seen),
                       source=db.case((newer, incoming.source), else_=table.c.source),
                       path=db.case((newer, incoming.path), else_=table.c.path))
        statement = (insert.on_duplicate_key_update(**changes) if backend == "mysql" else
                     insert.on_conflict_do_update(index_elements=[table.c.key], set_=changes))
        connection.execute(statement, rows)
        if self.explorer is not None and table is not self.explorer.history:
            self.explorer.index_addresses(connection, (row["destination"] for row in rows))

    def flush(self, generation, rows, cleanup=True, expired=False, batch_id=None, history=()):
        table = self.entries
        with self.engine.begin() as connection:
            settings = self.locked_settings(connection)
            accepted = (settings["enabled"] and generation == settings["generation"] and
                        (expired or not settings["expires"] or settings["expires"] > time.time()))
            if accepted and rows and (not batch_id or batch_id != settings.get("_lastBatch")):
                excluded = {tuple(item) for item in settings["excluded"]}
                allowed = [row for row in rows if (row["ingress"], row["peer"]) not in excluded
                           and (not settings["expires"] or row["last_seen"] < settings["expires"])]
                if allowed:
                    self.upsert(connection, allowed)
                    if self.explorer is not None and history:
                        accepted_keys = {row["key"] for row in allowed}
                        self.explorer.record(connection, [
                            (seen, row) for seen, row in history if row["key"] in accepted_keys
                            and (not settings["expires"] or seen < settings["expires"])
                        ])
                    if batch_id:
                        options = {key: settings[key] for key in DEFAULTS}
                        connection.execute(self.control.update().where(self.control.c.id == 1).
                                           values(options={**options, "_lastBatch": batch_id}))
            if cleanup:
                threshold = int(time.time()) - 86400 * settings["retentionDays"]
                connection.execute(table.delete().where(table.c.last_seen < threshold))
                count = connection.scalar(db.select(db.func.count()).select_from(table))
                excess = count - settings["maxRows"]
                # Delete in small joined-independent batches for SQLite parameter limits and MySQL portability.
                while excess > 0:
                    keys = connection.scalars(db.select(table.c.key).order_by(
                        table.c.last_seen, table.c.bytes_up + table.c.bytes_down, table.c.key
                    ).limit(min(excess, 400))).all()
                    connection.execute(table.delete().where(table.c.key.in_(keys)))
                    excess -= len(keys)
                if self.explorer is not None:
                    self.explorer.cleanup(connection, threshold)
        return accepted

    def info(self):
        with self.engine.connect() as connection:
            count = connection.scalar(db.select(db.func.count()).select_from(self.entries))
            path = self.entries.c.path
            observed_paths = connection.scalars(db.select(path).distinct().order_by(path)).all()
            size = None
            if connection.dialect.name == "sqlite":
                try:
                    size = connection.scalar(db.text(
                        "SELECT sum(pgsize) FROM dbstat WHERE name = 'CollectedDestinations'"
                        " OR name LIKE 'ix_collected_%' OR name = 'sqlite_autoindex_CollectedDestinations_1'"
                    ))
                except db.exc.DatabaseError:
                    pass
        return {"rows": count, "sizeBytes": size if size is not None else count * 500,
                "sizeEstimated": size is None, "observedPaths": observed_paths}

    def results(self, filters, domains=None, hostnames=None, allow_cached_ptr=False, gaming=None, session=None):
        if not isinstance(filters, dict):
            raise RuleError("Provide a filter object.")
        group = filters.get("group", "ip")
        sort = filters.get("sort", "traffic")
        protocol = filters.get("protocol", "")
        search = filters.get("domain", "")
        if not isinstance(search, str) or len(search) > 253:
            raise RuleError("Invalid domain filter.")
        search = search.strip().rstrip(".").lower()
        if group not in ("ip", "24", "16", "domain") or sort not in ("traffic", "connections", "last_seen"):
            raise RuleError("Invalid grouping or sorting.")
        if protocol not in ("", *PROTOCOLS):
            raise RuleError("Invalid protocol.")
        min_traffic = integer(filters.get("minTraffic", 0), 0, 2**53 - 1, "Minimum traffic")
        min_connections = integer(filters.get("minConnections", 0), 0, 2**53 - 1, "Minimum connections")
        recent = integer(filters.get("recentHours", 0), 0, 2160, "Time range")
        uncovered = filters.get("uncovered", False)
        if type(uncovered) is not bool:
            raise RuleError("Invalid uncovered filter.")
        table = gaming.destinations if session else self.entries
        query = table.select()
        if session:
            query = query.where(table.c.session_id == session["id"])
        if protocol:
            query = query.where(table.c.protocol == protocol)
        path = filters.get("path")
        if path not in (None, ""):
            if not isinstance(path, str) or not INTERFACE.fullmatch(path):
                raise RuleError("Invalid observed path.")
            query = query.where(table.c.path == path)
        port_from = filters.get("portFrom")
        port_to = filters.get("portTo")
        if port_from is not None:
            port_from = integer(port_from, 0, 65535, "First port")
            query = query.where(table.c.port >= port_from)
        if port_to is not None:
            port_to = integer(port_to, 0, 65535, "Last port")
            query = query.where(table.c.port <= port_to)
        if port_from is not None and port_to is not None and port_from > port_to:
            raise RuleError("The first port must be less than or equal to the last port.")
        if filters.get("port") is not None:
            query = query.where(table.c.port == integer(filters["port"], 0, 65535, "Port"))
        if recent:
            query = query.where(table.c.last_seen >= int(time.time()) - recent * 3600)
        start = integer(filters.get("from", 0), 0, 2**53 - 1, "Start time")
        end = integer(filters.get("until", 0), 0, 2**53 - 1, "End time")
        if start and end and start > end:
            raise RuleError("The start time must be earlier than the end time.")
        if start:
            query = query.where(table.c.last_seen >= start)
        if end:
            query = query.where(table.c.last_seen <= end)
        client = [session["ingress"], session["peer"]] if session else filters.get("client")
        if client:
            if not isinstance(client, list) or len(client) != 2 or any(not isinstance(item, str) or len(item) > 64 for item in client):
                raise RuleError("Invalid client filter.")
            query = query.where(table.c.ingress == client[0], table.c.peer == client[1])

        groups = {}
        hostnames = hostnames or {}
        with self.engine.connect() as connection:
            index, known_ips, logging_enabled = domains.index(connection, client, search) if domains else ({}, set(), False)
            ptr_enabled = (logging_enabled or allow_cached_ptr) and group != "domain"
            rule_index = self.coverage(connection) if uncovered else {}
            for row in connection.execute(query).mappings():
                address = ipaddress.ip_address(row["destination"])
                if uncovered:
                    net = destination(row["destination"])
                    if any(overlapping(net, networks) and (
                               not protocol or row["protocol"] == protocol and
                               any(first <= row["port"] <= last for first, last in ports))
                           for peer in ("", row["peer"])
                           for protocol, ports, networks in rule_index.get((row["ingress"], peer, net.version), ())):
                        continue
                target = str(address)
                known = target in known_ips
                names = index.get((row["ingress"], row["peer"], target), {})
                hostname = hostnames.get(target) if not known and ptr_enabled else None
                if search and not names and not (group != "domain" and hostname and search in hostname):
                    continue
                if group == "domain":
                    keys = ((name, "", 0) for name in names)
                else:
                    if group != "ip" and address.version == 4:
                        target = str(ipaddress.ip_network((address, int(group)), strict=False))
                    keys = ((target, row["protocol"], row["port"]),)
                for key in keys:
                    result = groups.get(key)
                    if result is None:
                        result = groups[key] = {
                            "destination": key[0], "protocol": key[1], "port": key[2],
                            "first_seen": row["first_seen"], "last_seen": row["last_seen"], "clients": set(),
                            "paths": set(), "names": Counter(), "members": set(), "domainKnown": False,
                            **dict.fromkeys(COUNTERS, 0)
                        }
                    result["first_seen"] = min(result["first_seen"], row["first_seen"])
                    result["last_seen"] = max(result["last_seen"], row["last_seen"])
                    result["clients"].add((row["ingress"], row["peer"]))
                    result["paths"].add(row["path"])
                    result["domainKnown"] |= known
                    if group == "domain":
                        result["members"].add(str(address))
                    else:
                        result["names"].update(names)
                    for name in COUNTERS:
                        result[name] += row[name]

        output = []
        for result in groups.values():
            result["traffic"] = result["bytes_up"] + result["bytes_down"]
            if result["traffic"] < min_traffic or result["connections"] < min_connections:
                continue
            members = result.pop("members")
            names = result.pop("names")
            result["clients"] = len(result["clients"])
            result["paths"] = sorted(result["paths"])
            if group == "domain":
                result.update(domain=result["destination"], addresses=sorted(members),
                              domains=[result["destination"]], domainCount=1, ptr=None)
            else:
                target = result["destination"]
                result.update(domains=[name for name, _ in sorted(names.items(), key=lambda pair: (-pair[1], pair[0]))],
                              domainCount=len(names), ptr=hostnames.get(target) if ptr_enabled and not result["domainKnown"] else None)
            output.append(result)
        return sorted(output, key=lambda row: (
            -row[sort], -row["connections"] if session and sort == "traffic" else 0,
            row["destination"], row["protocol"], row["port"]))

    def coverage(self, connection):
        grouped = defaultdict(set)
        for row in self.split.rows(connection):
            if not row["enabled"]:
                continue
            kind = row.get("type", "ip")
            networks = ((ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0"))
                        if kind in ("port", "wildcard") else (destination(row["destination"]),))
            peers = ("",) if row["scope"] == "all" else tuple(row["peers"])
            protocols = ("",) if kind in ("ip", "wildcard") else port_protocols(row["protocol"])
            ports = () if kind in ("ip", "wildcard") else parse_ports(row["ports"])
            for net in networks:
                for protocol in protocols:
                    grouped[row["ingress"], peers, net.version, protocol, ports].add(net)
        index = defaultdict(list)
        for (ingress, peers, version, protocol, ports), networks in grouped.items():
            collapsed = tuple(ipaddress.collapse_addresses(networks))
            for peer in peers:
                index[ingress, peer, version].append((protocol, ports, collapsed))
        return index
