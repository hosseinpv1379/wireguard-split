"""Reversible storage for per-peer DNS answer aggregates."""

import re
import sys
import time
import uuid
from collections import Counter, defaultdict

import sqlalchemy as db
from sqlalchemy.dialects import mysql, postgresql, sqlite

from .DestinationStore import integer, row_key
from .SplitTunnelRules import INTERFACE, MAX_IMPORT, RuleError

DEFAULTS = {"resolver": False, "enabled": False, "retentionDays": 7, "excluded": [], "interfaces": []}
MAX_ROWS = 50000
MAX_NAMES_PER_CLIENT_IP = 64
DOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


def domain_name(value):
    name = value.rstrip(".").lower()
    if len(name) <= 253 and all(DOMAIN.fullmatch(label) for label in name.split(".")):
        return name
    return None


class DestinationDomains:
    def __init__(self, engine, migrate=True):
        self.engine = engine
        self.metadata = db.MetaData()
        self.control = db.Table(
            "WgdDestinationDnsSettings", self.metadata,
            db.Column("id", db.Integer, primary_key=True),
            db.Column("options", db.JSON, nullable=False),
            db.Column("generation", db.String(36), nullable=False),
        )
        self.entries = db.Table(
            "WgdDestinationDomains", self.metadata,
            db.Column("key", db.String(64), primary_key=True),
            db.Column("ingress", db.String(15), nullable=False),
            db.Column("peer", db.String(64), nullable=False),
            db.Column("address", db.String(39), nullable=False),
            db.Column("domain", db.String(253), nullable=False),
            db.Column("first_seen", db.BigInteger, nullable=False),
            db.Column("last_seen", db.BigInteger, nullable=False),
            db.Column("queries", db.BigInteger, nullable=False),
        )
        db.Index("ix_wgd_dns_seen", self.entries.c.last_seen)
        db.Index("ix_wgd_dns_domain", self.entries.c.domain, self.entries.c.last_seen)
        db.Index("ix_wgd_dns_peer_ip", self.entries.c.ingress, self.entries.c.peer, self.entries.c.address)
        if migrate:
            self.metadata.create_all(engine)
            try:
                with engine.begin() as connection:
                    if connection.scalar(db.select(self.control.c.id)) is None:
                        connection.execute(self.control.insert().values(id=1, options=DEFAULTS, generation=str(uuid.uuid4())))
            except db.exc.IntegrityError:
                with engine.connect() as connection:
                    connection.execute(self.control.select()).one()

    def settings(self, connection=None):
        if connection is None:
            with self.engine.connect() as connection:
                return self.settings(connection)
        row = connection.execute(self.control.select()).mappings().one()
        return {**DEFAULTS, **row["options"], "generation": row["generation"]}

    def locked_settings(self, connection):
        connection.execute(self.control.update().where(self.control.c.id == 1).values(
            generation=self.control.c.generation))
        return self.settings(connection)

    def configure(self, options, clients, interfaces):
        if set(options) != DEFAULTS.keys() or any(type(options[k]) is not bool for k in ("enabled", "resolver")):
            raise RuleError("Provide the DNS resolver and logging settings.")
        integer(options["retentionDays"], 1, 90, "Domain retention")
        ingress = options["interfaces"]
        if (not isinstance(ingress, list) or len(ingress) > 64
                or any(not isinstance(item, str) or not INTERFACE.fullmatch(item) for item in ingress)):
            raise RuleError("Choose valid client interfaces.")
        if options["enabled"] and not options["resolver"]:
            raise RuleError("Enable the DNS resolver before enabling domain logging.")
        if options["resolver"] and not ingress:
            raise RuleError("Choose at least one client interface.")
        excluded = options["excluded"]
        if (not isinstance(excluded, list) or len(excluded) > 50000
                or any(not isinstance(item, list) or len(item) != 2 or
                       any(not isinstance(part, str) or len(part) > 64 for part in item) for item in excluded)):
            raise RuleError("Choose valid clients to exclude from domain logging.")
        options = {**options, "excluded": sorted({tuple(item) for item in excluded}),
                   "interfaces": sorted(set(ingress))}
        with self.engine.begin() as connection:
            previous = self.locked_settings(connection)
            if set(ingress) - set(interfaces) - set(previous["interfaces"]):
                raise RuleError("A client interface does not exist.")
            if set(options["excluded"]) - clients - {tuple(item) for item in previous["excluded"]}:
                raise RuleError("An excluded client does not exist.")
            # JSON stores pairs as lists. Compare their normalized values.
            old = {key: previous[key] for key in DEFAULTS}
            old["excluded"] = sorted(set(map(tuple, old["excluded"])))
            if options != old:
                connection.execute(self.control.update().where(self.control.c.id == 1).values(
                    options=options, generation=str(uuid.uuid4())))

    def clear(self):
        with self.engine.begin() as connection:
            self.locked_settings(connection)
            connection.execute(self.control.update().where(self.control.c.id == 1).values(generation=str(uuid.uuid4())))
            connection.execute(self.entries.delete())

    def flush(self, batches, cleanup=False):
        if not batches and not cleanup:
            return
        table = self.entries
        with self.engine.begin() as connection:
            settings = self.locked_settings(connection)
            excluded = set(map(tuple, settings["excluded"]))
            rows = {}
            for generation, ingress, peer, answers, seen in batches:
                if (not settings["enabled"] or generation != settings["generation"]
                        or (ingress, peer) in excluded or ingress not in settings["interfaces"]):
                    continue
                for address, name in answers:
                    key = row_key(ingress, peer, address, name, 0)
                    row = rows.setdefault(key, dict(key=key, ingress=ingress, peer=peer, address=address,
                                                    domain=name, first_seen=seen, last_seen=seen, queries=0))
                    row["first_seen"] = min(row["first_seen"], seen)
                    row["last_seen"] = max(row["last_seen"], seen)
                    row["queries"] += 1
            if rows:
                backend = connection.dialect.name
                insert = {"mysql": mysql, "postgresql": postgresql}.get(backend, sqlite).insert(table)
                incoming = insert.inserted if backend == "mysql" else insert.excluded
                early, late = (db.func.min, db.func.max) if backend == "sqlite" else (db.func.least, db.func.greatest)
                update = dict(first_seen=early(table.c.first_seen, incoming.first_seen),
                              last_seen=late(table.c.last_seen, incoming.last_seen),
                              queries=table.c.queries + incoming.queries)
                statement = (insert.on_duplicate_key_update(**update) if backend == "mysql" else
                             insert.on_conflict_do_update(index_elements=[table.c.key], set_=update))
                connection.execute(statement, list(rows.values()))
                rank = db.func.row_number().over(
                    partition_by=(table.c.ingress, table.c.peer, table.c.address),
                    order_by=(table.c.last_seen.desc(), table.c.queries.desc(), table.c.key))
                ranked = db.select(table.c.key, rank.label("rank")).subquery()
                # Bound how many names can be attached to a single traffic row.
                stale = connection.scalars(db.select(ranked.c.key).where(
                    ranked.c.rank > MAX_NAMES_PER_CLIENT_IP)).all()
                for start in range(0, len(stale), 400):
                    connection.execute(table.delete().where(table.c.key.in_(stale[start:start + 400])))
            if cleanup or rows:
                connection.execute(table.delete().where(table.c.last_seen < self.cutoff(settings)))
                excess = connection.scalar(db.select(db.func.count()).select_from(table)) - MAX_ROWS
                while excess > 0:
                    keys = connection.scalars(db.select(table.c.key).order_by(
                        table.c.last_seen, table.c.key).limit(min(excess, 400))).all()
                    connection.execute(table.delete().where(table.c.key.in_(keys)))
                    excess -= len(keys)

    @staticmethod
    def cutoff(settings):
        return int(time.time()) - 86400 * settings["retentionDays"]

    def index(self, connection, client=None, search=""):
        table = self.entries
        settings = self.settings(connection)
        query = db.select(table.c.ingress, table.c.peer, table.c.address, table.c.domain, table.c.queries).where(
            table.c.last_seen >= self.cutoff(settings))
        if client:
            query = query.where(table.c.ingress == client[0], table.c.peer == client[1])
        values = defaultdict(Counter)
        for ingress, peer, address, name, count in connection.execute(query):
            if not search or search in name:
                values[ingress, peer, address][name] += count
        if client or search:
            # Avoid PTR where any observed DNS answer exists, even with a client/domain filter.
            known_ips = set(connection.scalars(db.select(table.c.address).distinct().where(
                table.c.last_seen >= self.cutoff(settings))))
        else:
            known_ips = {address for _, _, address in values}
        return values, known_ips, settings["enabled"]

    def addresses(self, name):
        if not isinstance(name, str) or name != domain_name(name):
            raise RuleError("Choose a recorded domain.")
        table = self.entries
        with self.engine.connect() as connection:
            values = connection.scalars(db.select(table.c.address).distinct().where(
                table.c.domain == name, table.c.last_seen >= self.cutoff(self.settings(connection))
            ).order_by(table.c.address).limit(MAX_IMPORT + 1)).all()
        if not values:
            raise RuleError("No current DNS answers are stored for this domain.")
        if len(values) > MAX_IMPORT:
            raise RuleError(f"This domain exceeds the import limit of {MAX_IMPORT} IPs. Select individual IPs.")
        return values


if __name__ == "__main__":
    from .DatabaseConnection import ConnectionString

    if sys.argv[1:] != ["--down"]:
        raise SystemExit("Usage: python -m modules.DestinationDomains --down")
    engine = db.create_engine(ConnectionString("wgdashboard"))
    DestinationDomains(engine, migrate=False).metadata.drop_all(engine)
