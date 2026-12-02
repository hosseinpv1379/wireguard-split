"""Persistent transfer accounting and access policy for managed WireGuard peers."""

import logging
import os
import socket
import time
from pathlib import Path

import sqlalchemy as db

from .DatabaseConnection import ConnectionString
from .PeerAccess import ACCESS_LOCK, change_peer_access, peer_access_locked
from .SplitTunnelRouting import run
from .SplitTunnelRules import RuleError
from .Utilities import CheckPeerKey


GIB = 1024 ** 3
MAX_BYTES = 2 ** 53 - 1
LOGGER = logging.getLogger(__name__)
FIELDS = {"quota_bytes", "expires_at"}
RESETS = {"total": ("rx", "tx"), "receive": ("rx",), "sent": ("tx",)}
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


class PeerPolicies:
    def __init__(self, configurations, migrate=True):
        self.configurations = configurations
        self.engine = db.create_engine(ConnectionString("wgdashboard"))
        self.metadata = db.MetaData()
        self.table = db.Table(
            "WgdPeerPolicies", self.metadata,
            db.Column("configuration", db.String(255), primary_key=True),
            db.Column("peer_id", db.String(44), primary_key=True),
            db.Column("quota_bytes", db.BigInteger),
            db.Column("expires_at", db.BigInteger),
            db.Column("used_rx", db.BigInteger, nullable=False),
            db.Column("used_tx", db.BigInteger, nullable=False),
            db.Column("last_rx", db.BigInteger, nullable=False),
            db.Column("last_tx", db.BigInteger, nullable=False),
            db.Column("generation", db.String(100)),
            db.Column("disabled_reason", db.String(8)),
            db.Column("server_block", db.Text),
        )
        if migrate:
            self.metadata.create_all(self.engine)
        interval = os.getenv("WGD_PEER_POLICY_INTERVAL", "60")
        self.interval = int(interval) if len(interval) <= 4 and interval.isascii() and interval.isdecimal() else 60
        if not 5 <= self.interval <= 3600:
            self.interval = 60

    @staticmethod
    def validate(values):
        if not isinstance(values, dict) or not values or values.keys() - FIELDS:
            raise RuleError("Provide quota_bytes or expires_at.")
        result = dict(values)
        if "quota_bytes" in values:
            quota = values["quota_bytes"]
            if quota is not None and (type(quota) is not int or not 0 <= quota <= MAX_BYTES):
                raise RuleError("Traffic quota must be a nonnegative integer in bytes.")
            result["quota_bytes"] = quota or None
        if "expires_at" in values:
            expiry = values["expires_at"]
            if expiry is not None and (type(expiry) is not int or not 0 < expiry <= 253402300799):
                raise RuleError("Expiry must be a UTC Unix timestamp in seconds.")
        return result

    @staticmethod
    def peer_ids(ids):
        if (not isinstance(ids, list) or not 0 < len(ids) <= 10000
                or any(not isinstance(key, str) or len(key) != 44 or not CheckPeerKey(key) for key in ids)):
            raise RuleError("Choose one or more valid peers.")
        return list(dict.fromkeys(ids))

    def where(self, name, peer_id):
        return (self.table.c.configuration == name) & (self.table.c.peer_id == peer_id)

    def rows(self, connection, name):
        return {row["peer_id"]: dict(row) for row in connection.execute(
            self.table.select().where(self.table.c.configuration == name)
        ).mappings()}

    @staticmethod
    def reason(row, now):
        if row["expires_at"] is not None and row["expires_at"] <= now:
            return "expired"
        if row["quota_bytes"] is not None and row["used_rx"] + row["used_tx"] >= row["quota_bytes"]:
            return "quota"
        return None

    def summary(self, name):
        with self.engine.connect() as connection:
            rows = self.rows(connection, name)
        return {key: {"quota_bytes": row["quota_bytes"], "expires_at": row["expires_at"],
                      "used_bytes": row["used_rx"] + row["used_tx"], "disabled_reason": row["disabled_reason"]}
                for key, row in rows.items()}

    def accounts_for(self, name, peer_id):
        with self.engine.connect() as connection:
            return connection.scalar(db.select(self.table.c.peer_id).where(self.where(name, peer_id))) is not None

    @staticmethod
    def counter_sample(configuration):
        if not configuration.getStatus():
            return None, {}
        generation = f"{BOOT_ID.read_text().strip()}:{socket.if_nametoindex(configuration.Name)}"
        counters = {}
        for line in run(configuration.Protocol, "show", configuration.Name, "transfer").splitlines():
            peer, received, sent = line.split()
            counters[peer] = (int(received), int(sent))
        # Discard a sample taken while the link was recreated.
        if generation.partition(":")[2] != str(socket.if_nametoindex(configuration.Name)):
            raise OSError("WireGuard interface changed while reading traffic counters.")
        return generation, counters

    @staticmethod
    def increment(row, generation, counters):
        values = {"generation": generation}
        same_generation = row["generation"] == generation
        for direction, current in zip(("rx", "tx"), counters):
            previous = row[f"last_{direction}"]
            delta = current - previous if same_generation and current >= previous else current
            values[f"used_{direction}"] = row[f"used_{direction}"] + delta
            values[f"last_{direction}"] = current
        return values

    @staticmethod
    def peer_rows(connection, configuration):
        active = {row["id"]: row for row in connection.execute(configuration.peersTable.select()).mappings()}
        restricted = {row["id"]: row for row in connection.execute(configuration.peersRestrictedTable.select()).mappings()}
        return active, restricted

    @staticmethod
    def initial_usage(peer, generation, sample):
        values = {"generation": generation if sample is not None else None}
        for index, (suffix, direction) in enumerate((("rx", "receive"), ("tx", "sent"))):
            last = int(round((peer[f"total_{direction}"] or 0) * GIB))
            used = int(round((peer[f"cumu_{direction}"] or 0) * GIB)) + last
            current = sample[index] if sample is not None else 0
            if sample is not None:
                used += current - last if current >= last else current
            values.update({f"used_{suffix}": used, f"last_{suffix}": current})
        return values

    @peer_access_locked
    def set(self, configuration, ids, values):
        ids = self.peer_ids(ids)
        values = self.validate(values)
        with self.engine.begin() as connection:
            existing = self.rows(connection, configuration.Name)
            active, restricted = self.peer_rows(connection, configuration)
            if set(ids) - active.keys() - restricted.keys():
                raise RuleError("One or more peers do not exist.")
            if not any(values.values()) and not any(key in existing for key in ids):
                return
            generation, counters = self.counter_sample(configuration)
            for key in ids:
                if key in existing:
                    connection.execute(self.table.update().where(self.where(configuration.Name, key)).values(**values))
                elif any(values.values()):
                    peer = active.get(key) or restricted[key]
                    initial = self.initial_usage(peer, generation, counters.get(key) if key in active else None)
                    connection.execute(self.table.insert().values(configuration=configuration.Name, peer_id=key,
                                                                   **initial, **values))
            self.record(connection, configuration.Name, existing, generation, counters)
        self.evaluate(configuration)

    def record(self, connection, name, existing, generation, counters):
        for key in existing.keys() & counters.keys():
            row = existing[key]
            if row["generation"] == generation and counters[key] == (row["last_rx"], row["last_tx"]):
                continue
            values = self.increment(row, generation, counters[key])
            connection.execute(self.table.update().where(self.where(name, key)).values(**values))

    @peer_access_locked
    def sample(self, configuration):
        with self.engine.connect() as connection:
            existing = self.rows(connection, configuration.Name)
        if existing:
            generation, counters = self.counter_sample(configuration)
            with self.engine.begin() as connection:
                self.record(connection, configuration.Name, existing, generation, counters)

    @peer_access_locked
    def evaluate(self, configuration):
        name = configuration.Name
        with self.engine.connect() as connection:
            rows = self.rows(connection, name)
            if not rows:
                return
            active, restricted = self.peer_rows(connection, configuration)
        now = int(time.time())
        disable, restore = {}, {}
        changed_reasons = {}
        for key, row in rows.items():
            reason = self.reason(row, now)
            if key in active and reason:
                disable[key] = reason
            elif key in restricted and row["disabled_reason"]:
                if reason:
                    if row["disabled_reason"] != reason:
                        changed_reasons[key] = reason
                else:
                    restore[key] = row["server_block"]
            elif key in active and row["disabled_reason"]:
                changed_reasons[key] = None

        def mark_disabled(connection, blocks):
            for key, block in blocks.items():
                original = rows[key]["server_block"] or block
                connection.execute(self.table.update().where(self.where(name, key)).values(
                    disabled_reason=disable[key], server_block=original, last_rx=0, last_tx=0, generation=None))

        def mark_restored(connection, blocks):
            for key in blocks:
                connection.execute(self.table.update().where(self.where(name, key)).values(
                    disabled_reason=None, server_block=None, last_rx=0, last_tx=0, generation=None))

        if disable:
            change_peer_access(configuration, disable, allow=False, on_change=mark_disabled)
        if restore:
            change_peer_access(configuration, restore, allow=True, saved_blocks=restore, on_change=mark_restored)
        if changed_reasons:
            with self.engine.begin() as connection:
                for key, reason in changed_reasons.items():
                    connection.execute(self.table.update().where(self.where(name, key)).values(
                        disabled_reason=reason, server_block=rows[key]["server_block"] if reason else None))

    @peer_access_locked
    def invalidate_counters(self, configuration, ids):
        with self.engine.begin() as connection:
            for peer_id in ids:
                connection.execute(self.table.update().where(self.where(configuration.Name, peer_id)).values(
                    generation=None, last_rx=0, last_tx=0))

    @peer_access_locked
    def restrict(self, configuration, ids):
        ids = self.peer_ids(ids)
        self.sample(configuration)
        changed = change_peer_access(configuration, ids, allow=False)
        self.invalidate_counters(configuration, changed)
        return True, f"Restricted {len(changed)} peer(s)"

    @peer_access_locked
    def allow(self, configuration, ids):
        ids = self.peer_ids(ids)
        self.sample(configuration)
        with self.engine.connect() as connection:
            rows = self.rows(connection, configuration.Name)
        if any(self.reason(rows[key], time.time()) for key in ids if key in rows):
            raise RuleError("Reset the quota usage or extend the expiry before restoring access.")
        self.evaluate(configuration)
        changed = change_peer_access(configuration, ids, allow=True)
        self.invalidate_counters(configuration, changed)
        return True, "Allow access successfully"

    @peer_access_locked
    def reset(self, configuration, peer_id, mode):
        if not isinstance(mode, str) or mode not in RESETS:
            raise RuleError("Choose total, receive or sent usage.")
        self.sample(configuration)
        with self.engine.begin() as connection:
            where = self.where(configuration.Name, peer_id)
            if connection.scalar(db.select(self.table.c.peer_id).where(where)) is None:
                return False
            connection.execute(self.table.update().where(where).values(
                **{f"used_{direction}": 0 for direction in RESETS[mode]}))
        self.evaluate(configuration)
        return True

    def forget(self, configuration, deleted, connection):
        connection.execute(self.table.delete().where(
            (self.table.c.configuration == configuration.Name) & self.table.c.peer_id.in_(deleted)))

    @peer_access_locked
    def configuration_changed(self, name, new_name=None):
        with self.engine.begin() as connection:
            where = self.table.c.configuration == name
            if new_name is None:
                connection.execute(self.table.delete().where(where))
            else:
                connection.execute(self.table.update().where(where).values(configuration=new_name))

    def tick(self):
        with self.engine.connect() as connection:
            names = connection.scalars(db.select(self.table.c.configuration).distinct()).all()
        for name in names:
            configuration = self.configurations.get(name)
            if configuration is None:
                continue
            try:
                with ACCESS_LOCK:
                    try:
                        self.sample(configuration)
                    except (OSError, ValueError, RuntimeError, db.exc.SQLAlchemyError):
                        LOGGER.exception("Could not sample peer counters for %s", name)
                    self.evaluate(configuration)
            except Exception:
                LOGGER.exception("Could not check peer policies for %s", name)

    def background(self, app):
        with app.app_context():
            while True:
                try:
                    self.tick()
                except Exception:
                    LOGGER.exception("Could not read peer policies")
                time.sleep(self.interval)


if __name__ == "__main__":
    import sys

    if sys.argv[1:] != ["--down"]:
        raise SystemExit("Usage: python -m modules.PeerPolicies --down")
    policies = PeerPolicies({}, migrate=False)
    if db.inspect(policies.engine).has_table(policies.table.name):
        with policies.engine.connect() as connection:
            restricted = connection.scalar(db.select(db.func.count()).select_from(policies.table).where(
                policies.table.c.disabled_reason.is_not(None)))
        if restricted:
            raise SystemExit("Clear policies and restore their peers before reversing this migration.")
        policies.metadata.drop_all(policies.engine)
