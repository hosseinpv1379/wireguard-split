"""Bounded per-peer snapshots for the Destination Collector."""

import hashlib
import json
import re
import sys
import time
import uuid
from collections import defaultdict
from pathlib import Path

import sqlalchemy as db

from .DestinationStore import COUNTERS
from .SplitTunnelRules import RuleError


MAX_DURATION = 60 * 60 * 1000
MAX_SESSIONS = 30
MAX_ROWS = 2000
CATALOG = Path(__file__).resolve().parents[1] / "data/gaming-guide.json"
SESSION_ID = re.compile(r"[0-9a-f]{32}")


def now_ms():
    return time.time_ns() // 1_000_000


def catalog():
    return json.loads(CATALOG.read_text(encoding="utf-8"))


class GamingSessions:
    def __init__(self, store, migrate=True):
        self.store = store
        self.engine = store.engine
        self.metadata = db.MetaData()
        self.sessions = db.Table(
            "WgdGamingSessions", self.metadata,
            db.Column("id", db.String(32), primary_key=True),
            db.Column("game", db.String(120), nullable=False),
            db.Column("ingress", db.String(15), nullable=False),
            db.Column("peer", db.String(64), nullable=False),
            db.Column("peer_name", db.String(255), nullable=False),
            db.Column("started_at", db.BigInteger, nullable=False),
            db.Column("deadline", db.BigInteger, nullable=False),
            db.Column("ended_at", db.BigInteger),
            db.Column("last_batch", db.String(36)),
        )
        self.destinations = db.Table(
            "WgdGamingDestinations", self.metadata,
            db.Column("session_id", db.String(32), nullable=False),
            *(db.Column(column.name, column.type, nullable=column.nullable, primary_key=column.primary_key)
              for column in store.entries.columns),
        )
        db.Index("ix_wgd_game_dest_seen", self.destinations.c.session_id, self.destinations.c.last_seen)
        db.Index("ix_wgd_game_started", self.sessions.c.started_at)
        if migrate:
            self.metadata.create_all(self.engine)

    @staticmethod
    def format_session(row, now):
        result = {key: value for key, value in row.items() if key != "last_batch"}
        if result["ended_at"] is None and result["deadline"] <= now:
            result["ended_at"] = result["deadline"]
        return result

    def get(self, session_id, connection=None):
        if not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id):
            raise RuleError("Invalid gaming session.")
        if connection is None:
            with self.engine.connect() as connection:
                return self.get(session_id, connection)
        result = connection.execute(self.sessions.select().where(
            self.sessions.c.id == session_id)).mappings().one_or_none()
        if result is None:
            raise RuleError("Gaming session no longer exists.")
        return self.format_session(result, now_ms())

    def list(self):
        with self.engine.connect() as connection:
            rows = connection.execute(self.sessions.select().order_by(
                self.sessions.c.started_at.desc(), self.sessions.c.id)).mappings()
            now = now_ms()
            return [self.format_session(row, now) for row in rows]

    def paths(self, session_id):
        table = self.destinations
        with self.engine.connect() as connection:
            return connection.scalars(db.select(table.c.path).where(
                table.c.session_id == session_id).distinct().order_by(table.c.path)).all()

    def active(self, connection=None):
        if connection is None:
            with self.engine.connect() as connection:
                return self.active(connection)
        now = now_ms()
        row = connection.execute(self.sessions.select().where(
            self.sessions.c.ended_at.is_(None), self.sessions.c.deadline > now
        ).order_by(self.sessions.c.started_at.desc()).limit(1)).mappings().one_or_none()
        return self.format_session(row, now) if row else None

    def start(self, game, client):
        if (not isinstance(game, str) or not (game := game.strip()) or len(game) > 120
                or not game.replace("\u200c", "").isprintable()):
            raise RuleError("Enter a game name of up to 120 characters.")
        if not isinstance(client, list) or len(client) != 2 or any(
                not isinstance(part, str) or len(part) > 64 for part in client):
            raise RuleError("Choose a test client.")
        clients = {(row["ingress"], row["peer"]): row["name"] for row in self.store.clients()}
        scope = tuple(client)
        if scope not in clients:
            raise RuleError("Choose an existing test client.")
        with self.engine.begin() as connection:
            settings = self.store.locked_settings(connection)
            if scope in {tuple(item) for item in settings["excluded"]}:
                raise RuleError("This client is excluded from the Destination Collector.")
            active = self.active(connection)
            if active:
                if (active["game"], active["ingress"], active["peer"]) == (game, *scope):
                    return active
                raise RuleError("Stop the current gaming session before starting another.")
            now = now_ms()
            self.cleanup(connection, settings, now)
            count = connection.scalar(db.select(db.func.count()).select_from(self.sessions))
            if count >= MAX_SESSIONS:
                oldest = connection.scalar(db.select(self.sessions.c.id).order_by(
                    self.sessions.c.started_at, self.sessions.c.id).limit(1))
                self.remove(connection, (oldest,))
            new_id = uuid.uuid4().hex
            connection.execute(self.sessions.insert().values(
                id=new_id, game=game, ingress=scope[0], peer=scope[1], peer_name=clients[scope][:255],
                started_at=now, deadline=now + MAX_DURATION))
            return self.get(new_id, connection)

    def stop(self, session_id):
        with self.engine.begin() as connection:
            self.store.locked_settings(connection)
            row = self.get(session_id, connection)
            if row["ended_at"] is None:
                connection.execute(self.sessions.update().where(self.sessions.c.id == session_id).values(
                    ended_at=min(row["deadline"], max(now_ms(), row["started_at"]))))
            return self.get(session_id, connection)

    def end_excluded(self, connection, excluded):
        active = self.active(connection)
        if active and (active["ingress"], active["peer"]) in excluded:
            connection.execute(self.sessions.update().where(self.sessions.c.id == active["id"]).values(
                ended_at=min(active["deadline"], max(now_ms(), active["started_at"]))))

    def remove(self, connection, ids):
        if self.store.explorer is not None:
            history = self.store.explorer.history
            connection.execute(history.delete().where(history.c.session_id.in_(ids)))
        connection.execute(self.destinations.delete().where(self.destinations.c.session_id.in_(ids)))
        connection.execute(self.sessions.delete().where(self.sessions.c.id.in_(ids)))

    def delete(self, session_id):
        if not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id):
            raise RuleError("Invalid gaming session.")
        with self.engine.begin() as connection:
            self.store.locked_settings(connection)
            self.remove(connection, (session_id,))

    def clear(self, connection):
        connection.execute(self.destinations.delete())
        connection.execute(self.sessions.delete())

    def cleanup(self, connection, settings, now):
        end = db.func.coalesce(self.sessions.c.ended_at, self.sessions.c.deadline)
        oldest = now - settings["retentionDays"] * 86400 * 1000
        ids = connection.scalars(db.select(self.sessions.c.id).where(end < oldest)).all()
        if ids:
            self.remove(connection, ids)

    def flush(self, events, batch_id, cleanup):
        if not events and not cleanup:
            return
        table = self.destinations
        with self.engine.begin() as connection:
            settings = self.store.locked_settings(connection)
            excluded = {tuple(item) for item in settings["excluded"]}
            buckets = defaultdict(list)
            for session_id, seen_ms, values in events:
                buckets[session_id].append((seen_ms, values))
            for session_id, batch in buckets.items():
                session = connection.execute(self.sessions.select().where(
                    self.sessions.c.id == session_id)).mappings().one_or_none()
                if not session or session["last_batch"] == batch_id:
                    continue
                client = (session["ingress"], session["peer"])
                if client in excluded:
                    continue
                closing = session["deadline"] if session["ended_at"] is None else session["ended_at"]
                rows = {}
                history = []
                for seen, values in batch:
                    if (not session["started_at"] <= seen < closing
                            or (values["ingress"], values["peer"]) != client):
                        continue
                    history.append((seen // 1000, values))
                    key = hashlib.sha256(f"{session_id}:{values['key']}".encode()).hexdigest()
                    current = rows.get(key)
                    if current is None:
                        rows[key] = {**values, "key": key, "session_id": session_id}
                        continue
                    if values["last_seen"] >= current["last_seen"]:
                        current.update(path=values["path"], source=values["source"], last_seen=values["last_seen"])
                    current["first_seen"] = min(current["first_seen"], values["first_seen"])
                    for name in COUNTERS:
                        current[name] += values[name]
                if not rows:
                    continue
                self.store.upsert(connection, list(rows.values()), table=table)
                if self.store.explorer is not None:
                    self.store.explorer.record(connection, history, session_id)
                connection.execute(self.sessions.update().where(self.sessions.c.id == session_id).values(
                    last_batch=batch_id))
                predicate = table.c.session_id == session_id
                excess = connection.scalar(db.select(db.func.count()).select_from(table).where(predicate)) - MAX_ROWS
                while excess > 0:
                    keys = connection.scalars(db.select(table.c.key).where(predicate).order_by(
                        table.c.last_seen, table.c.key).limit(min(400, excess))).all()
                    connection.execute(table.delete().where(table.c.key.in_(keys)))
                    excess -= len(keys)
            if cleanup:
                self.cleanup(connection, settings, now_ms())


if __name__ == "__main__":
    from types import SimpleNamespace
    from .DatabaseConnection import ConnectionString
    from .DestinationStore import DestinationStore

    if sys.argv[1:] != ["--down"]:
        raise SystemExit("Usage: python -m modules.GamingSessions --down")
    engine = db.create_engine(ConnectionString("wgdashboard"))
    store = DestinationStore(SimpleNamespace(engine=engine), migrate=False)
    GamingSessions(store, migrate=False).metadata.drop_all(engine)
