import time
import unittest
from types import SimpleNamespace

import sqlalchemy as db

from modules.DestinationDomains import DestinationDomains
from modules.DestinationExplorer import DestinationExplorer
from modules.DestinationStore import DestinationStore, row_key
from modules.GameAnalytics import GameAnalytics
from modules.GameScoring import classify
from modules.GamingSessions import GamingSessions


def game(name, *items):
    return {
        "name": name,
        "enabled": True,
        "evidence": [{"type": t, "value": v, "weight": w} for t, v, w in items],
    }


class ScoringTests(unittest.TestCase):
    def setUp(self):
        self.domain = game("A", ("domain", "*.example.com", 60))
        self.port = game("B", ("port", "udp/1234", 10))

    def score(self, games, names):
        return classify(games, "8.8.8.8", "udp", 1234, names)

    def test_domain_beats_port(self):
        self.assertGreater(
            self.score([self.domain], ["play.example.com"])["score"],
            self.score([self.port], [])["score"],
        )

    def test_shared_ip(self):
        result = self.score(
            [self.domain], ["play.example.com", "other.org", "third.net"]
        )
        self.assertEqual(result["confidence"], "ambiguous")

    def test_conflict(self):
        names = ["play.example.com"]
        result = self.score([self.domain, self.port], names)
        self.assertEqual(result["confidence"], "ambiguous")
        self.assertLess(result["score"], self.score([self.domain], names)["score"])
        self.assertEqual(len(result["candidates"]), 2)


class StorageTests(unittest.TestCase):
    def test_collection_lifecycle(self):
        engine = db.create_engine("sqlite://")
        store = DestinationStore(SimpleNamespace(engine=engine, configurations={}))
        sessions = GamingSessions(store)
        explorer = DestinationExplorer(store, sessions, DestinationDomains(engine))
        analytics = GameAnalytics(store, explorer)
        store.analytics, store.explorer = analytics, explorer
        cfg = store.settings()
        from modules.DestinationStore import DEFAULTS

        store.configure({**DEFAULTS, "enabled": True})
        cfg = store.settings()
        when = int(time.time()) // 3600 * 3600
        row = {
            "ingress": "wg0",
            "peer": "p",
            "source": "10.0.0.2",
            "destination": "8.8.8.8",
            "protocol": "udp",
            "port": 16172,
            "bytes_up": 12,
            "bytes_down": 4,
            "packets_up": 1,
            "packets_down": 1,
            "connections": 1,
            "first_seen": when,
            "last_seen": when,
            "path": "main",
            "key": row_key("wg0", "p", "8.8.8.8", "udp", 16172),
        }
        for _ in range(2):
            store.flush(
                cfg["generation"], [row], False, batch_id="same", history=[(when, row)]
            )

        def rank(**fields):
            return analytics.api(
                "rank", {"from": when, "until": when + 3600, **fields}, "admin"
            )

        self.assertEqual(rank()[0]["value"], 16)
        self.assertEqual(rank(until=when + 60)[0]["value"], 16)
        self.assertEqual(rank(metric="minutes")[0]["value"], 1)
        self.assertEqual(rank(trending=True)[0]["growth"], 16)
        options = analytics.api("status", {}, "admin")["settings"]
        analytics.api("settings", {**options, "identify": True}, "admin")
        with engine.begin() as conn:
            dns = explorer.domains
            settings = dns.settings(conn)
            conn.execute(
                dns.control.update().values(
                    options={**settings, "enabled": True, "interfaces": ["wg0"]}
                )
            )
            conn.execute(
                dns.entries.insert().values(
                    key="dns",
                    address=row["destination"],
                    domain="store.steampowered.com",
                    peer="p",
                    ingress="wg0",
                    first_seen=when,
                    last_seen=when,
                    queries=1,
                )
            )
        analytics.maintain()
        self.assertEqual(rank(group="game")[0]["key"], ["Steam Store"])
        with self.assertRaises(ValueError):
            rank(group="game", client=["wg0", "p"])
        analytics.api("clear", {"confirm": True}, "admin")
        self.assertEqual(rank(), [])
        self.assertEqual(len(analytics.api("status", {}, "admin")["games"]), 1)
        analytics.meta.drop_all(engine)
        self.assertFalse(db.inspect(engine).has_table("WgdAnalyticsHourly"))


class LearningTests(unittest.TestCase):
    def setUp(self):
        from tempfile import TemporaryDirectory

        from modules.DestinationStore import DEFAULTS
        from modules.SplitTunnelRules import SplitTunnelRules

        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        engine = db.create_engine("sqlite:///" + directory.name + "/test.db")
        self.addCleanup(engine.dispose)
        self.store = DestinationStore(
            SimpleNamespace(
                engine=engine,
                configurations={
                    "wg0": SimpleNamespace(Peers=[SimpleNamespace(id="p", name="Test")])
                },
                network_state=lambda _: ({}, {}, {4: [], 6: []}),
                protected_ports=lambda: {22},
                validate_destination=SplitTunnelRules.validate_destination,
            )
        )
        self.sessions = GamingSessions(self.store)
        self.explorer = DestinationExplorer(
            self.store, self.sessions, DestinationDomains(engine)
        )
        self.a = self.store.analytics = GameAnalytics(self.store, self.explorer)
        self.store.explorer = self.explorer
        self.store.configure({**DEFAULTS, "enabled": True})
        options = self.call("status")["settings"]
        self.call("settings", **{**options, "identify": True})

    def call(self, action, **data):
        return self.a.api(action, data, "test admin")

    def row(self, ip, port, seen):
        return {
            "ingress": "wg0",
            "peer": "p",
            "source": "10.0.0.2",
            "destination": ip,
            "protocol": "udp",
            "port": port,
            "bytes_up": 12,
            "bytes_down": 4,
            "packets_up": 1,
            "packets_down": 1,
            "connections": 1,
            "first_seen": seen,
            "last_seen": seen,
            "path": "main",
            "key": row_key("wg0", "p", ip, "udp", port),
        }

    def test_learn_after_baseline_and_exclude(self):
        from modules.DestinationStore import DEFAULTS

        session = self.sessions.start("Test Game", ["wg0", "p"])
        ms = session["started_at"]
        when = ms // 1000
        baseline = self.row("8.8.8.8", 17701, when - 120)
        fresh = self.row("9.9.9.9", 17702, when)
        self.store.flush(
            self.store.settings()["generation"],
            [baseline, fresh],
            False,
            batch_id="global",
            history=[(when - 120, baseline), (when, fresh)],
        )
        self.sessions.flush(
            [(session["id"], ms, baseline), (session["id"], ms, fresh)],
            "session",
            False,
        )
        request = {"session": session["id"], "baseline": 10}
        preview = self.call("learn", **request)
        ports = [item["value"] for item in preview["items"] if item["type"] == "port"]
        self.assertEqual(ports, ["udp/17702"])
        self.assertEqual(len(self.call("status")["games"]), 1)
        self.call(
            "approve",
            **request,
            selected=[["port", "udp/17702"]],
            confirm=True,
            token=preview["token"],
        )
        evidence = next(
            g for g in self.call("status")["games"] if g["name"] == "Test Game"
        )["evidence"][0]
        self.assertEqual(
            (evidence["source"], evidence["session"]), ("learned", session["id"])
        )
        self.a.maintain()
        self.assertEqual(self.call("rank", game="Test Game")[0]["value"], 16)
        with self.store.engine.begin() as conn:
            conn.execute(self.explorer.history.delete())
            conn.execute(self.store.entries.delete())
            conn.execute(self.explorer.addresses.delete())
        self.assertEqual(self.call("rank", game="Test Game")[0]["value"], 16)
        from unittest.mock import Mock

        from modules.SplitTunnelRules import SplitTunnelRules

        split = self.store.split
        split.rows = lambda conn: []
        split.validate_tag_selection = lambda conn, data: (
            SplitTunnelRules.validate_tag_selection(split, conn, data)
        )
        split.validate = lambda data, interfaces: SplitTunnelRules.validate(
            split, data, interfaces
        )
        split.network_state = lambda targets: (
            {"wg0": {"managed": True, "peers": {"p": {}}}, "wg1": {}},
            {},
            {4: [], 6: []},
        )
        split.change = Mock()
        draft = self.call(
            "previewRule",
            filters={"game": "Test Game"},
            selection=[["9.9.9.9", "udp", 17702]],
            options={
                "ingress": "wg0",
                "target": "wg1",
                "scope": "selected",
                "peers": ["p"],
                "note": "",
                "enabled": True,
            },
        )
        self.assertEqual(draft["added"], 1)
        self.assertTrue(draft["token"])
        split.change.assert_not_called()
        self.store.configure(
            {**DEFAULTS, "enabled": True, "excluded": [["wg0", "p"]]}, self.sessions
        )
        self.assertEqual(self.call("rank"), [])
        with self.assertRaises(ValueError):
            self.call("learn", **request)

    def test_manual_assignment_and_atomic_import(self):
        when = int(time.time())
        row = self.row("8.8.8.8", 17702, when)
        self.store.flush(
            self.store.settings()["generation"],
            [row],
            False,
            batch_id="one",
            history=[(when, row)],
        )
        self.a.maintain()
        self.assertEqual(len(self.call("rank", game="Unclassified")), 1)
        data = {"game": "Steam Store", "addresses": ["8.8.8.8"]}
        preview = self.call("assignPreview", **data)
        self.call(
            "assign",
            **data,
            confirm=True,
            selected=[["cidr", "8.8.8.8"]],
            token=preview["token"],
        )
        self.a.maintain()
        self.assertEqual(self.call("rank", group="game")[0]["key"], ["Steam Store"])
        initial = self.call("status")
        self.call("import", games=initial["games"])
        self.assertEqual(self.call("status"), initial)
        bad = game("Invalid", ("cidr", "127.0.0.1", 35))
        with self.assertRaises(ValueError):
            self.call(
                "import", games=[game("New", ("domain", "test.example", 60)), bad]
            )
        self.assertEqual(self.call("status"), initial)
