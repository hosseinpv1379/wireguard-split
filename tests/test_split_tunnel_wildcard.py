import ipaddress
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from modules.SplitTunnelRules import RuleError, SplitTunnelRules, destination
from modules.SplitTunnelWildcard import DIRECT, overlaps_ids, source_networks


class Config:
    def GetConfig(self, section, key):
        return True, "10086" if key == "app_port" else None


class WildcardTest(unittest.TestCase):
    def setUp(self):
        old = Path.cwd()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.addCleanup(os.chdir, old)
        os.chdir(temp.name)
        Path("wg-dashboard.ini").write_text("[Database]\ntype=sqlite\n")
        self.split = SplitTunnelRules({}, Config())
        self.peers = ["peer-a"]
        self.common = {"ingress": "wg0", "target": "wgout", "scope": "selected",
                       "peers": self.peers, "note": "", "enabled": True}
        self.connected = {"managed": True, "up": True, "families": {4}, "mtu": 1420}
        self.egress = {"managed": False, "up": True, "families": {4}, "mtu": 1400,
                       "reachable": {4: (destination("0.0.0.0/0"),), 6: ()},
                       "endpoint_peers": {"remote"}}
        self.network = (
            {"wg0": {**self.connected, "peers": {"peer-a": {}}},
             "wgout": self.egress, "wgalt": self.egress},
            {("wg0", "peer-a"): [destination("10.55.0.2"), destination("fd55::2")],
             ("wgout", "remote"): [destination("0.0.0.0/0")]},
            {4: (destination("10.0.0.0/8"),), 6: (destination("fc00::/7"),)},
        )

    def rule(self, id, type, address, **settings):
        return {**self.common, "id": id, "type": type, "destination": address,
                "protocol": "", "ports": "", "confirm_ports": False, **settings}

    def test_precedence_and_no_destination_set(self):
        rules = [self.rule("a", "wildcard", "*"),
                 self.rule("b", "ip", "8.8.8.0/24", target="wgalt"),
                 self.rule("c", "ip-port", "8.8.4.4/32", target=DIRECT, protocol="udp", ports="123")]
        with patch.object(self.split.wildcard, "protections", return_value=(self.network[2], [])), \
                patch.object(self.split, "protected_ports", return_value={22, 10086}):
            active, sets, chains = self.split.desired(rules, {"wgout": 0, "wgalt": 1, DIRECT: 2},
                                                      self.network, assume_healthy=True)
        pre = chains["prerouting"][1]
        protected = pre.index("ip daddr @protected_4 return")
        direct = next(i for i, rule in enumerate(pre) if "daddr @d_" in rule and "counter return" in rule)
        specific = next(i for i, rule in enumerate(pre) if "daddr @d_" in rule and "goto egress_1_4" in rule)
        wildcard = next(i for i, rule in enumerate(pre) if "saddr @ws_4" in rule)
        self.assertLess(protected, direct)
        self.assertLess(direct, specific)
        self.assertLess(specific, wildcard)
        self.assertNotIn("daddr", pre[wildcard])
        self.assertEqual(active, {("wgout", 4), ("wgalt", 4)})
        self.assertIn("counter drop", chains["wildcard6_guard"][1])
        self.assertTrue(any("jump wildcard6_guard" in rule for rule in chains["forward"][1]))

    def test_aliases_and_invalid_combinations(self):
        with patch.object(self.split, "network_state", return_value=self.network), self.split.engine.connect() as conn:
            for name in ("*", "0.0.0.0/0", "::/0"):
                _, _, matches = self.split.prepare_change(conn, "save", {**self.common, "destination": name})
                self.assertEqual((matches[0]["destination"], matches[0]["type"]), ("*", "wildcard"))
            for fields in ({"type": "ip-port", "ports": "80", "protocol": "tcp"},
                           {"target": DIRECT}, {"type": "port"}):
                with self.assertRaises(RuleError):
                    self.split.prepare_change(conn, "save", {**self.common, "destination": "*", **fields})
            with self.assertRaises(RuleError):
                self.split.prepare_change(conn, "import", {**self.common, "destinations": "*"})

    def test_overlap_scope(self):
        rows = [self.rule("a", "wildcard", "*"), self.rule("b", "wildcard", "*", target="wgalt", peers=["peer-b"])]
        self.assertFalse(overlaps_ids(rows))
        rows[1].update(scope="all")
        self.assertEqual(overlaps_ids(rows), {"a", "b"})
        rows[1]["enabled"] = False
        self.assertFalse(overlaps_ids(rows))

    def test_peer_overlap_masks_foreign_subnet(self):
        allowed = {("wg0", "a"): [ipaddress.ip_network("10.77.0.0/24")],
                   ("wg0", "b"): [ipaddress.ip_network("10.77.0.128/25")]}
        self.assertEqual(source_networks(allowed, "wg0", ["a"]), ("10.77.0.0/25",))


if __name__ == "__main__":
    unittest.main()
