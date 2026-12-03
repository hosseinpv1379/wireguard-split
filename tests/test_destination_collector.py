import ipaddress
import unittest

from modules.DestinationCollector import DESTROY_TYPE, LABEL_START, NEW_TYPE, DestinationCollector


class AttributeMap(dict):
    def get_attr(self, name):
        return self.get(name)


class DestinationCollectorTests(unittest.TestCase):
    def setUp(self):
        self.collector = DestinationCollector.__new__(DestinationCollector)
        self.collector.active = {}
        self.collector.batch = {}
        self.collector.history_batch = []
        self.collector.session_batch = []
        self.collector.sample_number = 1
        self.collector.resume_sampling = False
        self.labels = {1: ("wg0", {"10.0.0.2": "peer"}, "main")}
        self.protected = {4: (ipaddress.ip_network("10.0.0.0/8"),), 6: ()}

    def record(self, event_type, up=0, down=0, sampled=False):
        event = AttributeMap(
            header={"type": event_type},
            CTA_ID=1,
            CTA_LABELS=1 << LABEL_START,
            CTA_TUPLE_ORIG=AttributeMap(
                CTA_TUPLE_IP=AttributeMap(CTA_IP_V4_SRC="10.0.0.2", CTA_IP_V4_DST="1.1.1.1"),
                CTA_TUPLE_PROTO=AttributeMap(CTA_PROTO_NUM=17, CTA_PROTO_SRC_PORT=54321, CTA_PROTO_DST_PORT=443),
            ),
            CTA_COUNTERS_ORIG=AttributeMap(CTA_COUNTERS_BYTES=up, CTA_COUNTERS_PACKETS=up // 10),
            CTA_COUNTERS_REPLY=AttributeMap(CTA_COUNTERS_BYTES=down, CTA_COUNTERS_PACKETS=down // 10),
        )
        self.collector.record(event, self.labels, self.protected, sampled=sampled)

    def totals(self):
        row, = self.collector.batch.values()
        return tuple(row[key] for key in ("connections", "bytes_up", "bytes_down", "packets_up", "packets_down"))

    def test_active_udp_counts_and_final_delta(self):
        self.record(NEW_TYPE)
        self.record(NEW_TYPE)
        self.record(NEW_TYPE, 200, 300, sampled=True)
        self.assertEqual(self.totals(), (1, 200, 300, 20, 30))
        self.record(NEW_TYPE, 200, 300, sampled=True)
        self.assertEqual(self.totals(), (1, 200, 300, 20, 30))
        self.record(DESTROY_TYPE, 220, 350)
        self.assertEqual(self.totals(), (1, 220, 350, 22, 35))
        self.assertFalse(self.collector.active)

    def test_already_open_flow_uses_both_directions_as_baseline(self):
        self.record(NEW_TYPE, 100, 1000, sampled=True)
        self.assertEqual(self.totals(), (1, 0, 0, 0, 0))
        self.record(NEW_TYPE, 150, 1100, sampled=True)
        self.assertEqual(self.totals(), (1, 50, 100, 5, 10))

    def test_worker_restart_does_not_repeat_existing_connection_or_bytes(self):
        self.collector.resume_sampling = True
        self.record(NEW_TYPE, 100, 1000, sampled=True)
        self.assertFalse(self.collector.batch)
        self.collector.resume_sampling = False
        self.record(NEW_TYPE, 150, 1200, sampled=True)
        self.assertEqual(self.totals(), (0, 50, 200, 5, 20))

    def test_unrecognized_label_is_skipped(self):
        self.labels.clear()
        self.record(NEW_TYPE, 100, 1000, sampled=True)
        self.assertFalse(self.collector.batch)
        self.assertFalse(self.collector.active)


if __name__ == "__main__":
    unittest.main()
