import unittest

from j1939_security_platform.monitor import HealthMonitor
from j1939_security_platform.protocol import Frame, Identifier


class HealthMonitorTests(unittest.TestCase):
    def test_explicit_stream_freshness_and_bus_error(self):
        monitor = HealthMonitor(0x80, 0xFEDA, 1000)
        unrelated = Frame(Identifier(6, 0xFEDA, 0x81, None).to_can_id(), b"")
        match = Frame(Identifier(6, 0xFEDA, 0x80, None).to_can_id(), b"")
        monitor.observe(unrelated, 0)
        self.assertEqual(monitor.snapshot(0)["stream_state"], "not_observed")
        monitor.observe(match, 1)
        self.assertFalse(monitor.snapshot(1001)["abort_recommended"])
        self.assertEqual(monitor.snapshot(1002)["stream_state"], "stale")
        monitor.observe(match, 1003)
        self.assertFalse(monitor.snapshot(1003)["abort_recommended"])
        monitor.bus_error(1004)
        self.assertTrue(monitor.snapshot(1004)["abort_recommended"])
        with self.assertRaises(ValueError):
            monitor.snapshot(1003)

    def test_monitor_rejects_invalid_policy(self):
        for source, pgn, gap in [(254, 0xFEDA, 1), (1, 0xEA01, 1),
                                 (1, 0xFEDA, 0), (True, 0xFEDA, 1)]:
            with self.subTest(source=source, pgn=pgn, gap=gap), self.assertRaises(ValueError):
                HealthMonitor(source, pgn, gap)


if __name__ == "__main__":
    unittest.main()
