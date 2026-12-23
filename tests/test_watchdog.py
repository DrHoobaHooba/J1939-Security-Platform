import queue
import threading
import time
import unittest
from unittest.mock import patch

try:
    import can
except ImportError:
    can = None

from j1939_security_platform.protocol import Frame, Identifier
from j1939_security_platform.watchdog import ReceiveWatchdog


class MockBus:
    def __init__(self):
        self.messages = queue.Queue()
        self.state = can.BusState.ACTIVE

    def recv(self, timeout):
        try:
            return self.messages.get(timeout=timeout)
        except queue.Empty:
            return None


@unittest.skipIf(can is None, "optional python-can dependency not installed")
class WatchdogTests(unittest.TestCase):
    def setUp(self):
        self.bus = MockBus()
        self.records = []
        self.watchdog = ReceiveWatchdog(
            self.bus, can, 0xF9, 0x80, 0xFEDA, 0xF004, 500, self.records.append,
        )
        self.addCleanup(self.cleanup_watchdog)

    def cleanup_watchdog(self):
        if self.watchdog._thread.ident is not None:
            self.watchdog.request_stop()
            self.assertTrue(self.watchdog.join())

    @staticmethod
    def message(pgn, source=0x80):
        frame = Frame(Identifier(6, pgn, source, None).to_can_id(), b"\x01")
        return can.Message(timestamp=1.0, arbitration_id=frame.can_id,
                           is_extended_id=True, data=frame.data)

    def test_receives_heartbeat_and_correlated_response(self):
        self.bus.messages.put(self.message(0xF004))
        self.watchdog.start()
        self.watchdog.await_heartbeat(1.0)
        mark = self.watchdog.mark()
        self.bus.messages.put(self.message(0xFEDA))
        response = self.watchdog.wait_for(
            mark, lambda frame: Identifier.from_can_id(frame.can_id).pgn == 0xFEDA, 0.3,
        )
        self.assertIsNotNone(response)
        self.assertEqual(self.watchdog.received, 2)
        self.assertEqual(len(self.records), 2)

    def test_stale_heartbeat_is_a_sticky_failure(self):
        self.bus.messages.put(self.message(0xF004))
        self.watchdog.start()
        self.watchdog.await_heartbeat(1.0)
        time.sleep(0.65)
        with self.assertRaisesRegex(RuntimeError, "stale"):
            self.watchdog.check()
        self.bus.messages.put(self.message(0xF004))
        with self.assertRaisesRegex(RuntimeError, "stale"):
            self.watchdog.check()

    def test_source_collision_and_error_frame_fail_closed(self):
        for message in (
            self.message(0xF004, source=0xF9),
            can.Message(timestamp=1.0, is_error_frame=True),
            can.Message(timestamp=1.0, is_fd=True),
        ):
            with self.subTest(message=message):
                bus = MockBus()
                bus.messages.put(message)
                watchdog = ReceiveWatchdog(bus, can, 0xF9, 0x80, 0xFEDA, 0xF004, 500,
                                           self.records.append)
                watchdog.start()
                try:
                    with self.assertRaises(RuntimeError):
                        watchdog.await_heartbeat(0.5)
                finally:
                    watchdog.request_stop()
                    self.assertTrue(watchdog.join())

    def test_journal_failure_and_inactive_backend_stop_worker(self):
        def fail_record(event):
            raise RuntimeError("disk unavailable")

        for inactive in (False, True):
            with self.subTest(inactive=inactive):
                bus = MockBus()
                if inactive:
                    bus.state = can.BusState.ERROR
                else:
                    bus.messages.put(self.message(0xF004))
                watchdog = ReceiveWatchdog(bus, can, 0xF9, 0x80, 0xFEDA, 0xF004, 500,
                                           fail_record)
                watchdog.start()
                try:
                    with self.assertRaisesRegex(RuntimeError, "active|journal"):
                        watchdog.await_heartbeat(0.5)
                finally:
                    watchdog.request_stop()
                    self.assertTrue(watchdog.join())

    def test_pending_budget_fails_closed(self):
        with patch("j1939_security_platform.watchdog.MAX_PENDING", 1):
            self.bus.messages.put(self.message(0xFEDA))
            self.bus.messages.put(self.message(0xFEDA))
            self.watchdog.start()
            with self.assertRaisesRegex(RuntimeError, "pending-frame budget"):
                self.watchdog.await_heartbeat(0.5)
            self.watchdog.request_stop()
            self.assertTrue(self.watchdog.join())

    def test_stuck_receive_worker_is_detected(self):
        release = threading.Event()
        self.bus.recv = lambda timeout: (release.wait(), None)[1]
        self.watchdog.start()
        try:
            time.sleep(0.6)
            with self.assertRaisesRegex(RuntimeError, "progress"):
                self.watchdog.check()
        finally:
            release.set()


if __name__ == "__main__":
    unittest.main()
