import hashlib
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    import can
except ImportError:
    can = None

from j1939_security_platform.active import ActiveSettings, execute_requests
from j1939_security_platform.case_plan import build_plan, validate_plan
from j1939_security_platform.cli import main
from j1939_security_platform.evidence import validate_evidence
from j1939_security_platform.guard import authorize_requests


class Clock:
    def __init__(self):
        self.value = 0.0

    def __call__(self):
        return self.value


class FakeBus:
    def __init__(self, clock, respond=True, error=False):
        self.clock = clock
        self.respond = respond
        self.error = error
        self.queue = []
        self.sent = []
        self.closed = False
        self.state = can.BusState.ACTIVE

    def send(self, message, timeout):
        self.sent.append((self.clock.value, bytes(message.data)))
        if self.respond and bytes(message.data) == b"\xda\xfe\x00":
            self.queue.append(can.Message(timestamp=self.clock.value, arbitration_id=0x18FEDA80,
                                          is_extended_id=True, data=b"\x00" * 8))

    def recv(self, timeout):
        if self.error:
            self.error = False
            return can.Message(timestamp=self.clock.value, is_error_frame=True)
        if self.queue:
            return self.queue.pop(0)
        self.clock.value += timeout
        return None

    def shutdown(self):
        self.closed = True


@unittest.skipIf(can is None, "optional python-can dependency not installed")
class ActiveMockTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "plan.json"
        self.plan = build_plan(0xF9, 0x80, 0xFEDA, category="request")
        self.path.write_text(json.dumps(self.plan))
        self.output = Path(self.temp.name) / "run"
        self.settings = ActiveSettings(
            "socketcan", "can0", None, 0xF9, 0x80, self.plan["plan_sha256"],
            ("request.bit_flip_0_0",), (0xFEDA, 0xFEDB), True, True, True, True, 30, True,
        )

    def test_guard_rejects_tampering_unapproved_and_non_request_cases(self):
        args = (self.path, self.plan["plan_sha256"], 0xF9, 0x80)
        with self.assertRaisesRegex(ValueError, "allowlist"):
            authorize_requests(*args, ["request.bit_flip_0_0"], [0xFEDA])
        with self.assertRaisesRegex(ValueError, "three-byte"):
            authorize_requests(*args, ["request.short_1"], [0xFEDA])
        with self.assertRaisesRegex(ValueError, "hash"):
            authorize_requests(self.path, "0" * 64, 0xF9, 0x80,
                               ["request.valid_request"], [0xFEDA])
        self.plan["cases"][0]["steps"][0]["frame"]["data"] = "00"
        self.path.write_text(json.dumps(self.plan))
        with self.assertRaisesRegex(ValueError, "does not match"):
            authorize_requests(*args, ["request.valid_request"], [0xFEDA])

    def test_mocked_execution_paces_and_records_every_intent(self):
        clock = Clock()
        bus = FakeBus(clock)
        with patch("can.Bus", return_value=bus), patch(
                "j1939_security_platform.active.time.monotonic", side_effect=clock):
            result = execute_requests(self.path, self.output, self.settings)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["completed_cases"], 1)
        self.assertEqual(result["send_intents"], 3)
        self.assertEqual(result["send_calls_returned"], 3)
        self.assertGreaterEqual(bus.sent[1][0] - bus.sent[0][0], 0.5)
        self.assertGreaterEqual(bus.sent[2][0] - bus.sent[1][0], 0.5)
        self.assertTrue(bus.closed)
        events = [json.loads(line) for line in (self.output / "evidence.jsonl").read_text().splitlines()]
        self.assertEqual(len([event for event in events if event["kind"] == "tx_intent"]), 3)
        self.assertEqual(result["evidence_sha256"],
                         hashlib.sha256((self.output / "evidence.jsonl").read_bytes()).hexdigest())
        self.assertTrue((self.output / "report.json").exists())
        self.assertEqual(validate_plan(self.output / "plan.json")["result"], "consistent")
        self.assertEqual(validate_evidence(self.output)["result"], "consistent")
        evidence = self.output / "evidence.jsonl"
        original = evidence.read_bytes()
        evidence.write_bytes(original + b"{}\n")
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            validate_evidence(self.output)
        records = [json.loads(line) for line in original.splitlines()]
        intent = next(event for event in records if event["kind"] == "tx_intent")
        intent["frame"]["data"] = "000000"
        changed = b"".join((json.dumps(event, sort_keys=True) + "\n").encode() for event in records)
        evidence.write_bytes(changed)
        result["evidence_sha256"] = hashlib.sha256(changed).hexdigest()
        (self.output / "report.json").write_text(json.dumps(result), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "reviewed plan"):
            validate_evidence(self.output)

    def test_no_baseline_or_error_frame_stops_before_case(self):
        for error in (False, True):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as temp:
                clock = Clock()
                bus = FakeBus(clock, respond=False, error=error)
                with patch("can.Bus", return_value=bus), patch(
                        "j1939_security_platform.active.time.monotonic", side_effect=clock):
                    result = execute_requests(self.path, Path(temp) / "run", self.settings)
                self.assertEqual(result["status"], "failed")
                self.assertLessEqual(len(bus.sent), 1)
                self.assertTrue(bus.closed)

    def test_missing_authorization_never_opens_bus_or_creates_output(self):
        from dataclasses import replace
        for settings in (replace(self.settings, authorized=False),
                         replace(self.settings, tester_address_unused=False)):
            with self.subTest(settings=settings), patch("can.Bus") as factory, \
                    self.assertRaisesRegex(ValueError, "authorization"):
                execute_requests(self.path, self.output, settings)
            factory.assert_not_called()
            self.assertFalse(self.output.exists())

    def test_failed_send_records_intent_without_claiming_transmission(self):
        class FailingBus(FakeBus):
            def send(self, message, timeout):
                raise can.CanOperationError("uncertain send")

        clock = Clock()
        bus = FailingBus(clock)
        with patch("can.Bus", return_value=bus), patch(
                "j1939_security_platform.active.time.monotonic", side_effect=clock):
            result = execute_requests(self.path, self.output, self.settings)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["send_intents"], 1)
        self.assertEqual(result["send_calls_returned"], 0)
        self.assertTrue(bus.closed)

    def test_existing_output_fails_before_adapter_open(self):
        self.output.mkdir()
        with patch("can.Bus") as factory, self.assertRaises(FileExistsError):
            execute_requests(self.path, self.output, self.settings)
        factory.assert_not_called()

    def test_cli_executes_only_with_mocked_adapter(self):
        clock = Clock()
        bus = FakeBus(clock)
        args = [
            "execute-requests", "--plan", str(self.path), "--plan-sha256", self.plan["plan_sha256"],
            "--interface", "socketcan", "--channel", "can0", "--source", "0xf9", "--target", "0x80",
            "--case-id", "request.bit_flip_0_0", "--allow-pgn", "0xfeda", "--allow-pgn", "0xfedb",
            "--authorize-active", "--confirm-isolated-bench", "--acknowledge-unqualified-hardware",
            "--confirm-tester-address-unused", "--confirm-socketcan-active", "--output", str(self.output),
        ]
        stdout = io.StringIO()
        with patch("can.Bus", return_value=bus), patch(
                "j1939_security_platform.active.time.monotonic", side_effect=clock), \
                contextlib.redirect_stdout(stdout):
            self.assertEqual(main(args), 0)
        self.assertEqual(json.loads(stdout.getvalue())["status"], "completed")
        self.assertEqual(len(bus.sent), 3)

    def test_conflicting_tester_address_aborts_before_transmission(self):
        clock = Clock()
        bus = FakeBus(clock)
        bus.queue.append(can.Message(timestamp=0, arbitration_id=0x18F004F9,
                                     is_extended_id=True, data=b"\x00"))
        with patch("can.Bus", return_value=bus), patch(
                "j1939_security_platform.active.time.monotonic", side_effect=clock):
            result = execute_requests(self.path, self.output, self.settings)
        self.assertEqual(result["status"], "failed")
        self.assertIn("tester source address", result["stop_reason"])
        self.assertEqual(bus.sent, [])

    def test_backend_error_state_aborts_before_transmission(self):
        clock = Clock()
        bus = FakeBus(clock)
        bus.state = can.BusState.ERROR
        with patch("can.Bus", return_value=bus), patch(
                "j1939_security_platform.active.time.monotonic", side_effect=clock):
            result = execute_requests(self.path, self.output, self.settings)
        self.assertEqual(result["status"], "failed")
        self.assertIn("backend does not report active state", result["stop_reason"])
        self.assertEqual(bus.sent, [])


if __name__ == "__main__":
    unittest.main()
