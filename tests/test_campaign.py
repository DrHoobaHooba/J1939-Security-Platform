import json
import subprocess
import sys
import unittest

from j1939_security_platform.campaign import run_simulation
from j1939_security_platform.case_plan import MAX_CASES, build_plan, validate_plan
from j1939_security_platform.protocol import Frame, Identifier
from j1939_security_platform.simulation import TP_CM, TP_DT
from j1939_security_platform.target import MAX_SESSIONS, SyntheticTarget
from j1939_security_platform.transport_sim import simulate_transport


def frame(pgn, source, destination, data):
    return Frame(Identifier(7, pgn, source, destination).to_can_id(), data)


def observations(case):
    return [event["kind"] for step in case["steps"] for event in step["observations"]]


class CampaignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_simulation(0xF9, 0x80, 0xFEDA)
        cls.cases = {case["id"]: case for case in cls.report["cases"]}

    def test_campaign_is_deterministic_and_budgeted(self):
        self.assertEqual(self.report, run_simulation(0xF9, 0x80, 0xFEDA))
        limited = run_simulation(0xF9, 0x80, 0xFEDA, 2)
        self.assertEqual(limited["executed_cases"], 2)
        self.assertEqual(limited["omitted_cases"], limited["available_cases"] - 2)
        self.assertEqual([case["id"] for case in limited["cases"]],
                         [case["id"] for case in self.report["cases"][:2]])
        for value in (0, MAX_CASES + 1, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                run_simulation(0xF9, 0x80, 0xFEDA, value)
        with self.assertRaises(ValueError):
            run_simulation(0x80, 0x80, 0xFEDA)
        transport = run_simulation(0xF9, 0x80, 0xFEDA, category="transport")
        self.assertTrue(all(case["category"] == "transport" for case in transport["cases"]))
        self.assertEqual(len([case for case in transport["cases"] if ".cm_bit_" in case["id"]]), 64)
        self.assertEqual(len([case for case in transport["cases"] if ".dt_bit_" in case["id"]]), 64)
        with self.assertRaises(ValueError):
            run_simulation(0xF9, 0x80, 0xFEDA, category="unknown")

    def test_transport_completions_and_maximum_payload(self):
        for case_id in ("tp.rts_complete", "tp.bam_complete", "tp.rts_maximum_transfer"):
            with self.subTest(case_id=case_id):
                case = self.cases[case_id]
                completed = [event for step in case["steps"] for event in step["observations"]
                             if event["kind"] == "transfer_completed"]
                self.assertEqual(len(completed), 1)
                expected_length = 1785 if case_id == "tp.rts_maximum_transfer" else 9
                self.assertEqual(bytes.fromhex(completed[0]["payload_hex"]), b"A" * expected_length)
                self.assertEqual(case["open_sessions_after_case"], 0)
        directed = self.cases["tp.rts_complete"]
        responses = [event["frame"] for step in directed["steps"] for event in step["observations"]
                     if event["kind"] == "synthetic_response"]
        self.assertEqual([frame["data"][:2] for frame in responses], ["11", "13"])
        self.assertTrue(all(frame["destination"] == 0xF9 for frame in responses))
        self.assertNotIn("synthetic_response", observations(self.cases["tp.bam_complete"]))

    def test_baseline_and_postchecks_are_recorded_per_case(self):
        for case in self.report["cases"]:
            with self.subTest(case_id=case["id"]):
                self.assertIn("request_supported_by_model",
                              [event["kind"] for event in case["baseline_observations"]])
                kind = ("target_has_no_claimed_address" if case["id"] == "claim.same_address"
                        else "request_supported_by_model")
                self.assertIn(kind, [event["kind"] for event in case["post_observations"]])

    def test_negative_scenarios_are_observations_not_verdicts(self):
        expected = {
            "tp.rts_short_cm": "invalid_cm_length",
            "tp.rts_oversized_length": "invalid_transfer_size",
            "tp.rts_packet_count_mismatch": "invalid_transfer_size",
            "tp.rts_zero_window": "invalid_cm_window_or_reserved",
            "tp.bam_wrong_destination": "invalid_cm_destination",
            "tp.invalid_transported_pgn": "invalid_transported_pgn",
            "tp.data_duplicate": "invalid_sequence",
            "tp.data_short": "invalid_dt_length",
            "tp.session_overlap": "overlapping_session",
            "tp.session_abort": "session_aborted",
            "tp.session_timeout": "session_timeout",
        }
        for case_id, kind in expected.items():
            with self.subTest(case_id=case_id):
                self.assertIn(kind, observations(self.cases[case_id]))
                self.assertNotIn("verdict", self.cases[case_id])
        self.assertIn("address_claim_observed", observations(self.cases["claim.same_address"]))
        self.assertIn("address_lost", observations(self.cases["claim.same_address"]))
        self.assertIn("dm1_observed", observations(self.cases["dm1.legacy_dtc"]))

    def test_address_claim_competition_and_lost_address(self):
        target = SyntheticTarget(0x80, 0xFEDA, name=100)
        claim = lambda name: frame(0xEE00, 0x80, 0xFF, name.to_bytes(8, "little"))
        self.assertIn("address_retained", [e["kind"] for e in target.process(claim(101), 0)])
        self.assertIn("equal_name_collision", [e["kind"] for e in target.process(claim(100), 0)])
        self.assertIn("address_lost", [e["kind"] for e in target.process(claim(99), 0)])
        request = frame(0xEA00, 0xF9, 0x80, b"\xda\xfe\x00")
        self.assertEqual(target.process(request, 0)[0]["kind"], "target_has_no_claimed_address")

    def test_synthetic_sender_waits_for_cts_and_matching_ack(self):
        target = SyntheticTarget(0x80, 0xFEDA, response_payload=b"ABCDEFGHI")
        request = frame(0xEA00, 0xF9, 0x80, b"\xda\xfe\x00")
        response = target.process(request, 0)
        self.assertIn("outgoing_session_started", [event["kind"] for event in response])
        self.assertEqual([event["frame"]["data"][:2] for event in response
                          if event["kind"] == "synthetic_response"], ["10"])
        early_ack = frame(0xEC00, 0xF9, 0x80, b"\x13\x09\x00\x02\xff\xda\xfe\x00")
        self.assertEqual(target.process(early_ack, 1)[0]["kind"], "invalid_outgoing_ack")
        hold = frame(0xEC00, 0xF9, 0x80, b"\x11\x00\x01\xff\xff\xda\xfe\x00")
        self.assertEqual(target.process(hold, 2)[0]["kind"], "outgoing_cts_hold")
        cts = frame(0xEC00, 0xF9, 0x80, b"\x11\x02\x01\xff\xff\xda\xfe\x00")
        events = target.process(cts, 3)
        packets = [event["frame"]["data"] for event in events if event["kind"] == "synthetic_response"]
        self.assertEqual(packets, ["0141424344454647", "024849FFFFFFFFFF"])
        self.assertEqual(target.process(early_ack, 4)[0]["kind"], "outgoing_transfer_acknowledged")
        self.assertEqual(target.open_sessions, 0)

    def test_synthetic_sender_timeout_and_abort(self):
        target = SyntheticTarget(0x80, 0xFEDA, response_payload=b"ABCDEFGHI")
        request = frame(0xEA00, 0xF9, 0x80, b"\xda\xfe\x00")
        target.process(request, 0)
        self.assertIn("outgoing_session_timeout",
                      [event["kind"] for event in target.process(request, 1251)])
        abort = frame(0xEC00, 0xF9, 0x80, b"\xff\x01\xff\xff\xff\xda\xfe\x00")
        self.assertEqual(target.process(abort, 1252)[0]["kind"], "session_aborted")
        self.assertEqual(target.open_sessions, 0)

    def test_ambiguous_simultaneous_abort_keeps_both_sessions(self):
        target = SyntheticTarget(0x80, 0xFEDA, response_payload=b"ABCDEFGHI")
        request = frame(0xEA00, 0xF9, 0x80, b"\xda\xfe\x00")
        incoming = frame(0xEC00, 0xF9, 0x80, b"\x10\x09\x00\x02\x02\xda\xfe\x00")
        abort = frame(0xEC00, 0xF9, 0x80, b"\xff\x01\xff\xff\xff\xda\xfe\x00")
        target.process(request, 0)
        target.process(incoming, 1)
        self.assertEqual(target.process(abort, 2)[0]["kind"], "ambiguous_session_abort")
        self.assertEqual(target.open_sessions, 2)

    def test_cts_transport_simulation_sends_requested_windows(self):
        report = simulate_transport(0xF9, 0x80, 0xFEDA, b"ABCDEFGHI", 1)
        self.assertEqual(report["packet_count"], 2)
        self.assertEqual(len(report["steps"]), 4)
        for step in report["steps"][1:3]:
            events = step["observations"]
            self.assertEqual(sum(event["kind"] == "synthetic_response" for event in events), 1)
        self.assertEqual(report["steps"][-1]["observations"][0]["kind"],
                         "outgoing_transfer_acknowledged")
        with self.assertRaises(ValueError):
            simulate_transport(0xF9, 0x80, 0xFEDA, b"ABCDEFGHI", 17)
        maximum = simulate_transport(0xF9, 0x80, 0xFEDA, b"A" * 1785, 16)
        packet_count = sum(event["kind"] == "synthetic_response"
                           for step in maximum["steps"][1:-1]
                           for event in step["observations"])
        self.assertEqual(maximum["packet_count"], 255)
        self.assertEqual(packet_count, 255)

    def test_model_timeout_and_session_limit(self):
        target = SyntheticTarget(0x80, 0xFEDA)
        rts = b"\x10\x09\x00\x02\x02\xda\xfe\x00"
        for source in range(MAX_SESSIONS):
            self.assertEqual(target.process(frame(TP_CM, source, 0x80, rts), 0)[0]["kind"],
                             "session_started")
        self.assertEqual(target.process(frame(TP_CM, 8, 0x80, rts), 0)[0]["kind"], "session_limit")
        events = target.process(frame(TP_DT, 0, 0x80, b"\x01" + b"A" * 7), 1250)
        self.assertEqual(events[0]["kind"], "data_accepted")
        events = target.process(frame(TP_DT, 0, 0x80, b"\x02" + b"A" * 7), 2501)
        self.assertIn("session_timeout", [event["kind"] for event in events])
        self.assertIn("data_without_session", [event["kind"] for event in events])
        with self.assertRaises(ValueError):
            target.process(frame(TP_DT, 0, 0x80, b""), 2500)

    def test_cli_campaign_and_invalid_limit(self):
        command = [sys.executable, "-m", "j1939_security_platform", "campaign-sim"]
        result = subprocess.run(command + ["--max-cases", "1"], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout)["executed_cases"], 1)
        result = subprocess.run(command + ["--max-cases", "0"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("max_cases", result.stderr)

    def test_plan_regeneration_and_tamper_detection(self):
        import tempfile
        from pathlib import Path
        plan = build_plan(0xF9, 0x80, 0xFEDA, 3, "transport")
        self.assertEqual(plan, build_plan(0xF9, 0x80, 0xFEDA, 3, "transport"))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "plan.json"
            path.write_text(json.dumps(plan))
            self.assertEqual(validate_plan(path)["result"], "consistent")
            plan["cases"][0]["steps"][0]["frame"]["data"] = "00"
            path.write_text(json.dumps(plan))
            with self.assertRaisesRegex(ValueError, "does not match"):
                validate_plan(path)


if __name__ == "__main__":
    unittest.main()
