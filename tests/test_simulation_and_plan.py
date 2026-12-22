import json
import subprocess
import sys
import unittest

from j1939_security_platform.planning import request_plan
from j1939_security_platform.protocol import Frame, Identifier
from j1939_security_platform.simulation import inventory, simulation_report


class SimulationTests(unittest.TestCase):
    def test_simulation_is_deterministic_and_accounts_for_frames(self):
        report = simulation_report()
        self.assertEqual(report, simulation_report())
        self.assertEqual(report["mode"], "simulation")
        self.assertEqual(report["inventory"]["frame_count"], 7)
        self.assertEqual(sum(row["count"] for row in report["inventory"]["pgn_counts"]), 7)
        self.assertEqual(len(report["inventory"]["address_claims"]), 1)

    def test_invalid_claim_is_reported_with_frame_reference(self):
        frame = Frame(Identifier(6, 0xEE00, 0x80, 0xFF).to_can_id(), b"\x00")
        self.assertEqual(inventory([frame])["observations"], [
            {"frame": 1, "kind": "invalid_address_claim_length"}
        ])

    def test_request_preview_contains_reproducible_length_and_bit_mutations(self):
        plan = request_plan(0x80, 0xFF, 0xFEDA)
        self.assertEqual(plan, request_plan(0x80, 0xFF, 0xFEDA))
        cases = plan["cases"]
        self.assertEqual(len(cases), 30)
        self.assertEqual(cases[0]["frame"]["data"], "DAFE00")
        self.assertEqual([len(case["frame"]["data"]) // 2 for case in cases[:6]], [3, 0, 1, 2, 4, 8])
        self.assertEqual(len({case["frame"]["data"] for case in cases[6:]}), 24)
        for case in cases[6:]:
            self.assertEqual((int(case["frame"]["data"], 16) ^ int("DAFE00", 16)).bit_count(), 1)

    def test_request_preview_rejects_invalid_inputs(self):
        for args in [(254, 255, 0xFEDA), (128, 256, 0xFEDA), (128, 255, 0xEA01),
                     (128, 255, 0x40000)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                request_plan(*args)

    def test_cli_json_and_failure_exit(self):
        result = subprocess.run(
            [sys.executable, "-m", "j1939_security_platform", "simulate"],
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(json.loads(result.stdout)["mode"], "simulation")
        result = subprocess.run(
            [sys.executable, "-m", "j1939_security_platform", "plan-request",
             "--source", "0xfe", "--destination", "0xff", "--pgn", "0xfeda"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("request source", result.stderr)


if __name__ == "__main__":
    unittest.main()
