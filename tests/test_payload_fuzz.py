import unittest
import json
import tempfile
from pathlib import Path

from j1939_security_platform.campaign import run_payload_simulation
from j1939_security_platform.case_plan import build_payload_plan, validate_plan
from j1939_security_platform.payload_fuzz import payload_cases
from j1939_security_platform.protocol import Identifier


class PayloadFuzzTests(unittest.TestCase):
    def test_seed_reproducibility_and_frame_bounds(self):
        args = (0xF9, 0x80, 0xEF00, b"\x01\x02\x03", 17, 64)
        cases = payload_cases(*args)
        self.assertEqual(cases, payload_cases(*args))
        self.assertNotEqual(cases, payload_cases(*args[:4], 18, 64))
        self.assertEqual(len(cases), 64)
        for case in cases:
            frame = case.steps[0].frame
            self.assertLessEqual(len(frame.data), 8)
            self.assertNotEqual(frame.data, args[3])
            self.assertEqual(Identifier.from_can_id(frame.can_id).destination, 0x80)
        broadcast = payload_cases(0xF9, 0x80, 0xFF01, b"\x01", 0, 1)[0].steps[0].frame
        self.assertIsNone(Identifier.from_can_id(broadcast.can_id).destination)

    def test_payload_simulation_and_invalid_inputs(self):
        report = run_payload_simulation(0xF9, 0x80, 0xFEDA, 0xEF00, b"\x00", 1, 4)
        self.assertEqual(report["executed_cases"], 4)
        self.assertTrue(all(case["category"] == "payload" for case in report["cases"]))
        for payload, seed, count in [(b"", 1, 1), (b"x" * 9, 1, 1), (b"x", -1, 1),
                                     (b"x", 1, 0), (b"x", 1, 257)]:
            with self.subTest(payload=payload, seed=seed, count=count), self.assertRaises(ValueError):
                payload_cases(0xF9, 0x80, 0xEF00, payload, seed, count)

    def test_seeded_payload_plan_regenerates_and_detects_changes(self):
        plan = build_payload_plan(0xF9, 0x80, 0xFEDA, 0xEF00, b"\x01\x02", 42, 4)
        self.assertEqual(plan, build_payload_plan(0xF9, 0x80, 0xFEDA, 0xEF00, b"\x01\x02", 42, 4))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "plan.json"
            path.write_text(json.dumps(plan), encoding="utf-8")
            self.assertEqual(validate_plan(path)["result"], "consistent")
            plan["cases"][0]["steps"][0]["frame"]["data"] = "FFFF"
            path.write_text(json.dumps(plan), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "does not match"):
                validate_plan(path)


if __name__ == "__main__":
    unittest.main()
