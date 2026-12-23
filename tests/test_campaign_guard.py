import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from j1939_security_platform.case_plan import build_payload_plan, build_plan
from j1939_security_platform.guard import CampaignPermissions, authorize_campaign


class CampaignGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "plan.json"
        self.plan = build_plan(0xF9, 0x80, 0xFEDA)
        self.path.write_text(json.dumps(self.plan), encoding="utf-8")
        self.permissions = CampaignPermissions((0xEA00, 0xEC00, 0xEB00, 0xEE00),
                                               (0xFEDA, 0xFEDB))

    def authorize(self, case_ids, permissions=None):
        return authorize_campaign(self.path, self.plan["plan_sha256"], 0xF9, 0x80,
                                  case_ids, permissions or self.permissions)

    def test_explicit_transport_and_broadcast_permissions(self):
        with self.assertRaisesRegex(ValueError, "transport"):
            self.authorize(["tp.rts_complete"])
        directed = replace(self.permissions, allow_transport=True)
        self.assertEqual(len(self.authorize(["tp.rts_complete"], directed).cases[0].steps), 3)
        with self.assertRaisesRegex(ValueError, "broadcast"):
            self.authorize(["tp.bam_complete"], directed)
        broadcast = replace(directed, allow_broadcast=True)
        self.assertEqual(len(self.authorize(["tp.bam_complete"], broadcast).cases), 1)

    def test_negative_and_spoof_cases_require_distinct_permissions(self):
        directed = replace(self.permissions, allow_transport=True)
        with self.assertRaisesRegex(ValueError, "malformed"):
            self.authorize(["tp.data_duplicate"], directed)
        self.assertEqual(len(self.authorize(
            ["tp.data_duplicate"], replace(directed, allow_malformed=True)).cases), 1)
        claims = replace(self.permissions, allow_broadcast=True, allow_address_claim=True)
        with self.assertRaisesRegex(ValueError, "source address"):
            self.authorize(["claim.same_address"], claims)
        self.assertEqual(len(self.authorize(
            ["claim.same_address"], replace(claims, allow_spoofed_target=True)).cases), 1)

    def test_payload_plan_requires_frame_and_payload_permissions(self):
        plan = build_payload_plan(0xF9, 0x80, 0xFEDA, 0xEF00, b"\x01", 42, 4)
        self.path.write_text(json.dumps(plan), encoding="utf-8")
        self.plan = plan
        allowed = replace(self.permissions, allowed_frame_pgns=(0xEA00, 0xEF00))
        with self.assertRaisesRegex(ValueError, "payload"):
            self.authorize(["payload.0001.bit_flip"], allowed)
        self.assertEqual(len(self.authorize(
            ["payload.0001.bit_flip"], replace(allowed, allow_payload=True)).cases), 1)

    def test_baseline_and_requested_pgns_must_be_allowlisted(self):
        with self.assertRaisesRegex(ValueError, "baseline"):
            self.authorize(["request.valid_request"],
                           replace(self.permissions, allowed_request_pgns=(0xFEDB,)))
        with self.assertRaisesRegex(ValueError, "requested PGN"):
            self.authorize(["request.bit_flip_0_0"],
                           replace(self.permissions, allowed_request_pgns=(0xFEDA,)))


if __name__ == "__main__":
    unittest.main()
