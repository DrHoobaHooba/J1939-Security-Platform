import unittest

from j1939_security_platform.cases import generate_cases
from j1939_security_platform.protocol import Frame, Identifier
from j1939_security_platform.sender_sim import simulate_sender
from j1939_security_platform.simulation import TP_CM
from j1939_security_platform.transport_sender import DirectedTransfer


class DirectedTransferTests(unittest.TestCase):
    def setUp(self):
        case = next(case for case in generate_cases(0xF9, 0x80, 0xFEDA)
                    if case.case_id == "tp.rts_complete")
        self.frames = tuple(step.frame for step in case.steps)
        self.sender = DirectedTransfer(self.frames)
        self.control_id = Identifier(7, TP_CM, 0x80, 0xF9).to_can_id()

    def control(self, data):
        return Frame(self.control_id, data + b"\xDA\xFE\x00")

    def test_cts_windows_hold_and_ack(self):
        self.assertEqual(self.sender.start(), self.frames[0])
        with self.assertRaisesRegex(ValueError, "no packet"):
            self.sender.next_packet()
        self.sender.accept_control(self.control(b"\x11\x00\x01\xff\xff"))
        self.assertEqual(self.sender.state, "awaiting_cts")
        self.sender.accept_control(self.control(b"\x11\x01\x01\xff\xff"))
        self.assertEqual(self.sender.next_packet(), self.frames[1])
        with self.assertRaisesRegex(ValueError, "no packet"):
            self.sender.next_packet()
        self.sender.accept_control(self.control(b"\x11\x01\x02\xff\xff"))
        self.assertEqual(self.sender.next_packet(), self.frames[2])
        with self.assertRaisesRegex(ValueError, "acknowledgement"):
            self.sender.accept_control(self.control(b"\x13\x0a\x00\x02\xff"))
        self.sender.accept_control(self.control(b"\x13\x09\x00\x02\xff"))
        self.assertEqual(self.sender.state, "complete")

    def test_rejects_bad_windows_and_early_ack(self):
        self.sender.start()
        for data in (b"\x11\x03\x01\xff\xff", b"\x11\x01\x02\xff\xff",
                     b"\x11\x01\x01\x00\xff", b"\x13\x09\x00\x02\xff"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.sender.accept_control(self.control(data))
        self.assertEqual(self.sender.state, "awaiting_cts")

    def test_ignores_other_sessions_and_honors_abort(self):
        self.sender.start()
        unrelated = Frame(Identifier(7, TP_CM, 0x81, 0xF9).to_can_id(),
                          b"\x11\x02\x01\xff\xff\xda\xfe\x00")
        self.assertFalse(self.sender.accept_control(unrelated))
        self.sender.accept_control(self.control(b"\xff\x01\xff\xff\xff"))
        self.assertEqual(self.sender.state, "aborted")
        with self.assertRaises(ValueError):
            self.sender.next_packet()

    def test_model_completes_small_and_maximum_transfers(self):
        for case_id, size in (("tp.rts_complete", 3), ("tp.rts_maximum_transfer", 256)):
            with self.subTest(case_id=case_id):
                result = simulate_sender(0xF9, 0x80, 0xFEDA, case_id)
                self.assertEqual(result["status"], "complete")
                self.assertEqual(len(result["steps"]), size)


if __name__ == "__main__":
    unittest.main()
