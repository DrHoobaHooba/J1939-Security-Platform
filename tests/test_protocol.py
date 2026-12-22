import unittest

from j1939_security_platform.protocol import Frame, Identifier, decode_name


class IdentifierTests(unittest.TestCase):
    def test_pdu1_and_pdu2_round_trip(self):
        cases = [
            (0x18EAFF80, Identifier(6, 0xEA00, 0x80, 0xFF)),
            (0x0CF00401, Identifier(3, 0xF004, 1, None)),
            (0x19EA2380, Identifier(6, 0x1EA00, 0x80, 0x23)),
            (0x1BF00480, Identifier(6, 0x3F004, 0x80, None)),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(Identifier.from_can_id(raw), expected)
                self.assertEqual(expected.to_can_id(), raw)

    def test_invalid_identifiers_and_frames(self):
        for value in [-1, 0x20000000, True]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                Identifier.from_can_id(value)
        for args in [(6, 0xEA01, 1, 2), (6, 0xEA00, 1, None), (6, 0xF004, 1, 2)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                Identifier(*args)
        with self.assertRaises(ValueError):
            Frame(0x18EAFF80, b"x" * 9)

    def test_name_fields(self):
        name = (1 << 63) | (5 << 60) | (2 << 56) | (32 << 49) | (130 << 40) | (123 << 21) | 42
        result = decode_name(name.to_bytes(8, "little"))
        self.assertEqual(result["identity_number"], 42)
        self.assertEqual(result["manufacturer_code"], 123)
        self.assertEqual(result["function"], 130)
        self.assertEqual(result["vehicle_system"], 32)
        self.assertEqual(result["industry_group"], 5)
        self.assertTrue(result["arbitrary_address_capable"])
        with self.assertRaises(ValueError):
            decode_name(b"short")


if __name__ == "__main__":
    unittest.main()
