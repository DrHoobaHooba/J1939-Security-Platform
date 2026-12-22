import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    import can
except ImportError:
    can = None

from j1939_security_platform.cli import main
from j1939_security_platform.hardware import observe


@unittest.skipIf(can is None, "optional python-can dependency not installed")
class HardwareMockTests(unittest.TestCase):
    def test_preflight_refuses_before_open(self):
        with patch("can.Bus") as factory:
            for arguments in [
                ("pcan", "PCAN_USBBUS1", 250000, 1, 1, False, True),
                ("pcan", "PCAN_USBBUS1", 123456, 1, 1, True, True),
                ("socketcan", "can0", 250000, 1, 1, True, True),
                ("socketcan", "can0", None, 1, 1, True, False),
            ]:
                with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                    observe(*arguments)
            factory.assert_not_called()

    def test_pcan_requests_passive_and_counts_filtered_frames(self):
        bus_message = can.Message(timestamp=1.25, arbitration_id=0x18FECA80,
                                  is_extended_id=True, data=b"\x00" * 8)
        standard = can.Message(timestamp=1.0, arbitration_id=0x123,
                               is_extended_id=False, data=b"\x00")
        with patch("can.Bus") as factory:
            bus = factory.return_value
            bus.recv.side_effect = [standard, bus_message]
            report = observe("pcan", "PCAN_USBBUS1", 250000, 1, 2, True, True)
            self.assertTrue(factory.call_args.kwargs["listen_only"])
            self.assertTrue(factory.call_args.kwargs["ignore_config"])
            self.assertEqual(report["mode"], "hardware_passive")
            self.assertEqual(report["source"]["counts"]["standard"], 1)
            self.assertEqual(report["source"]["stop_reason"], "frame_limit")
            self.assertEqual(report["frames"][0]["source_line"], 2)
            bus.shutdown.assert_called_once()

    def test_receive_failure_shuts_down_and_is_not_reported_as_success(self):
        with patch("can.Bus") as factory:
            bus = factory.return_value
            bus.recv.side_effect = can.CanOperationError("simulated failure")
            with self.assertRaisesRegex(OSError, "CAN receive failed"):
                observe("socketcan", "can0", None, 1, 1, True, True)
            bus.shutdown.assert_called_once()

    def test_cli_retains_start_manifest_on_refused_run(self):
        with tempfile.TemporaryDirectory() as temp, patch("can.Bus") as factory:
            output = Path(temp) / "attempt"
            args = ["observe", "--interface", "socketcan", "--channel", "can0",
                    "--output", str(output)]
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(args), 2)
            self.assertTrue((output / "run.json").exists())
            self.assertFalse((output / "report.json").exists())
            factory.assert_not_called()


if __name__ == "__main__":
    unittest.main()
