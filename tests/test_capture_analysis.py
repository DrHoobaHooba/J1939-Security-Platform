import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from j1939_security_platform.analysis import analyze
from j1939_security_platform.capture import read_asc, read_candump, read_trc
from j1939_security_platform.comparison import compare_reports
from j1939_security_platform.diagnostics import decode_dm1
from j1939_security_platform.reporting import write_bundle


class CaptureAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "capture.log"

    def write(self, text):
        self.path.write_text(text, encoding="ascii")

    def test_bam_reassembly_dm1_and_timestamp_regression(self):
        self.write(
            "(2.000) can0 18FECA80#000001000002FFFF\n"
            "(3.000) can0 1CECFF80#200A0002FFCAFE00\n"
            "(2.500) can0 1CEBFF80#0100000100000241\n"
            "(4.000) can0 1CEBFF80#02414141FFFFFFFF\n"
            "(5.000) can0 123#00\n"
        )
        frames, metadata = read_candump(self.path)
        report = analyze(frames, metadata)
        complete = [event for event in report["transport_events"]
                    if event["kind"] == "payload_reassembled"]
        self.assertEqual(len(complete), 1)
        self.assertEqual(complete[0]["source_lines"], [2, 3, 4])
        self.assertEqual(complete[0]["payload_hex"], "00000100000241414141")
        self.assertIsNone(complete[0]["flow_control_observed"])
        self.assertIsNone(complete[0]["acknowledgement_not_verified"])
        self.assertEqual(report["timestamp_regression_lines"], [3])
        self.assertEqual(metadata["selected_standard_frames"], 1)
        self.assertEqual(len(report["diagnostics"]), 2)
        self.assertEqual(report["diagnostics"][0]["dm1"]["dtcs"][0]["spn"], 1)

    def test_partial_and_out_of_sequence_are_not_reassembled(self):
        self.write("(1) can0 1CECFF80#20090002FFDAFE00\n"
                   "(2) can0 1CEBFF80#0241414141414141\n"
                   "(3) can0 1CECFF81#20090002FFDAFE00\n")
        frames, metadata = read_candump(self.path)
        report = analyze(frames, metadata)
        self.assertIn("invalid_data_sequence_or_length",
                      [event["kind"] for event in report["transport_events"]])
        self.assertFalse(any(event["kind"] == "payload_reassembled"
                             for event in report["transport_events"]))
        self.assertEqual(report["incomplete_transfers"][0]["start_line"], 3)

    def test_directed_transport_cts_and_ack_are_correlated(self):
        self.write("(1) can0 1CEC80F9#1009000202DAFE00\n"
                   "(2) can0 1CECF980#110201FFFFDAFE00\n"
                   "(3) can0 1CEB80F9#0141414141414141\n"
                   "(4) can0 1CEB80F9#024242FFFFFFFFFF\n"
                   "(5) can0 1CECF980#13090002FFDAFE00\n")
        frames, metadata = read_candump(self.path)
        report = analyze(frames, metadata)
        completed = next(event for event in report["transport_events"]
                         if event["kind"] == "payload_reassembled")
        self.assertTrue(completed["flow_control_observed"])
        self.assertFalse(completed["acknowledgement_not_verified"])
        self.assertEqual(completed["acknowledgement_line"], 5)
        self.assertEqual(report["unacknowledged_transfers"], [])
        self.write("(1) can0 1CEC80F9#1009000202DAFE00\n"
                   "(2) can0 1CEB80F9#0141414141414141\n"
                   "(3) can0 1CEB80F9#024242FFFFFFFFFF\n")
        frames, metadata = read_candump(self.path)
        report = analyze(frames, metadata)
        completed = next(event for event in report["transport_events"]
                         if event["kind"] == "payload_reassembled")
        self.assertFalse(completed["flow_control_observed"])
        self.assertTrue(completed["acknowledgement_not_verified"])
        self.assertEqual(len(report["unacknowledged_transfers"]), 1)

    def test_channel_selection_still_validates_other_channels(self):
        self.write("(1) can0 18FECA80#000000000000FFFF\n"
                   "(2) can1 18FECA81#00\n")
        with self.assertRaisesRegex(ValueError, "multiple channels"):
            read_candump(self.path)
        frames, metadata = read_candump(self.path, "can0")
        self.assertEqual(len(frames), 1)
        self.assertEqual(metadata["excluded_channel_records"], 1)
        self.write("(1) can0 18FECA80#00\n(2) can1 18FECA81#123\n")
        with self.assertRaisesRegex(ValueError, "line 2"):
            read_candump(self.path, "can0")

    def test_pcan_trc_header_channel_and_relative_time(self):
        self.write(";$FILEVERSION=2.1\n;$STARTTIME=45000.5\n;$COLUMNS=N,O,T,B,I,d,l,D\n"
                   "; example\n1 1250.500 DT 1 18FECA80 Rx 2 00 01\n"
                   "2 1300 DT 2 18FECA81 Tx 1 FF\n3 1400 DT 1 0123 Rx 0\n")
        with self.assertRaisesRegex(ValueError, "multiple channels"):
            read_trc(self.path)
        frames, metadata = read_trc(self.path, "1")
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].timestamp, "1.2505")
        self.assertEqual(frames[0].direction, "Rx")
        self.assertEqual(metadata["excluded_channel_records"], 1)
        self.assertEqual(metadata["selected_standard_frames"], 1)
        self.write(";$FILEVERSION=2.0\n;$STARTTIME=45000\n;$COLUMNS=N,O,T,I,d,l,D\n"
                   "1 0 FD 18FECA80 Rx 1 00\n")
        with self.assertRaisesRegex(ValueError, "line 4"):
            read_trc(self.path)

    def test_asc_relative_time_accumulates_across_all_channels(self):
        self.write("date Mon Jan 01 00:00:00 2024\nbase hex timestamps relative\n"
                   "0.1 1 18FECA80x Rx d 1 00\n"
                   "0.2 2 18FECA81x Tx d 1 FF\n"
                   "0.3 1 18FECA80x Rx d 0\n")
        frames, metadata = read_asc(self.path, "1")
        self.assertEqual([frame.timestamp for frame in frames], ["0.1", "0.6"])
        self.assertEqual(metadata["excluded_channel_records"], 1)
        self.write("base hex timestamps absolute\n0.1 1 18FECA80x Rx r 0\n")
        with self.assertRaisesRegex(ValueError, "line 2"):
            read_asc(self.path)
        self.write("base hex timestamps relative\n"
                   "99999999999999999999.123456789 1 18FECA80x Rx d 1 00\n"
                   "0.000000001 1 18FECA80x Rx d 1 00\n")
        frames, _ = read_asc(self.path)
        self.assertEqual(frames[1].timestamp, "99999999999999999999.123456790")

    def test_unsupported_format_and_invalid_lengths_fail(self):
        for data in ("(1) can0 18FECA80##100", "(1) can0 18FECA80#R",
                     "(1) can0 18FECA80#000102030405060708", "(1) can0 20000000#00"):
            self.write(data)
            with self.subTest(data=data), self.assertRaises(ValueError):
                read_candump(self.path)

    def test_dm1_legacy_conversion_not_guessed(self):
        result = decode_dm1(bytes.fromhex("000001020383FFFF"))
        self.assertEqual(result["dtcs"][0]["conversion_method"], 1)
        self.assertIsNone(result["dtcs"][0]["spn"])
        self.assertIsNone(result["dtcs"][0]["fmi"])
        self.assertEqual(decode_dm1(b"\x00")["status"], "incomplete_lamp_bytes")
        self.assertEqual(decode_dm1(b"\x00\x00\x01")["status"], "incomplete_dtc")
        self.assertEqual(decode_dm1(b"\x00\x00")["status"], "incomplete_dtc")

    def test_compare_capture_reports_and_reject_mismatch(self):
        self.write("(1) can0 18FECA80#000000000000FFFF\n")
        frames, metadata = read_candump(self.path)
        baseline = analyze(frames, metadata)
        first = Path(self.temp.name) / "first.json"
        second = Path(self.temp.name) / "second.json"
        first.write_text(json.dumps(baseline))
        self.write("(1) can0 18FECA80#000000000000FFFF\n"
                   "(2) can0 18FEEB81#0000000000000000\n")
        frames, metadata = read_candump(self.path)
        candidate = analyze(frames, metadata)
        second.write_text(json.dumps(candidate))
        comparison = compare_reports(first, second)
        self.assertEqual(comparison["counts"]["source_counts"],
                         [{"source": 0x80, "baseline_count": 1, "candidate_count": 1},
                          {"source": 0x81, "baseline_count": 0, "candidate_count": 1}])
        self.assertEqual(comparison["presence"]["source_counts"]["new_in_candidate"], [0x81])
        self.assertEqual(comparison["presence"]["source_counts"]["not_observed_in_candidate"], [])
        candidate["source"]["selected_channel"] = "can1"
        second.write_text(json.dumps(candidate))
        with self.assertRaisesRegex(ValueError, "channels differ"):
            compare_reports(first, second)
        candidate["source"]["selected_channel"] = "can0"
        candidate["inventory"]["source_counts"].append(
            candidate["inventory"]["source_counts"][0])
        second.write_text(json.dumps(candidate))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            compare_reports(first, second)

    def test_report_and_cli_do_not_overwrite(self):
        self.write("(1) can0 18FECA80#000000000000FFFF\n")
        output = Path(self.temp.name) / "report"
        command = [sys.executable, "-m", "j1939_security_platform", "analyze",
                   "--input", str(self.path), "--output", str(output)]
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout)["mode"], "offline_capture")
        self.assertEqual(json.loads((output / "report.json").read_text())["mode"], "offline_capture")
        self.assertEqual(subprocess.run(command, capture_output=True).returncode, 2)
        html_output = Path(self.temp.name) / "escaped"
        write_bundle({"mode": "test", "value": "<script>alert(1)</script>"}, html_output)
        self.assertNotIn("<script>", (html_output / "report.html").read_text())


if __name__ == "__main__":
    unittest.main()
