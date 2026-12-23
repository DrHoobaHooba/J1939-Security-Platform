import argparse
import hashlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from .active import ActiveSettings, execute_requests
from .analysis import analyze
from .campaign import run_payload_simulation, run_simulation
from .capture import read_asc, read_candump, read_trc
from .case_plan import CATEGORIES, MAX_CASES, build_payload_plan, build_plan, validate_plan
from .comparison import compare_reports
from .evidence import validate_evidence
from .hardware import observe
from .planning import request_plan
from .reporting import write_bundle
from .sender_sim import simulate_sender
from .simulation import simulation_report
from .transport_sim import simulate_transport


def _number(value: str) -> int:
    try:
        return int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected an integer, e.g. 128 or 0x80") from exc


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline SAE J1939 security testing foundation")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("simulate", help="generate and inspect synthetic J1939 frames")
    plan = subparsers.add_parser("plan-request", help="preview request mutations without transmitting")
    plan.add_argument("--source", type=_number, required=True)
    plan.add_argument("--destination", type=_number, required=True)
    plan.add_argument("--pgn", type=_number, required=True, help="requested PGN")
    campaign = subparsers.add_parser("campaign-sim", help="run a bounded campaign against a synthetic target")
    preview = subparsers.add_parser("campaign-plan", help="preview a complete deterministic case plan")
    for campaign_parser in (campaign, preview):
        campaign_parser.add_argument("--source", type=_number, default=0xF9, help="tester address")
        campaign_parser.add_argument("--target", type=_number, default=0x80, help="target address")
        campaign_parser.add_argument("--pgn", type=_number, default=0xFEDA, help="selected PGN")
        campaign_parser.add_argument("--max-cases", type=int, default=MAX_CASES,
                                     help=f"maximum cases (1-{MAX_CASES})")
        campaign_parser.add_argument("--category", choices=CATEGORIES, help="select one category")
    campaign.add_argument("--output", type=Path, help="new report directory")
    payload = subparsers.add_parser("payload-sim", help="simulate seeded payload mutations")
    payload.add_argument("--source", type=_number, default=0xF9)
    payload.add_argument("--target", type=_number, default=0x80)
    payload.add_argument("--response-pgn", type=_number, default=0xFEDA)
    payload.add_argument("--payload-pgn", type=_number, required=True)
    payload.add_argument("--payload-hex", required=True, help="1-8 byte hex template")
    payload.add_argument("--seed", type=_number, required=True)
    payload.add_argument("--count", type=int, default=32)
    payload.add_argument("--output", type=Path, help="new report directory")
    payload_plan = subparsers.add_parser("payload-plan", help="preview seeded payload mutations")
    payload_plan.add_argument("--source", type=_number, default=0xF9)
    payload_plan.add_argument("--target", type=_number, default=0x80)
    payload_plan.add_argument("--response-pgn", type=_number, default=0xFEDA)
    payload_plan.add_argument("--payload-pgn", type=_number, required=True)
    payload_plan.add_argument("--payload-hex", required=True, help="1-8 byte hex template")
    payload_plan.add_argument("--seed", type=_number, required=True)
    payload_plan.add_argument("--count", type=int, default=32)
    transport = subparsers.add_parser("transport-sim", help="simulate a CTS-controlled response")
    transport.add_argument("--source", type=_number, default=0xF9)
    transport.add_argument("--target", type=_number, default=0x80)
    transport.add_argument("--pgn", type=_number, default=0xFEDA)
    transport.add_argument("--payload-hex", required=True, help="9-1785 byte synthetic payload")
    transport.add_argument("--window", type=int, default=2)
    transport.add_argument("--output", type=Path, help="new report directory")
    sender = subparsers.add_parser("sender-sim", help="simulate a CTS-controlled directed transfer")
    sender.add_argument("--source", type=_number, default=0xF9)
    sender.add_argument("--target", type=_number, default=0x80)
    sender.add_argument("--pgn", type=_number, default=0xFEDA)
    sender.add_argument("--case-id", choices=("tp.rts_complete", "tp.rts_maximum_transfer"),
                        default="tp.rts_complete")
    sender.add_argument("--output", type=Path, help="new report directory")
    validation = subparsers.add_parser("validate-plan", help="regenerate and validate a saved case plan")
    validation.add_argument("--input", type=Path, required=True)
    evidence = subparsers.add_parser("validate-evidence", help="check a completed hardware report bundle")
    evidence.add_argument("--artifact-dir", type=Path, required=True)
    capture = subparsers.add_parser("analyze", help="analyze a Classical CAN text capture")
    capture.add_argument("--input", type=Path, required=True, help="capture text file")
    capture.add_argument("--format", choices=("candump", "trc", "asc"), default="candump")
    capture.add_argument("--channel", help="select one channel when the file contains several")
    capture.add_argument("--source-mode", choices=("unknown", "simulation", "hardware"),
                         default="unknown", help="unverified operator assertion")
    capture.add_argument("--output", type=Path, help="new report directory")
    comparison = subparsers.add_parser("compare", help="compare two saved capture reports")
    comparison.add_argument("--baseline", type=Path, required=True)
    comparison.add_argument("--candidate", type=Path, required=True)
    comparison.add_argument("--output", type=Path, help="new report directory")
    hardware = subparsers.add_parser("observe", help="unqualified receive-only hardware capture")
    hardware.add_argument("--interface", required=True, choices=("pcan", "socketcan"))
    hardware.add_argument("--channel", required=True)
    hardware.add_argument("--bitrate", type=int, help="explicit PCAN bitrate; omit for SocketCAN")
    hardware.add_argument("--seconds", type=int, default=5)
    hardware.add_argument("--max-frames", type=int, default=10000)
    hardware.add_argument("--acknowledge-hardware-risk", action="store_true")
    hardware.add_argument("--confirm-listen-only", action="store_true")
    hardware.add_argument("--output", type=Path, required=True, help="new report directory")
    active = subparsers.add_parser("execute-requests", help="unqualified guarded request execution")
    active.add_argument("--plan", type=Path, required=True)
    active.add_argument("--plan-sha256", required=True, help="independently reviewed plan hash")
    active.add_argument("--interface", required=True, choices=("pcan", "socketcan"))
    active.add_argument("--channel", required=True)
    active.add_argument("--bitrate", type=int)
    active.add_argument("--source", type=_number, required=True)
    active.add_argument("--target", type=_number, required=True)
    active.add_argument("--case-id", action="append", required=True)
    active.add_argument("--allow-pgn", action="append", type=_number, required=True)
    active.add_argument("--authorize-active", action="store_true")
    active.add_argument("--confirm-isolated-bench", action="store_true")
    active.add_argument("--acknowledge-unqualified-hardware", action="store_true")
    active.add_argument("--confirm-tester-address-unused", action="store_true")
    active.add_argument("--confirm-socketcan-active", action="store_true")
    active.add_argument("--max-seconds", type=int, default=30)
    active.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "simulate":
            result = simulation_report()
        elif args.command == "plan-request":
            result = request_plan(args.source, args.destination, args.pgn)
        elif args.command == "campaign-sim":
            result = run_simulation(args.source, args.target, args.pgn, args.max_cases, args.category)
        elif args.command == "payload-sim":
            result = run_payload_simulation(args.source, args.target, args.response_pgn,
                                            args.payload_pgn, bytes.fromhex(args.payload_hex),
                                            args.seed, args.count)
        elif args.command == "payload-plan":
            result = build_payload_plan(args.source, args.target, args.response_pgn,
                                        args.payload_pgn, bytes.fromhex(args.payload_hex),
                                        args.seed, args.count)
        elif args.command == "transport-sim":
            result = simulate_transport(args.source, args.target, args.pgn,
                                        bytes.fromhex(args.payload_hex), args.window)
        elif args.command == "sender-sim":
            result = simulate_sender(args.source, args.target, args.pgn, args.case_id)
        elif args.command == "campaign-plan":
            result = build_plan(args.source, args.target, args.pgn, args.max_cases, args.category)
        elif args.command == "validate-plan":
            result = validate_plan(args.input)
        elif args.command == "validate-evidence":
            result = validate_evidence(args.artifact_dir)
        elif args.command == "analyze":
            reader = {"candump": read_candump, "trc": read_trc, "asc": read_asc}[args.format]
            frames, source = reader(args.input, args.channel)
            source["source_mode_assertion"] = args.source_mode
            result = analyze(frames, source)
        elif args.command == "compare":
            result = compare_reports(args.baseline, args.candidate)
        elif args.command == "execute-requests":
            settings = ActiveSettings(
                args.interface, args.channel, args.bitrate, args.source, args.target,
                args.plan_sha256, tuple(args.case_id), tuple(args.allow_pgn),
                args.authorize_active, args.confirm_isolated_bench,
                args.acknowledge_unqualified_hardware, args.confirm_socketcan_active,
                args.max_seconds, args.confirm_tester_address_unused,
            )
            result = execute_requests(args.plan, args.output, settings)
            print(json.dumps({"mode": result["mode"], "status": result["status"],
                              "output": str(args.output)}, indent=2))
            return {"completed": 0, "failed": 1, "cancelled": 130}[result["status"]]
        else:
            args.output.mkdir()
            manifest = {
                "mode": "hardware_passive", "interface": args.interface,
                "channel": args.channel, "bitrate_requested": args.bitrate,
                "seconds": args.seconds, "max_frames": args.max_frames,
                "status": "started_not_completed",
            }
            with (args.output / "run.json").open("x", encoding="utf-8") as stream:
                json.dump(manifest, stream, indent=2)
            digest = hashlib.sha256()
            with (args.output / "evidence.jsonl").open("xb") as evidence:
                def record(event: dict[str, object]) -> None:
                    encoded = (json.dumps(event, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
                    evidence.write(encoded)
                    evidence.flush()
                    digest.update(encoded)

                result = observe(args.interface, args.channel, args.bitrate, args.seconds,
                                 args.max_frames, args.acknowledge_hardware_risk,
                                 args.confirm_listen_only, record)
            result["source"]["evidence_sha256"] = digest.hexdigest()
            write_bundle(result, args.output, reserved=True)
            print(json.dumps({"mode": result["mode"], "output": str(args.output)}, indent=2))
            return 0
        if args.command in ("analyze", "campaign-sim", "payload-sim", "transport-sim", "sender-sim", "compare") \
                and args.output is not None:
            write_bundle(result, args.output)
            print(json.dumps({"mode": result["mode"], "output": str(args.output)}, indent=2))
            return 0
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0
