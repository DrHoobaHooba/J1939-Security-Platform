import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from .analysis import analyze
from .campaign import run_simulation
from .capture import read_candump
from .case_plan import CATEGORIES, MAX_CASES, build_plan, validate_plan
from .comparison import compare_reports
from .hardware import observe
from .planning import request_plan
from .reporting import write_bundle
from .simulation import simulation_report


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
    validation = subparsers.add_parser("validate-plan", help="regenerate and validate a saved case plan")
    validation.add_argument("--input", type=Path, required=True)
    capture = subparsers.add_parser("analyze", help="analyze a Classical CAN candump text capture")
    capture.add_argument("--input", type=Path, required=True, help="candump text file")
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
    args = parser.parse_args(argv)
    try:
        if args.command == "simulate":
            result = simulation_report()
        elif args.command == "plan-request":
            result = request_plan(args.source, args.destination, args.pgn)
        elif args.command == "campaign-sim":
            result = run_simulation(args.source, args.target, args.pgn, args.max_cases, args.category)
        elif args.command == "campaign-plan":
            result = build_plan(args.source, args.target, args.pgn, args.max_cases, args.category)
        elif args.command == "validate-plan":
            result = validate_plan(args.input)
        elif args.command == "analyze":
            frames, source = read_candump(args.input, args.channel)
            source["source_mode_assertion"] = args.source_mode
            result = analyze(frames, source)
        elif args.command == "compare":
            result = compare_reports(args.baseline, args.candidate)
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
            result = observe(args.interface, args.channel, args.bitrate, args.seconds,
                             args.max_frames, args.acknowledge_hardware_risk,
                             args.confirm_listen_only)
            write_bundle(result, args.output, reserved=True)
            print(json.dumps({"mode": result["mode"], "output": str(args.output)}, indent=2))
            return 0
        if args.command in ("analyze", "campaign-sim", "compare") and args.output is not None:
            write_bundle(result, args.output)
            print(json.dumps({"mode": result["mode"], "output": str(args.output)}, indent=2))
            return 0
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0
