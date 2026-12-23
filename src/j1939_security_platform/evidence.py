"""Verify bounded hardware evidence consistency, not authenticity."""

import hashlib
import json
import re
from pathlib import Path

from .guard import authorize_requests
from .protocol import Frame, Identifier
from .simulation import REQUEST

MAX_BYTES = 64 * 1024 * 1024
MAX_RECORDS = 100_100


def _read(path: Path) -> bytes:
    if path.is_symlink():
        raise ValueError(f"symlinked artifact is not supported: {path.name}")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError(f"artifact exceeds {MAX_BYTES} bytes: {path.name}")
    return raw


def _json(raw: bytes) -> object:
    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite JSON value: {value}")

    try:
        return json.loads(raw, parse_constant=reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid JSON artifact") from exc


def validate_evidence(directory: Path) -> dict[str, object]:
    report = _json(_read(directory / "report.json"))
    if not isinstance(report, dict):
        raise ValueError("report must be a JSON object")
    mode = report.get("mode")
    if mode == "hardware_active_requests":
        expected_hash = report.get("evidence_sha256")
    elif mode == "hardware_passive":
        source = report.get("source")
        if not isinstance(source, dict):
            raise ValueError("passive source metadata is missing")
        expected_hash = source.get("evidence_sha256")
    else:
        raise ValueError("evidence validation supports hardware reports only")
    if not isinstance(expected_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_hash):
        raise ValueError("report evidence hash is missing or invalid")
    raw = _read(directory / "evidence.jsonl")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_hash:
        raise ValueError("evidence hash mismatch")
    lines = raw.splitlines(keepends=True)
    if len(lines) > MAX_RECORDS or any(len(line) > 4096 or not line.endswith(b"\n") for line in lines):
        raise ValueError("evidence exceeds record limits or has a truncated line")
    records: list[dict[str, object]] = []
    for line in lines:
        record = _json(line)
        if not isinstance(record, dict):
            raise ValueError("evidence record must be an object")
        records.append(record)
    if mode == "hardware_passive":
        source = report["source"]
        counts = source.get("counts")
        if not isinstance(counts, dict) or type(counts.get("received")) is not int:
            raise ValueError("passive receive count is invalid")
        if len(records) != counts["received"] or any(
            type(record.get("sequence")) is not int or record["sequence"] != index
            for index, record in enumerate(records, start=1)
        ):
            raise ValueError("passive evidence sequence or count mismatch")
    else:
        _validate_active(directory, report, records)
    return {
        "mode": "evidence_validation", "result": "consistent", "source_mode": mode,
        "record_count": len(records), "evidence_sha256": digest,
        "limitations": [
            "Consistency and hashes do not establish authenticity, completeness, wire delivery or safety.",
            "External device behavior and operator attestations are not verified.",
        ],
    }


def _validate_active(directory: Path, report: dict, records: list[dict[str, object]]) -> None:
    plan_path = directory / "plan.json"
    if plan_path.is_symlink():
        raise ValueError("symlinked plan is not supported")
    try:
        approved = authorize_requests(plan_path, report["plan_sha256"], report["source"],
                                      report["target"], report["case_ids"], report["allowed_pgns"])
    except (KeyError, TypeError) as exc:
        raise ValueError("active report policy is missing or invalid") from exc
    probe = Frame(Identifier(6, REQUEST, approved.source, approved.target).to_can_id(),
                  approved.baseline_pgn.to_bytes(3, "little"))
    expected: list[tuple[str, Frame]] = [("baseline", probe)]
    for case_id, frame in approved.cases:
        expected.extend(((case_id, frame), ("post_probe", probe)))
    status = report.get("status")
    if status not in ("completed", "failed", "cancelled") or not records:
        raise ValueError("active report status or evidence is invalid")
    intents = returned = received = 0
    previous_ms = -1
    pending: str | None = None
    completed: list[str] = []
    for index, record in enumerate(records):
        now = record.get("elapsed_ms")
        kind = record.get("kind")
        if type(now) is not int or now < previous_ms:
            raise ValueError("active evidence time is invalid")
        previous_ms = now
        if kind == "tx_intent":
            if pending is not None or intents >= len(expected):
                raise ValueError("unexpected active transmit intent")
            label, frame = expected[intents]
            if record.get("label") != label or record.get("frame") != frame.to_dict():
                raise ValueError("active transmit intent does not match the reviewed plan")
            pending = label
            intents += 1
        elif kind == "tx_returned":
            if pending is None or record.get("label") != pending:
                raise ValueError("active send return has no matching intent")
            pending = None
            returned += 1
        elif kind == "case_completed":
            case_id = record.get("case_id")
            if not isinstance(case_id, str) or returned != 2 * len(completed) + 3 or pending is not None:
                raise ValueError("invalid completed case record")
            completed.append(case_id)
        elif kind == "finished":
            if (index != len(records) - 1 or record.get("status") != status
                    or record.get("reason") != report.get("stop_reason")
                    or record.get("send_intents") != intents
                    or record.get("send_calls_returned") != returned
                    or record.get("received") != received):
                raise ValueError("active final status mismatch")
        elif kind == "rx":
            received += 1
        elif kind not in ("adapter_opened", "backend_state_rejected"):
            raise ValueError("unknown active evidence record")
    if records[-1].get("kind") != "finished":
        raise ValueError("active evidence has no final record")
    if (type(report.get("send_intents")) is not int or report["send_intents"] != intents
            or type(report.get("send_calls_returned")) is not int or report["send_calls_returned"] != returned
            or type(report.get("received_frames")) is not int or report["received_frames"] != received
            or type(report.get("completed_cases")) is not int or report["completed_cases"] != len(completed)
            or completed != [case_id for case_id, _ in approved.cases[:len(completed)]]):
        raise ValueError("active evidence counts do not match report")
    if status == "completed" and (pending is not None or intents != len(expected)
                                  or len(completed) != len(approved.cases)):
        raise ValueError("completed active evidence is incomplete")
