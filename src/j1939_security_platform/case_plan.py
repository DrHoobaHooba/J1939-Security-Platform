"""Reproducible, offline case plans. Plans do not grant transmission authority."""

import hashlib
import json
from pathlib import Path

from .cases import Case, generate_cases
from .payload_fuzz import payload_cases
from .planning import request_variants

MAX_CASES = 256
CATEGORIES = ("request", "transport", "address_claim", "diagnostics")
GENERATOR = "j1939-simulation-cases-v2"
MAX_PLAN_BYTES = 16 * 1024 * 1024


def select_cases(
    source: int, target: int, pgn: int, max_cases: int, category: str | None,
) -> tuple[list[Case], int]:
    if isinstance(max_cases, bool) or not isinstance(max_cases, int) or not 1 <= max_cases <= MAX_CASES:
        raise ValueError(f"max_cases must be an integer from 1 to {MAX_CASES}")
    cases = generate_cases(source, target, pgn)
    if category is not None:
        if category not in CATEGORIES:
            raise ValueError(f"category must be one of {', '.join(CATEGORIES)}")
        cases = [case for case in cases if case.category == category]
    return cases[:max_cases], len(cases)


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _case_dicts(cases: list[Case]) -> list[dict[str, object]]:
    return [
        {"id": case.case_id, "category": case.category, "description": case.description,
         "steps": [{"advance_ms": step.advance_ms,
                    "frame": step.frame.to_dict() if step.frame else None}
                   for step in case.steps]}
        for case in cases
    ]


def build_plan(
    source: int, target: int, pgn: int, max_cases: int = MAX_CASES,
    category: str | None = None,
) -> dict[str, object]:
    cases, available = select_cases(source, target, pgn, max_cases, category)
    plan: dict[str, object] = {
        "schema_version": 1,
        "mode": "offline_plan",
        "generator": GENERATOR,
        "parameters": {"source": source, "target": target, "requested_pgn": pgn,
                       "max_cases": max_cases, "category": category},
        "available_cases": available,
        "planned_cases": len(cases),
        "omitted_cases": available - len(cases),
        "cases": _case_dicts(cases),
        "limitations": [
            "Offline preview only; not an authorization or a safety assessment.",
            "The content hash checks consistency, not authenticity.",
            "No hardware execution is implemented.",
        ],
    }
    plan["plan_sha256"] = hashlib.sha256(_canonical(plan)).hexdigest()
    return plan


def build_payload_plan(
    source: int, target: int, response_pgn: int, payload_pgn: int,
    payload: bytes, seed: int, count: int,
) -> dict[str, object]:
    request_variants(response_pgn)
    cases = payload_cases(source, target, payload_pgn, payload, seed, count)
    plan: dict[str, object] = {
        "schema_version": 1, "mode": "offline_plan", "generator": "payload-xorshift32-v1",
        "parameters": {
            "source": source, "target": target, "requested_pgn": response_pgn,
            "payload_pgn": payload_pgn, "payload_hex": payload.hex().upper(),
            "seed": seed, "count": count,
        },
        "available_cases": len(cases), "planned_cases": len(cases), "omitted_cases": 0,
        "cases": _case_dicts(cases),
        "limitations": [
            "Offline preview only; not an authorization or a safety assessment.",
            "The content hash checks consistency, not authenticity.",
            "Payload mutations may affect application behavior.",
        ],
    }
    plan["plan_sha256"] = hashlib.sha256(_canonical(plan)).hexdigest()
    return plan


def load_validated_plan(path: Path) -> dict[str, object]:
    with path.open("rb") as stream:
        raw = stream.read(MAX_PLAN_BYTES + 1)
    if len(raw) > MAX_PLAN_BYTES:
        raise ValueError("plan exceeds maximum size")
    try:
        plan = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid JSON plan") from exc
    if not isinstance(plan, dict) or not isinstance(plan.get("parameters"), dict):
        raise ValueError("invalid plan structure")
    parameters = plan["parameters"]
    try:
        if plan.get("generator") == "payload-xorshift32-v1":
            expected = build_payload_plan(
                parameters["source"], parameters["target"], parameters["requested_pgn"],
                parameters["payload_pgn"], bytes.fromhex(parameters["payload_hex"]),
                parameters["seed"], parameters["count"],
            )
        else:
            expected = build_plan(parameters["source"], parameters["target"], parameters["requested_pgn"],
                                  parameters["max_cases"], parameters["category"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"invalid plan parameters: {exc}") from exc
    if _canonical(expected) != _canonical(plan):
        raise ValueError("plan does not match the generated case plan")
    return plan


def validate_plan(path: Path) -> dict[str, object]:
    expected = load_validated_plan(path)
    return {"mode": "plan_validation", "result": "consistent",
            "plan_sha256": expected["plan_sha256"], "planned_cases": expected["planned_cases"],
            "limitations": ["Consistency does not establish safety, authorization or authenticity."]}
