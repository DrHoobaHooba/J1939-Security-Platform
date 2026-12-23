"""Bounded simulation-only campaign execution."""

from .case_plan import GENERATOR, MAX_CASES, select_cases
from .cases import Case
from .monitor import HealthMonitor
from .payload_fuzz import payload_cases
from .protocol import Frame, Identifier
from .simulation import REQUEST
from .target import SyntheticTarget

def _case_result(case: Case, source: int, target: int, pgn: int) -> dict[str, object]:
    model = SyntheticTarget(target, pgn)
    monitor = HealthMonitor(target, pgn, 1000)
    probe = Frame(Identifier(6, REQUEST, source, target).to_can_id(), pgn.to_bytes(3, "little"))
    baseline = model.process(probe, 0)
    clock = 0
    def record_responses(events: list[dict[str, object]], now_ms: int) -> None:
        for event in events:
            if event["kind"] == "synthetic_response":
                details = event["frame"]
                monitor.observe(Frame(int(details["can_id"], 16),
                                      bytes.fromhex(details["data"])), now_ms)

    record_responses(baseline, clock)
    baseline_health = monitor.snapshot(clock)
    steps: list[dict[str, object]] = []
    for number, step in enumerate(case.steps, start=1):
        clock += step.advance_ms
        observations = model.process(step.frame, clock) if step.frame is not None else []
        record_responses(observations, clock)
        steps.append({
            "number": number,
            "synthetic_time_ms": clock,
            "frame": step.frame.to_dict() if step.frame is not None else None,
            "observations": observations,
            "health": monitor.snapshot(clock),
        })
    post = model.process(probe, clock)
    record_responses(post, clock)
    return {
        "id": case.case_id,
        "category": case.category,
        "description": case.description,
        "baseline_observations": baseline,
        "steps": steps,
        "post_observations": post,
        "baseline_health": baseline_health,
        "post_probe_response_observed": any(event["kind"] == "request_supported_by_model"
                                            for event in post),
        "post_health": monitor.snapshot(clock),
        "open_sessions_after_case": model.open_sessions,
    }


def run_simulation(
    source: int, target: int, pgn: int, max_cases: int = MAX_CASES,
    category: str | None = None,
) -> dict[str, object]:
    selected, available = select_cases(source, target, pgn, max_cases, category)
    return {
        "schema_version": 1,
        "mode": "simulation",
        "generator": GENERATOR,
        "target_model": "synthetic-target-v2",
        "parameters": {"source": source, "target": target, "requested_pgn": pgn,
                       "max_cases": max_cases, "category": category},
        "available_cases": available,
        "executed_cases": len(selected),
        "omitted_cases": available - len(selected),
        "limitations": [
            "No hardware or CAN backend was opened; all frames and responses are synthetic.",
            "The target model is partial and is not a J1939 conformance oracle.",
            "Synthetic timeouts and baseline responses do not establish device health or security.",
            "The synthetic monitor's 1000 ms threshold is an example, not a J1939 timing rule.",
            "Cases reset the target model independently; no vulnerability verdict is produced.",
            "Address arbitration is simplified; no automatic address recovery is modeled.",
            "DM1 frames are observed, not modeled as target state changes.",
        ],
        "cases": [_case_result(case, source, target, pgn) for case in selected],
    }


def run_payload_simulation(
    source: int, target: int, response_pgn: int, payload_pgn: int,
    payload: bytes, seed: int, count: int,
) -> dict[str, object]:
    cases = payload_cases(source, target, payload_pgn, payload, seed, count)
    return {
        "schema_version": 1,
        "mode": "simulation",
        "generator": "payload-xorshift32-v1",
        "parameters": {"source": source, "target": target, "response_pgn": response_pgn,
                       "payload_pgn": payload_pgn, "payload_hex": payload.hex().upper(),
                       "seed": seed, "count": count},
        "executed_cases": len(cases),
        "limitations": [
            "Synthetic execution only; no adapter was opened.",
            "The synthetic target does not model proprietary application behavior.",
            "Observations are not security or compliance verdicts.",
        ],
        "cases": [_case_result(case, source, target, response_pgn) for case in cases],
    }
