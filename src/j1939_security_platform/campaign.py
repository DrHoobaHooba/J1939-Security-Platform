"""Bounded simulation-only campaign execution."""

from .case_plan import GENERATOR, MAX_CASES, select_cases
from .cases import Case
from .protocol import Frame, Identifier
from .simulation import REQUEST
from .target import SyntheticTarget

def _case_result(case: Case, source: int, target: int, pgn: int) -> dict[str, object]:
    model = SyntheticTarget(target, pgn)
    probe = Frame(Identifier(6, REQUEST, source, target).to_can_id(), pgn.to_bytes(3, "little"))
    baseline = model.process(probe, 0)
    clock = 0
    steps: list[dict[str, object]] = []
    for number, step in enumerate(case.steps, start=1):
        clock += step.advance_ms
        observations = model.process(step.frame, clock) if step.frame is not None else []
        steps.append({
            "number": number,
            "synthetic_time_ms": clock,
            "frame": step.frame.to_dict() if step.frame is not None else None,
            "observations": observations,
        })
    post = model.process(probe, clock)
    return {
        "id": case.case_id,
        "category": case.category,
        "description": case.description,
        "baseline_observations": baseline,
        "steps": steps,
        "post_observations": post,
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
        "target_model": "synthetic-target-v1",
        "parameters": {"source": source, "target": target, "requested_pgn": pgn,
                       "max_cases": max_cases, "category": category},
        "available_cases": available,
        "executed_cases": len(selected),
        "omitted_cases": available - len(selected),
        "limitations": [
            "No hardware or CAN backend was opened; all frames and responses are synthetic.",
            "The target model is partial and is not a J1939 conformance oracle.",
            "Synthetic timeouts and baseline responses do not establish device health or security.",
            "Cases reset the target model independently; no vulnerability verdict is produced.",
            "Address claims and DM1 frames are observed, not modeled as target state changes.",
        ],
        "cases": [_case_result(case, source, target, pgn) for case in selected],
    }
