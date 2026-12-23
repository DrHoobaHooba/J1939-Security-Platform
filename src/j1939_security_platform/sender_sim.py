"""Drive the sender state machine against the in-memory target."""

from .cases import generate_cases
from .protocol import Frame
from .target import SyntheticTarget
from .transport_sender import DirectedTransfer


def simulate_sender(source: int, target: int, pgn: int, case_id: str) -> dict[str, object]:
    if case_id not in ("tp.rts_complete", "tp.rts_maximum_transfer"):
        raise ValueError("sender simulation supports only complete directed transfers")
    case = next(case for case in generate_cases(source, target, pgn) if case.case_id == case_id)
    frames = tuple(step.frame for step in case.steps)
    if any(frame is None for frame in frames):
        raise ValueError("transfer contains a step without a frame")
    sender = DirectedTransfer(tuple(frame for frame in frames if frame is not None))
    model = SyntheticTarget(target, pgn)
    clock = 0
    log: list[dict[str, object]] = []

    def transmit(frame: Frame) -> None:
        nonlocal clock
        clock += 1
        events = model.process(frame, clock)
        log.append({"synthetic_time_ms": clock, "frame": frame.to_dict(), "observations": events})
        for event in events:
            if event["kind"] == "synthetic_response":
                raw = event["frame"]
                response = Frame(int(raw["can_id"], 16), bytes.fromhex(raw["data"]))
                if not sender.accept_control(response):
                    raise ValueError("synthetic target returned an unrelated response")

    transmit(sender.start())
    while sender.state == "sending":
        transmit(sender.next_packet())
    if sender.state != "complete":
        raise ValueError(f"synthetic transfer did not complete: {sender.state}")
    return {
        "schema_version": 1, "mode": "simulation", "generator": "directed-sender-v1",
        "parameters": {"source": source, "target": target, "pgn": pgn, "case_id": case_id},
        "status": sender.state, "steps": log,
        "limitations": [
            "In-memory simulation only; no adapter was opened.",
            "No timing or J1939 conformance guarantee; model behavior is not a real ECU.",
        ],
    }
