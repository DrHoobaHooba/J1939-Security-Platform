"""Exercise a synthetic CTS-controlled J1939 response end to end."""

from .protocol import Frame, Identifier
from .simulation import REQUEST, TP_CM
from .target import SyntheticTarget


def simulate_transport(
    source: int, target: int, pgn: int, payload: bytes, window: int,
) -> dict[str, object]:
    Identifier(6, REQUEST, source, target)
    if source > 0xFD or target > 0xFD or source == target:
        raise ValueError("source and target must be distinct addresses from 0 to 253")
    if type(window) is not int or not 1 <= window <= 16:
        raise ValueError("CTS window must be from 1 to 16")
    if not isinstance(payload, bytes) or not 9 <= len(payload) <= 1785:
        raise ValueError("payload must contain 9 through 1785 bytes")
    model = SyntheticTarget(target, pgn, response_payload=payload)
    control_id = Identifier(7, TP_CM, source, target).to_can_id()
    request = Frame(Identifier(6, REQUEST, source, target).to_can_id(), pgn.to_bytes(3, "little"))
    steps: list[dict[str, object]] = []

    def exchange(frame: Frame, clock: int) -> list[dict[str, object]]:
        events = model.process(frame, clock)
        steps.append({"synthetic_time_ms": clock, "frame": frame.to_dict(), "observations": events})
        return events

    first_events = exchange(request, 0)
    if not any(event["kind"] == "outgoing_session_started" for event in first_events):
        raise RuntimeError("synthetic target failed to start its response")
    packets = (len(payload) + 6) // 7
    clock = 0
    first = 1
    while first <= packets:
        count = min(window, packets - first + 1)
        cts = bytes([0x11, count, first, 0xFF, 0xFF]) + pgn.to_bytes(3, "little")
        clock += 1
        events = exchange(Frame(control_id, cts), clock)
        if not any(event["kind"] == "outgoing_cts_accepted" for event in events):
            raise RuntimeError("synthetic target did not accept its CTS")
        first += count
    ack = bytes([0x13, len(payload) & 0xFF, len(payload) >> 8, packets, 0xFF])
    clock += 1
    events = exchange(Frame(control_id, ack + pgn.to_bytes(3, "little")), clock)
    if not any(event["kind"] == "outgoing_transfer_acknowledged" for event in events):
        raise RuntimeError("synthetic target did not accept its acknowledgement")
    return {
        "schema_version": 1, "mode": "simulation", "generator": "transport-session-v1",
        "parameters": {"source": source, "target": target, "pgn": pgn,
                       "payload_hex": payload.hex().upper(), "window": window},
        "packet_count": packets, "steps": steps,
        "limitations": ["Synthetic session only; no hardware was opened.",
                        "Timing is illustrative, not a J1939 conformance test."],
    }
