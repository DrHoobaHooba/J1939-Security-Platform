"""Offline J1939 inventory and conservative TP reassembly."""

from dataclasses import dataclass, field
from decimal import Decimal

from .capture import CaptureFrame
from .diagnostics import decode_dm1
from .protocol import Identifier
from .simulation import TP_CM, TP_DT, inventory

DM1 = 0xFECA
MAX_SESSIONS = 1024


@dataclass
class _Transfer:
    source: int
    destination: int
    pgn: int
    length: int
    packets: int
    start_line: int
    next_sequence: int = 1
    payload: bytearray = field(default_factory=bytearray)
    lines: list[int] = field(default_factory=list)
    window_first: int | None = None
    window_last: int | None = None
    flow_control_observed: bool | None = True


def analyze(frames: list[CaptureFrame], source: dict[str, object]) -> dict[str, object]:
    sessions: dict[tuple[int, int], _Transfer] = {}
    pending_ack: dict[tuple[int, int, int], tuple[_Transfer, dict[str, object]]] = {}
    events: list[dict[str, object]] = []
    diagnostics: list[dict[str, object]] = []
    regressions: list[int] = []
    previous: Decimal | None = None
    for record in frames:
        timestamp = Decimal(record.timestamp)
        if previous is not None and timestamp < previous:
            regressions.append(record.line)
        previous = timestamp
        ident = Identifier.from_can_id(record.frame.can_id)
        data = record.frame.data
        line = record.line
        if ident.pgn == DM1:
            diagnostics.append({"source": ident.source, "source_lines": [line], "dm1": decode_dm1(data)})
        if ident.pgn == TP_CM:
            if len(data) != 8:
                events.append({"kind": "invalid_cm_length", "source_line": line})
                continue
            control = data[0]
            pgn = int.from_bytes(data[5:8], "little")
            if control in (0x10, 0x20):
                length = int.from_bytes(data[1:3], "little")
                count = data[3]
                pf = (pgn >> 8) & 0xFF
                valid_destination = (control == 0x20 and ident.destination == 0xFF) or (
                    control == 0x10 and ident.destination != 0xFF
                )
                if (not valid_destination or not 9 <= length <= 1785
                        or count != (length + 6) // 7 or pgn > 0x3FFFF
                        or (pf < 0xF0 and pgn & 0xFF)
                        or (control == 0x20 and data[4] != 0xFF)
                        or (control == 0x10 and data[4] == 0)):
                    events.append({"kind": "invalid_transfer_announcement", "source_line": line})
                    continue
                assert ident.destination is not None
                key = (ident.source, ident.destination)
                if key in sessions:
                    old = sessions.pop(key)
                    events.append({"kind": "overlapping_sessions_dropped", "source_line": line,
                                   "previous_start_line": old.start_line})
                    continue
                if len(sessions) >= MAX_SESSIONS:
                    raise ValueError(f"more than {MAX_SESSIONS} simultaneous TP sessions")
                sessions[key] = _Transfer(
                    ident.source, ident.destination, pgn, length, count, line,
                    flow_control_observed=True if control == 0x10 else None,
                )
                events.append({"kind": "transfer_started", "source_line": line,
                               "mode": "bam" if control == 0x20 else "rts", "pgn": pgn})
            elif control == 0xFF:
                assert ident.destination is not None
                keys = [(ident.source, ident.destination), (ident.destination, ident.source)]
                matching = [key for key in keys if key in sessions and sessions[key].pgn == pgn]
                for key in matching:
                    del sessions[key]
                events.append({"kind": "abort_observed", "source_line": line,
                               "matching_sessions": len(matching)})
            elif control == 0x11:
                assert ident.destination is not None
                session = sessions.get((ident.destination, ident.source))
                if session is None or session.pgn != pgn:
                    events.append({"kind": "cts_without_observed_session", "source_line": line})
                elif data[3:5] != b"\xff\xff" or (data[1] and (
                    data[2] != session.next_sequence or data[2] + data[1] - 1 > session.packets
                )):
                    session.flow_control_observed = False
                    events.append({"kind": "unsupported_or_invalid_cts", "source_line": line})
                else:
                    session.window_first = data[2] if data[1] else None
                    session.window_last = data[2] + data[1] - 1 if data[1] else None
                    events.append({"kind": "cts_observed", "source_line": line,
                                   "packet_count": data[1], "next_packet": data[2]})
            elif control == 0x13:
                assert ident.destination is not None
                key = (ident.destination, ident.source, pgn)
                pending = pending_ack.get(key)
                if pending is None:
                    events.append({"kind": "ack_without_observed_transfer", "source_line": line})
                elif (int.from_bytes(data[1:3], "little") != pending[0].length
                      or data[3] != pending[0].packets or data[4] != 0xFF):
                    events.append({"kind": "ack_fields_mismatch", "source_line": line})
                else:
                    pending[1]["acknowledgement_not_verified"] = False
                    pending[1]["acknowledgement_line"] = line
                    del pending_ack[key]
                    events.append({"kind": "matching_ack_observed", "source_line": line})
            else:
                events.append({"kind": "cm_control_observed", "source_line": line,
                               "control": control, "pgn": pgn})
        elif ident.pgn == TP_DT:
            assert ident.destination is not None
            key = (ident.source, ident.destination)
            session = sessions.get(key)
            if session is None:
                events.append({"kind": "data_without_observed_session", "source_line": line})
                continue
            if len(data) != 8 or data[0] != session.next_sequence:
                del sessions[key]
                events.append({"kind": "invalid_data_sequence_or_length", "source_line": line,
                               "start_line": session.start_line})
                continue
            if session.destination != 0xFF and (
                session.window_first is None or session.window_last is None
                or not session.window_first <= data[0] <= session.window_last
            ):
                session.flow_control_observed = False
                events.append({"kind": "data_outside_observed_cts_window", "source_line": line,
                               "start_line": session.start_line})
            session.payload.extend(data[1:])
            session.lines.append(line)
            session.next_sequence += 1
            if data[0] == session.packets:
                payload = bytes(session.payload[:session.length])
                refs = [session.start_line, *session.lines]
                completion: dict[str, object] = {
                    "kind": "payload_reassembled", "source": session.source,
                    "destination": session.destination, "pgn": session.pgn,
                    "source_lines": refs, "payload_hex": payload.hex().upper(),
                    "flow_control_observed": session.flow_control_observed,
                    "acknowledgement_not_verified": True if session.destination != 0xFF else None,
                }
                events.append(completion)
                if session.destination != 0xFF:
                    key_ack = (session.source, session.destination, session.pgn)
                    if key_ack in pending_ack:
                        events.append({"kind": "prior_ack_unobserved",
                                       "source_line": line, "pgn": session.pgn})
                    elif len(pending_ack) >= MAX_SESSIONS:
                        raise ValueError(f"more than {MAX_SESSIONS} pending TP acknowledgements")
                    pending_ack[key_ack] = (session, completion)
                if session.pgn == DM1:
                    diagnostics.append({"source": session.source, "source_lines": refs,
                                        "dm1": decode_dm1(payload)})
                del sessions[key]
    incomplete = [{"source": item.source, "destination": item.destination, "pgn": item.pgn,
                   "start_line": item.start_line, "packets_observed": item.next_sequence - 1,
                   "packets_expected": item.packets} for item in sessions.values()]
    return {
        "schema_version": 1,
        "mode": "offline_capture",
        "source": source,
        "limitations": [
            "Capture completeness and source authenticity are not established.",
            "All selected extended identifiers are interpreted as J1939.",
            "Captured Rx and Tx frames are not separated in inventory or reassembly.",
            "Transport analysis supports sequential CTS windows only; timing is not validated.",
            "Unobserved or unsupported control traffic is not proof of device misbehavior.",
            "Observations are not vulnerability or compliance verdicts.",
            "DM1 conversion-method 1 SPNs are not decoded.",
        ],
        "frames": [record.to_dict() for record in frames],
        "inventory": inventory([record.frame for record in frames]),
        "transport_events": events,
        "incomplete_transfers": incomplete,
        "unacknowledged_transfers": [
            {"source": session.source, "destination": session.destination, "pgn": session.pgn,
             "start_line": session.start_line} for session, _ in pending_ack.values()
        ],
        "diagnostics": diagnostics,
        "timestamp_regression_lines": regressions,
    }
