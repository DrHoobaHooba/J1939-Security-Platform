"""Deterministic, bounded J1939 request and transport test scenarios."""

from dataclasses import dataclass

from .planning import request_variants
from .protocol import Frame, Identifier
from .simulation import ADDRESS_CLAIM, REQUEST, TP_CM, TP_DT


@dataclass(frozen=True)
class Step:
    advance_ms: int
    frame: Frame | None


@dataclass(frozen=True)
class Case:
    case_id: str
    category: str
    description: str
    steps: tuple[Step, ...]


def generate_cases(source: int, target: int, pgn: int) -> list[Case]:
    Identifier(6, REQUEST, source, target)
    if source > 0xFD or target > 0xFD or source == target:
        raise ValueError("source and target must be distinct addresses from 0x00 through 0xFD")
    variants = request_variants(pgn)

    def frame(message_pgn: int, destination: int, data: bytes) -> Frame:
        priority = 6 if message_pgn == REQUEST else 7
        return Frame(Identifier(priority, message_pgn, source, destination).to_can_id(), data)

    def step(message_pgn: int, destination: int, data: bytes, delay: int = 0) -> Step:
        return Step(delay, frame(message_pgn, destination, data))

    cases = [
        Case(
            f"request.{name}", "request", f"Request payload: {name}",
            (step(REQUEST, target, payload),),
        )
        for name, payload in variants
    ]
    transported_pgn = pgn.to_bytes(3, "little")

    def cm(control: int, length: int, count: int, window: int = 0xFF) -> bytes:
        return bytes([control, length & 0xFF, length >> 8, count, window]) + transported_pgn

    def dt(sequence: int, fill: int = 0x41) -> bytes:
        return bytes([sequence]) + bytes([fill]) * 7

    rts = cm(0x10, 9, 2, 2)
    bam = cm(0x20, 9, 2)
    abort = b"\xff\x01\xff\xff\xff" + transported_pgn
    scenarios: list[tuple[str, str, tuple[Step, ...]]] = [
        ("rts_complete", "Directed two-packet transfer", (
            step(TP_CM, target, rts), step(TP_DT, target, dt(1)), step(TP_DT, target, dt(2)),
        )),
        ("bam_complete", "Broadcast two-packet transfer", (
            step(TP_CM, 0xFF, bam), step(TP_DT, 0xFF, dt(1)), step(TP_DT, 0xFF, dt(2)),
        )),
        ("rts_short_cm", "Truncated connection management", (step(TP_CM, target, rts[:7]),)),
        ("rts_zero_length", "Zero announced transfer length", (step(TP_CM, target, cm(0x10, 0, 0, 1)),)),
        ("rts_single_frame_length", "Length below multi-packet range", (step(TP_CM, target, cm(0x10, 8, 2, 2)),)),
        ("rts_oversized_length", "Length above multi-packet limit", (step(TP_CM, target, cm(0x10, 1786, 255, 2)),)),
        ("rts_maximum_transfer", "Maximum-length directed transfer", (
            step(TP_CM, target, cm(0x10, 1785, 255, 255)),
            *(step(TP_DT, target, dt(sequence)) for sequence in range(1, 256)),
        )),
        ("rts_packet_count_zero", "Zero advertised packet count", (step(TP_CM, target, cm(0x10, 9, 0, 2)),)),
        ("rts_packet_count_mismatch", "Packet count disagrees with length", (step(TP_CM, target, cm(0x10, 9, 3, 3)),)),
        ("rts_zero_window", "Zero maximum packets per CTS", (step(TP_CM, target, cm(0x10, 9, 2, 0)),)),
        ("bam_wrong_destination", "BAM sent to a specific destination", (step(TP_CM, target, bam),)),
        ("rts_global_destination", "RTS sent to the global destination", (step(TP_CM, 0xFF, rts),)),
        ("bam_bad_reserved", "BAM reserved field changed", (step(TP_CM, 0xFF, cm(0x20, 9, 2, 0)),)),
        ("invalid_transported_pgn", "Transported PGN exceeds the 18-bit range", (
            step(TP_CM, target, rts[:5] + b"\x00\x00\x04"),
        )),
        ("data_without_session", "Data packet without an active session", (step(TP_DT, target, dt(1)),)),
        ("data_zero_sequence", "First packet has sequence zero", (step(TP_CM, target, rts), step(TP_DT, target, dt(0)))),
        ("data_skipped_sequence", "First packet starts at sequence two", (step(TP_CM, target, rts), step(TP_DT, target, dt(2)))),
        ("data_duplicate", "Duplicate first packet", (step(TP_CM, target, rts), step(TP_DT, target, dt(1)), step(TP_DT, target, dt(1)))),
        ("data_short", "Truncated data packet", (step(TP_CM, target, rts), step(TP_DT, target, b"\x01\x41"))),
        ("session_overlap", "Second RTS before completing the first", (step(TP_CM, target, rts), step(TP_CM, target, rts))),
        ("session_abort", "Sender aborts an active session", (step(TP_CM, target, rts), step(TP_CM, target, abort), step(TP_DT, target, dt(1)))),
        ("session_timeout", "Delayed data after simulated timeout", (step(TP_CM, target, rts), step(TP_DT, target, dt(1), 1500))),
        ("unknown_control", "Unknown connection-management control", (step(TP_CM, target, b"\x7f" + rts[1:]),)),
    ]
    cases.extend(Case(f"tp.{name}", "transport", description, steps)
                 for name, description, steps in scenarios)
    for field_index in range(8):
        for bit in range(8):
            changed_cm = bytearray(rts)
            changed_cm[field_index] ^= 1 << bit
            cases.append(Case(
                f"tp.cm_bit_{field_index}_{bit}", "transport",
                f"Flip bit {bit} in RTS byte {field_index}",
                (step(TP_CM, target, bytes(changed_cm)),),
            ))
            changed_dt = bytearray(dt(1))
            changed_dt[field_index] ^= 1 << bit
            cases.append(Case(
                f"tp.dt_bit_{field_index}_{bit}", "transport",
                f"Flip bit {bit} in the first TP data packet byte {field_index}",
                (step(TP_CM, target, rts), step(TP_DT, target, bytes(changed_dt))),
            ))
    claims = [
        ("empty", b""),
        ("short", b"\x00" * 7),
        ("zero_name", b"\x00" * 8),
        ("all_ones_name", b"\xff" * 8),
        ("synthetic_name", b"\x01\x00\x20\x00\x00\x00\x00\x80"),
    ]
    for name, payload in claims:
        cases.append(Case(f"claim.{name}", "address_claim", f"Address claim: {name}",
                          (step(ADDRESS_CLAIM, 0xFF, payload),)))
    collision = Frame(Identifier(6, ADDRESS_CLAIM, target, 0xFF).to_can_id(), b"\x00" * 8)
    cases.append(Case("claim.same_address", "address_claim", "Competing claim of target address",
                      (Step(0, collision),)))
    for name, payload in [
        ("empty", b""),
        ("short_lamp", b"\x00"),
        ("no_dtc", b"\x00\x00\x00\x00\x00\x00\xff\xff"),
        ("modern_dtc", b"\x00\x00\x01\x00\x00\x02\xff\xff"),
        ("legacy_dtc", b"\x00\x00\x01\x00\x00\x82\xff\xff"),
        ("truncated_dtc", b"\x00\x00\x01"),
    ]:
        diagnostic = Frame(Identifier(6, 0xFECA, source, None).to_can_id(), payload)
        cases.append(Case(f"dm1.{name}", "diagnostics", f"DM1 payload: {name}",
                          (Step(0, diagnostic),)))
    return cases
