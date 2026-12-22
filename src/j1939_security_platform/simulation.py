"""Synthetic traffic and conservative inventory; no bus access."""

from collections import Counter

from .protocol import Frame, Identifier, decode_name

ADDRESS_CLAIM = 0xEE00
REQUEST = 0xEA00
TP_CM = 0xEC00
TP_DT = 0xEB00


def synthetic_frames() -> list[Frame]:
    source = 0x80
    name = 0x8000000000200001
    payload = bytes(range(17))
    frames = [
        Frame(Identifier(6, ADDRESS_CLAIM, source, 0xFF).to_can_id(), name.to_bytes(8, "little")),
        Frame(Identifier(6, REQUEST, 0xF9, 0xFF).to_can_id(), b"\x00\xee\x00"),
        Frame(Identifier(6, 0xFECA, source, None).to_can_id(), b"\x00\x00\xff\xff\xff\xff\xff\xff"),
        Frame(Identifier(7, TP_CM, source, 0xFF).to_can_id(), b"\x20\x11\x00\x03\xff\xec\xfe\x00"),
    ]
    for offset in range(0, len(payload), 7):
        data = bytes([offset // 7 + 1]) + payload[offset : offset + 7].ljust(7, b"\xff")
        frames.append(Frame(Identifier(7, TP_DT, source, 0xFF).to_can_id(), data))
    return frames


def inventory(frames: list[Frame]) -> dict[str, object]:
    pgns: Counter[int] = Counter()
    sources: Counter[int] = Counter()
    claims: list[dict[str, object]] = []
    issues: list[dict[str, object]] = []
    for index, frame in enumerate(frames, start=1):
        identifier = Identifier.from_can_id(frame.can_id)
        pgns[identifier.pgn] += 1
        sources[identifier.source] += 1
        if identifier.pgn == ADDRESS_CLAIM:
            if len(frame.data) != 8:
                issues.append({"frame": index, "kind": "invalid_address_claim_length"})
            else:
                claims.append({
                    "frame": index,
                    "source": identifier.source,
                    "name_hex": frame.data.hex().upper(),
                    "name": decode_name(frame.data),
                })
    return {
        "frame_count": len(frames),
        "pgn_counts": [{"pgn": pgn, "count": count} for pgn, count in sorted(pgns.items())],
        "source_counts": [
            {"source": source, "count": count} for source, count in sorted(sources.items())
        ],
        "address_claims": claims,
        "observations": issues,
    }


def simulation_report() -> dict[str, object]:
    frames = synthetic_frames()
    return {
        "schema_version": 1,
        "mode": "simulation",
        "limitations": [
            "Synthetic data only; no hardware was opened.",
            "Transport sessions and diagnostic payloads are not decoded.",
            "Inventory is descriptive and is not a security assessment.",
        ],
        "frames": [frame.to_dict() for frame in frames],
        "inventory": inventory(frames),
    }
