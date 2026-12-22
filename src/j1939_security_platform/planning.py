"""Offline-only deterministic request-case preview."""

from .protocol import Frame, Identifier
from .simulation import REQUEST


def request_variants(pgn: int) -> list[tuple[str, bytes]]:
    if isinstance(pgn, bool) or not isinstance(pgn, int) or not 0 <= pgn <= 0x3FFFF:
        raise ValueError("requested PGN must be in the range 0x00000 through 0x3FFFF")
    if ((pgn >> 8) & 0xFF) < 0xF0 and pgn & 0xFF:
        raise ValueError("requested PDU1 PGN must have a zero low byte")
    payload = pgn.to_bytes(3, "little")
    variants = [
        ("valid_request", payload),
        ("empty_payload", b""),
        ("short_1", payload[:1]),
        ("short_2", payload[:2]),
        ("long_4", payload + b"\x00"),
        ("long_8", payload + b"\x00" * 5),
    ]
    for byte_index in range(3):
        for bit_index in range(8):
            mutated = bytearray(payload)
            mutated[byte_index] ^= 1 << bit_index
            variants.append((f"bit_flip_{byte_index}_{bit_index}", bytes(mutated)))
    return variants


def request_plan(source: int, destination: int, pgn: int) -> dict[str, object]:
    identifier = Identifier(6, REQUEST, source, destination)
    if not 0 <= source <= 0xFD:
        raise ValueError("request source must be in the range 0x00 through 0xFD")
    variants = request_variants(pgn)
    return {
        "schema_version": 1,
        "mode": "offline_preview",
        "generator": "request-mutations-v1",
        "parameters": {"source": source, "destination": destination, "requested_pgn": pgn},
        "limitations": [
            "Preview only; execution and hardware access are not implemented.",
            "Mutations may encode other, reserved or invalid PGNs.",
            "A preview does not authorize or establish safety of transmission.",
        ],
        "cases": [
            {
                "number": index,
                "strategy": strategy,
                "frame": Frame(identifier.to_can_id(), data).to_dict(),
            }
            for index, (strategy, data) in enumerate(variants, start=1)
        ],
    }
