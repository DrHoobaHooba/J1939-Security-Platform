"""Reproducible, bounded payload mutations for operator-supplied PGNs."""

from .cases import Case, Step
from .protocol import Frame, Identifier


def payload_cases(
    source: int, target: int, pgn: int, payload: bytes, seed: int, count: int,
) -> list[Case]:
    if type(source) is not int or type(target) is not int or not 0 <= source <= 0xFD \
            or not 0 <= target <= 0xFD or source == target:
        raise ValueError("source and target must be distinct addresses from 0 to 253")
    if type(pgn) is not int or not 0 <= pgn <= 0x3FFFF:
        raise ValueError("payload PGN must be an 18-bit integer")
    destination = target if ((pgn >> 8) & 0xFF) < 0xF0 else None
    identifier = Identifier(6, pgn, source, destination)
    if not isinstance(payload, bytes) or not 1 <= len(payload) <= 8:
        raise ValueError("payload template must contain 1 through 8 bytes")
    if type(seed) is not int or not 0 <= seed <= 0xFFFFFFFF:
        raise ValueError("seed must be an integer from 0 to 4294967295")
    if type(count) is not int or not 1 <= count <= 256:
        raise ValueError("mutation count must be from 1 to 256")
    state = seed or 0x6D2B79F5

    def draw() -> int:
        nonlocal state
        state ^= (state << 13) & 0xFFFFFFFF
        state ^= state >> 17
        state ^= (state << 5) & 0xFFFFFFFF
        return state

    result: list[Case] = []
    for index in range(count):
        data = bytearray(payload)
        position = draw() % len(data)
        strategy = ("bit_flip", "boundary", "length", "byte_xor")[index % 4]
        if strategy == "bit_flip":
            data[position] ^= 1 << (draw() % 8)
        elif strategy == "boundary":
            data[position] = (0, 1, 0x7F, 0x80, 0xFE, 0xFF)[draw() % 6]
        elif strategy == "length":
            data = data[:-1] if len(data) == 8 or draw() & 1 else data + b"\x00"
        else:
            data[position] ^= (draw() % 255) + 1
        if data == payload:
            data[position] ^= 1
        result.append(Case(
            f"payload.{index + 1:04d}.{strategy}", "payload",
            f"Seeded {strategy} mutation at byte {position}",
            (Step(0, Frame(identifier.to_can_id(), bytes(data))),),
        ))
    return result
