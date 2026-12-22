"""Classical CAN identifiers and address-claim identity."""

from dataclasses import dataclass


def _integer(name: str, value: int, maximum: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise ValueError(f"{name} must be an integer from 0 to {maximum}")


@dataclass(frozen=True)
class Identifier:
    priority: int
    pgn: int
    source: int
    destination: int | None

    def __post_init__(self) -> None:
        _integer("priority", self.priority, 7)
        _integer("pgn", self.pgn, 0x3FFFF)
        _integer("source", self.source, 0xFF)
        pf = (self.pgn >> 8) & 0xFF
        if pf < 0xF0:
            if self.pgn & 0xFF:
                raise ValueError("PDU1 PGN must have a zero low byte")
            if self.destination is None:
                raise ValueError("PDU1 requires a destination address")
            _integer("destination", self.destination, 0xFF)
        elif self.destination is not None:
            raise ValueError("PDU2 does not have a destination address")

    @classmethod
    def from_can_id(cls, can_id: int) -> "Identifier":
        _integer("CAN identifier", can_id, 0x1FFFFFFF)
        priority = (can_id >> 26) & 0x7
        pf = (can_id >> 16) & 0xFF
        ps = (can_id >> 8) & 0xFF
        pgn = (can_id >> 8) & 0x3FFFF
        if pf < 0xF0:
            return cls(priority, pgn & 0x3FF00, can_id & 0xFF, ps)
        return cls(priority, pgn, can_id & 0xFF, None)

    def to_can_id(self) -> int:
        ps = self.destination if self.destination is not None else self.pgn & 0xFF
        return (self.priority << 26) | ((self.pgn & 0x3FF00) << 8) | (ps << 8) | self.source


@dataclass(frozen=True)
class Frame:
    can_id: int
    data: bytes

    def __post_init__(self) -> None:
        Identifier.from_can_id(self.can_id)
        if not isinstance(self.data, bytes) or len(self.data) > 8:
            raise ValueError("Classical CAN data must be bytes of length 0 through 8")

    def to_dict(self) -> dict[str, object]:
        identifier = Identifier.from_can_id(self.can_id)
        return {
            "can_id": f"{self.can_id:08X}",
            "extended": True,
            "data": self.data.hex().upper(),
            "pgn": identifier.pgn,
            "priority": identifier.priority,
            "source": identifier.source,
            "destination": identifier.destination,
        }


def decode_name(data: bytes) -> dict[str, int | bool]:
    if not isinstance(data, bytes) or len(data) != 8:
        raise ValueError("J1939 NAME must contain exactly 8 bytes")
    value = int.from_bytes(data, "little")
    return {
        "identity_number": value & 0x1FFFFF,
        "manufacturer_code": (value >> 21) & 0x7FF,
        "ecu_instance": (value >> 32) & 0x7,
        "function_instance": (value >> 35) & 0x1F,
        "function": (value >> 40) & 0xFF,
        "reserved": (value >> 48) & 1,
        "vehicle_system": (value >> 49) & 0x7F,
        "vehicle_system_instance": (value >> 56) & 0xF,
        "industry_group": (value >> 60) & 0x7,
        "arbitrary_address_capable": bool((value >> 63) & 1),
    }
