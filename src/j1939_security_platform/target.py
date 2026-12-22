"""A deliberately limited, in-memory J1939 target model."""

from dataclasses import dataclass, field

from .diagnostics import decode_dm1
from .planning import request_variants
from .protocol import Frame, Identifier, decode_name
from .simulation import ADDRESS_CLAIM, REQUEST, TP_CM, TP_DT

TIMEOUT_MS = 1250
MAX_SESSIONS = 8


@dataclass
class _Session:
    pgn: int
    length: int
    packets: int
    window: int
    updated_ms: int
    next_sequence: int = 1
    received: bytearray = field(default_factory=bytearray)


class SyntheticTarget:
    """Exercise campaign mechanics, not J1939 conformance or real device behavior."""

    def __init__(self, address: int, supported_pgn: int) -> None:
        Identifier(6, REQUEST, address, 0xFF)
        if address > 0xFD:
            raise ValueError("target address must be in the range 0x00 through 0xFD")
        request_variants(supported_pgn)
        self.address = address
        self.supported_pgn = supported_pgn
        self._sessions: dict[tuple[int, int], _Session] = {}
        self._now_ms = 0

    @property
    def open_sessions(self) -> int:
        return len(self._sessions)

    def _response(self, destination: int, data: bytes) -> dict[str, object]:
        frame = Frame(Identifier(7, TP_CM, self.address, destination).to_can_id(), data)
        return {"kind": "synthetic_response", "frame": frame.to_dict()}

    def process(self, frame: Frame, now_ms: int) -> list[dict[str, object]]:
        if isinstance(now_ms, bool) or not isinstance(now_ms, int) or now_ms < self._now_ms:
            raise ValueError("synthetic time must be a nondecreasing integer")
        self._now_ms = now_ms
        events: list[dict[str, object]] = []
        expired = [key for key, session in self._sessions.items()
                   if now_ms - session.updated_ms > TIMEOUT_MS]
        for key in sorted(expired):
            del self._sessions[key]
            events.append({"kind": "session_timeout", "source": key[0], "destination": key[1]})

        ident = Identifier.from_can_id(frame.can_id)
        if ident.destination is not None and ident.destination not in (self.address, 0xFF):
            return events + [{"kind": "not_addressed_to_target"}]
        if ident.pgn == REQUEST:
            if len(frame.data) != 3:
                return events + [{"kind": "invalid_request_length"}]
            requested = int.from_bytes(frame.data, "little")
            if requested != self.supported_pgn:
                return events + [{"kind": "request_not_supported_by_model", "pgn": requested}]
            dest = ident.source if ((requested >> 8) & 0xFF) < 0xF0 else None
            response = Frame(Identifier(6, requested, self.address, dest).to_can_id(), bytes(8))
            return events + [{"kind": "request_supported_by_model"},
                             {"kind": "synthetic_response", "frame": response.to_dict()}]
        if ident.pgn == TP_CM:
            return events + self._control(ident, frame.data, now_ms)
        if ident.pgn == TP_DT:
            return events + self._data(ident, frame.data, now_ms)
        if ident.pgn == ADDRESS_CLAIM:
            if len(frame.data) != 8:
                return events + [{"kind": "invalid_address_claim_length"}]
            return events + [{"kind": "address_claim_observed", "source": ident.source,
                              "same_address_as_target": ident.source == self.address,
                              "name": decode_name(frame.data)}]
        if ident.pgn == 0xFECA:
            return events + [{"kind": "dm1_observed", "dm1": decode_dm1(frame.data)}]
        return events + [{"kind": "ignored_by_model"}]

    def _control(self, ident: Identifier, data: bytes, now_ms: int) -> list[dict[str, object]]:
        assert ident.destination is not None
        if len(data) != 8:
            return [{"kind": "invalid_cm_length"}]
        key = (ident.source, ident.destination)
        control = data[0]
        pgn = int.from_bytes(data[5:8], "little")
        if control == 0xFF:
            session = self._sessions.get(key)
            if session is None or session.pgn != pgn:
                return [{"kind": "abort_without_matching_session"}]
            del self._sessions[key]
            return [{"kind": "session_aborted"}]
        if control not in (0x10, 0x20):
            return [{"kind": "unknown_cm_control", "control": control}]
        if (control == 0x10 and ident.destination != self.address) or (
            control == 0x20 and ident.destination != 0xFF
        ):
            return [{"kind": "invalid_cm_destination"}]
        length = int.from_bytes(data[1:3], "little")
        packets, window = data[3], data[4]
        pf = (pgn >> 8) & 0xFF
        if not 9 <= length <= 1785 or packets != (length + 6) // 7:
            return [{"kind": "invalid_transfer_size"}]
        if pgn > 0x3FFFF or (pf < 0xF0 and pgn & 0xFF):
            return [{"kind": "invalid_transported_pgn"}]
        if (control == 0x20 and window != 0xFF) or (control == 0x10 and window == 0):
            return [{"kind": "invalid_cm_window_or_reserved"}]
        if key in self._sessions:
            return [{"kind": "overlapping_session"}]
        if len(self._sessions) >= MAX_SESSIONS:
            return [{"kind": "session_limit"}]
        self._sessions[key] = _Session(pgn, length, packets, window, now_ms)
        events: list[dict[str, object]] = [{"kind": "session_started", "mode": "bam" if control == 0x20 else "rts"}]
        if control == 0x10:
            cts = bytes([0x11, min(window, packets), 1, 0xFF, 0xFF]) + data[5:8]
            events.append(self._response(ident.source, cts))
        return events

    def _data(self, ident: Identifier, data: bytes, now_ms: int) -> list[dict[str, object]]:
        assert ident.destination is not None
        key = (ident.source, ident.destination)
        session = self._sessions.get(key)
        if session is None:
            return [{"kind": "data_without_session"}]
        if len(data) != 8:
            del self._sessions[key]
            return [{"kind": "invalid_dt_length", "session_closed": True}]
        if data[0] != session.next_sequence:
            expected = session.next_sequence
            del self._sessions[key]
            return [{"kind": "invalid_sequence", "expected": expected,
                     "observed": data[0], "session_closed": True}]
        session.received.extend(data[1:])
        session.next_sequence += 1
        session.updated_ms = now_ms
        if data[0] != session.packets:
            events: list[dict[str, object]] = [{"kind": "data_accepted", "sequence": data[0]}]
            if ident.destination != 0xFF and data[0] % session.window == 0:
                remaining = session.packets - data[0]
                cts = bytes([0x11, min(session.window, remaining), session.next_sequence, 0xFF, 0xFF])
                events.append(self._response(ident.source, cts + session.pgn.to_bytes(3, "little")))
            return events
        del self._sessions[key]
        events = [{"kind": "transfer_completed", "pgn": session.pgn,
                   "payload_hex": bytes(session.received[:session.length]).hex().upper()}]
        if ident.destination != 0xFF:
            ack = bytes([0x13, session.length & 0xFF, session.length >> 8,
                         session.packets, 0xFF]) + session.pgn.to_bytes(3, "little")
            events.append(self._response(ident.source, ack))
        return events
