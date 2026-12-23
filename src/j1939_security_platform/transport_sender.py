"""Strict sender-side state for a reviewed, well-formed directed TP transfer."""

from .planning import request_variants
from .protocol import Frame, Identifier
from .simulation import TP_CM, TP_DT


class DirectedTransfer:
    """Track CTS windows and acknowledgement; never perform I/O or schedule frames."""

    def __init__(self, frames: tuple[Frame, ...]) -> None:
        if not frames:
            raise ValueError("transfer must include an RTS")
        rts = frames[0]
        ident = Identifier.from_can_id(rts.can_id)
        if (ident.pgn != TP_CM or ident.destination is None
                or ident.destination > 0xFD or ident.source > 0xFD
                or ident.source == ident.destination or len(rts.data) != 8
                or rts.data[0] != 0x10):
            raise ValueError("transfer must start with a directed RTS")
        length = int.from_bytes(rts.data[1:3], "little")
        packets, window = rts.data[3:5]
        pgn = int.from_bytes(rts.data[5:8], "little")
        request_variants(pgn)
        if (not 9 <= length <= 1785 or packets != (length + 6) // 7
                or not 1 <= window <= packets or len(frames) != packets + 1):
            raise ValueError("invalid transfer size, packet count, or window")
        for sequence, frame in enumerate(frames[1:], 1):
            packet_id = Identifier.from_can_id(frame.can_id)
            if (packet_id.pgn != TP_DT or packet_id.source != ident.source
                    or packet_id.destination != ident.destination or len(frame.data) != 8
                    or frame.data[0] != sequence):
                raise ValueError("data frames must match the RTS and be sequential")
        self._frames = frames
        self._source = ident.source
        self._target = ident.destination
        self._pgn = pgn
        self._length = length
        self._packets = packets
        self._max_window = window
        self._next = 1
        self._window_end = 0
        self.state = "ready"

    def start(self) -> Frame:
        if self.state != "ready":
            raise ValueError("transfer has already started")
        self.state = "awaiting_cts"
        return self._frames[0]

    def accept_control(self, frame: Frame) -> bool:
        """Return False for another session; reject invalid matching controls."""
        ident = Identifier.from_can_id(frame.can_id)
        if (ident.pgn != TP_CM or ident.source != self._target
                or ident.destination != self._source):
            return False
        data = frame.data
        if len(data) != 8:
            raise ValueError("malformed control from the target")
        if int.from_bytes(data[5:8], "little") != self._pgn:
            return False
        if self.state in ("ready", "complete", "aborted"):
            raise ValueError("control received outside an active transfer")
        if data[0] == 0xFF:
            self.state = "aborted"
            return True
        if data[0] == 0x11:
            if self.state != "awaiting_cts" or data[3:5] != b"\xff\xff":
                raise ValueError("unexpected or malformed CTS")
            count, first = data[1:3]
            if first != self._next or count > self._max_window or (
                count and first + count - 1 > self._packets
            ):
                raise ValueError("CTS window does not match the reviewed transfer")
            if count:
                self._window_end = first + count - 1
                self.state = "sending"
            return True
        if data[0] == 0x13:
            if (self.state != "awaiting_ack"
                    or int.from_bytes(data[1:3], "little") != self._length
                    or data[3] != self._packets or data[4] != 0xFF):
                raise ValueError("unexpected or malformed end acknowledgement")
            self.state = "complete"
            return True
        raise ValueError("unexpected control for the transfer")

    def next_packet(self) -> Frame:
        if self.state != "sending":
            raise ValueError("no packet is authorized by the current CTS")
        frame = self._frames[self._next]
        self._next += 1
        if self._next > self._packets:
            self.state = "awaiting_ack"
        elif self._next > self._window_end:
            self.state = "awaiting_cts"
        return frame
