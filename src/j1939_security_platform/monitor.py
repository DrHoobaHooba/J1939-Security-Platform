"""Bounded observation of an explicitly configured stream and bus errors."""

from .protocol import Frame, Identifier


class HealthMonitor:
    def __init__(self, source: int, pgn: int, max_gap_ms: int) -> None:
        if type(source) is not int or not 0 <= source <= 0xFD:
            raise ValueError("monitor source must be from 0 to 253")
        if type(pgn) is not int or not 0 <= pgn <= 0x3FFFF:
            raise ValueError("monitor PGN must be an 18-bit integer")
        if ((pgn >> 8) & 0xFF) < 0xF0 and pgn & 0xFF:
            raise ValueError("monitor PDU1 PGN must have a zero low byte")
        if type(max_gap_ms) is not int or not 1 <= max_gap_ms <= 3_600_000:
            raise ValueError("monitor gap must be from 1 to 3600000 milliseconds")
        self.source = source
        self.pgn = pgn
        self.max_gap_ms = max_gap_ms
        self.last_seen_ms: int | None = None
        self.bus_errors = 0
        self._now_ms = 0

    def _time(self, now_ms: int) -> None:
        if type(now_ms) is not int or now_ms < self._now_ms:
            raise ValueError("monitor time must be a nondecreasing integer")
        self._now_ms = now_ms

    def observe(self, frame: Frame, now_ms: int) -> None:
        self._time(now_ms)
        ident = Identifier.from_can_id(frame.can_id)
        if ident.source == self.source and ident.pgn == self.pgn:
            self.last_seen_ms = now_ms

    def bus_error(self, now_ms: int) -> None:
        self._time(now_ms)
        self.bus_errors += 1

    def snapshot(self, now_ms: int) -> dict[str, object]:
        self._time(now_ms)
        if self.last_seen_ms is None:
            state = "not_observed"
        elif now_ms - self.last_seen_ms > self.max_gap_ms:
            state = "stale"
        else:
            state = "observed"
        return {"stream_state": state, "last_seen_ms": self.last_seen_ms,
                "bus_errors": self.bus_errors,
                "abort_recommended": self.bus_errors > 0 or state != "observed"}
