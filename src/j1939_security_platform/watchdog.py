"""Independent, bounded receive watchdog for an explicitly selected target stream."""

import math
import sys
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

from .monitor import HealthMonitor
from .protocol import Frame, Identifier
from .simulation import REQUEST, TP_CM

MAX_RECEIVED = 10_000
MAX_PENDING = 1024
MAX_WORKER_STALL = 0.5


@dataclass(frozen=True)
class ObservedFrame:
    sequence: int
    frame: Frame


class ReceiveWatchdog:
    def __init__(
        self, bus, can_module, source: int, target: int, baseline_pgn: int,
        heartbeat_pgn: int, heartbeat_gap_ms: int,
        record: Callable[[dict[str, object]], None],
    ) -> None:
        Identifier(6, REQUEST, source, target)
        if source > 0xFD or target > 0xFD or source == target:
            raise ValueError("watchdog source and target must be distinct addresses from 0 to 253")
        HealthMonitor(target, heartbeat_pgn, heartbeat_gap_ms)
        HealthMonitor(target, baseline_pgn, heartbeat_gap_ms)
        if type(heartbeat_gap_ms) is not int or not 500 <= heartbeat_gap_ms <= 5000:
            raise ValueError("heartbeat gap must be from 500 to 5000 ms")
        self._bus = bus
        self._can = can_module
        self._source = source
        self._target = target
        self._baseline_pgn = baseline_pgn
        self._heartbeat_pgn = heartbeat_pgn
        self._gap = heartbeat_gap_ms / 1000
        self._record = record
        self._condition = threading.Condition()
        self._stop = threading.Event()
        self._pending: deque[ObservedFrame] = deque()
        self._failure: str | None = None
        self._received = 0
        self._last_progress = time.monotonic()
        self._last_heartbeat: float | None = None
        self._armed = False
        self._thread = threading.Thread(target=self._run, name="j1939-receive-watchdog", daemon=True)

    @property
    def received(self) -> int:
        with self._condition:
            return self._received

    def start(self) -> None:
        self._thread.start()

    def _fail(self, reason: str) -> None:
        with self._condition:
            if self._failure is None:
                self._failure = reason
            self._condition.notify_all()

    def _check_gap_locked(self, now: float) -> None:
        if (self._armed and self._last_heartbeat is not None
                and now - self._last_heartbeat > self._gap):
            raise TimeoutError("configured target stream became stale")

    def _run(self) -> None:
        try:
            while not self._stop.is_set():
                with self._condition:
                    self._last_progress = time.monotonic()
                    if self._received >= MAX_RECEIVED:
                        raise ValueError("receive-frame budget reached")
                    self._check_gap_locked(self._last_progress)
                if self._bus.state != self._can.BusState.ACTIVE:
                    raise ValueError(f"backend does not report active state: {self._bus.state}")
                message = self._bus.recv(timeout=0.1)
                now = time.monotonic()
                if self._stop.is_set():
                    break
                if message is None:
                    with self._condition:
                        self._last_progress = now
                        self._check_gap_locked(now)
                        self._condition.notify_all()
                    continue
                if not math.isfinite(message.timestamp):
                    raise ValueError("backend returned an invalid timestamp")
                try:
                    self._record({
                        "kind": "rx", "arbitration_id": message.arbitration_id,
                        "timestamp": message.timestamp, "data": bytes(message.data).hex().upper(),
                        "dlc": message.dlc, "extended": message.is_extended_id,
                        "rx": message.is_rx, "remote": message.is_remote_frame,
                        "error": message.is_error_frame, "fd": message.is_fd,
                    })
                except Exception as exc:
                    raise ValueError(f"receive evidence journal failed: {exc}") from exc
                with self._condition:
                    self._received += 1
                    self._last_progress = now
                    sequence = self._received
                    self._check_gap_locked(now)
                if message.is_error_frame:
                    raise ValueError("CAN error frame observed")
                if message.is_fd:
                    raise ValueError("CAN FD traffic is outside the active execution scope")
                if message.is_rx and message.is_extended_id:
                    ident = Identifier.from_can_id(message.arbitration_id)
                    if ident.source == self._source:
                        raise ValueError("tester source address observed on the bus")
                    if not message.is_remote_frame:
                        if message.dlc != len(message.data) or len(message.data) > 8:
                            raise ValueError("backend returned an invalid Classical CAN DLC")
                        if ident.source == self._target:
                            with self._condition:
                                if ident.pgn == self._heartbeat_pgn:
                                    self._last_heartbeat = now
                                if ident.pgn in (self._baseline_pgn, TP_CM):
                                    if len(self._pending) >= MAX_PENDING:
                                        raise ValueError("watchdog pending-frame budget reached")
                                    frame = Frame(message.arbitration_id, bytes(message.data))
                                    self._pending.append(ObservedFrame(sequence, frame))
                                self._condition.notify_all()
                with self._condition:
                    self._condition.notify_all()
        except (self._can.CanError, OSError, ValueError) as exc:
            self._fail(f"{type(exc).__name__}: {exc}")
        finally:
            if not self._stop.is_set():
                exception = sys.exc_info()[1]
                self._fail(f"receive watchdog stopped unexpectedly: {exception}")

    def check(self) -> None:
        with self._condition:
            now = time.monotonic()
            if self._failure is not None:
                raise RuntimeError(f"receive watchdog: {self._failure}")
            if not self._thread.is_alive() or now - self._last_progress > MAX_WORKER_STALL:
                raise RuntimeError("receive watchdog is not making progress")
            if (self._armed and self._last_heartbeat is not None
                    and now - self._last_heartbeat > self._gap):
                raise RuntimeError("configured target stream became stale")

    def await_heartbeat(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        with self._condition:
            while self._last_heartbeat is None:
                self.check()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("configured target stream was not observed")
                self._condition.wait(min(remaining, 0.05))
            self._armed = True
        self.check()

    def mark(self) -> int:
        with self._condition:
            self.check()
            return self._received

    def wait_for(
        self, after: int, predicate: Callable[[Frame], bool], timeout: float,
    ) -> ObservedFrame | None:
        deadline = time.monotonic() + timeout
        with self._condition:
            while True:
                self.check()
                while self._pending:
                    item = self._pending.popleft()
                    if item.sequence > after and predicate(item.frame):
                        return item
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._condition.wait(min(remaining, 0.05))

    def pause(self, seconds: float) -> None:
        deadline = time.monotonic() + seconds
        with self._condition:
            while True:
                self.check()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                self._condition.wait(min(remaining, 0.05))

    def request_stop(self) -> None:
        self._stop.set()
        with self._condition:
            self._condition.notify_all()

    def join(self, timeout: float = 1.0) -> bool:
        self._thread.join(timeout)
        return not self._thread.is_alive()
