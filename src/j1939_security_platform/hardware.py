"""Unqualified, receive-only hardware capture; there is no transmit API."""

import math
import re
import time
from collections.abc import Callable

from .analysis import analyze
from .capture import CaptureFrame
from .protocol import Frame

PCAN_BITRATES = {
    1_000_000, 800_000, 500_000, 250_000, 125_000, 100_000, 95_000,
    83_000, 50_000, 47_000, 33_000, 20_000, 10_000, 5_000,
}


def observe(
    interface: str, channel: str, bitrate: int | None, seconds: int,
    max_frames: int, acknowledge_risk: bool, confirm_listen_only: bool,
    record: Callable[[dict[str, object]], None] | None = None,
) -> dict[str, object]:
    if interface not in ("pcan", "socketcan"):
        raise ValueError("supported interfaces are pcan and socketcan")
    if not isinstance(channel, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", channel):
        raise ValueError("invalid channel")
    if isinstance(seconds, bool) or not isinstance(seconds, int) or not 1 <= seconds <= 60:
        raise ValueError("duration must be from 1 through 60 seconds")
    if isinstance(max_frames, bool) or not isinstance(max_frames, int) or not 1 <= max_frames <= 100_000:
        raise ValueError("max_frames must be from 1 through 100000")
    if acknowledge_risk is not True or confirm_listen_only is not True:
        raise ValueError("hardware risk and independently verified listen-only must both be acknowledged")
    if interface == "pcan" and (type(bitrate) is not int or bitrate not in PCAN_BITRATES):
        raise ValueError("PCAN requires a supported explicit bitrate")
    if interface == "socketcan" and bitrate is not None:
        raise ValueError("SocketCAN bitrate must be configured externally; omit --bitrate")
    try:
        import can
    except ImportError as exc:
        raise ValueError("hardware capture requires installing the project's [can] extra") from exc
    if interface == "pcan":
        from can.interfaces.pcan.basic import PCAN_CHANNEL_NAMES
        if channel not in PCAN_CHANNEL_NAMES or channel == "PCAN_NONEBUS":
            raise ValueError("unsupported PCAN channel")
    try:
        if interface == "pcan":
            bus = can.Bus(interface="pcan", channel=channel, bitrate=bitrate,
                          listen_only=True, auto_reset=False, receive_own_messages=False,
                          ignore_config=True, fd=False)
        else:
            bus = can.Bus(interface="socketcan", channel=channel, receive_own_messages=False,
                          local_loopback=False, ignore_config=True, fd=False)
    except can.CanError as exc:
        raise OSError(f"CAN adapter initialization failed: {exc}") from exc
    frames: list[CaptureFrame] = []
    counts = {"received": 0, "standard": 0, "remote": 0, "error": 0, "fd": 0, "tx_echo": 0}
    stop_reason = "duration"
    try:
        end = time.monotonic() + seconds
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0:
                break
            try:
                message = bus.recv(timeout=min(remaining, 0.1))
            except can.CanError as exc:
                raise OSError(f"CAN receive failed: {exc}") from exc
            if message is None:
                continue
            counts["received"] += 1
            if record is not None:
                record({
                    "sequence": counts["received"], "source_timestamp": message.timestamp,
                    "arbitration_id": message.arbitration_id, "data": bytes(message.data).hex().upper(),
                    "dlc": message.dlc, "extended": message.is_extended_id,
                    "remote": message.is_remote_frame, "error": message.is_error_frame,
                    "fd": message.is_fd, "rx": message.is_rx,
                })
            if message.is_error_frame:
                counts["error"] += 1
            elif message.is_remote_frame:
                counts["remote"] += 1
            elif message.is_fd:
                counts["fd"] += 1
            elif not message.is_rx:
                counts["tx_echo"] += 1
            elif not message.is_extended_id:
                counts["standard"] += 1
            else:
                if not math.isfinite(message.timestamp) or message.timestamp < 0:
                    raise ValueError("backend returned an invalid source timestamp")
                if message.dlc != len(message.data) or message.dlc > 8:
                    raise ValueError("backend returned an invalid Classical CAN DLC")
                frames.append(CaptureFrame(counts["received"], str(message.timestamp),
                                           channel, Frame(message.arbitration_id, bytes(message.data)), "Rx"))
            if counts["received"] >= max_frames:
                stop_reason = "frame_limit"
                break
    finally:
        try:
            bus.shutdown()
        except can.CanError as exc:
            raise OSError(f"CAN shutdown failed: {exc}") from exc
    if not frames:
        raise ValueError("no extended Classical CAN data frames were captured")
    source: dict[str, object] = {
        "interface": interface, "channel": channel, "bitrate_requested": bitrate,
        "counts": counts, "stop_reason": stop_reason,
        "driver_dropped_frames": None,
        "listen_only": "operator attested; not verified by software",
        "source_mode_assertion": "hardware",
    }
    report = analyze(frames, source)
    report["mode"] = "hardware_passive"
    report["limitations"].extend([
        "Hardware backend is not bench-qualified; driver drops are unknown.",
        "An application receive-only API does not prove that the controller emits no bits.",
        "Driver receive calls can delay cancellation and duration limits.",
    ])
    return report
