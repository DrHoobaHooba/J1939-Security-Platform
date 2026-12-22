"""Strict, bounded reader for a documented candump text subset."""

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from .protocol import Frame

MAX_BYTES = 16 * 1024 * 1024
MAX_LINES = 100_000
MAX_LINE_LENGTH = 1024
_LINE = re.compile(
    r"^\((?P<time>\d+(?:\.\d+)?)\)\s+(?P<channel>[A-Za-z0-9_.-]+)\s+"
    r"(?P<id>[0-9A-Fa-f]{3}|[0-9A-Fa-f]{8})#(?P<data>[0-9A-Fa-f]*)$"
)


@dataclass(frozen=True)
class CaptureFrame:
    line: int
    timestamp: str
    channel: str
    frame: Frame

    def to_dict(self) -> dict[str, object]:
        return {"source_line": self.line, "source_timestamp": self.timestamp,
                "channel": self.channel, "frame": self.frame.to_dict()}


def read_candump(path: Path, channel: str | None = None) -> tuple[list[CaptureFrame], dict[str, object]]:
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError(f"capture exceeds {MAX_BYTES} bytes")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("capture must be ASCII") from exc
    lines = text.splitlines()
    if len(lines) > MAX_LINES:
        raise ValueError(f"capture exceeds {MAX_LINES} lines")
    frames: list[CaptureFrame] = []
    channels: set[str] = set()
    standard_count = 0
    excluded_channel_count = 0
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        if len(line) > MAX_LINE_LENGTH:
            raise ValueError(f"line {line_number}: line is too long")
        match = _LINE.fullmatch(line.strip())
        if match is None:
            raise ValueError(f"line {line_number}: unsupported or malformed candump record")
        name, raw_id, data = match["channel"], match["id"], match["data"]
        channels.add(name)
        if len(data) % 2 or len(data) > 16:
            raise ValueError(f"line {line_number}: invalid Classical CAN payload")
        can_id = int(raw_id, 16)
        if len(raw_id) == 3 and can_id > 0x7FF:
            raise ValueError(f"line {line_number}: invalid standard CAN identifier")
        if len(raw_id) == 8 and can_id > 0x1FFFFFFF:
            raise ValueError(f"line {line_number}: invalid extended CAN identifier")
        if channel is not None and name != channel:
            excluded_channel_count += 1
            continue
        if len(raw_id) == 3:
            standard_count += 1
            continue
        frames.append(CaptureFrame(line_number, match["time"], name, Frame(can_id, bytes.fromhex(data))))
    if channel is None and len(channels) > 1:
        raise ValueError("capture contains multiple channels; specify --channel")
    if channel is not None and channel not in channels:
        raise ValueError("selected channel is absent")
    if not frames:
        raise ValueError("capture contains no selected extended CAN data frames")
    return frames, {
        "format": "candump-text-subset",
        "basename": path.name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw),
        "source_mode_assertion": "unknown",
        "source_lines": len(lines),
        "channels_seen": sorted(channels),
        "selected_channel": channel if channel is not None else next(iter(channels)),
        "excluded_channel_records": excluded_channel_count,
        "selected_standard_frames": standard_count,
    }
