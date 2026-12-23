"""Strict, bounded reader for a documented candump text subset."""

import hashlib
import re
from dataclasses import dataclass
from decimal import Decimal, localcontext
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
    direction: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {"source_line": self.line, "source_timestamp": self.timestamp,
                "channel": self.channel, "direction": self.direction,
                "frame": self.frame.to_dict()}


def _read(path: Path) -> tuple[bytes, list[str]]:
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
    return raw, lines


def read_candump(path: Path, channel: str | None = None) -> tuple[list[CaptureFrame], dict[str, object]]:
    raw, lines = _read(path)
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


def read_trc(path: Path, channel: str | None = None) -> tuple[list[CaptureFrame], dict[str, object]]:
    raw, lines = _read(path)
    headers: dict[str, str] = {}
    frames: list[CaptureFrame] = []
    channels: set[str] = set()
    standard_count = excluded_count = 0
    data_started = False
    layouts = ("N,O,T,I,d,l,D", "N,O,T,B,I,d,l,D")
    number_pattern = r"\d{1,20}(?:\.\d{1,9})?"
    for line_number, original in enumerate(lines, start=1):
        if len(original) > MAX_LINE_LENGTH:
            raise ValueError(f"line {line_number}: line is too long")
        line = original.strip()
        if not line:
            continue
        if line.startswith(";$"):
            key, separator, value = line[2:].partition("=")
            if data_started or not separator or key not in ("FILEVERSION", "STARTTIME", "COLUMNS") \
                    or key in headers:
                raise ValueError(f"line {line_number}: unsupported or duplicate TRC directive")
            headers[key] = value
            continue
        if line.startswith(";"):
            continue
        if (headers.get("FILEVERSION") not in ("2.0", "2.1")
                or not re.fullmatch(number_pattern, headers.get("STARTTIME", ""))
                or headers.get("COLUMNS") not in layouts):
            raise ValueError(f"line {line_number}: unsupported or incomplete TRC header")
        data_started = True
        columns = headers["COLUMNS"].split(",")
        fields = line.split()
        fixed_count = len(columns) - 1
        if len(fields) < fixed_count:
            raise ValueError(f"line {line_number}: incomplete TRC row")
        row = dict(zip(columns[:-1], fields[:fixed_count], strict=True))
        data = fields[fixed_count:]
        name = row.get("B", "1")
        if (not row["N"].isdigit() or int(row["N"]) < 1
                or not re.fullmatch(number_pattern, row["O"])
                or not name.isdigit() or not 1 <= int(name) <= 255
                or row["T"] != "DT" or row["d"] not in ("Rx", "Tx")
                or not re.fullmatch(r"[0-9A-Fa-f]{1,8}", row["I"])
                or not row["l"].isdigit() or not 0 <= int(row["l"]) <= 8
                or len(data) != int(row["l"])
                or any(not re.fullmatch(r"[0-9A-Fa-f]{2}", item) for item in data)):
            raise ValueError(f"line {line_number}: unsupported or malformed TRC row")
        can_id = int(row["I"], 16)
        extended = len(row["I"]) > 4
        if can_id > (0x1FFFFFFF if extended else 0x7FF):
            raise ValueError(f"line {line_number}: invalid CAN identifier")
        name = str(int(name))
        channels.add(name)
        if channel is not None and name != channel:
            excluded_count += 1
        elif not extended:
            standard_count += 1
        else:
            with localcontext() as context:
                context.prec = 40
                timestamp = str(Decimal(row["O"]) / Decimal(1000))
            frames.append(CaptureFrame(line_number, timestamp, name,
                                       Frame(can_id, bytes.fromhex("".join(data))), row["d"]))
    if channel is None and len(channels) > 1:
        raise ValueError("capture contains multiple channels; specify --channel")
    if channel is not None and channel not in channels:
        raise ValueError("selected channel is absent")
    if not frames:
        raise ValueError("capture contains no selected extended CAN data frames")
    return frames, {
        "format": "pcan-trc-text-subset", "version": headers["FILEVERSION"],
        "start_time_header": headers["STARTTIME"],
        "timestamp_basis": "relative seconds converted from millisecond offsets",
        "basename": path.name, "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw), "source_mode_assertion": "unknown", "source_lines": len(lines),
        "channels_seen": sorted(channels),
        "selected_channel": channel if channel is not None else next(iter(channels)),
        "excluded_channel_records": excluded_count, "selected_standard_frames": standard_count,
    }


def read_asc(path: Path, channel: str | None = None) -> tuple[list[CaptureFrame], dict[str, object]]:
    raw, lines = _read(path)
    frames: list[CaptureFrame] = []
    channels: set[str] = set()
    standard_count = excluded_count = 0
    header: str | None = None
    date_header: str | None = None
    data_started = False
    elapsed = Decimal(0)
    number_pattern = r"\d{1,20}(?:\.\d{1,9})?"
    for line_number, original in enumerate(lines, start=1):
        if len(original) > MAX_LINE_LENGTH:
            raise ValueError(f"line {line_number}: line is too long")
        line = original.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("date ") and not data_started and date_header is None:
            date_header = line[5:]
            continue
        if line in ("base hex timestamps absolute", "base hex timestamps relative"):
            if header is not None or data_started:
                raise ValueError(f"line {line_number}: duplicate or late ASC header")
            header = line.rsplit(" ", 1)[1]
            continue
        if line == "no internal events logged" and not data_started:
            continue
        if header is None:
            raise ValueError(f"line {line_number}: missing supported ASC header")
        data_started = True
        fields = line.split()
        if len(fields) < 6:
            raise ValueError(f"line {line_number}: incomplete or unsupported ASC row")
        timestamp, name, raw_id, direction, kind, length, *data = fields
        extended = raw_id.endswith("x")
        identifier = raw_id[:-1] if extended else raw_id
        if (not re.fullmatch(number_pattern, timestamp) or not name.isdigit()
                or not 1 <= int(name) <= 255
                or not re.fullmatch(r"[0-9A-Fa-f]{1,8}", identifier)
                or direction not in ("Rx", "Tx") or kind != "d"
                or not length.isdigit() or not 0 <= int(length) <= 8
                or len(data) != int(length)
                or any(not re.fullmatch(r"[0-9A-Fa-f]{2}", item) for item in data)):
            raise ValueError(f"line {line_number}: unsupported or malformed ASC row")
        can_id = int(identifier, 16)
        if can_id > (0x1FFFFFFF if extended else 0x7FF):
            raise ValueError(f"line {line_number}: invalid CAN identifier")
        offset = Decimal(timestamp)
        with localcontext() as context:
            context.prec = 40
            elapsed = elapsed + offset if header == "relative" else offset
        name = str(int(name))
        channels.add(name)
        if channel is not None and name != channel:
            excluded_count += 1
        elif not extended:
            standard_count += 1
        else:
            frames.append(CaptureFrame(line_number, str(elapsed), name,
                                       Frame(can_id, bytes.fromhex("".join(data))), direction))
    if channel is None and len(channels) > 1:
        raise ValueError("capture contains multiple channels; specify --channel")
    if channel is not None and channel not in channels:
        raise ValueError("selected channel is absent")
    if not frames:
        raise ValueError("capture contains no selected extended CAN data frames")
    return frames, {
        "format": "vector-asc-text-subset", "date_header": date_header,
        "timestamp_basis": f"{header} offsets in seconds; date not added",
        "basename": path.name, "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw), "source_mode_assertion": "unknown", "source_lines": len(lines),
        "channels_seen": sorted(channels),
        "selected_channel": channel if channel is not None else next(iter(channels)),
        "excluded_channel_records": excluded_count, "selected_standard_frames": standard_count,
    }
