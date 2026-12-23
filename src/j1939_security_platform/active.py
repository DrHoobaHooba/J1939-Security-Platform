"""Unqualified, strictly bounded hardware execution of reviewed requests only."""

import hashlib
import json
import math
import re
import time
from dataclasses import dataclass
from pathlib import Path

from .guard import authorize_requests
from .hardware import PCAN_BITRATES
from .protocol import Frame, Identifier
from .reporting import write_bundle
from .simulation import REQUEST


@dataclass(frozen=True)
class ActiveSettings:
    interface: str
    channel: str
    bitrate: int | None
    source: int
    target: int
    approved_hash: str
    case_ids: tuple[str, ...]
    allowed_pgns: tuple[int, ...]
    authorized: bool
    isolated: bool
    unqualified_acknowledged: bool
    socketcan_active_confirmed: bool
    max_seconds: int
    tester_address_unused: bool


def execute_requests(plan_path: Path, output: Path, settings: ActiveSettings) -> dict[str, object]:
    if not (settings.authorized is True and settings.isolated is True
            and settings.unqualified_acknowledged is True and settings.tester_address_unused is True):
        raise ValueError("authorization, bench isolation, unqualified hardware and unused tester-address attestations are required")
    if settings.interface not in ("pcan", "socketcan"):
        raise ValueError("supported interfaces are pcan and socketcan")
    if not isinstance(settings.channel, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", settings.channel):
        raise ValueError("invalid channel")
    if settings.interface == "pcan" and (type(settings.bitrate) is not int
                                          or settings.bitrate not in PCAN_BITRATES):
        raise ValueError("PCAN requires a supported explicit bitrate")
    if settings.interface == "socketcan" and (
        settings.bitrate is not None or settings.socketcan_active_confirmed is not True
    ):
        raise ValueError("SocketCAN requires external active-mode confirmation and no bitrate argument")
    if type(settings.max_seconds) is not int or not 1 <= settings.max_seconds <= 60:
        raise ValueError("max_seconds must be from 1 to 60")
    approved = authorize_requests(plan_path, settings.approved_hash, settings.source,
                                  settings.target, list(settings.case_ids), list(settings.allowed_pgns))
    try:
        import can
    except ImportError as exc:
        raise ValueError("active execution requires installing the project's [can] extra") from exc
    if settings.interface == "pcan":
        from can.interfaces.pcan.basic import PCAN_CHANNEL_NAMES
        if settings.channel not in PCAN_CHANNEL_NAMES or settings.channel == "PCAN_NONEBUS":
            raise ValueError("unsupported PCAN channel")

    baseline = Frame(Identifier(6, REQUEST, approved.source, approved.target).to_can_id(),
                     approved.baseline_pgn.to_bytes(3, "little"))
    sequence: list[tuple[str, Frame]] = [("baseline", baseline)]
    for case_id, frame in approved.cases:
        sequence.extend(((case_id, frame), ("post_probe", baseline)))
    output.mkdir()
    manifest = {
        "mode": "hardware_active_requests", "status": "started_not_completed",
        "plan_sha256": approved.plan_hash, "source": approved.source, "target": approved.target,
        "case_ids": list(settings.case_ids), "allowed_pgns": list(settings.allowed_pgns),
        "interface": settings.interface, "channel": settings.channel, "bitrate": settings.bitrate,
        "max_seconds": settings.max_seconds, "hardware_unqualified": True,
        "baseline_pgn": approved.baseline_pgn, "minimum_send_interval_ms": 500,
        "receive_frame_budget": 10_000,
        "attestations": {
            "active_authorized": settings.authorized, "isolated_bench": settings.isolated,
            "unqualified_hardware_acknowledged": settings.unqualified_acknowledged,
            "socketcan_active_confirmed": settings.socketcan_active_confirmed,
            "tester_address_unused": settings.tester_address_unused,
        },
    }
    with (output / "run.json").open("x", encoding="utf-8") as stream:
        json.dump(manifest, stream, indent=2)
    with (output / "plan.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(approved.reviewed_plan, stream, indent=2)
    bus = None
    status = "failed"
    reason = "not_started"
    completed = 0
    intended = 0
    sent = 0
    received = 0
    started = time.monotonic()
    deadline = started + settings.max_seconds
    last_send: float | None = None
    next_send = 0
    digest = hashlib.sha256()
    with (output / "evidence.jsonl").open("x", encoding="utf-8", newline="\n") as journal:
        def record(kind: str, **fields: object) -> None:
            text = json.dumps({"kind": kind, "elapsed_ms": int((time.monotonic() - started) * 1000),
                               **fields}, sort_keys=True, allow_nan=False) + "\n"
            journal.write(text)
            journal.flush()
            digest.update(text.encode("utf-8"))

        def remaining() -> float:
            value = deadline - time.monotonic()
            if value <= 0:
                raise TimeoutError("campaign duration exceeded")
            return value

        def check_bus_state() -> None:
            state = bus.state
            if state != can.BusState.ACTIVE:
                record("backend_state_rejected", state=str(state))
                raise ValueError(f"backend does not report active state: {state}")

        def collect(duration: float, stop_on_probe: bool = False) -> bool:
            nonlocal received
            end = min(time.monotonic() + duration, deadline)
            found = False
            while True:
                wait = end - time.monotonic()
                if wait <= 0:
                    break
                check_bus_state()
                if received >= 10_000:
                    raise ValueError("receive-frame budget reached")
                message = bus.recv(timeout=min(0.1, wait))
                if message is None:
                    continue
                received += 1
                if not math.isfinite(message.timestamp):
                    raise ValueError("backend returned an invalid timestamp")
                record("rx", arbitration_id=message.arbitration_id,
                       timestamp=message.timestamp, data=bytes(message.data).hex().upper(),
                       dlc=message.dlc, extended=message.is_extended_id, rx=message.is_rx,
                       remote=message.is_remote_frame, error=message.is_error_frame, fd=message.is_fd)
                if message.is_error_frame:
                    raise ValueError("CAN error frame observed")
                if message.is_fd:
                    raise ValueError("CAN FD traffic is outside the active execution scope")
                if message.is_rx and message.is_extended_id:
                    ident = Identifier.from_can_id(message.arbitration_id)
                    if ident.source == approved.source:
                        raise ValueError("tester source address observed on the bus")
                    if (not message.is_remote_frame and message.dlc == len(message.data)
                            and len(message.data) <= 8 and time.monotonic() <= end
                            and ident.source == approved.target
                            and ident.pgn == approved.baseline_pgn):
                        found = True
                        if stop_on_probe:
                            return True
            return found

        def send(label: str, frame: Frame) -> None:
            nonlocal intended, sent, last_send, next_send
            if next_send >= len(sequence) or (label, frame) != sequence[next_send]:
                raise ValueError("transmission does not match the authorized sequence")
            remaining()
            if last_send is not None:
                wait = 0.5 - (time.monotonic() - last_send)
                if wait > 0:
                    collect(min(wait, remaining()))
            remaining()
            record("tx_intent", label=label, frame=frame.to_dict())
            intended += 1
            remaining()
            check_bus_state()
            message = can.Message(arbitration_id=frame.can_id, is_extended_id=True, data=frame.data)
            bus.send(message, timeout=min(0.2, remaining()))
            last_send = time.monotonic()
            sent += 1
            next_send += 1
            record("tx_returned", label=label)

        try:
            if settings.interface == "pcan":
                bus = can.Bus(interface="pcan", channel=settings.channel, bitrate=settings.bitrate,
                              listen_only=False, auto_reset=False, receive_own_messages=False,
                              ignore_config=True, fd=False)
            else:
                bus = can.Bus(interface="socketcan", channel=settings.channel,
                              receive_own_messages=False, local_loopback=False,
                              ignore_config=True, fd=False)
            record("adapter_opened")
            collect(min(0.25, remaining()))
            send("baseline", baseline)
            if not collect(min(1.0, remaining()), stop_on_probe=True):
                raise TimeoutError("baseline response frame not observed")
            remaining()
            for case_id, frame in approved.cases:
                send(case_id, frame)
                collect(min(0.25, remaining()))
                send("post_probe", baseline)
                if not collect(min(1.0, remaining()), stop_on_probe=True):
                    raise TimeoutError(f"post-case response frame not observed: {case_id}")
                remaining()
                completed += 1
                record("case_completed", case_id=case_id)
            collect(min(0.25, remaining()))
            remaining()
            status, reason = "completed", "all_selected_cases"
        except KeyboardInterrupt:
            status, reason = "cancelled", "operator_cancelled"
        except (can.CanError, OSError, ValueError) as exc:
            status, reason = "failed", f"{type(exc).__name__}: {exc}"
        finally:
            if bus is not None:
                try:
                    bus.shutdown()
                except can.CanError as exc:
                    status, reason = "failed", f"CAN shutdown failed: {exc}"
        record("finished", status=status, reason=reason, send_intents=intended,
               send_calls_returned=sent, received=received)
    report: dict[str, object] = {
        **manifest, "status": status, "stop_reason": reason, "completed_cases": completed,
        "send_intents": intended, "send_calls_returned": sent, "received_frames": received,
        "evidence_sha256": digest.hexdigest(),
        "limitations": [
            "Hardware execution is unqualified; operator attestations do not prove isolation or safety.",
            "The tester address is not claimed; a silent device may already use it.",
            "Only selected directed three-byte request cases are supported; no TP or broadcast execution.",
            "Observed target traffic is not proof of request causality, health or security.",
            "A send return is not proof of wire transmission; a failed send may still have transmitted.",
            "Receive monitoring is synchronous, not an independent continuous watchdog.",
            "Backend state may not reflect physical bus-off or all controller faults.",
            "Driver calls can exceed requested timeouts; evidence flush is not a power-loss guarantee.",
        ],
    }
    write_bundle(report, output, reserved=True)
    return report
