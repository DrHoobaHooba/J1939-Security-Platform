"""Strict, independent authorization of a small subset of reviewed plans."""

from dataclasses import dataclass
from pathlib import Path

from .case_plan import load_validated_plan
from .cases import Case, Step
from .planning import request_variants
from .protocol import Frame, Identifier
from .simulation import ADDRESS_CLAIM, REQUEST, TP_CM, TP_DT


@dataclass(frozen=True)
class AuthorizedRequests:
    source: int
    target: int
    baseline_pgn: int
    plan_hash: str
    cases: tuple[tuple[str, Frame], ...]
    reviewed_plan: dict[str, object]


@dataclass(frozen=True)
class CampaignPermissions:
    allowed_frame_pgns: tuple[int, ...]
    allowed_request_pgns: tuple[int, ...]
    allow_broadcast: bool = False
    allow_spoofed_target: bool = False
    allow_malformed: bool = False
    allow_transport: bool = False
    allow_address_claim: bool = False
    allow_payload: bool = False


@dataclass(frozen=True)
class AuthorizedCampaign:
    source: int
    target: int
    baseline_pgn: int
    plan_hash: str
    cases: tuple[Case, ...]
    reviewed_plan: dict[str, object]
    permissions: CampaignPermissions


def authorize_campaign(
    plan_path: Path, expected_hash: str, source: int, target: int,
    case_ids: list[str], permissions: CampaignPermissions,
) -> AuthorizedCampaign:
    plan = load_validated_plan(plan_path)
    if not isinstance(expected_hash, str) or expected_hash != plan["plan_sha256"]:
        raise ValueError("reviewed plan hash does not match")
    params = plan["parameters"]
    if type(source) is not int or type(target) is not int or (
        source != params["source"] or target != params["target"]
    ):
        raise ValueError("explicit source and target must match the plan")
    if not case_ids or len(case_ids) > 8 or len(set(case_ids)) != len(case_ids):
        raise ValueError("select 1 to 8 distinct explicitly approved case IDs")
    frame_pgns = permissions.allowed_frame_pgns
    request_pgns = permissions.allowed_request_pgns
    if not frame_pgns or len(frame_pgns) > 32 or len(set(frame_pgns)) != len(frame_pgns):
        raise ValueError("provide 1 to 32 distinct allowed frame PGNs")
    if not request_pgns or len(request_pgns) > 32 or len(set(request_pgns)) != len(request_pgns):
        raise ValueError("provide 1 to 32 distinct allowed requested PGNs")
    for pgn in frame_pgns:
        request_variants(pgn)
    for pgn in request_pgns:
        if type(pgn) is not int or not 0 <= pgn <= 0xFFFFFF:
            raise ValueError("allowed requested PGNs must be 24-bit integers")
        try:
            request_variants(pgn)
        except ValueError:
            if permissions.allow_malformed is not True:
                raise ValueError("noncanonical requested PGNs require malformed-case authorization")
    baseline_pgn = params["requested_pgn"]
    if REQUEST not in frame_pgns or baseline_pgn not in request_pgns:
        raise ValueError("baseline frame and requested PGNs must be explicitly allowed")
    cases_by_id = {case["id"]: case for case in plan["cases"]}
    selected: list[Case] = []
    total_steps = 0
    positive_tp = {"tp.rts_complete", "tp.bam_complete", "tp.rts_maximum_transfer"}
    for case_id in case_ids:
        case = cases_by_id.get(case_id)
        if case is None:
            raise ValueError(f"case is absent from reviewed plan: {case_id}")
        if case["category"] == "payload" and permissions.allow_payload is not True:
            raise ValueError(f"payload cases require explicit authorization: {case_id}")
        if case["category"] == "diagnostics" and permissions.allow_malformed is not True:
            raise ValueError(f"diagnostic mutations require malformed-case authorization: {case_id}")
        if (case["category"] == "transport" and case_id not in positive_tp
                and permissions.allow_malformed is not True):
            raise ValueError(f"transport mutations require malformed-case authorization: {case_id}")
        steps: list[Step] = []
        for item in case["steps"]:
            raw, delay = item["frame"], item["advance_ms"]
            if raw is None or type(delay) is not int or not 0 <= delay <= 5000:
                raise ValueError(f"unsupported or unbounded step: {case_id}")
            frame = Frame(int(raw["can_id"], 16), bytes.fromhex(raw["data"]))
            ident = Identifier.from_can_id(frame.can_id)
            if ident.pgn not in frame_pgns:
                raise ValueError(f"frame PGN not in independent allowlist: {case_id}")
            if ident.source != source and not (
                ident.source == target and permissions.allow_spoofed_target is True
            ):
                raise ValueError(f"source address not authorized: {case_id}")
            if ident.destination != target and not (
                ident.destination in (None, 0xFF) and permissions.allow_broadcast is True
            ):
                raise ValueError(f"broadcast or destination not authorized: {case_id}")
            if ident.pgn in (TP_CM, TP_DT) and permissions.allow_transport is not True:
                raise ValueError(f"transport cases require explicit authorization: {case_id}")
            if ident.pgn == ADDRESS_CLAIM and permissions.allow_address_claim is not True:
                raise ValueError(f"address claims require explicit authorization: {case_id}")
            if ident.pgn == REQUEST:
                if len(frame.data) != 3:
                    if permissions.allow_malformed is not True:
                        raise ValueError(f"malformed request requires explicit authorization: {case_id}")
                elif int.from_bytes(frame.data, "little") not in request_pgns:
                    raise ValueError(f"requested PGN not in independent allowlist: {case_id}")
            if ((ident.pgn in (TP_CM, TP_DT, ADDRESS_CLAIM) and len(frame.data) != 8)
                    and permissions.allow_malformed is not True):
                raise ValueError(f"malformed frame requires explicit authorization: {case_id}")
            steps.append(Step(delay, frame))
        total_steps += len(steps)
        if total_steps > 512:
            raise ValueError("selected case steps exceed the limit of 512")
        selected.append(Case(case_id, case["category"], case["description"], tuple(steps)))
    return AuthorizedCampaign(source, target, baseline_pgn, expected_hash,
                              tuple(selected), plan, permissions)


def authorize_requests(
    plan_path: Path, expected_hash: str, source: int, target: int,
    case_ids: list[str], allowed_pgns: list[int],
) -> AuthorizedRequests:
    plan = load_validated_plan(plan_path)
    if not isinstance(expected_hash, str) or expected_hash != plan["plan_sha256"]:
        raise ValueError("reviewed plan hash does not match")
    params = plan["parameters"]
    if type(source) is not int or type(target) is not int or (
        source != params["source"] or target != params["target"]
    ):
        raise ValueError("explicit source and target must match the plan")
    if not case_ids or len(case_ids) > 8 or len(set(case_ids)) != len(case_ids):
        raise ValueError("select 1 to 8 distinct explicitly approved case IDs")
    if not allowed_pgns or len(allowed_pgns) > 32 or len(set(allowed_pgns)) != len(allowed_pgns):
        raise ValueError("provide 1 to 32 distinct allowed requested PGNs")
    for pgn in allowed_pgns:
        request_variants(pgn)
    baseline_pgn = params["requested_pgn"]
    if baseline_pgn not in allowed_pgns:
        raise ValueError("baseline PGN must be explicitly allowed")
    cases_by_id = {case["id"]: case for case in plan["cases"]}
    selected: list[tuple[str, Frame]] = []
    for case_id in case_ids:
        case = cases_by_id.get(case_id)
        if case is None:
            raise ValueError(f"case is absent from reviewed plan: {case_id}")
        if case["category"] != "request" or len(case["steps"]) != 1:
            raise ValueError(f"only single-frame request cases are supported: {case_id}")
        step = case["steps"][0]
        if step["advance_ms"] != 0 or step["frame"] is None:
            raise ValueError(f"unsupported request step: {case_id}")
        raw = step["frame"]
        frame = Frame(int(raw["can_id"], 16), bytes.fromhex(raw["data"]))
        ident = Identifier.from_can_id(frame.can_id)
        if (ident.pgn != REQUEST or ident.source != source or ident.destination != target
                or ident.priority != 6 or len(frame.data) != 3):
            raise ValueError(f"case is not an allowed directed three-byte request: {case_id}")
        requested = int.from_bytes(frame.data, "little")
        if requested not in allowed_pgns:
            raise ValueError(f"case requests a PGN not in the independent allowlist: {case_id}")
        selected.append((case_id, frame))
    return AuthorizedRequests(source, target, baseline_pgn, expected_hash, tuple(selected), plan)
