"""Descriptive comparison of two saved capture reports."""

import json
from pathlib import Path

MAX_REPORT_BYTES = 16 * 1024 * 1024


def _read_report(path: Path) -> dict[str, object]:
    with path.open("rb") as stream:
        raw = stream.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError(f"report exceeds {MAX_REPORT_BYTES} bytes")
    try:
        result = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid JSON report: {path.name}") from exc
    if not isinstance(result, dict):
        raise ValueError("report must be a JSON object")
    if result.get("mode") not in ("offline_capture", "hardware_passive"):
        raise ValueError("comparison requires capture analysis reports")
    return result


def _counts(report: dict[str, object], field: str, key: str, maximum: int) -> dict[int, int]:
    inventory = report.get("inventory")
    if not isinstance(inventory, dict) or not isinstance(inventory.get(field), list):
        raise ValueError(f"report is missing inventory.{field}")
    counts: dict[int, int] = {}
    for row in inventory[field]:
        if not isinstance(row, dict):
            raise ValueError(f"invalid inventory.{field} row")
        value, count = row.get(key), row.get("count")
        if (type(value) is not int or not 0 <= value <= maximum
                or type(count) is not int or count < 1 or value in counts):
            raise ValueError(f"invalid or duplicate inventory.{field} value")
        counts[value] = count
    return counts


def compare_reports(baseline_path: Path, candidate_path: Path) -> dict[str, object]:
    baseline = _read_report(baseline_path)
    candidate = _read_report(candidate_path)
    if baseline["mode"] != candidate["mode"]:
        raise ValueError("capture report modes differ")
    first_source, second_source = baseline.get("source"), candidate.get("source")
    if not isinstance(first_source, dict) or not isinstance(second_source, dict):
        raise ValueError("capture report source metadata is missing")
    if first_source.get("source_mode_assertion") not in ("unknown", "simulation", "hardware"):
        raise ValueError("baseline source-mode assertion is missing or invalid")
    if second_source.get("source_mode_assertion") not in ("unknown", "simulation", "hardware"):
        raise ValueError("candidate source-mode assertion is missing or invalid")
    if first_source.get("source_mode_assertion") != second_source.get("source_mode_assertion"):
        raise ValueError("source-mode assertions differ")
    first_channel = first_source.get("selected_channel", first_source.get("channel"))
    second_channel = second_source.get("selected_channel", second_source.get("channel"))
    if not isinstance(first_channel, str) or not isinstance(second_channel, str):
        raise ValueError("capture channel metadata is missing")
    if first_channel != second_channel:
        raise ValueError("capture channels differ")
    changes: dict[str, object] = {}
    presence: dict[str, object] = {}
    for field, key, maximum in (("pgn_counts", "pgn", 0x3FFFF), ("source_counts", "source", 0xFF)):
        before, after = _counts(baseline, field, key, maximum), _counts(candidate, field, key, maximum)
        changes[field] = [
            {key: value, "baseline_count": before.get(value, 0), "candidate_count": after.get(value, 0)}
            for value in sorted(before.keys() | after.keys())
        ]
        presence[field] = {
            "new_in_candidate": sorted(after.keys() - before.keys()),
            "not_observed_in_candidate": sorted(before.keys() - after.keys()),
        }
    return {
        "schema_version": 1,
        "mode": "comparison",
        "baseline": baseline_path.name,
        "candidate": candidate_path.name,
        "capture_mode": baseline["mode"],
        "counts": changes,
        "presence": presence,
        "limitations": [
            "Counts are descriptive; observation durations and capture completeness may differ.",
            "Input report contents and source-mode assertions are not authenticated or revalidated.",
            "Differences are not vulnerability or compliance verdicts.",
        ],
    }
