"""Write self-contained reports without overwriting existing paths."""

import html
import json
from pathlib import Path


def write_bundle(report: dict[str, object], output: Path, *, reserved: bool = False) -> None:
    encoded = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
    document = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<title>J1939 report</title></head><body>"
        "<h1>J1939 report</h1><p>Observations are not security verdicts.</p>"
        "<pre>" + html.escape(encoded) + "</pre></body></html>\n"
    )
    if not reserved:
        output.mkdir()
    with (output / "report.json").open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(encoded)
    with (output / "report.html").open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(document)
