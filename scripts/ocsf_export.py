#!/usr/bin/env python3
"""Export normalized AiSOC alert JSONL as OCSF 1.10 Detection Findings.

Usage:
    PYTHONPATH=services/connectors python scripts/ocsf_export.py \
        --input alerts.jsonl --output findings.jsonl

Each input line is one normalized AiSOC alert (as produced by a connector's
``normalize()``). Output lines are OCSF ``detection_finding`` events
(class_uid 2004) produced by ``app.connectors._ocsf.to_detection_finding``.
Malformed input lines are reported on stderr and skipped; exit status is 1
when any line failed, 0 otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
_CONNECTOR_PATH = str(_REPO_ROOT / "services" / "connectors")
if _CONNECTOR_PATH not in sys.path:
    sys.path.insert(0, _CONNECTOR_PATH)

from app.connectors._ocsf import to_detection_finding  # noqa: E402


def convert_lines(lines, now_ms=None):
    """Convert an iterable of JSONL alert lines.

    Returns ``(findings, errors)`` where ``findings`` are OCSF dicts and
    ``errors`` are human-readable strings for skipped lines.
    """
    findings: list[dict] = []
    errors: list[str] = []
    for line_no, raw_line in enumerate(lines, start=1):
        text = raw_line.strip()
        if not text:
            continue
        try:
            alert = json.loads(text)
        except json.JSONDecodeError as exc:
            errors.append(f"line {line_no}: invalid JSON ({exc.msg})")
            continue
        if not isinstance(alert, dict):
            errors.append(f"line {line_no}: expected a JSON object")
            continue
        findings.append(to_detection_finding(alert, now_ms=now_ms))
    return findings, errors


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert normalized AiSOC alert JSONL to OCSF 1.10 Detection Findings.")
    parser.add_argument("--input", "-i", default="-",
                        help="Input JSONL path (default: stdin).")
    parser.add_argument("--output", "-o", default="-",
                        help="Output JSONL path (default: stdout).")
    parser.add_argument("--now-ms", type=int, default=None,
                        help="Fallback timestamp in epoch milliseconds for alerts without created_at.")
    args = parser.parse_args(argv)

    if args.input == "-":
        lines = sys.stdin.read().splitlines()
    else:
        lines = Path(args.input).read_text(encoding="utf-8").splitlines()
    findings, errors = convert_lines(lines, now_ms=args.now_ms)
    payload = "".join(json.dumps(f, ensure_ascii=False, sort_keys=True) + "\n"
                      for f in findings)
    if args.output == "-":
        sys.stdout.write(payload)
    else:
        Path(args.output).write_text(payload, encoding="utf-8")
    for err in errors:
        print(err, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
