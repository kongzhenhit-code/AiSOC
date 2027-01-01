#!/usr/bin/env python3
"""Export normalized AiSOC alert JSONL as OCSF 1.10 Detection Findings.

Usage:
    PYTHONPATH=services/connectors python scripts/ocsf_export.py \
        --input alerts.jsonl --output findings.jsonl

Each input line is one normalized AiSOC alert (as produced by a connector's
``normalize()``). Output lines are OCSF ``detection_finding`` events
(class_uid 2004) produced by ``app.connectors._ocsf.to_detection_finding``.
Input is streamed line by line and findings are written incrementally, so
large exports do not need to fit in memory. Malformed input lines are
reported on stderr and skipped; exit status is 1 when any line failed, 0
otherwise.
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

from app.connectors._fusion import AlertFuser  # noqa: E402
from app.connectors._ocsf import to_detection_finding  # noqa: E402

#: Minimum-severity filter levels mapped to OCSF ``severity_id`` values.
_MIN_SEVERITY_ID = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

#: Fusion bookkeeping carried into ``finding["unmapped"]`` when fusion is on.
_FUSION_KEYS = ("fused_count", "fused_first_seen", "fused_last_seen")


def iter_findings(lines, errors, now_ms=None, min_severity=None,
                  fuse_window_seconds=None):
    """Lazily convert JSONL alert lines into OCSF Detection Finding dicts.

    This is the streaming core behind :func:`convert_lines`. It consumes
    ``lines`` one at a time and yields each finding as soon as it is final,
    so peak memory stays bounded by the number of still-open fusion buckets
    instead of the whole input file. Malformed lines are appended to
    ``errors`` (a caller-supplied list) and skipped.

    With ``fuse_window_seconds`` set, alerts feed the stateful
    ``AlertFuser`` and a fused alert is emitted when its window closes or
    when the input ends (final ``flush``). Fusion counters are preserved
    under ``unmapped`` (``fused_count`` / ``fused_first_seen`` /
    ``fused_last_seen``). With ``None`` (default), each alert is projected
    immediately and behaviour matches the unfused exporter.
    """
    threshold = (_MIN_SEVERITY_ID[min_severity] if min_severity else None)
    fuser = (AlertFuser(fuse_window_seconds)
             if fuse_window_seconds is not None else None)

    def project(alert):
        finding = to_detection_finding(alert, now_ms=now_ms)
        if threshold is not None and finding.get("severity_id", 0) < threshold:
            return None
        if fuse_window_seconds is not None:
            unmapped = finding.setdefault("unmapped", {})
            for key in _FUSION_KEYS:
                if alert.get(key) is not None:
                    unmapped[key] = alert[key]
        return finding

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
        if fuser is None:
            finding = project(alert)
            if finding is not None:
                yield finding
        else:
            for fused in fuser.add(alert):
                finding = project(fused)
                if finding is not None:
                    yield finding
    if fuser is not None:
        for fused in fuser.flush():
            finding = project(fused)
            if finding is not None:
                yield finding


def convert_lines(lines, now_ms=None, min_severity=None,
                  fuse_window_seconds=None):
    """Convert an iterable of JSONL alert lines.

    ``fuse_window_seconds`` optionally collapses duplicate alerts with the
    deterministic stateful fusion pass (``app.connectors._fusion.AlertFuser``)
    before OCSF projection: same-key alerts within the window become one
    finding that carries the group's highest severity and the order-preserving
    union of its ATT&CK techniques. Fusion counters are preserved under
    ``unmapped`` (``fused_count`` / ``fused_first_seen`` / ``fused_last_seen``).
    When ``None`` (default), behaviour is identical to the unfused exporter.

    ``min_severity`` optionally drops findings whose OCSF ``severity_id`` is
    below the given level (info/low/medium/high/critical); alerts with an
    unknown severity (id 0) are dropped by any such filter. The filter runs
    after fusion, so a fused group is judged by its highest severity.

    Returns ``(findings, errors)`` where ``findings`` are OCSF dicts and
    ``errors`` are human-readable strings for skipped lines.
    """
    errors: list[str] = []
    findings = list(iter_findings(lines, errors, now_ms=now_ms,
                                  min_severity=min_severity,
                                  fuse_window_seconds=fuse_window_seconds))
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
    parser.add_argument("--min-severity", choices=sorted(_MIN_SEVERITY_ID),
                        default=None,
                        help="Only emit findings at or above this severity tier.")
    parser.add_argument("--fuse-window", type=float, default=None, metavar="SECONDS",
                        help="Fuse same-key duplicate alerts within this many seconds "
                             "before OCSF projection (default: off).")
    args = parser.parse_args(argv)

    input_handle = None
    output_handle = None
    try:
        if args.input == "-":
            line_source = sys.stdin
        else:
            input_handle = open(args.input, encoding="utf-8")
            line_source = input_handle
        if args.output == "-":
            out = sys.stdout
        else:
            output_handle = open(args.output, "w", encoding="utf-8")
            out = output_handle
        errors = []
        for finding in iter_findings(line_source, errors,
                                     now_ms=args.now_ms,
                                     min_severity=args.min_severity,
                                     fuse_window_seconds=args.fuse_window):
            out.write(json.dumps(finding, ensure_ascii=False,
                                 sort_keys=True) + "\n")
    finally:
        if input_handle is not None:
            input_handle.close()
        if output_handle is not None:
            output_handle.close()
    for err in errors:
        print(err, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
