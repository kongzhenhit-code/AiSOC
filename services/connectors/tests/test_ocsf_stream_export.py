"""Tests for the streaming OCSF exporter (scripts/ocsf_export.py)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "ocsf_export.py"


def _load():
    spec = importlib.util.spec_from_file_location("ocsf_export_stream", _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


export = _load()

ALERT = {"source": "hids_waf_rasp_audit", "external_id": "waf-1",
         "title": "SQLi blocked", "severity": "medium",
         "src_ip": "203.0.113.5", "hostname": "shop.local",
         "uri": "/login?q=1", "created_at": "2027-01-01T01:00:00Z",
         "mitre_techniques": ["T1190"]}

NOW_MS = 1798765200000


def test_streaming_matches_batch_unfused() -> None:
    lines = [json.dumps(ALERT),
             json.dumps(dict(ALERT, external_id="waf-2", severity="high"))]
    errors: list[str] = []
    streamed = list(export.iter_findings(lines, errors, now_ms=NOW_MS))
    batch, batch_errors = export.convert_lines(lines, now_ms=NOW_MS)
    assert streamed == batch
    assert errors == batch_errors == []


def test_streaming_matches_batch_fused_with_min_severity() -> None:
    lines = [
        json.dumps(ALERT),
        json.dumps(dict(ALERT, external_id="waf-2", severity="high",
                        created_at="2027-01-01T01:00:30Z",
                        mitre_techniques=["T1190", "T1059"])),
        json.dumps(dict(ALERT, external_id="waf-3", severity="low",
                        created_at="2027-01-01T02:00:00Z")),
    ]
    errors: list[str] = []
    streamed = list(export.iter_findings(
        lines, errors, now_ms=NOW_MS, min_severity="medium",
        fuse_window_seconds=300))
    batch, batch_errors = export.convert_lines(
        lines, now_ms=NOW_MS, min_severity="medium", fuse_window_seconds=300)
    assert streamed == batch == [batch[0]]
    assert errors == batch_errors == []
    assert streamed[0]["unmapped"]["fused_count"] == 2


def test_streaming_emits_before_input_is_exhausted() -> None:
    """The generator must yield a closed fusion bucket before reading EOF."""
    consumed: list[int] = []

    def source():
        first = json.dumps(ALERT)
        consumed.append(1)
        yield first
        # Second alert far outside the 300s window closes the first bucket.
        second = json.dumps(dict(ALERT, external_id="waf-2",
                                 created_at="2027-01-01T02:00:00Z"))
        consumed.append(2)
        yield second
        consumed.append(3)
        yield json.dumps(dict(ALERT, external_id="waf-3",
                              created_at="2027-01-01T03:00:00Z"))

    gen = export.iter_findings(source(), [], now_ms=NOW_MS,
                               fuse_window_seconds=300)
    first = next(gen)
    assert first["finding_info"]["uid"] == "waf-1"
    # Only the second line was needed to close the first bucket.
    assert consumed == [1, 2]
    rest = list(gen)
    assert [f["finding_info"]["uid"] for f in rest] == ["waf-2", "waf-3"]
    assert consumed == [1, 2, 3]


def test_streaming_reports_bad_lines_without_aborting() -> None:
    lines = ["not json", json.dumps([1, 2]), json.dumps(ALERT)]
    errors: list[str] = []
    findings = list(export.iter_findings(
        lines, errors, now_ms=NOW_MS, fuse_window_seconds=300))
    assert len(findings) == 1
    assert findings[0]["unmapped"]["fused_count"] == 1
    assert errors == [
        errors[0],
        "line 2: expected a JSON object",
    ]
    assert errors[0].startswith("line 1: invalid JSON (")


def test_cli_writes_file_incrementally(tmp_path, capsys) -> None:
    src = tmp_path / "alerts.jsonl"
    dst = tmp_path / "findings.jsonl"
    rows = [
        ALERT,
        dict(ALERT, external_id="waf-2", severity="critical",
             created_at="2027-01-01T01:00:10Z"),
        dict(ALERT, external_id="waf-3", created_at="2027-01-01T05:00:00Z"),
    ]
    src.write_text("".join(json.dumps(r) + "\n" for r in rows),
                   encoding="utf-8")
    rc = export.main(["--input", str(src), "--output", str(dst),
                      "--now-ms", str(NOW_MS), "--fuse-window", "300"])
    assert rc == 0
    out_lines = dst.read_text(encoding="utf-8").splitlines()
    assert len(out_lines) == 2
    first = json.loads(out_lines[0])
    assert first["severity_id"] == 5
    assert first["unmapped"]["fused_count"] == 2
    assert json.loads(out_lines[1])["finding_info"]["uid"] == "waf-3"
    assert capsys.readouterr().err == ""


def test_cli_exit_status_reports_malformed_input(tmp_path, capsys) -> None:
    src = tmp_path / "bad.jsonl"
    dst = tmp_path / "out.jsonl"
    src.write_text("{oops\n" + json.dumps(ALERT) + "\n", encoding="utf-8")
    rc = export.main(["--input", str(src), "--output", str(dst),
                      "--now-ms", str(NOW_MS)])
    assert rc == 1
    assert len(dst.read_text(encoding="utf-8").splitlines()) == 1
    assert "line 1: invalid JSON" in capsys.readouterr().err
