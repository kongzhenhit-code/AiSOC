"""Tests for --fuse-window integration in scripts/ocsf_export.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "ocsf_export.py"


def _load():
    spec = importlib.util.spec_from_file_location("ocsf_export_fused", _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


export = _load()

ALERT = {"source": "hids_waf_rasp_audit", "external_id": "waf-1",
         "title": "SQLi blocked", "severity": "medium",
         "src_ip": "203.0.113.5", "hostname": "shop.local",
         "uri": "/login?q=1", "created_at": "2026-12-28T01:00:00Z",
         "mitre_techniques": ["T1190"]}


def test_default_off_keeps_duplicates() -> None:
    lines = [json.dumps(ALERT), json.dumps(dict(ALERT, external_id="waf-2"))]
    findings, errors = export.convert_lines(lines, now_ms=1798419600000)
    assert errors == []
    assert len(findings) == 2
    assert all("fused_count" not in f["unmapped"] for f in findings)


def test_fusion_collapses_window_duplicates_and_promotes_severity() -> None:
    lines = [
        json.dumps(ALERT),
        json.dumps(dict(ALERT, external_id="waf-2", severity="high",
                        uri="/login?q=2", created_at="2026-12-28T01:00:30Z",
                        mitre_techniques=["T1190", "T1059"])),
    ]
    findings, errors = export.convert_lines(
        lines, now_ms=1798419600000, fuse_window_seconds=300)
    assert errors == []
    assert len(findings) == 1
    f = findings[0]
    assert f["severity_id"] == 4
    assert f["finding_info"]["uid"] == "waf-1"
    assert f["finding_info"]["attacks"] == [
        {"technique": {"uid": "T1190"}}, {"technique": {"uid": "T1059"}}]
    assert f["unmapped"]["fused_count"] == 2
    assert f["unmapped"]["fused_first_seen"] == "2026-12-28T01:00:00Z"
    assert f["unmapped"]["fused_last_seen"] == "2026-12-28T01:00:30Z"


def test_fusion_outside_window_emits_two_findings() -> None:
    later = dict(ALERT, external_id="waf-2", created_at="2026-12-28T01:30:00Z")
    findings, _ = export.convert_lines(
        [json.dumps(ALERT), json.dumps(later)],
        now_ms=1798419600000, fuse_window_seconds=300)
    assert len(findings) == 2
    assert all(f["unmapped"]["fused_count"] == 1 for f in findings)


def test_min_severity_applies_after_fusion() -> None:
    lines = [
        json.dumps(ALERT),
        json.dumps(dict(ALERT, external_id="waf-2", severity="critical",
                        created_at="2026-12-28T01:00:10Z")),
    ]
    findings, _ = export.convert_lines(
        lines, now_ms=1798419600000, min_severity="high",
        fuse_window_seconds=300)
    assert len(findings) == 1
    assert findings[0]["severity_id"] == 5


def test_bad_lines_still_reported_with_fusion_on() -> None:
    findings, errors = export.convert_lines(
        ["{bad", json.dumps(ALERT)], now_ms=1798419600000,
        fuse_window_seconds=300)
    assert len(findings) == 1
    assert len(errors) == 1 and "line 1" in errors[0]


def test_cli_fuse_window_option(tmp_path, capsys) -> None:
    src = tmp_path / "alerts.jsonl"
    src.write_text(json.dumps(ALERT) + "\n" +
                   json.dumps(dict(ALERT, external_id="waf-2",
                                   created_at="2026-12-28T01:00:20Z")) + "\n",
                   encoding="utf-8")
    rc = export.main(["--input", str(src), "--output", "-",
                      "--fuse-window", "300"])
    captured = capsys.readouterr()
    assert rc == 0
    lines = captured.out.strip().splitlines()
    assert len(lines) == 1
    finding = json.loads(lines[0])
    assert finding["unmapped"]["fused_count"] == 2
