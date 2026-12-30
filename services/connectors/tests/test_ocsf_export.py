"""Tests for scripts/ocsf_export.py (normalized alert JSONL → OCSF)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "ocsf_export.py"


def _load():
    spec = importlib.util.spec_from_file_location("ocsf_export", _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


export = _load()

ALERT = {"source": "hids_waf_rasp_audit", "external_id": "waf-1",
         "title": "SQLi blocked", "severity": "high",
         "src_ip": "203.0.113.5", "hostname": "shop.local",
         "created_at": "2026-12-27T10:00:00Z", "mitre_techniques": ["T1190"]}


def test_convert_lines_produces_ocsf_findings() -> None:
    findings, errors = export.convert_lines([json.dumps(ALERT)], now_ms=1798370000000)
    assert errors == []
    assert len(findings) == 1
    f = findings[0]
    assert f["class_uid"] == 2004
    assert f["severity_id"] == 4
    assert f["finding_info"]["uid"] == "waf-1"
    assert f["finding_info"]["attacks"] == [{"technique": {"uid": "T1190"}}]


def test_blank_lines_skipped() -> None:
    findings, errors = export.convert_lines(["", "   ", json.dumps(ALERT)])
    assert len(findings) == 1 and errors == []


def test_bad_json_and_non_object_lines_reported() -> None:
    findings, errors = export.convert_lines([
        "{not json", "[1, 2, 3]", json.dumps(ALERT)])
    assert len(findings) == 1
    assert len(errors) == 2
    assert "line 1" in errors[0] and "invalid JSON" in errors[0]
    assert "line 2" in errors[1] and "object" in errors[1]


def test_now_ms_fallback_used() -> None:
    findings, _ = export.convert_lines([json.dumps({"title": "x"})], now_ms=123456789)
    assert findings[0]["time"] == 123456789


def test_cli_round_trip(tmp_path, capsys) -> None:
    src = tmp_path / "alerts.jsonl"
    dst = tmp_path / "findings.jsonl"
    src.write_text(json.dumps(ALERT) + "\n", encoding="utf-8")
    rc = export.main(["--input", str(src), "--output", str(dst)])
    assert rc == 0
    loaded = [json.loads(line) for line in dst.read_text(encoding="utf-8").splitlines()]
    assert len(loaded) == 1 and loaded[0]["class_uid"] == 2004
    assert capsys.readouterr().err == ""


def test_cli_returns_nonzero_on_bad_line(tmp_path, capsys) -> None:
    src = tmp_path / "bad.jsonl"
    src.write_text('{"title": "ok"}\nnot-json\n', encoding="utf-8")
    rc = export.main(["--input", str(src), "--output", "-"])
    out = capsys.readouterr()
    assert rc == 1
    assert '"class_uid": 2004' in out.out
    assert "line 2" in out.err


def test_cli_defaults_to_stdin_stdout(monkeypatch, capsys) -> None:
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(ALERT) + "\n"))
    rc = export.main([])
    captured = capsys.readouterr()
    assert rc == 0
    assert json.loads(captured.out.strip())["type_uid"] == 200401


def test_min_severity_filter_keeps_threshold_and_above() -> None:
    low = dict(ALERT, external_id="waf-low", severity="low")
    high = dict(ALERT, external_id="waf-high", severity="high")
    crit = dict(ALERT, external_id="waf-crit", severity="critical")
    findings, errors = export.convert_lines(
        [json.dumps(low), json.dumps(high), json.dumps(crit)],
        min_severity="high")
    assert errors == []
    assert [f["finding_info"]["uid"] for f in findings] == ["waf-high", "waf-crit"]


def test_min_severity_filter_drops_unknown_severity() -> None:
    unknown = {"external_id": "u1", "title": "x"}
    findings, _ = export.convert_lines([json.dumps(unknown)], min_severity="info")
    assert findings == []


def test_cli_min_severity_option(tmp_path, capsys) -> None:
    src = tmp_path / "alerts.jsonl"
    src.write_text(json.dumps(dict(ALERT, severity="info")) + "\n" + json.dumps(ALERT) + "\n",
                   encoding="utf-8")
    rc = export.main(["--input", str(src), "--output", "-", "--min-severity", "high"])
    captured = capsys.readouterr()
    assert rc == 0
    lines = captured.out.strip().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["finding_info"]["uid"] == "waf-1"
