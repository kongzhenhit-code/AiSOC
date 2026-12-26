"""Unified HIDS / WAF / RASP log-audit connector contract.

These tests pin the behaviour the SOC fusion layer depends on: a vendor-native
``critical`` survives as ``critical`` (never collapsed into ``high``), the three
product families are detected and normalised onto one alert shape, MITRE ATT&CK
hints are best-effort, and the shared request/host identity is surfaced so an
edge WAF block, an in-process RASP detection and a host HIDS alert describing the
same attack can be correlated.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from app.connectors import CONNECTOR_REGISTRY, HidsWafRaspAuditConnector
from app.connectors.base import Capability
from app.connectors.hids_waf_rasp_audit import _crs_anomaly_severity


def _connector(**kwargs) -> HidsWafRaspAuditConnector:
    return HidsWafRaspAuditConnector(**kwargs)


# ----------------------------- registration -----------------------------


def test_registered_in_registry() -> None:
    assert "hids_waf_rasp_audit" in CONNECTOR_REGISTRY
    assert CONNECTOR_REGISTRY["hids_waf_rasp_audit"] is HidsWafRaspAuditConnector


def test_schema_identity_and_secret_field() -> None:
    schema = HidsWafRaspAuditConnector.schema()
    assert schema.connector_id == "hids_waf_rasp_audit"
    assert schema.category == "siem"
    secret = next(f for f in schema.fields if f.name == "shared_secret")
    assert secret.type == "secret"


def test_capabilities() -> None:
    caps = HidsWafRaspAuditConnector.capabilities()
    assert Capability.PULL_ALERTS in caps
    assert Capability.PULL_LOGS in caps
    assert Capability.PULL_AUDIT in caps


# --------------------------- family detection ---------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ({"product_type": "waf"}, "waf"),
        ({"sensor": "RASP"}, "rasp"),
        ({"source_type": "hids"}, "hids"),
        ({"rasp_type": "command"}, "rasp"),
        ({"attack_type": "rce", "stacktrace": "at com.example..."}, "rasp"),
        ({"anomaly_score": 7}, "waf"),
        ({"rule_id": "942100", "uri": "/login"}, "waf"),
        ({"rule_name": "Rootcheck", "agent_name": "web01"}, "hids"),
    ],
)
def test_auto_family_detection(raw: dict, expected: str) -> None:
    assert _connector().normalize(raw)["product_family"] == expected


def test_forced_family_overrides_heuristics() -> None:
    # An anomaly_score would auto-detect WAF, but the operator forced RASP.
    out = _connector(product_type="rasp").normalize({"anomaly_score": 20})
    assert out["product_family"] == "rasp"


def test_invalid_forced_family_falls_back_to_auto() -> None:
    assert _connector(product_type="bogus").normalize({"sensor": "waf"})["product_family"] == "waf"


# ------------------------------ severity --------------------------------


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (20, "critical"),
        (15, "critical"),
        (14.9, "high"),
        (5, "high"),
        (4.9, "medium"),
        (2, "medium"),
        (1.9, "info"),
        (0, "info"),
        ("not-a-number", "info"),
        (None, "info"),
    ],
)
def test_crs_anomaly_score_mapping(score, expected: str) -> None:
    assert _crs_anomaly_severity(score) == expected


def test_waf_anomaly_score_used_when_no_label() -> None:
    out = _connector().normalize({"product_type": "waf", "anomaly_score": 18})
    assert out["severity"] == "critical"


def test_waf_explicit_label_wins_over_score() -> None:
    out = _connector().normalize({"product_type": "waf", "anomaly_score": 18, "severity": "low"})
    assert out["severity"] == "low"


def test_rasp_native_critical_not_collapsed() -> None:
    out = _connector().normalize({"product_type": "rasp", "severity": "critical", "attack_type": "rce"})
    assert out["severity"] == "critical"


def test_hids_ladder() -> None:
    c = _connector()
    assert c.normalize({"product_type": "hids", "level": "alert"})["severity"] == "critical"
    assert c.normalize({"product_type": "hids", "level": "warning"})["severity"] == "medium"
    assert c.normalize({"product_type": "hids", "level": "notice"})["severity"] == "low"
    assert c.normalize({"product_type": "hids", "level": "debug"})["severity"] == "info"


# --------------------------- MITRE techniques ---------------------------


def test_techniques_mapped_and_deduped() -> None:
    out = _connector().normalize({"product_type": "waf", "attack_type": "sql_injection, sqli, xss"})
    assert out["mitre_techniques"] == ["T1190", "T1189"]


def test_unknown_attack_yields_empty_not_guess() -> None:
    out = _connector().normalize({"product_type": "waf", "attack_type": "totally-unknown-class"})
    assert out["mitre_techniques"] == []


def test_webshell_subtechnique() -> None:
    out = _connector().normalize({"product_type": "hids", "attack_type": "web_shell"})
    assert out["mitre_techniques"] == ["T1505.003"]


# ------------------------- correlation identity -------------------------


def test_identity_fields_surface_for_fusion() -> None:
    out = _connector().normalize(
        {
            "product_type": "waf",
            "request_id": "req-abc",
            "client_ip": "203.0.113.7",
            "hostname": "edge01",
            "uri": "/admin?id=1",
            "severity": "high",
        }
    )
    assert out["request_id"] == "req-abc"
    assert out["src_ip"] == "203.0.113.7"
    assert out["hostname"] == "edge01"
    assert out["uri"] == "/admin?id=1"
    assert out["source"] == "hids_waf_rasp_audit"
    assert out["title"].startswith("[WAF]")


def test_stable_synthetic_id_when_absent() -> None:
    raw = {"product_type": "hids", "time": "2026-01-01T00:00:00Z", "title": "x", "src_ip": "1.2.3.4"}
    a = _connector().normalize(raw)["external_id"]
    b = _connector().normalize(dict(raw))["external_id"]
    assert a == b
    assert a.startswith("hids-")


# ------------------------------ webhook ---------------------------------


def test_secret_verification() -> None:
    c = _connector(shared_secret="s3cret")  # noqa: S106 — test
    assert c.verify_webhook({"X-Audit-Secret": "s3cret"}) is True
    assert c.verify_webhook({"x-audit-secret": "s3cret"}) is True
    assert c.verify_webhook({"X-Audit-Secret": "wrong"}) is False
    assert c.verify_webhook({}) is False
    assert c.verify_webhook(None) is False


def test_no_secret_accepts_anything() -> None:
    assert _connector().verify_webhook(None) is True


def test_ingest_counts_only_dicts() -> None:
    c = _connector()
    assert c.ingest_webhook({"a": 1}) == 1
    assert c.ingest_webhook([{"b": 2}, "not-a-dict", {"c": 3}]) == 2


# ------------------------- fetch / filtering ----------------------------


@pytest.mark.asyncio
async def test_fetch_drains_and_filters_by_minimum_severity() -> None:
    c = _connector(minimum_severity="high")
    c.ingest_webhook(
        [
            {"product_type": "rasp", "severity": "critical"},
            {"product_type": "waf", "severity": "low"},
            {"product_type": "hids", "level": "high"},
        ]
    )
    out = await c.fetch_alerts()
    assert {o["severity"] for o in out} == {"critical", "high"}
    # Buffer is drained.
    assert await c.fetch_alerts() == []


@pytest.mark.asyncio
async def test_fetch_drops_stale_events() -> None:
    c = _connector()
    old = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    fresh = datetime.now(UTC).isoformat()
    c.ingest_webhook(
        [
            {"product_type": "hids", "severity": "high", "time": old},
            {"product_type": "hids", "severity": "high", "time": fresh},
        ]
    )
    out = await c.fetch_alerts(since_seconds=300)
    assert len(out) == 1


@pytest.mark.asyncio
async def test_fetch_keeps_unparseable_timestamp() -> None:
    c = _connector()
    c.ingest_webhook({"product_type": "hids", "severity": "high", "time": "not-a-date"})
    out = await c.fetch_alerts(since_seconds=300)
    assert len(out) == 1


@pytest.mark.asyncio
async def test_test_connection_shape() -> None:
    result = await _connector(shared_secret="x").test_connection()  # noqa: S106 — test
    assert result["success"] is True
    assert result["connector"] == "hids_waf_rasp_audit"
    assert result["secret_configured"] is True
