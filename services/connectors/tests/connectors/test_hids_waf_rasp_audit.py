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


# ------------------- CRS rule-id block inference (WAF) --------------------
#
# Block → attack class comes from the CRS rule file names, verified against
# https://github.com/coreruleset/coreruleset/tree/main/rules on 2026-12-27.


@pytest.mark.parametrize(
    ("rule_id", "expected"),
    [
        ("942100", ["T1190"]),   # REQUEST-942-APPLICATION-ATTACK-SQLI
        ("941100", ["T1189"]),   # REQUEST-941-APPLICATION-ATTACK-XSS
        ("932100", ["T1203"]),   # REQUEST-932-APPLICATION-ATTACK-RCE
        ("930100", ["T1083"]),   # REQUEST-930-APPLICATION-ATTACK-LFI
        ("931100", ["T1105"]),   # REQUEST-931-APPLICATION-ATTACK-RFI
        ("933100", ["T1190"]),   # REQUEST-933-APPLICATION-ATTACK-PHP
        ("913100", ["T1595"]),   # REQUEST-913-SCANNER-DETECTION
        ("944100", ["T1203"]),   # REQUEST-944-APPLICATION-ATTACK-JAVA
        ("955100", ["T1505.003"]),  # RESPONSE-955-WEB-SHELLS
        (942100, ["T1190"]),     # numeric ids are accepted too
    ],
)
def test_crs_rule_id_block_infers_technique(rule_id, expected: list[str]) -> None:
    out = _connector().normalize({"product_type": "waf", "rule_id": rule_id, "uri": "/x"})
    assert out["mitre_techniques"] == expected


@pytest.mark.parametrize(
    "rule_id",
    [
        "920100",      # protocol enforcement: no defensible technique
        "949110",      # blocking evaluation, not an attack class
        "999999",      # exclusion block
        "123456",      # outside the CRS-reserved range
        "9421",        # too short
        "9421000",     # too long
        "CRS-942100",  # prefixed, not a bare id
        "",
        None,
    ],
)
def test_unmapped_rule_id_yields_empty_not_guess(rule_id) -> None:
    out = _connector().normalize({"product_type": "waf", "rule_id": rule_id, "uri": "/x"})
    assert out["mitre_techniques"] == []


def test_explicit_attack_label_wins_over_rule_id_block() -> None:
    out = _connector().normalize(
        {"product_type": "waf", "rule_id": "942100", "attack_type": "xss", "uri": "/x"}
    )
    assert out["mitre_techniques"] == ["T1189"]


def test_rule_id_inference_is_waf_only() -> None:
    # A HIDS event that happens to carry a numeric id must not inherit WAF rules.
    out = _connector().normalize({"product_type": "hids", "rule_id": "942100"})
    assert out["mitre_techniques"] == []


def test_event_type_uses_nested_rule_id() -> None:
    out = _connector().normalize({"product_type": "waf", "rule": {"id": "942100"}, "uri": "/x"})
    assert out["event_type"] == "waf.942100"
    assert out["mitre_techniques"] == ["T1190"]


# ------------------ vendor-published MITRE ids are authoritative ------------


def test_vendor_mitre_ids_preferred_over_inference() -> None:
    out = _connector().normalize(
        {
            "product_type": "waf",
            "rule_id": "942100",
            "attack_type": "xss",
            "rule": {"mitre": {"id": ["T1059.001", "T1190"]}},
        }
    )
    assert out["mitre_techniques"] == ["T1059.001", "T1190"]


def test_vendor_mitre_ids_from_findings_schema() -> None:
    out = _connector().normalize(
        {"product_type": "hids", "wazuh": {"rule": {"mitre": {"technique": {"id": ["T1543"]}}}}}
    )
    assert out["mitre_techniques"] == ["T1543"]


def test_vendor_mitre_ids_deduped_and_validated() -> None:
    out = _connector().normalize(
        {
            "product_type": "hids",
            "mitre_techniques": ["t1190", "T1190", "not-a-technique", "TA0001", "T1059.001"],
        }
    )
    assert out["mitre_techniques"] == ["T1190", "T1059.001"]


def test_malformed_vendor_ids_fall_back_to_labels() -> None:
    out = _connector().normalize(
        {"product_type": "hids", "mitre_techniques": ["garbage"], "attack_type": "rootkit"}
    )
    assert out["mitre_techniques"] == ["T1014"]


# --------------------- Wazuh/OSSEC numeric rule levels ----------------------
#
# Bands follow the 4.x classification table (0-16), verified against
# https://documentation.wazuh.com/4.9/user-manual/ruleset/rules/rules-classification.html


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        (0, "info"),        # ignored
        (2, "info"),        # system notification
        (3, "low"),         # authorised event
        (5, "low"),         # user generated error
        (6, "low"),         # low relevance attack
        (7, "medium"),      # "bad word" matching
        (10, "medium"),     # multiple user errors
        (11, "medium"),     # integrity checking warning
        (12, "high"),       # high importance event
        (14, "high"),       # high importance security event
        (15, "critical"),   # severe attack
        (16, "critical"),   # documented maximum
        ("12", "high"),     # stringified numbers
        ("15", "critical"),
    ],
)
def test_wazuh_numeric_level_bands(level, expected: str) -> None:
    out = _connector().normalize({"product_type": "hids", "level": level})
    assert out["severity"] == expected


def test_wazuh_nested_rule_level_used() -> None:
    out = _connector().normalize({"product_type": "hids", "rule": {"level": 15}})
    assert out["severity"] == "critical"


def test_wazuh_flattened_dotted_key_used() -> None:
    out = _connector().normalize({"product_type": "hids", "rule.level": 13})
    assert out["severity"] == "high"


def test_wazuh_explicit_label_wins_over_numeric_level() -> None:
    out = _connector().normalize({"product_type": "hids", "severity": "low", "rule": {"level": 15}})
    assert out["severity"] == "low"


def test_non_numeric_unknown_level_stays_info() -> None:
    assert _connector().normalize({"product_type": "hids", "level": "mystery"})["severity"] == "info"
    assert _connector().normalize({"product_type": "hids", "level": -3})["severity"] == "info"
    assert _connector().normalize({"product_type": "hids", "level": True})["severity"] == "info"


def test_numeric_level_does_not_change_waf_or_rasp_ladders() -> None:
    assert _connector().normalize({"product_type": "waf", "level": 15})["severity"] == "info"
    assert _connector().normalize({"product_type": "rasp", "level": 15})["severity"] == "info"


def test_level_zero_is_not_swallowed_by_falsy_check() -> None:
    # 0 is a real level ("ignored"), not a missing value.
    out = _connector().normalize({"product_type": "hids", "level": 0, "rule": {"level": 15}})
    assert out["severity"] == "info"


# ------------------------- nested envelope fields ---------------------------


def test_wazuh_nested_identity_fields_surface() -> None:
    out = _connector().normalize(
        {
            "product_type": "hids",
            "rule": {"level": 12, "id": "5710", "description": "sshd: brute force attempt"},
            "agent": {"name": "web01"},
            "data": {"srcip": "203.0.113.9", "srcuser": "root"},
            "timestamp": "2026-12-27T00:00:00Z",
        }
    )
    assert out["title"] == "[HIDS] sshd: brute force attempt"
    assert out["hostname"] == "web01"
    assert out["src_ip"] == "203.0.113.9"
    assert out["actor"] == "root"
    assert out["severity"] == "high"
    assert out["event_type"] == "hids.5710"
    assert out["created_at"] == "2026-12-27T00:00:00Z"


def test_flat_fields_win_over_nested_fallbacks() -> None:
    out = _connector().normalize(
        {
            "product_type": "hids",
            "title": "explicit title",
            "hostname": "flat-host",
            "src_ip": "198.51.100.1",
            "rule": {"description": "nested description"},
            "agent": {"name": "nested-agent"},
            "data": {"srcip": "203.0.113.9"},
        }
    )
    assert out["title"] == "[HIDS] explicit title"
    assert out["hostname"] == "flat-host"
    assert out["src_ip"] == "198.51.100.1"


def test_nested_waf_uri_and_request_id() -> None:
    out = _connector().normalize(
        {
            "product_type": "waf",
            "rule_id": "941100",
            "data": {"url": "/search?q=<script>", "request_id": "req-9"},
        }
    )
    assert out["uri"] == "/search?q=<script>"
    assert out["request_id"] == "req-9"


def test_missing_nested_paths_do_not_raise() -> None:
    out = _connector().normalize({"product_type": "hids", "rule": "not-a-dict", "agent": None})
    assert out["severity"] == "info"
    assert out["hostname"] is None
    assert out["mitre_techniques"] == []


@pytest.mark.asyncio
async def test_numeric_level_respects_minimum_severity_filter() -> None:
    c = _connector(minimum_severity="high")
    c.ingest_webhook(
        [
            {"product_type": "hids", "rule": {"level": 15}},
            {"product_type": "hids", "rule": {"level": 7}},
            {"product_type": "hids", "rule": {"level": 12}},
        ]
    )
    out = await c.fetch_alerts()
    assert {o["severity"] for o in out} == {"critical", "high"}
