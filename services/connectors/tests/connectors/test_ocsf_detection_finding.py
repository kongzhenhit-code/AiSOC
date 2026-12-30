"""OCSF Detection Finding projection for normalised alerts.

Schema constants verified against ocsf/ocsf-schema release ``1.10``
(version.json ``1.10.0``) on 2026-12-27.
"""

from __future__ import annotations

import json

import pytest
from app.connectors import HidsWafRaspAuditConnector
from app.connectors._ocsf import OCSF_VERSION, to_detection_finding

BASE_ALERT = {
    "source": "hids_waf_rasp_audit",
    "external_id": "waf-942100-1720000000",
    "title": "[WAF] SQL Injection Attack Detected via libinjection",
    "description": "SQLi payload observed on /login",
    "severity": "critical",
    "actor": "alice",
    "actor_email": "alice@example.com",
    "src_ip": "203.0.113.7",
    "hostname": "shop.example.com",
    "request_id": "req-123",
    "uri": "/login?next=/admin",
    "product_family": "waf",
    "mitre_techniques": ["T1190"],
    "created_at": "2026-12-27T10:00:00Z",
}

NOW_MS = 1798370000000


def test_identity_fields_match_ocsf_detection_finding() -> None:
    event = to_detection_finding(BASE_ALERT, now_ms=NOW_MS)
    assert event["class_uid"] == 2004
    assert event["class_name"] == "Detection Finding"
    assert event["category_uid"] == 2
    assert event["category_name"] == "Findings"
    assert event["activity_id"] == 1
    assert event["activity_name"] == "Create"
    assert event["type_uid"] == 200401
    assert event["status_id"] == 1
    assert event["status"] == "New"
    assert OCSF_VERSION == "1.10.0"


@pytest.mark.parametrize(
    ("severity", "severity_id", "severity_name"),
    [
        ("info", 1, "Informational"),
        ("low", 2, "Low"),
        ("medium", 3, "Medium"),
        ("high", 4, "High"),
        ("critical", 5, "Critical"),
    ],
)
def test_severity_mapping(severity: str, severity_id: int,
                          severity_name: str) -> None:
    event = to_detection_finding({"severity": severity}, now_ms=NOW_MS)
    assert event["severity_id"] == severity_id
    assert event["severity"] == severity_name


@pytest.mark.parametrize("severity", ["", None, "urgent", "unknown"])
def test_unknown_severity_is_zero_not_guessed(severity) -> None:
    event = to_detection_finding({"severity": severity}, now_ms=NOW_MS)
    assert event["severity_id"] == 0
    assert event["severity"] == "Unknown"


def test_time_parsed_from_iso_created_at() -> None:
    event = to_detection_finding(BASE_ALERT, now_ms=NOW_MS)
    # 2026-12-27T10:00:00Z == 1798365600000 ms
    assert event["time"] == 1798365600000
    assert event["finding_info"]["created_time"] == 1798365600000
    assert event["metadata"]["logged_time"] == NOW_MS


def test_time_falls_back_to_now_when_created_at_missing() -> None:
    event = to_detection_finding({"created_at": None}, now_ms=NOW_MS)
    assert event["time"] == NOW_MS
    assert event["finding_info"]["created_time"] == NOW_MS


def test_time_from_epoch_milliseconds_and_seconds() -> None:
    ms_event = to_detection_finding({"created_at": 1798365600123}, now_ms=NOW_MS)
    assert ms_event["time"] == 1798365600123
    sec_event = to_detection_finding({"created_at": 1798365600}, now_ms=NOW_MS)
    assert sec_event["time"] == 1798365600000
    assert to_detection_finding({"created_at": "1798365600123"},
                                now_ms=NOW_MS)["time"] == 1798365600123
    assert to_detection_finding({"created_at": "not-a-time"},
                                now_ms=NOW_MS)["time"] == NOW_MS


def test_metadata_block() -> None:
    event = to_detection_finding(BASE_ALERT, now_ms=NOW_MS)
    metadata = event["metadata"]
    assert metadata["version"] == "1.10.0"
    assert metadata["product"]["name"] == "AiSOC"
    assert metadata["product"]["vendor_name"] == "AiSOC"
    assert metadata["original_event_uid"] == BASE_ALERT["external_id"]
    assert metadata["logged_time"] == NOW_MS


def test_finding_info_fields() -> None:
    event = to_detection_finding(BASE_ALERT, now_ms=NOW_MS)
    info = event["finding_info"]
    assert info["uid"] == "waf-942100-1720000000"
    assert info["title"] == BASE_ALERT["title"]
    assert info["desc"] == BASE_ALERT["description"]
    assert info["types"] == ["waf"]
    assert event["message"] == BASE_ALERT["title"]


def test_empty_description_is_omitted() -> None:
    event = to_detection_finding({"title": "x", "description": ""},
                                 now_ms=NOW_MS)
    assert "desc" not in event["finding_info"]


def test_attacks_from_technique_ids() -> None:
    event = to_detection_finding({"mitre_techniques": ["T1190", "T1505.003"]},
                                 now_ms=NOW_MS)
    attacks = event["finding_info"]["attacks"]
    assert attacks == [
        {"technique": {"uid": "T1190"}},
        {"technique": {"uid": "T1505"}, "sub_technique": {"uid": "T1505.003"}},
    ]


def test_attacks_ignore_malformed_and_duplicate_ids() -> None:
    event = to_detection_finding(
        {"mitre_techniques": ["T1190", "t1190", "nope", "T12", 42, None]},
        now_ms=NOW_MS)
    assert event["finding_info"]["attacks"] == [{"technique": {"uid": "T1190"}}]


def test_no_attacks_key_without_valid_techniques() -> None:
    event = to_detection_finding({"mitre_techniques": []}, now_ms=NOW_MS)
    assert "attacks" not in event["finding_info"]
    event2 = to_detection_finding({"mitre_techniques": "T1190"}, now_ms=NOW_MS)
    assert "attacks" not in event2["finding_info"]


def test_observables_use_verified_type_ids_and_paths() -> None:
    event = to_detection_finding(BASE_ALERT, now_ms=NOW_MS)
    observables = {o["name"]: o for o in event["observables"]}
    assert observables["src_endpoint.ip"] == {
        "name": "src_endpoint.ip", "value": "203.0.113.7",
        "type_id": 2, "type": "IP Address"}
    assert observables["device.hostname"]["type_id"] == 1
    assert observables["device.hostname"]["type"] == "Hostname"
    assert observables["http_request.url.url_string"]["type_id"] == 6
    assert observables["actor.user.name"]["type_id"] == 4
    assert observables["actor.user.email_addr"]["type_id"] == 5


def test_empty_observables_are_omitted() -> None:
    event = to_detection_finding({"title": "x", "src_ip": "", "hostname": None},
                                 now_ms=NOW_MS)
    assert "observables" not in event


def test_unmapped_carries_source_correlation_fields() -> None:
    event = to_detection_finding(BASE_ALERT, now_ms=NOW_MS)
    assert event["unmapped"]["source"] == "hids_waf_rasp_audit"
    assert event["unmapped"]["external_id"] == BASE_ALERT["external_id"]
    assert event["unmapped"]["product_family"] == "waf"
    assert event["unmapped"]["request_id"] == "req-123"


def test_minimal_alert_has_required_fields() -> None:
    event = to_detection_finding({}, now_ms=NOW_MS)
    for key in ("class_uid", "category_uid", "activity_id", "type_uid",
                "time", "severity_id", "metadata", "finding_info"):
        assert key in event
    assert event["finding_info"]["uid"]
    assert event["finding_info"]["title"] == "Security alert"
    assert event["severity_id"] == 0


def test_output_is_json_serialisable_and_deterministic() -> None:
    first = to_detection_finding(BASE_ALERT, now_ms=NOW_MS)
    second = to_detection_finding(BASE_ALERT, now_ms=NOW_MS)
    assert first == second
    json.dumps(first)


def test_end_to_end_from_connector_normalised_alert() -> None:
    connector = HidsWafRaspAuditConnector()
    alert = connector.normalize(
        {
            "transaction": {
                "client_ip": "10.0.2.100",
                "unique_id": "166578148570.017695",
                "request": {"uri": "/login", "headers": {"Host": "app.local"}},
                "messages": [
                    {"message": "SQL Injection Attack Detected",
                     "details": {"ruleId": "942100", "severity": "2",
                                 "tags": ["attack-sqli"]}}
                ],
            }
        }
    )
    event = connector.to_ocsf_finding(alert)
    assert event["class_uid"] == 2004
    assert event["severity_id"] == 5
    assert event["severity"] == "Critical"
    assert event["finding_info"]["uid"] == "waf-166578148570.017695"
    assert event["finding_info"]["attacks"] == [{"technique": {"uid": "T1190"}}]
    assert event["finding_info"]["types"] == ["waf"]
    names = {o["name"]: o["value"] for o in event["observables"]}
    assert names == {
        "src_endpoint.ip": "10.0.2.100",
        "device.hostname": "app.local",
        "http_request.url.url_string": "/login",
    }
    assert event["unmapped"]["request_id"] == "166578148570.017695"


def test_base_connector_inherits_ocsf_projection_for_any_connector() -> None:
    # The projection is a BaseConnector capability: any connector that returns
    # the normalised alert schema can emit an OCSF Detection Finding without
    # writing its own adapter.
    from app.connectors.base import BaseConnector

    assert hasattr(BaseConnector, "to_ocsf_finding")

    from app.connectors import CONNECTOR_REGISTRY

    checked = 0
    for connector_id, cls in CONNECTOR_REGISTRY.items():
        if connector_id == "hids_waf_rasp_audit":
            continue
        assert callable(getattr(cls, "to_ocsf_finding", None)), connector_id
        checked += 1
    assert checked > 50


def test_base_connector_default_projection_on_synthetic_alert() -> None:
    from app.connectors.base import BaseConnector

    class _Dummy(BaseConnector):
        connector_id = "dummy_ocsf"
        connector_name = "Dummy"
        connector_category = "siem"

        @classmethod
        def schema(cls):
            raise NotImplementedError

        def normalize(self, raw):
            return dict(raw)

        async def fetch_alerts(self, since_seconds=300):
            return []

        async def test_connection(self):
            return {"ok": True}

    alert = {"external_id": "x-1", "title": "Suspicious login",
             "severity": "medium", "src_ip": "198.51.100.9",
             "created_at": "2026-12-27T12:00:00Z"}
    event = _Dummy().to_ocsf_finding(alert)
    assert event["class_uid"] == 2004
    assert event["severity_id"] == 3
    assert event["finding_info"]["uid"] == "x-1"
    assert any(o["name"] == "src_endpoint.ip" for o in event["observables"])
