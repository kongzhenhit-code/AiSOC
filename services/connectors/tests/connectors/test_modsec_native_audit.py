"""ModSecurity native (text) audit log decoding in the audit connector."""

from __future__ import annotations

import pytest
from app.connectors import HidsWafRaspAuditConnector
from app.connectors._modsec_native import (attack_class_labels,
                                           parse_message_line,
                                           parse_native_audit, split_sections)

SQLI_TRAILER = (
    'Message: Warning. Pattern match "(?i:\\\\b(?:select|union)\\\\b)" at '
    'ARGS:id. [file "/etc/modsecurity/crs/rules/'
    'REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "52"] [id "942100"] '
    '[rev ""] [msg "SQL Injection Attack Detected via libinjection"] '
    '[data "Matched Data: select found within ARGS:id: 1\' or 1=1"] '
    '[severity "CRITICAL"] [ver "OWASP_CRS/3.3.2"] [tag "modsecurity"] '
    '[tag "attack-sqli"] [tag "paranoia-level/1"] [hostname "shop.local"] '
    '[uri "/item?id=1"] [unique_id "1700000000.12345"]')

AUDIT_LOG = f"""--a1b2-A--
203.0.113.9 54321 10.0.0.5 8080
--a1b2-B--
GET /item?id=1%27%20or%201=1 HTTP/1.1
Host: shop.local
User-Agent: scanner/1.0
Accept: */*
--a1b2-F--
HTTP/1.1 403 Forbidden
Content-Length: 199
--a1b2-H--
{SQLI_TRAILER}
Apache-Hook: access_checker_ex
Producer: ModSecurity for Apache/2.9.5 (http://www.modsecurity.org/)
Server: Apache/2.4.41
Engine-Mode: "ENABLED"
--a1b2-Z--
"""


def _connector() -> HidsWafRaspAuditConnector:
    return HidsWafRaspAuditConnector()


def test_split_sections_extracts_letters() -> None:
    sections = split_sections(AUDIT_LOG)
    assert set(sections) == {"A", "B", "F", "H"}
    assert sections["A"][0].split()[0] == "203.0.113.9"
    assert any(line.startswith("Message:") for line in sections["H"])


def test_bare_section_markers_are_accepted() -> None:
    text = AUDIT_LOG.replace("--a1b2-", "--")
    parsed = parse_native_audit(text)
    assert parsed is not None
    assert parsed["messages"][0]["rule_id"] == "942100"


def test_parse_message_line_unescapes_descriptors() -> None:
    msg = parse_message_line(SQLI_TRAILER)
    assert msg["rule_id"] == "942100"
    assert msg["message"] == "SQL Injection Attack Detected via libinjection"
    assert msg["severity"] == "critical"
    assert msg["tags"] == ["modsecurity", "attack-sqli", "paranoia-level/1"]
    assert msg["hostname"] == "shop.local"
    assert msg["uri"] == "/item?id=1"
    assert msg["unique_id"] == "1700000000.12345"
    assert 'select' in msg["data"]


def test_parse_native_audit_sections() -> None:
    parsed = parse_native_audit(AUDIT_LOG)
    assert parsed["src_ip"] == "203.0.113.9"
    assert parsed["dst_ip"] == "10.0.0.5"
    assert parsed["host"] == "shop.local"
    assert parsed["method"] == "GET"
    assert parsed["request_uri"].startswith("/item?id=")
    assert parsed["status_line"] == "HTTP/1.1 403 Forbidden"
    assert len(parsed["messages"]) == 1


def test_non_audit_text_rejected() -> None:
    assert parse_native_audit("Message: plain log line without descriptors") is None
    assert parse_native_audit("GET / HTTP/1.1") is None
    assert parse_native_audit("") is None
    # Section H without a descriptor-bearing Message is rejected.
    assert parse_native_audit("--x-H--\nMessage: no descriptors here\n--x-Z--") is None


def test_attack_class_labels_strips_prefix_only() -> None:
    assert attack_class_labels(["attack-sqli", "modsecurity", "attack-xss", "attack-"]) == [
        "sqli", "xss"]


def test_connector_decodes_native_audit_log_in_string_field() -> None:
    out = _connector().normalize({"log": AUDIT_LOG})
    assert out["product_family"] == "waf"
    assert out["severity"] == "critical"
    assert out["src_ip"] == "203.0.113.9"
    assert out["hostname"] == "shop.local"
    assert out["request_id"] == "1700000000.12345"
    assert out["uri"] == "/item?id=1"
    assert "SQL Injection Attack Detected" in out["title"]
    assert "942100" in out["description"]
    assert out["mitre_techniques"] == ["T1190"]
    assert out["external_id"] == "waf-1700000000.12345"


def test_connector_picks_highest_severity_message() -> None:
    low = ('Message: Warning. [id "913100"] [msg "Found User-Agent scanner"] '
           '[severity "NOTICE"] [tag "attack-sqli"] [unique_id "u1"]')
    high = ('Message: Warning. [id "941100"] [msg "XSS Attack Detected"] '
            '[severity "CRITICAL"] [tag "attack-xss"] [uri "/search"] '
            '[unique_id "u1"]')
    text = ("--b-B--\nGET /search?q=1 HTTP/1.1\nHost: h\n--b-H--\n"
            f"{low}\n{high}\n--b-Z--")
    out = _connector().normalize({"full_log": text})
    assert out["severity"] == "critical"
    assert "XSS Attack Detected" in out["title"]
    assert "Found User-Agent scanner" in out["description"]
    assert set(out["mitre_techniques"]) == {"T1189", "T1190"}
    # Primary message uri wins; host header is the fallback hostname.
    assert out["uri"] == "/search"
    assert out["hostname"] == "h"


def test_connector_falls_back_to_section_b_host_and_uri() -> None:
    trailer = 'Message: Warning. [id "920350"] [msg "Host header is a numeric IP"] [severity "WARNING"] [unique_id "u2"]'
    text = ("--c-A--\n198.51.100.7 40000 10.0.0.1 80\n--c-B--\n"
            "POST /api/login HTTP/1.1\nHost: api.example.com\n--c-H--\n"
            f"{trailer}\n--c-Z--")
    out = _connector().normalize({"raw": text})
    assert out["product_family"] == "waf"
    assert out["severity"] == "medium"
    assert out["hostname"] == "api.example.com"
    assert out["uri"] == "/api/login"
    assert out["mitre_techniques"] == []


def test_native_audit_projects_to_ocsf() -> None:
    c = _connector()
    event = c.to_ocsf_finding(c.normalize({"log": AUDIT_LOG}))
    assert event["class_uid"] == 2004
    assert event["severity_id"] == 5
    assert event["finding_info"]["attacks"] == [{"technique": {"uid": "T1190"}}]
    obs = {o["name"]: o["value"] for o in event["observables"]}
    assert obs["src_endpoint.ip"] == "203.0.113.9"
    assert obs["device.hostname"] == "shop.local"


def test_audit_log_inside_other_string_value_ignored_if_not_audit() -> None:
    # A message that merely mentions "Message:" is not claimed.
    out = _connector().normalize({"message": "Message: hello -- world",
                                  "hostname": "h1", "severity": "low"})
    assert out["product_family"] == "hids"
    assert out["severity"] == "low"


def test_tier_mapping_for_all_modsec_labels() -> None:
    for label, tier in [("EMERGENCY", "critical"), ("ALERT", "critical"),
                        ("CRITICAL", "critical"), ("ERROR", "high"),
                        ("WARNING", "medium"), ("NOTICE", "low"),
                        ("INFO", "info"), ("DEBUG", "info")]:
        line = f'Message: Warning. [id "1"] [msg "m"] [severity "{label}"]'
        assert parse_message_line(line)["severity"] == tier
