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


# ── Multi-transaction native audit logs ────────────────────────────────────
from app.connectors._modsec_native import split_transactions  # noqa: E402


def _txn(boundary: str, ip: str, rule_id: str, severity: str, msg: str,
         unique_id: str) -> str:
    return (
        f"--{boundary}-A--\n{ip} 40000 10.0.0.5 8080\n"
        f"--{boundary}-B--\nGET /p/{unique_id} HTTP/1.1\nHost: app.local\n"
        f"--{boundary}-H--\n"
        f'Message: Warning. [id "{rule_id}"] [msg "{msg}"] '
        f'[severity "{severity}"] [tag "attack-sqli"] '
        f'[uri "/p/{unique_id}"] [unique_id "{unique_id}"]\n'
        f"--{boundary}-Z--\n")


MULTI_LOG = (
    _txn("t1", "203.0.113.1", "942100", "CRITICAL", "SQLi A", "uid-1") +
    _txn("t2", "203.0.113.2", "913100", "NOTICE", "Scanner B", "uid-2"))


def test_split_transactions_by_boundary_id() -> None:
    chunks = split_transactions(MULTI_LOG)
    assert len(chunks) == 2
    first, second = parse_native_audit(chunks[0]), parse_native_audit(chunks[1])
    assert first["src_ip"] == "203.0.113.1"
    assert first["messages"][0]["unique_id"] == "uid-1"
    assert second["src_ip"] == "203.0.113.2"
    assert second["messages"][0]["rule_id"] == "913100"


def test_split_transactions_single_transaction_is_one_chunk() -> None:
    chunks = split_transactions(AUDIT_LOG)
    assert len(chunks) == 1
    assert parse_native_audit(chunks[0])["src_ip"] == "203.0.113.9"


def test_split_transactions_bare_markers_split_on_new_section_a() -> None:
    text = AUDIT_LOG.replace("--a1b2-", "--") + AUDIT_LOG.replace("--a1b2-", "--")
    chunks = split_transactions(text)
    assert len(chunks) == 2
    assert all(parse_native_audit(c) for c in chunks)


def test_split_transactions_rejects_non_audit_input() -> None:
    assert split_transactions("") == []
    assert split_transactions("plain text") == []


def test_ingest_webhook_fans_out_multi_transaction_log() -> None:
    c = _connector()
    queued = c.ingest_webhook({"log": MULTI_LOG})
    assert queued == 2
    assert len(c._buffer) == 2
    assert c._buffer[0]["log"] != c._buffer[1]["log"]


@pytest.mark.asyncio
async def test_fetch_alerts_returns_one_alert_per_transaction() -> None:
    c = _connector()
    c.ingest_webhook({"log": MULTI_LOG})
    out = await c.fetch_alerts(since_seconds=10**9)
    assert len(out) == 2
    by_id = {a["request_id"]: a for a in out}
    assert set(by_id) == {"uid-1", "uid-2"}
    assert by_id["uid-1"]["src_ip"] == "203.0.113.1"
    assert by_id["uid-1"]["severity"] == "critical"
    assert by_id["uid-1"]["uri"] == "/p/uid-1"
    assert by_id["uid-2"]["src_ip"] == "203.0.113.2"
    assert by_id["uid-2"]["severity"] == "low"
    assert by_id["uid-2"]["title"] == "[WAF] Scanner B"
    assert by_id["uid-2"]["mitre_techniques"] == ["T1190"]


def test_ingest_webhook_single_transaction_not_split() -> None:
    c = _connector()
    assert c.ingest_webhook({"log": AUDIT_LOG}) == 1
    assert c._buffer[0]["log"] == AUDIT_LOG


def test_ingest_webhook_non_waf_mode_does_not_split() -> None:
    c = HidsWafRaspAuditConnector(product_type="hids")
    assert c.ingest_webhook({"log": MULTI_LOG}) == 1


@pytest.mark.parametrize("code,tier", [
    ("0", "critical"), ("1", "critical"), ("2", "critical"),
    ("3", "high"), ("4", "medium"), ("5", "low"),
    ("6", "info"), ("7", "info"),
])
def test_numeric_severity_codes_map_like_labels(code, tier) -> None:
    line = f'Message: Warning. [id "942100"] [msg "SQLi"] [severity "{code}"]'
    assert parse_message_line(line)["severity"] == tier


def test_unknown_numeric_severity_is_none_not_guessed() -> None:
    line = 'Message: Warning. [id "942100"] [msg "SQLi"] [severity "9"]'
    assert parse_message_line(line)["severity"] is None


def test_connector_handles_crs_numeric_severity_audit_log() -> None:
    log = (
        "----------------------------------------------------------------\n"
        "--a1b2c3d4-A--\n"
        "198.51.100.7 44444 10.0.0.2 443\n"
        "--a1b2c3d4-B--\n"
        "POST /login HTTP/1.1\n"
        "Host: shop.example.com\n"
        "--a1b2c3d4-F--\n"
        "HTTP/1.1 403 Forbidden\n"
        "--a1b2c3d4-H--\n"
        "Message: Access denied with code 403 (phase 2). [file \"/etc/crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf\"] "
        "[line \"57\"] [id \"942100\"] [msg \"SQL Injection Attack Detected via libinjection\"] "
        "[severity \"2\"] [tag \"attack-sqli\"] [hostname \"shop.example.com\"] "
        "[uri \"/login\"] [unique_id \"1700000001\"]\n"
    )
    out = HidsWafRaspAuditConnector().normalize({"raw": log})
    assert out["severity"] == "critical"
    assert out["src_ip"] == "198.51.100.7"
    assert out["request_id"] == "1700000001"
