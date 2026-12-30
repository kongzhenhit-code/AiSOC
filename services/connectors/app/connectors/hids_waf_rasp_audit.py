"""Unified HIDS / WAF / RASP log-audit connector.

Security operations teams rarely run a single detection product. A typical
estate has a host intrusion detection system (HIDS — Wazuh, OSSEC, AlienVault
OSSEC, cloud workload protection), one or more web application firewalls (WAF —
ModSecurity/CRS, Cloudflare, Imperva, AWS WAF), and runtime application
self-protection (RASP — OpenRASP, Contrast, Sqreen) embedded in the apps. Each
emits a different log shape, but a SOC analyst triages them as *one* stream of
security telemetry: "was this request blocked at the edge, did the runtime
sensor see the exploit land in-process, and did the host sensor see the
post-exploitation behaviour?"

This connector normalises those three product families into AiSOC's common
alert schema so the fusion and investigation layers can correlate them on a
shared request/host identity. It is deliberately vendor-agnostic: it accepts a
generic audit envelope and maps the fields each family commonly publishes,
rather than hard-coding one vendor's API. A vendor-specific poller can feed raw
records into :meth:`ingest_webhook` exactly like the Falco connector does.

Design notes
------------
* **Five-tier severity is preserved.** A WAF/RASP/HIDS product that publishes a
  distinct ``critical`` (e.g. an in-process RCE confirmed by RASP) maps to
  ``critical`` and is never collapsed into ``high`` — the same rule the other
  connectors follow.
* **MITRE ATT&CK hints are best-effort and additive.** They are attached as
  ``mitre_techniques`` for the investigation agent; an unmapped event simply
  carries an empty list rather than a guess. Precedence is: ids the product
  itself published (Wazuh ``rule.mitre.id``) > explicit attack-class labels >
  the OWASP CRS rule-id block (942xxx SQLi, 941xxx XSS, 932xxx RCE, ...).
* **Native severity ladders are honoured.** Wazuh/OSSEC numeric rule levels
  (0-16) are banded onto the five tiers instead of being flattened to ``info``,
  and nested envelopes (``rule.level``, ``agent.name``, ``data.srcip``) are read
  as well as their flattened ``"rule.level"`` form.
* **CRS 4 anomaly scoring is understood.** Records carrying the CRS 4
  per-paranoia-level accumulators (``inbound_anomaly_score_pl1..4``, outbound
  mirror) or the ``blocking_``/``detection_`` aggregates — flat, ``tx.``
  prefixed or nested under ``tx`` — are graded from the blocking aggregate
  first; detection-only near-misses never escalate past ``medium``. The
  variables actually present are surfaced as ``crs_scoring``. Legacy CRS 3
  ``anomaly_score`` records keep their exact old behaviour. Field names follow
  the official CRS migration series (part 4, 2026-04-20).
* **Correlation identity is explicit.** ``request_id`` / ``src_ip`` / ``hostname``
  are surfaced so fusion can join a WAF block, a RASP detection and a HIDS
  alert that describe the same attack across three sensors.
* **Native WAF/RASP envelopes are decoded.** Five common raw payloads are
  unpacked without a pre-processor: ModSecurity v3 JSON audit records
  (``transaction.*``), AWS WAF web-ACL logs (``httpRequest`` /
  ``terminatingRuleId`` / ``ruleGroupList``), Cloudflare Logpush
  ``firewall_events`` (``ClientIP`` / ``RayID`` / ``Action``), OpenRASP v1
  JSON attack logs (``event_type: "attack"``, ``attack_type``,
  ``intercept_state``, ``attack_source``, ``plugin_message``) and ModSecurity
  native (text) audit logs (``--<id>-A--`` / ``-B--`` / ``-F--`` / ``-H--``
  sections with ``Message:`` trailers, parsed by ``_modsec_native``). Field
  names and value semantics were checked against the vendors' documentation and
  samples on 2026-12-27. Action-derived WAF severity (block → high, challenge →
  medium, count/log → low, allow → info) is only a fallback when the product
  publishes no severity of its own; ModSecurity numeric severities (0-7) and
  its ``attack-*`` tags are used directly.
* **Push-driven, like Falco.** ``fetch_alerts`` drains an in-memory buffer that
  the inbound webhook fills; production swaps the buffer for a durable queue
  without changing the normalisation contract.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from datetime import UTC, datetime
from typing import Any

import structlog

from app.connectors._modsec_native import (SEVERITY_RANK as _MODSEC_RANKS,
                                            attack_class_labels,
                                            parse_native_audit,
                                            split_transactions)
from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field, OAuthHints

logger = structlog.get_logger()

# Product families this connector audits. ``auto`` lets the envelope's own
# ``product_type`` / ``sensor`` field decide, which is the common case when a
# single forwarder ships mixed telemetry.
_PRODUCT_TYPES = ("hids", "waf", "rasp", "auto")

# Common attack-class labels each family publishes, mapped to MITRE ATT&CK
# technique ids. Best-effort: an unknown class yields no technique rather than a
# fabricated mapping. Keys are lower-cased, whitespace/underscore-normalised.
_ATTACK_TECHNIQUES: dict[str, tuple[str, ...]] = {
    "sql_injection": ("T1190",),
    "sqli": ("T1190",),
    "xss": ("T1189",),
    "cross_site_scripting": ("T1189",),
    "command_injection": ("T1059",),
    "os_command_injection": ("T1059",),
    "rce": ("T1203",),
    "remote_code_execution": ("T1203",),
    "code_execution": ("T1203",),
    "deserialization": ("T1203",),
    "path_traversal": ("T1083",),
    "lfi": ("T1083",),
    "rfi": ("T1105",),
    "file_inclusion": ("T1105",),
    "ssrf": ("T1090",),
    "web_shell": ("T1505.003",),
    "webshell": ("T1505.003",),
    "brute_force": ("T1110",),
    "credential_stuffing": ("T1110.004",),
    "privilege_escalation": ("T1068",),
    "rootkit": ("T1014",),
    "file_integrity": ("T1565.001",),
    "malware": ("T1204",),
    "c2": ("T1071",),
    "command_and_control": ("T1071",),
    "data_exfiltration": ("T1041",),
    "exfiltration": ("T1041",),
    "persistence": ("T1543",),
    "lateral_movement": ("T1021",),
    "scanner_detection": ("T1595",),
    "active_scanning": ("T1595",),
    "php_injection": ("T1190",),
}

# OWASP CRS rule-id blocks → attack class. Derived from the rule file names in
# the CRS repository (verified 2026-12-27 against
# https://github.com/coreruleset/coreruleset/tree/main/rules):
#   REQUEST-913-SCANNER-DETECTION, REQUEST-930-APPLICATION-ATTACK-LFI,
#   REQUEST-931-APPLICATION-ATTACK-RFI, REQUEST-932-APPLICATION-ATTACK-RCE,
#   REQUEST-933-APPLICATION-ATTACK-PHP, REQUEST-941-APPLICATION-ATTACK-XSS,
#   REQUEST-942-APPLICATION-ATTACK-SQLI, REQUEST-944-APPLICATION-ATTACK-JAVA,
#   RESPONSE-955-WEB-SHELLS.
# Blocks with no defensible technique mapping (911 method enforcement, 920/921
# protocol, 922 multipart, 934 generic, 943 session fixation, 949/959 blocking
# evaluation, 950-956 data leakage, 980 correlation, 9xx admin/exclusions) are
# deliberately absent: an unmapped rule yields no technique rather than a guess.
_CRS_RULE_ATTACK_CLASS: dict[str, str] = {
    "913": "scanner_detection",
    "930": "lfi",
    "931": "rfi",
    "932": "rce",
    "933": "php_injection",
    "941": "xss",
    "942": "sqli",
    "944": "rce",
    "955": "web_shell",
}

# Wazuh/OSSEC numeric rule levels. The 4.x classification table
# (https://documentation.wazuh.com/4.9/user-manual/ruleset/rules/rules-classification.html)
# spans 0-16: 0 ignored, 2 system notification, 3 authorised events, 4-5 system/
# user errors with no security relevance, 6 low-relevance attack, 7-11 events
# that "may have security relevance" up to integrity/rootcheck warnings,
# 12-14 high-importance events indicating an attack, 15+ severe attack needing
# immediate attention. Grouped onto AiSOC's five tiers accordingly.
_WAZUH_LEVEL_BANDS = ((2, "info"), (6, "low"), (11, "medium"), (14, "high"))

_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

# Severity ladders per family. Each maps the vendor's own label onto AiSOC's
# five tiers. A distinct top tier is kept distinct (see module docstring).
_HIDS_SEVERITY = {
    "critical": "critical",
    "emergency": "critical",
    "alert": "critical",
    "high": "high",
    "error": "high",
    "medium": "medium",
    "warning": "medium",
    "warn": "medium",
    "low": "low",
    "notice": "low",
    "info": "info",
    "informational": "info",
    "debug": "info",
}
_WAF_SEVERITY = {
    "critical": "critical",
    "emergency": "critical",
    "alert": "critical",
    "high": "high",
    "error": "high",
    "medium": "medium",
    "warning": "medium",
    "warn": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "notice": "info",
    "debug": "info",
    # ModSecurity/CRS anomaly scores are numeric; handled separately below.
}
_RASP_SEVERITY = {
    "critical": "critical",
    "emergency": "critical",
    "alert": "critical",
    "high": "high",
    "error": "high",
    "medium": "medium",
    "warning": "medium",
    "warn": "medium",
    "low": "low",
    "notice": "low",
    "info": "info",
    "informational": "info",
}

_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")


def _norm_key(value: Any) -> str:
    """Lower-case, collapse whitespace/hyphens to underscores for lookup."""
    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


def _crs_anomaly_severity(score: Any) -> str:
    """Map a ModSecurity/CRS inbound anomaly score to a severity tier.

    The CRS default blocking threshold is 5; scores at or above it are treated
    as a confirmed block (high), and a clearly elevated score (>= 15, i.e. several
    rules firing together) is critical. Below the threshold is informational
    noise. Non-numeric input falls back to ``info`` rather than guessing.
    """
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "info"
    if value >= 15:
        return "critical"
    if value >= 5:
        return "high"
    if value >= 2:
        return "medium"
    return "info"


# CRS 4 refactored anomaly scoring (official migration series, part 4,
# https://coreruleset.org/20260420/migrating-crs-3-to-4-part-4-scoring/):
# the running total moved from tx.anomaly_score into per-paranoia-level
# accumulators (tx.inbound_anomaly_score_pl1..pl4 and the outbound mirror),
# with blocking_/detection_ aggregates computed at evaluation time. Forwarders
# surface these variables either flat, "tx."-prefixed, or under a "tx" object.
_CRS4_SCORE_KEYS = (
    "blocking_anomaly_score",
    "detection_anomaly_score",
    "blocking_inbound_anomaly_score",
    "blocking_outbound_anomaly_score",
    "detection_inbound_anomaly_score",
    "detection_outbound_anomaly_score",
    "inbound_anomaly_score_pl1",
    "inbound_anomaly_score_pl2",
    "inbound_anomaly_score_pl3",
    "inbound_anomaly_score_pl4",
    "outbound_anomaly_score_pl1",
    "outbound_anomaly_score_pl2",
    "outbound_anomaly_score_pl3",
    "outbound_anomaly_score_pl4",
)


def _score_number(value: Any) -> float | None:
    """Numeric anomaly-score value, or None. Booleans/garbage never guess."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _crs4_scoring(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Collect the CRS 4 scoring variables a record actually carries.

    Only present, numeric variables are surfaced — nothing is inferred or
    back-filled. Returns ``None`` when the record carries no CRS 4 variable,
    so legacy CRS 3 ``anomaly_score`` records keep their exact old behaviour.
    """
    containers: list[dict[str, Any]] = [raw]
    tx = raw.get("tx")
    if isinstance(tx, dict):
        containers.append(tx)
    found: dict[str, float] = {}
    for key in _CRS4_SCORE_KEYS:
        for container in containers:
            value = _score_number(container.get(key))
            if value is None:
                value = _score_number(container.get(f"tx.{key}"))
            if value is not None:
                found[key] = value
                break
    if not found:
        return None
    view: dict[str, Any] = {"schema": "crs4"}
    for key in _CRS4_SCORE_KEYS[:6]:
        if key in found:
            view[key] = found[key]
    for direction in ("inbound", "outbound"):
        pl = {
            f"pl{i}": found[f"{direction}_anomaly_score_pl{i}"]
            for i in (1, 2, 3, 4)
            if f"{direction}_anomaly_score_pl{i}" in found
        }
        if pl:
            view[f"{direction}_anomaly_score_pl"] = pl
    return view


def _crs_blocking_severity(view: dict[str, Any]) -> str:
    """Severity from CRS 4 aggregates, preferring the blocking verdict.

    The blocking aggregate is what the WAF actually enforces on, so it drives
    the normal anomaly-score ladder. A detection-only record (a near-miss at
    reporting level >= 4) never escalates past ``medium``: elevated scores
    from paranoia levels above the blocking PL are tuning signal, not a
    confirmed block. Records with only per-PL accumulators stay ``info``.
    """
    blocking = view.get("blocking_anomaly_score")
    if blocking is None:
        inbound = view.get("blocking_inbound_anomaly_score")
        outbound = view.get("blocking_outbound_anomaly_score")
        if inbound is not None or outbound is not None:
            blocking = (inbound or 0.0) + (outbound or 0.0)
    if blocking is not None:
        return _crs_anomaly_severity(blocking)
    detection = view.get("detection_anomaly_score")
    if detection is None:
        inbound = view.get("detection_inbound_anomaly_score")
        outbound = view.get("detection_outbound_anomaly_score")
        if inbound is not None or outbound is not None:
            detection = (inbound or 0.0) + (outbound or 0.0)
    if detection is None:
        return "info"
    tier = _crs_anomaly_severity(detection)
    if _SEVERITY_ORDER.index(tier) > _SEVERITY_ORDER.index("medium"):
        return "medium"
    return tier


def _nested(raw: dict[str, Any], path: str) -> Any:
    """Read a dotted path from a nested envelope, or a flat dotted key.

    Wazuh/OSSEC alerts nest their metadata (``rule.level``, ``agent.name``,
    ``data.srcip``); some forwarders flatten the same keys to ``"rule.level"``.
    Both shapes are accepted. A missing path returns ``None`` — never a guess.
    """
    if path in raw:
        return raw[path]
    node: Any = raw
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _first(*values: Any) -> Any:
    """First value that is neither None nor an empty string."""
    for value in values:
        if value is not None and value != "":
            return value
    return None


def _wazuh_level_severity(level: Any) -> str | None:
    """Map a numeric Wazuh/OSSEC rule level to a tier, or None if not numeric."""
    if isinstance(level, bool):
        return None
    if isinstance(level, (int, float)):
        value = int(level)
    else:
        text = str(level or "").strip()
        if not text.isdigit():
            return None
        value = int(text)
    if value < 0:
        return None
    for ceiling, tier in _WAZUH_LEVEL_BANDS:
        if value <= ceiling:
            return tier
    return "critical"


def _crs_rule_techniques(rule_id: Any) -> list[str]:
    """Infer ATT&CK hints from a six-digit OWASP CRS rule id.

    Only ids in the CRS-reserved 9xxxxx block are considered, and only blocks
    with a documented attack class (see :data:`_CRS_RULE_ATTACK_CLASS`). Anything
    else — vendor-specific ids, prefixed strings, unknown blocks — yields an
    empty list.
    """
    text = str(rule_id or "").strip()
    if len(text) != 6 or not text.isdigit() or not text.startswith("9"):
        return []
    attack_class = _CRS_RULE_ATTACK_CLASS.get(text[:3])
    if not attack_class:
        return []
    return list(_ATTACK_TECHNIQUES.get(attack_class, ()))


def _vendor_techniques(raw: dict[str, Any]) -> list[str]:
    """Collect ATT&CK technique ids the product itself published.

    Wazuh 4.x alerts carry ``rule.mitre.id``; the Sigma-based findings schema
    carries ``wazuh.rule.mitre.technique.id``. Vendor-supplied ids are
    authoritative and are preferred over any inference this connector makes.
    Only well-formed technique ids are accepted.
    """
    found: list[str] = []
    sources = (
        raw.get("mitre_techniques"),
        _nested(raw, "rule.mitre.id"),
        _nested(raw, "rule.mitre.technique.id"),
        _nested(raw, "wazuh.rule.mitre.technique.id"),
        _nested(raw, "mitre.technique.id"),
    )
    for source in sources:
        values = source if isinstance(source, (list, tuple)) else [source]
        for value in values:
            if isinstance(value, str):
                candidate = value.strip().upper()
                if _TECHNIQUE_ID_RE.match(candidate) and candidate not in found:
                    found.append(candidate)
    return found


# ModSecurity v3 serialises rule severity as a 0-7 numeric code
# (0 EMERGENCY, 1 ALERT, 2 CRITICAL, 3 ERROR, 4 WARNING, 5 NOTICE, 6 INFO,
# 7 DEBUG); verified from a CRS JSON audit record where a CRITICAL SQLi rule
# (942260) is logged as ``"severity": "2"``. Mapped onto AiSOC's five tiers.
_MODSEC_SEVERITY = {
    0: "critical",
    1: "critical",
    2: "critical",
    3: "high",
    4: "medium",
    5: "low",
    6: "info",
    7: "info",
}

# Fallback severity when a WAF only publishes the action it took. This is a
# connector policy (documented in the module docstring), not a vendor label:
# a block/close is a confirmed enforcement, a challenge is suspicious, a
# count/log is telemetry-only, and an allow is informational.
_AWS_ACTION_SEVERITY = {
    "block": "high",
    "captcha": "medium",
    "challenge": "medium",
    "count": "low",
    "allow": "info",
}
_CF_ACTION_SEVERITY = {
    "block": "high",
    "connectionclose": "high",
    "challenge": "medium",
    "jschallenge": "medium",
    "managedchallenge": "medium",
    "precursorinterstitialpageissued": "medium",
    "log": "low",
    "challengesolved": "low",
    "challengebypassed": "low",
    "jschallengesolved": "low",
    "jschallengebypassed": "low",
    "managedchallengenoninteractivesolved": "low",
    "managedchallengeinteractivesolved": "low",
    "managedchallengebypassed": "low",
    "precursorinterstitialpagesolved": "low",
    "precursorinterstitialpagebypassed": "low",
    "precursorinterstitialpageissuancewithheld": "low",
    "allow": "info",
    "bypass": "info",
}

# AWS WAF managed / custom rule names are descriptive; only unambiguous
# substrings are mapped. Anything else yields no attack class (no guessing).
_AWS_RULE_NAME_HINTS = (
    ("sqli", "sqli"),
    ("crosssitescripting", "xss"),
    ("xss", "xss"),
    ("genericlfi", "lfi"),
    ("lfi", "lfi"),
    ("ssrf", "ssrf"),
    ("php", "php_injection"),
    ("rfi", "rfi"),
)
_AWS_MATCH_CONDITION_LABELS = {
    "sql_injection": "sqli",
    "xss": "xss",
}


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value or "").strip()
    return int(text) if text.isdigit() else None


def _header_host(headers: Any) -> str | None:
    """Host header from either a mapping (ModSecurity) or name/value list (AWS)."""
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).strip().lower() == "host" and value:
                return str(value)
        return None
    for entry in _list(headers):
        if not isinstance(entry, dict):
            continue
        if _norm_key(entry.get("name")) == "host" and entry.get("value"):
            return str(entry.get("value"))
    return None


def _modsecurity_view(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Decode a ModSecurity v3 JSON audit record (``{"transaction": {...}}``)."""
    tx = raw.get("transaction")
    if not isinstance(tx, dict):
        return None
    if not any(key in tx for key in ("client_ip", "request", "messages")):
        return None
    request = _dict(tx.get("request"))
    messages = [m for m in _list(tx.get("messages")) if isinstance(m, dict)]

    rule_id = None
    title = None
    labels: list[str] = []
    severity_codes: list[int] = []
    severity_labels: list[str] = []
    description_parts: list[str] = []
    for message in messages:
        details = _dict(message.get("details"))
        rid = details.get("ruleId")
        if rule_id is None and rid not in (None, ""):
            rule_id = rid
        text = message.get("message")
        if title is None and text:
            title = str(text)
        if text:
            description_parts.append(
                f"{text} [rule {rid}]" if rid not in (None, "") else str(text))
        for tag in _list(details.get("tags")):
            tag_text = str(tag).strip()
            if tag_text.lower().startswith("attack-"):
                labels.append(tag_text[len("attack-"):])
        raw_severity = details.get("severity")
        code = _int_or_none(raw_severity)
        if code is not None:
            severity_codes.append(code)
        else:
            # Some ModSecurity v3 builds log a textual label ("WARNING",
            # "CRITICAL") instead of the numeric code.
            label_tier = _WAF_SEVERITY.get(_norm_key(raw_severity))
            if label_tier:
                severity_labels.append(label_tier)

    severity = None
    if severity_codes:
        severity = _MODSEC_SEVERITY.get(min(severity_codes))
    elif severity_labels:
        severity = max(severity_labels, key=_SEVERITY_ORDER.index)
    return {
        "family": "waf",
        "src_ip": tx.get("client_ip"),
        "hostname": _header_host(request.get("headers")),
        "request_id": tx.get("unique_id"),
        "uri": request.get("uri"),
        "rule_id": rule_id,
        "title": title,
        "description": "; ".join(description_parts[:3]) or None,
        "severity": severity,
        "labels": labels,
        "created_at": None,
        "event_id": tx.get("unique_id"),
    }


def _aws_waf_rule_tokens(raw: dict[str, Any]) -> list[str]:
    """Rule / rule-group / condition names present in an AWS WAF log record."""
    tokens: list[str] = []
    for key in ("terminatingRuleId", "webaclId"):
        value = raw.get(key)
        if isinstance(value, str) and value:
            tokens.append(value)
    for group in _list(raw.get("ruleGroupList")):
        if not isinstance(group, dict):
            continue
        for key in ("ruleGroupId",):
            if isinstance(group.get(key), str):
                tokens.append(group[key])
        terminating = _dict(group.get("terminatingRule"))
        if isinstance(terminating.get("ruleId"), str):
            tokens.append(terminating["ruleId"])
        for rule in _list(group.get("nonTerminatingMatchingRules")):
            if isinstance(rule, dict) and isinstance(rule.get("ruleId"), str):
                tokens.append(rule["ruleId"])
        for label in _list(group.get("labels")):
            if isinstance(label, dict) and isinstance(label.get("name"), str):
                tokens.append(label["name"])
    # AWS WAF labels are namespaced strings such as
    # "awswaf:managed:aws:sql-database:SQLi_Body"; they name the rule family
    # that fired even when the rule id itself is opaque.
    for label in _list(raw.get("labels")):
        if isinstance(label, dict) and isinstance(label.get("name"), str):
            tokens.append(label["name"])
    for rule in _list(raw.get("nonTerminatingMatchingRules")):
        if isinstance(rule, dict) and isinstance(rule.get("ruleId"), str):
            tokens.append(rule["ruleId"])
    for detail in _list(raw.get("terminatingRuleMatchDetails")):
        if isinstance(detail, dict) and detail.get("conditionType"):
            tokens.append(str(detail["conditionType"]))
    return tokens


def _aws_timestamp(raw: dict[str, Any]) -> str | None:
    """AWS WAF ``timestamp`` is epoch milliseconds; normalise to ISO-8601."""
    ts = raw.get("timestamp")
    if ts is None:
        return None
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        try:
            return datetime.fromtimestamp(ts / 1000.0, UTC).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    return str(ts) or None


def _aws_waf_view(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Decode an AWS WAF web-ACL log record (``httpRequest`` envelope)."""
    request = raw.get("httpRequest")
    if not isinstance(request, dict):
        return None
    if not any(key in raw for key in ("webaclId", "terminatingRuleId",
                                      "terminatingRuleType", "ruleGroupList",
                                      "action")):
        return None
    action = _norm_key(raw.get("action"))
    rule_id = _first(raw.get("terminatingRuleId"))
    labels: list[str] = []
    for detail in _list(raw.get("terminatingRuleMatchDetails")):
        if isinstance(detail, dict):
            label = _AWS_MATCH_CONDITION_LABELS.get(_norm_key(
                detail.get("conditionType")))
            if label and label not in labels:
                labels.append(label)
    for token in _aws_waf_rule_tokens(raw):
        compact = re.sub(r"[^a-z0-9]", "", str(token).lower())
        for needle, label in _AWS_RULE_NAME_HINTS:
            if needle in compact and label not in labels:
                labels.append(label)
    title = f"AWS WAF {action or 'event'}"
    if rule_id:
        title = f"{title} by {rule_id}"
    description = "; ".join(
        f"{key}={raw.get(key)}"
        for key in ("action", "terminatingRuleType", "webaclId")
        if raw.get(key) not in (None, ""))
    return {
        "family": "waf",
        "src_ip": request.get("clientIp"),
        "hostname": _header_host(request.get("headers")),
        "request_id": request.get("requestId"),
        "uri": request.get("uri"),
        "rule_id": rule_id,
        "title": title,
        "description": description or None,
        "severity": _AWS_ACTION_SEVERITY.get(action),
        "labels": labels,
        "created_at": _aws_timestamp(raw),
        "event_id": None,
    }


def _cloudflare_firewall_view(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Decode a Cloudflare Logpush ``firewall_events`` record."""
    action = raw.get("Action")
    if not isinstance(action, str) or "ClientIP" not in raw:
        return None
    if not any(key in raw for key in ("RayID", "Kind", "RuleID", "Source",
                                      "ClientRequestHost", "ClientRequestPath",
                                      "ClientRequestURI")):
        return None
    uri = _first(raw.get("ClientRequestURI"))
    if not uri:
        path = raw.get("ClientRequestPath")
        query = raw.get("ClientRequestQuery")
        if path:
            uri = f"{path}?{query}" if query else str(path)
    action_key = _norm_key(action)
    description = raw.get("Description")
    if not description:
        parts = [f"action={action}"]
        for key in ("Source", "RuleID", "ClientRequestHost"):
            if raw.get(key) not in (None, ""):
                parts.append(f"{_norm_key(key)}={raw.get(key)}")
        description = "; ".join(parts)
    return {
        "family": "waf",
        "src_ip": raw.get("ClientIP"),
        "hostname": raw.get("ClientRequestHost"),
        "request_id": raw.get("RayID"),
        "uri": uri,
        "rule_id": raw.get("RuleID"),
        "title": str(raw.get("Description") or f"Cloudflare firewall {action}"),
        "description": str(description),
        "severity": _CF_ACTION_SEVERITY.get(action_key),
        "labels": [],
        "created_at": raw.get("Datetime") or raw.get("EdgeStartTimestamp"),
        "event_id": None,
    }


# OpenRASP attack_type -> attack-class label already present in
# _ATTACK_TECHNIQUES. OpenRASP v1.3 attack logs name the plugin/algorithm that
# fired (official log doc: event_type "attack", attack_type e.g. "xss_userinput",
# "sql_userinput", "command_userinput"; built-in types "directory", "readFile",
# "ssrf", "include", "ognl", "deserialization", "webshell"). Only types with a
# defensible ATT&CK class are listed; sql_exception, fileUpload, webdav, xxe,
# response etc. stay unmapped instead of being force-fitted.
_OPENRASP_ATTACK_CLASS: dict[str, str] = {
    "sql": "sql_injection",
    "sqli": "sql_injection",
    "xss": "xss",
    "command": "command_injection",
    "rce": "rce",
    "ognl": "deserialization",
    "deserialization": "deserialization",
    "directory": "path_traversal",
    "readfile": "path_traversal",
    "writefile": "path_traversal",
    "deletefile": "path_traversal",
    "rename": "path_traversal",
    "include": "file_inclusion",
    "ssrf": "ssrf",
    "webshell": "web_shell",
}


def _openrasp_labels(attack_type: Any) -> list[str]:
    """Attack-class label for an OpenRASP attack_type, or [] if not mappable."""
    text = str(attack_type or "").strip().lower()
    if not text or text.startswith("sql_exception"):
        return []
    token = text.split("_", 1)[0]
    label = _OPENRASP_ATTACK_CLASS.get(token)
    return [label] if label else []


def _openrasp_severity(raw: dict[str, Any]) -> str:
    """Tier an OpenRASP attack log.

    OpenRASP attack records carry no severity field; the agent's own verdict is
    ``intercept_state`` (``block`` when the request was stopped, ``log`` when
    only reported). ``block`` is the product's strongest signal and maps to
    high; ``log`` maps to medium. When intercept_state is absent we fall back
    to ``plugin_confidence`` (0-100, the detection plugin's self-reported
    confidence): >=80 medium, otherwise low.
    """
    state = _norm_key(raw.get("intercept_state"))
    if state == "block":
        return "high"
    if state in ("log", "ignore", "monitor"):
        return "medium"
    confidence = raw.get("plugin_confidence")
    if confidence not in (None, ""):
        try:
            value = float(confidence)
        except (TypeError, ValueError):
            value = None
        if value is not None:
            return "medium" if value >= 80 else "low"
    return "low"


def _openrasp_view(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Decode an OpenRASP (v1.x) JSON attack log record.

    Shape verified against the OpenRASP v1.3 official log documentation
    (log_format): event_type "attack"; attack_type; plugin_name;
    plugin_message; plugin_confidence; plugin_algorithm; intercept_state
    ("block"/"log"); attack_source (client IP); request_id; request_method;
    url / path; server_hostname; target; event_time; attack_params; header.
    Policy-baseline records (event_type "security_policy"/"policy_alarm") are
    not attack logs and are deliberately not decoded here.
    """
    if _norm_key(raw.get("event_type")) != "attack":
        return None
    attack_type = raw.get("attack_type")
    if not isinstance(attack_type, str) or not attack_type.strip():
        return None
    if not any(raw.get(key) not in (None, "", {}, []) for key in
               ("plugin_message", "plugin_name", "attack_params",
                "intercept_state", "request_id")):
        return None
    message = raw.get("plugin_message")
    title = str(_first(message, raw.get("plugin_name"),
                       f"OpenRASP {attack_type}"))
    parts: list[str] = []
    if message not in (None, ""):
        parts.append(str(message))
    params = raw.get("attack_params")
    if isinstance(params, dict) and params:
        pieces: list[str] = []
        for key, value in list(params.items())[:4]:
            if isinstance(value, (list, tuple)):
                value = ",".join(str(item) for item in value)
            elif isinstance(value, dict):
                value = str(value)
            pieces.append(f"{key}={str(value)[:80]}")
        if pieces:
            parts.append("params: " + ", ".join(pieces))
    description = "; ".join(parts) or f"OpenRASP {attack_type}"
    return {
        "family": "rasp",
        "src_ip": _first(raw.get("attack_source"), raw.get("client_ip")),
        "hostname": _first(raw.get("server_hostname"), raw.get("target")),
        "request_id": raw.get("request_id"),
        "uri": _first(raw.get("url"), raw.get("path")),
        "rule_id": None,
        "title": title,
        "description": description[:500],
        "severity": _openrasp_severity(raw),
        "labels": _openrasp_labels(attack_type),
        "created_at": raw.get("event_time"),
        "event_id": None,
    }


def _modsecurity_native_view(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Decode a ModSecurity native (text) audit log carried in a string field.

    Forwarders often ship the classic multi-section audit log verbatim; the
    parser lives in :mod:`app.connectors._modsec_native`. A record is only
    claimed when it contains audit sections and at least one descriptor-bearing
    ``Message:`` line inside section H. The highest-severity message becomes
    the alert title; all message texts contribute to the description and
    ``attack-*`` tags across messages contribute ATT&CK labels.
    """
    parsed = None
    for value in raw.values():
        if isinstance(value, str) and "Message:" in value and "--" in value:
            parsed = parse_native_audit(value)
            if parsed:
                break
    if not parsed:
        return None
    messages = parsed["messages"]
    primary = max(messages, key=lambda m: _MODSEC_RANKS.get(m.get("severity") or "", -1))
    labels: list[str] = []
    for message in messages:
        labels.extend(attack_class_labels(message.get("tags") or []))
    description_parts: list[str] = []
    for message in messages[:3]:
        text = message.get("message") or ""
        rid = message.get("rule_id")
        if text:
            description_parts.append(f"{text} [rule {rid}]" if rid not in (None, "") else text)
    rule_id = primary.get("rule_id")
    title = primary.get("message") or (f"ModSecurity rule {rule_id}" if rule_id else None)
    unique_ids = [m.get("unique_id") for m in messages if m.get("unique_id")]
    request_id = primary.get("unique_id") or (unique_ids[0] if unique_ids else None)
    return {
        "family": "waf",
        "src_ip": parsed.get("src_ip"),
        "hostname": primary.get("hostname") or parsed.get("host"),
        "request_id": request_id,
        "uri": primary.get("uri") or parsed.get("request_uri"),
        "rule_id": rule_id,
        "title": title,
        "description": "; ".join(description_parts) or None,
        "severity": primary.get("severity"),
        "labels": labels,
        "created_at": None,
        "event_id": request_id,
    }


def _vendor_view(raw: dict[str, Any]) -> dict[str, Any] | None:
    """First recognised native WAF/RASP envelope in ``raw``, or None."""
    for extractor in (_modsecurity_view, _aws_waf_view,
                      _cloudflare_firewall_view, _openrasp_view,
                      _modsecurity_native_view):
        view = extractor(raw)
        if view:
            return view
    return None


class HidsWafRaspAuditConnector(BaseConnector):
    """Unified log-audit connector for HIDS, WAF and RASP security products."""

    connector_id = "hids_waf_rasp_audit"
    connector_name = "HIDS / WAF / RASP Log Audit"
    connector_category = "siem"

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description=(
                "Unified log audit for host intrusion detection (HIDS), web application "
                "firewalls (WAF) and runtime application self-protection (RASP). "
                "Normalises mixed security-product telemetry into one alert stream with "
                "five-tier severity, MITRE ATT&CK hints and a shared request/host identity "
                "so edge, runtime and host sensors can be correlated on the same attack."
            ),
            docs_url="/docs/connectors/hids_waf_rasp_audit",
            fields=[
                Field(
                    "webhook_path",
                    "string",
                    "Webhook path",
                    default="/v1/webhooks/hids-waf-rasp",
                    placeholder="/v1/webhooks/hids-waf-rasp",
                    help_text="Path on the AiSOC ingest service where the log forwarder POSTs audit events.",
                ),
                Field(
                    "shared_secret",
                    "secret",
                    "Shared secret (optional)",
                    required=False,
                    help_text="If set, each delivery must carry the matching value in the X-Audit-Secret header.",
                ),
                Field(
                    "product_type",
                    "select",
                    "Product family",
                    required=False,
                    default="auto",
                    options=[
                        {"value": "auto", "label": "Auto (from each event)"},
                        {"value": "hids", "label": "HIDS (host intrusion detection)"},
                        {"value": "waf", "label": "WAF (web application firewall)"},
                        {"value": "rasp", "label": "RASP (runtime self-protection)"},
                    ],
                    help_text="Force one family, or auto-detect from each event's product_type/sensor field.",
                ),
                Field(
                    "minimum_severity",
                    "select",
                    "Minimum severity",
                    required=False,
                    default="info",
                    options=[{"value": s, "label": s} for s in _SEVERITY_ORDER],
                    help_text="Drop events below this tier. Defaults to info so nothing is filtered server-side.",
                ),
            ],
            oauth=OAuthHints(supported_in_hosted=False),
        )

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        return (Capability.PULL_ALERTS, Capability.PULL_LOGS, Capability.PULL_AUDIT)

    def __init__(
        self,
        webhook_path: str = "/v1/webhooks/hids-waf-rasp",
        shared_secret: str | None = None,
        product_type: str = "auto",
        minimum_severity: str = "info",
    ):
        self._webhook_path = webhook_path or "/v1/webhooks/hids-waf-rasp"
        self._shared_secret = (shared_secret or "").strip() or None
        forced = _norm_key(product_type)
        self._product_type = forced if forced in _PRODUCT_TYPES else "auto"
        floor = _norm_key(minimum_severity)
        self._minimum_severity = floor if floor in _SEVERITY_ORDER else "info"
        self._buffer: list[dict[str, Any]] = []

    # --------------------------- webhook --------------------------

    def verify_webhook(self, headers: dict[str, str] | None) -> bool:
        """Constant-time compare of the optional ``X-Audit-Secret`` header."""
        if not self._shared_secret:
            return True
        if not headers:
            return False
        provided = headers.get("X-Audit-Secret") or headers.get("x-audit-secret") or ""
        return hmac.compare_digest(provided, self._shared_secret)

    def ingest_webhook(self, payload: dict[str, Any] | list[dict[str, Any]]) -> int:
        """Queue audit events from one delivery; return the number queued.

        A single record may carry a concatenated ModSecurity native audit log
        with several transactions (the product appends each transaction to the
        same file). Such records are split into one queued event per
        transaction so each alert keeps its own request_id / src_ip / uri.
        """
        events = payload if isinstance(payload, list) else [payload]
        before = len(self._buffer)
        for ev in events:
            if not isinstance(ev, dict):
                continue
            split_done = False
            if self._product_type in ("auto", "waf"):
                for key, value in ev.items():
                    if not (isinstance(value, str) and "Message:" in value
                            and "--" in value):
                        continue
                    chunks = split_transactions(value)
                    if len(chunks) > 1 and any(parse_native_audit(c) for c in chunks):
                        for chunk in chunks:
                            if not parse_native_audit(chunk):
                                continue
                            copy = dict(ev)
                            copy[key] = chunk
                            self._buffer.append(copy)
                        split_done = True
                        break
            if not split_done:
                self._buffer.append(ev)
        return len(self._buffer) - before

    # ------------------------- contract -------------------------

    async def test_connection(self) -> dict[str, Any]:
        return {
            "success": True,
            "connector": self.connector_id,
            "webhook_path": self._webhook_path,
            "secret_configured": bool(self._shared_secret),
            "product_type": self._product_type,
            "minimum_severity": self._minimum_severity,
            "buffered_events": len(self._buffer),
        }

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        if not self._buffer:
            return []
        now = datetime.now(UTC)
        drained, self._buffer = self._buffer, []
        out: list[dict[str, Any]] = []
        for raw in drained:
            normalized = self.normalize(raw)
            if not self._severity_passes(normalized["severity"]):
                continue
            ev_time = normalized.get("created_at")
            if ev_time and isinstance(ev_time, str):
                try:
                    parsed = datetime.fromisoformat(ev_time.replace("Z", "+00:00"))
                    if parsed.tzinfo is None:
                        parsed = parsed.replace(tzinfo=UTC)
                    if (now - parsed).total_seconds() > since_seconds:
                        continue
                except ValueError:
                    pass  # unparseable timestamp → keep, never silently drop
            out.append(normalized)
        return out

    def _severity_passes(self, severity: str) -> bool:
        return _SEVERITY_ORDER.index(severity) >= _SEVERITY_ORDER.index(self._minimum_severity)

    # ----------------------- normalize --------------------------

    def _detect_family(self, raw: dict[str, Any],
                       vendor: dict[str, Any] | None = None) -> str:
        if self._product_type != "auto":
            return self._product_type
        declared = _norm_key(raw.get("product_type") or raw.get("sensor") or raw.get("source_type"))
        if declared in ("hids", "waf", "rasp"):
            return declared
        if vendor is not None:
            return str(vendor.get("family") or "waf")
        # Heuristic fallback from characteristic fields.
        if raw.get("rasp_type") or (raw.get("attack_type") and raw.get("stacktrace")):
            return "rasp"
        if (_crs4_scoring(raw) is not None
                or raw.get("anomaly_score") is not None
                or (raw.get("rule_id") and raw.get("uri"))):
            return "waf"
        return "hids"

    def _severity(self, family: str, raw: dict[str, Any],
                  vendor: dict[str, Any] | None = None) -> str:
        level = _first(raw.get("severity"), raw.get("level"), raw.get("priority"),
                       _nested(raw, "rule.level"))
        label = _norm_key(level)
        if family == "waf":
            if label in _WAF_SEVERITY:
                return _WAF_SEVERITY[label]
            crs4 = _crs4_scoring(raw)
            if crs4 is not None:
                return _crs_blocking_severity(crs4)
            if raw.get("anomaly_score") is not None:
                return _crs_anomaly_severity(raw.get("anomaly_score"))
            if vendor and vendor.get("severity"):
                return str(vendor["severity"])
            return "info"
        if family == "rasp":
            if label in _RASP_SEVERITY:
                return _RASP_SEVERITY[label]
            # Native RASP records (e.g. OpenRASP) carry no severity label;
            # the vendor envelope derives one from the agent's own verdict
            # (intercept_state / plugin_confidence).
            if vendor and vendor.get("severity"):
                return str(vendor["severity"])
            return "info"
        mapped = _HIDS_SEVERITY.get(label)
        if mapped:
            return mapped
        # HIDS products (Wazuh/OSSEC) publish a numeric rule level rather than a
        # label; map it instead of silently flattening every alert to info.
        numeric = _wazuh_level_severity(level)
        return numeric if numeric else "info"

    def _techniques(self, raw: dict[str, Any], family: str = "auto",
                    vendor_view: dict[str, Any] | None = None) -> list[str]:
        # The product's own ATT&CK mapping wins: it is authoritative and more
        # specific than anything inferred here.
        vendor = _vendor_techniques(raw)
        if vendor:
            return vendor
        labels: list[Any] = list(vendor_view.get("labels") or ()) if vendor_view else []
        for key in ("attack_type", "attack_class", "category", "rule_category", "classification"):
            value = raw.get(key)
            if isinstance(value, list):
                labels.extend(value)
            elif value:
                labels.append(value)
        # A comma-separated string of classes is common in WAF logs.
        expanded: list[str] = []
        for label in labels:
            expanded.extend(part for part in str(label).split(",") if part.strip())
        seen: list[str] = []
        for label in expanded:
            for tech in _ATTACK_TECHNIQUES.get(_norm_key(label), ()):
                if tech not in seen:
                    seen.append(tech)
        if seen:
            return seen
        # Last resort for WAF telemetry that only carries a CRS rule id: the
        # rule-id block names the attack class (942xxx SQLi, 941xxx XSS, ...).
        if family == "waf":
            rule_id = _first(raw.get("rule_id"), _nested(raw, "rule.id"),
                             vendor_view.get("rule_id") if vendor_view else None)
            return _crs_rule_techniques(rule_id)
        return []

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        vendor = _vendor_view(raw)
        family = self._detect_family(raw, vendor)
        severity = self._severity(family, raw, vendor)
        techniques = self._techniques(raw, family, vendor)
        view = vendor or {}

        rule_id = _first(raw.get("rule_id"), _nested(raw, "rule.id"),
                         view.get("rule_id"))
        title = _first(
            raw.get("title"), raw.get("rule_name"), raw.get("attack_type"),
            raw.get("message"), _nested(raw, "rule.description"),
            view.get("title"), f"{family.upper()} event",
        )
        description = _first(raw.get("description"), raw.get("output"),
                             raw.get("message"), _nested(raw, "rule.description"),
                             _nested(raw, "full_log"), view.get("description"), "")
        hostname = _first(raw.get("hostname"), raw.get("host"), raw.get("agent_name"),
                          _nested(raw, "agent.name"), view.get("hostname"))
        src_ip = _first(raw.get("src_ip"), raw.get("client_ip"), raw.get("remote_addr"),
                        raw.get("source_ip"), _nested(raw, "data.srcip"),
                        view.get("src_ip"))
        request_id = _first(raw.get("request_id"), raw.get("transaction_id"),
                            raw.get("trace_id"), _nested(raw, "data.request_id"),
                            view.get("request_id"))
        uri = _first(raw.get("uri"), raw.get("url"), raw.get("request_uri"),
                     _nested(raw, "data.url"), _nested(raw, "data.uri"),
                     view.get("uri"))
        actor = _first(raw.get("user"), raw.get("actor"), raw.get("username"),
                       _nested(raw, "data.srcuser"))

        event_id = (raw.get("id") or raw.get("uuid") or raw.get("event_id")
                    or view.get("event_id"))
        if not event_id:
            digest = hashlib.sha256(
                f"{family}|{raw.get('time', '')}|{title}|{src_ip}|{request_id}".encode("utf-8")
            ).hexdigest()[:16]
            event_id = digest

        normalized = {
            "source": self.connector_id,
            "external_id": f"{family}-{event_id}",
            "title": f"[{family.upper()}] {title}",
            "description": str(description)[:500],
            "severity": severity,
            "actor": actor,
            "actor_email": raw.get("actor_email"),
            "src_ip": src_ip,
            "hostname": hostname,
            "request_id": request_id,
            "uri": uri,
            "product_family": family,
            "mitre_techniques": techniques,
            "event_type": f"{family}.{_norm_key(_first(raw.get('attack_type'), rule_id, 'event'))}",
            "raw_event": raw,
            "created_at": _first(raw.get("time"), raw.get("@timestamp"),
                                 view.get("created_at"), raw.get("timestamp")),
        }
        if family == "waf":
            crs4 = _crs4_scoring(raw)
            if crs4 is not None:
                normalized["crs_scoring"] = crs4
        return normalized
