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
* **Correlation identity is explicit.** ``request_id`` / ``src_ip`` / ``hostname``
  are surfaced so fusion can join a WAF block, a RASP detection and a HIDS
  alert that describe the same attack across three sensors.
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
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "notice": "info",
    # ModSecurity/CRS anomaly scores are numeric; handled separately below.
}
_RASP_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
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
        """Queue audit events from one delivery; return the number queued."""
        events = payload if isinstance(payload, list) else [payload]
        before = len(self._buffer)
        for ev in events:
            if isinstance(ev, dict):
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

    def _detect_family(self, raw: dict[str, Any]) -> str:
        if self._product_type != "auto":
            return self._product_type
        declared = _norm_key(raw.get("product_type") or raw.get("sensor") or raw.get("source_type"))
        if declared in ("hids", "waf", "rasp"):
            return declared
        # Heuristic fallback from characteristic fields.
        if raw.get("rasp_type") or (raw.get("attack_type") and raw.get("stacktrace")):
            return "rasp"
        if raw.get("anomaly_score") is not None or (raw.get("rule_id") and raw.get("uri")):
            return "waf"
        return "hids"

    def _severity(self, family: str, raw: dict[str, Any]) -> str:
        level = _first(raw.get("severity"), raw.get("level"), raw.get("priority"),
                       _nested(raw, "rule.level"))
        label = _norm_key(level)
        if family == "waf":
            if raw.get("anomaly_score") is not None and label not in _WAF_SEVERITY:
                return _crs_anomaly_severity(raw.get("anomaly_score"))
            return _WAF_SEVERITY.get(label, "info")
        if family == "rasp":
            return _RASP_SEVERITY.get(label, "info")
        mapped = _HIDS_SEVERITY.get(label)
        if mapped:
            return mapped
        # HIDS products (Wazuh/OSSEC) publish a numeric rule level rather than a
        # label; map it instead of silently flattening every alert to info.
        numeric = _wazuh_level_severity(level)
        return numeric if numeric else "info"

    def _techniques(self, raw: dict[str, Any], family: str = "auto") -> list[str]:
        # The product's own ATT&CK mapping wins: it is authoritative and more
        # specific than anything inferred here.
        vendor = _vendor_techniques(raw)
        if vendor:
            return vendor
        labels: list[Any] = []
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
            rule_id = _first(raw.get("rule_id"), _nested(raw, "rule.id"))
            return _crs_rule_techniques(rule_id)
        return []

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        family = self._detect_family(raw)
        severity = self._severity(family, raw)
        techniques = self._techniques(raw, family)

        rule_id = _first(raw.get("rule_id"), _nested(raw, "rule.id"))
        title = _first(
            raw.get("title"), raw.get("rule_name"), raw.get("attack_type"),
            raw.get("message"), _nested(raw, "rule.description"),
            f"{family.upper()} event",
        )
        description = _first(raw.get("description"), raw.get("output"),
                             raw.get("message"), _nested(raw, "rule.description"),
                             _nested(raw, "full_log"), "")
        hostname = _first(raw.get("hostname"), raw.get("host"), raw.get("agent_name"),
                          _nested(raw, "agent.name"))
        src_ip = _first(raw.get("src_ip"), raw.get("client_ip"), raw.get("remote_addr"),
                        raw.get("source_ip"), _nested(raw, "data.srcip"))
        request_id = _first(raw.get("request_id"), raw.get("transaction_id"),
                            raw.get("trace_id"), _nested(raw, "data.request_id"))
        uri = _first(raw.get("uri"), raw.get("url"), raw.get("request_uri"),
                     _nested(raw, "data.url"), _nested(raw, "data.uri"))
        actor = _first(raw.get("user"), raw.get("actor"), raw.get("username"),
                       _nested(raw, "data.srcuser"))

        event_id = raw.get("id") or raw.get("uuid") or raw.get("event_id")
        if not event_id:
            digest = hashlib.sha256(
                f"{family}|{raw.get('time', '')}|{title}|{src_ip}|{request_id}".encode("utf-8")
            ).hexdigest()[:16]
            event_id = digest

        return {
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
            "created_at": _first(raw.get("time"), raw.get("timestamp"), raw.get("@timestamp")),
        }
