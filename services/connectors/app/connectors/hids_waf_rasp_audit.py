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
  carries an empty list rather than a guess.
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
}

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
        label = _norm_key(raw.get("severity") or raw.get("level") or raw.get("priority"))
        if family == "waf":
            if raw.get("anomaly_score") is not None and label not in _WAF_SEVERITY:
                return _crs_anomaly_severity(raw.get("anomaly_score"))
            return _WAF_SEVERITY.get(label, "info")
        if family == "rasp":
            return _RASP_SEVERITY.get(label, "info")
        return _HIDS_SEVERITY.get(label, "info")

    def _techniques(self, raw: dict[str, Any]) -> list[str]:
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
        return seen

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        family = self._detect_family(raw)
        severity = self._severity(family, raw)
        techniques = self._techniques(raw)

        title = raw.get("title") or raw.get("rule_name") or raw.get("attack_type") or raw.get("message") or f"{family.upper()} event"
        description = raw.get("description") or raw.get("output") or raw.get("message") or ""
        hostname = raw.get("hostname") or raw.get("host") or raw.get("agent_name")
        src_ip = raw.get("src_ip") or raw.get("client_ip") or raw.get("remote_addr") or raw.get("source_ip")
        request_id = raw.get("request_id") or raw.get("transaction_id") or raw.get("trace_id")
        uri = raw.get("uri") or raw.get("url") or raw.get("request_uri")
        actor = raw.get("user") or raw.get("actor") or raw.get("username")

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
            "event_type": f"{family}.{_norm_key(raw.get('attack_type') or raw.get('rule_id') or 'event')}",
            "raw_event": raw,
            "created_at": raw.get("time") or raw.get("timestamp") or raw.get("@timestamp"),
        }
