"""Deterministic threshold correlation for normalized AiSOC alerts.

Alert fusion (:mod:`app.connectors._fusion`) collapses *identical* alerts
(same rule title, source IP, host, URI path). It deliberately never merges
distinct alerts, so a credential-stuffing burst (one source IP hitting many
different accounts/WAF rules) or a path-scan burst still arrives as many
separate events. SIEMs close that gap with threshold correlation rules —
Wazuh ``frequency`` + ``timeframe`` and Sigma ``correlation`` with
``event_count`` — that escalate N matching alerts sharing a group key within
a time window into one higher-level alert.

This module implements that mechanism as a pure, stateful streaming engine
(:class:`CorrelationEngine`) that composes with fusion: feed it fused (or raw)
alerts one at a time, and it returns a correlated alert as soon as a rule's
threshold is reached. Design notes:

* **Opt-in.** Nothing imports this module by default; existing ingestion and
  OCSF export paths are unchanged unless a caller explicitly configures
  rules.
* **Conservative keys.** Alerts missing any ``group_by`` field (or with an
  empty value) are ignored rather than grouped under an empty key, so
  unrelated alerts never correlate by accident.
* **One firing per window.** Once a rule fires for a group, further matching
  alerts in the same window are suppressed until a window-expiring alert
  starts a new bucket, preventing alert storms from escalating repeatedly.
* **Deterministic.** No wall clock, no randomness, no I/O. Timestamps use
  the same ISO-8601 / epoch parsing as fusion.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.connectors._fusion import _epoch, _severity_rank

#: Upper bound on child external_ids recorded on a correlated alert.
_MAX_CHILD_IDS = 100


@dataclass(frozen=True)
class CorrelationRule:
    """One threshold correlation rule (Wazuh frequency / Sigma event_count)."""

    rule_id: str
    #: Alert fields that must be equal for alerts to share a bucket.
    group_by: tuple[str, ...]
    #: Number of matching alerts within one window needed to fire.
    threshold: int
    window_seconds: float = 300.0
    #: Optional allow-lists; an empty tuple means "any value is accepted".
    sources: tuple[str, ...] = ()
    event_types: tuple[str, ...] = ()
    #: Optional minimum per-alert severity tier (info..critical).
    min_severity: str = ""
    #: Title for the correlated alert; empty keeps the last child's title.
    title: str = ""
    #: Optional severity override; empty keeps the group's highest severity.
    severity: str = ""
    #: Extra ATT&CK techniques to add to the union of child techniques.
    mitre_techniques: tuple[str, ...] = ()


def _matches(rule: CorrelationRule, alert: dict[str, Any]) -> bool:
    if rule.sources and str(alert.get("source") or "") not in rule.sources:
        return False
    if (rule.event_types and
            str(alert.get("event_type") or "") not in rule.event_types):
        return False
    if (rule.min_severity and
            _severity_rank(alert.get("severity")) <
            _severity_rank(rule.min_severity)):
        return False
    return True


def _group_values(rule: CorrelationRule,
                  alert: dict[str, Any]) -> tuple[str, ...] | None:
    values: list[str] = []
    for name in rule.group_by:
        raw = alert.get(name)
        text = str(raw).strip() if raw is not None else ""
        if not text:
            return None
        values.append(text.lower() if name == "hostname" else text)
    return tuple(values)


@dataclass
class _Bucket:
    first_ts: float | None
    first_seen: Any
    count: int = 0
    latest_alert: dict[str, Any] = field(default_factory=dict)
    last_seen: Any = None
    max_severity_rank: int = -1
    max_severity: Any = None
    techniques: list[str] = field(default_factory=list)
    child_ids: list[str] = field(default_factory=list)
    fired: bool = False
    suppressed: int = 0

    def observe(self, alert: dict[str, Any], ts: float | None) -> None:
        self.count += 1
        self.latest_alert = alert
        self.last_seen = alert.get("created_at")
        rank = _severity_rank(alert.get("severity"))
        if rank > self.max_severity_rank:
            self.max_severity_rank = rank
            self.max_severity = alert.get("severity")
        for technique in alert.get("mitre_techniques") or ():
            if isinstance(technique, str) and technique not in self.techniques:
                self.techniques.append(technique)
        raw_id = alert.get("external_id")
        if raw_id is not None and len(self.child_ids) < _MAX_CHILD_IDS:
            text = str(raw_id)
            if text not in self.child_ids:
                self.child_ids.append(text)


class CorrelationEngine:
    """Streaming threshold correlation over normalized alerts."""

    def __init__(self,
                 rules: tuple[CorrelationRule, ...] | list[CorrelationRule] = ()):
        for rule in rules:
            if rule.threshold < 1:
                raise ValueError("threshold must be >= 1")
        self.rules: tuple[CorrelationRule, ...] = tuple(rules)
        self._buckets: dict[tuple, _Bucket] = {}
        self._fired_count = 0

    @property
    def pending_buckets(self) -> int:
        """Number of open correlation buckets."""
        return len(self._buckets)

    @property
    def fired_count(self) -> int:
        """Total correlated alerts emitted by this engine."""
        return self._fired_count

    def add(self, alert: dict[str, Any]) -> list[dict[str, Any]]:
        """Ingest one alert and return correlated alerts fired by it."""
        if not isinstance(alert, dict) or not self.rules:
            return []
        ts = _epoch(alert.get("created_at"))
        emitted: list[dict[str, Any]] = []
        for rule in self.rules:
            if not _matches(rule, alert):
                continue
            values = _group_values(rule, alert)
            if values is None:
                continue
            key = (rule.rule_id, values)
            bucket = self._buckets.get(key)
            if (bucket is not None and ts is not None and
                    bucket.first_ts is not None and
                    ts - bucket.first_ts > max(0.0, float(rule.window_seconds))):
                del self._buckets[key]
                bucket = None
            if bucket is None:
                bucket = _Bucket(first_ts=ts,
                                 first_seen=alert.get("created_at"))
                self._buckets[key] = bucket
            if bucket.fired:
                # Suppress repeated escalation inside the same window.
                bucket.suppressed += 1
                continue
            bucket.observe(alert, ts)
            if bucket.count >= rule.threshold:
                bucket.fired = True
                emitted.append(self._correlated(rule, bucket))
                self._fired_count += 1
        return emitted

    @staticmethod
    def _correlated(rule: CorrelationRule, bucket: _Bucket) -> dict[str, Any]:
        result = dict(bucket.latest_alert)
        if rule.title:
            result["title"] = rule.title
        if rule.severity:
            result["severity"] = rule.severity
        elif bucket.max_severity_rank >= 0:
            result["severity"] = bucket.max_severity
        techniques = list(bucket.techniques)
        for technique in rule.mitre_techniques:
            if technique not in techniques:
                techniques.append(technique)
        if techniques or "mitre_techniques" in result:
            result["mitre_techniques"] = techniques
        result["correlation_rule"] = rule.rule_id
        result["correlation_count"] = bucket.count
        result["correlation_window_seconds"] = float(rule.window_seconds)
        result["correlation_first_seen"] = bucket.first_seen
        result["correlation_last_seen"] = bucket.last_seen
        result["correlation_child_ids"] = list(bucket.child_ids)
        if bucket.max_severity_rank < 0 and "severity" in result:
            result.pop("severity")
        return result

    def flush(self) -> list[dict[str, Any]]:
        """Drop unfinished buckets and reset per-window counters.

        A bucket that has not reached its threshold by end of input never
        fires (threshold semantics), so ``flush`` emits nothing.
        """
        self._buckets.clear()
        return []
