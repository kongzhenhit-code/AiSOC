"""Deterministic alert fusion (deduplication) for normalized AiSOC alerts.

WAF / RASP / HIDS deployments routinely emit hundreds of near-identical
alerts for a single scanner run: same rule title, same source IP, same host
and URI path, repeated within seconds or minutes. Downstream triage benefits
from collapsing those into one fused alert that keeps:

* ``fused_count`` — how many raw alerts were rolled into this one;
* ``fused_first_seen`` / ``fused_last_seen`` — the original ``created_at``
  values of the first and last alert in the group;
* the **highest** severity tier seen in the group;
* the order-preserving union of ``mitre_techniques``.

Fusion is intentionally conservative: alerts with a different source IP,
hostname, product family, event type, title or URI **path** never fuse, so
distinct attack sources and distinct targets stay separate. Query strings and
fragments are stripped from the URI before keying (attack payload variability
in ``?q=...`` should not defeat deduplication).

The module is pure: no I/O, no wall clock, no globals mutated. Timestamps are
parsed from ISO-8601 strings or epoch numbers (seconds or milliseconds); an
alert whose timestamp cannot be parsed is merged with the current bucket for
its key (a missing clock must not split a storm into singletons).
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any, Iterable

_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")


def _severity_rank(value: Any) -> int:
    text = str(value or "").strip().lower()
    try:
        return _SEVERITY_ORDER.index(text)
    except ValueError:
        return -1


def _uri_path(uri: Any) -> str:
    text = str(uri or "").strip()
    if not text:
        return ""
    for sep in ("?", "#"):
        index = text.find(sep)
        if index != -1:
            text = text[:index]
    return text


def _epoch(value: Any) -> float | None:
    """Best-effort timestamp -> epoch seconds; ``None`` when unparseable."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number <= 0:
            return None
        return number / 1000.0 if number >= 1e11 else number
    text = str(value).strip()
    if not text:
        return None
    if text.replace(".", "", 1).isdigit():
        return _epoch(float(text))
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def fusion_key(alert: dict[str, Any]) -> str:
    """Stable identity of an alert for fusion (``<source>:<sha256[:16]>``)."""
    source = str(alert.get("source") or "")
    parts = (
        source,
        str(alert.get("product_family") or ""),
        str(alert.get("event_type") or ""),
        str(alert.get("title") or ""),
        str(alert.get("src_ip") or ""),
        str(alert.get("hostname") or "").strip().lower(),
        _uri_path(alert.get("uri")),
    )
    digest = hashlib.sha256(
        json.dumps(parts, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:16]
    return f"{source or 'alert'}:{digest}"


def _merge(group: list[tuple[dict[str, Any], float | None]]) -> dict[str, Any]:
    base = dict(group[0][0])
    best_rank = _severity_rank(base.get("severity"))
    for alert, _ in group[1:]:
        rank = _severity_rank(alert.get("severity"))
        if rank > best_rank:
            best_rank = rank
            base["severity"] = alert.get("severity")
    techniques: list[str] = []
    for alert, _ in group:
        for technique in alert.get("mitre_techniques") or ():
            if isinstance(technique, str) and technique not in techniques:
                techniques.append(technique)
    if techniques or "mitre_techniques" in base:
        base["mitre_techniques"] = techniques
    last_alert = group[-1][0]
    latest_ts: float | None = None
    for alert, ts in group:
        if ts is not None and (latest_ts is None or ts >= latest_ts):
            latest_ts = ts
            last_alert = alert
    base["fused_count"] = len(group)
    base["fused_first_seen"] = group[0][0].get("created_at")
    base["fused_last_seen"] = last_alert.get("created_at")
    return base


def fuse_alerts(alerts: Iterable[dict[str, Any]],
                window_seconds: float = 300.0) -> list[dict[str, Any]]:
    """Fuse same-key alerts whose first timestamps fall within a window.

    Alerts are processed in input order. A new bucket starts for a key when
    the alert's timestamp is known and differs from the current bucket's first
    timestamp by more than ``window_seconds``. Output order is the order in
    which buckets were opened; non-dict entries are ignored.
    """
    window = max(0.0, float(window_seconds))
    active: dict[str, str] = {}
    groups: dict[str, tuple[list[tuple[dict[str, Any], float | None]], float | None]] = {}
    order: list[str] = []
    counts: dict[str, int] = {}
    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        key = fusion_key(alert)
        ts = _epoch(alert.get("created_at"))
        bucket_id = active.get(key)
        if bucket_id is not None:
            group, first_ts = groups[bucket_id]
            if ts is None or first_ts is None or abs(ts - first_ts) <= window:
                group.append((alert, ts))
                continue
        index = counts.get(key, 0)
        counts[key] = index + 1
        bucket_id = f"{key}#{index}"
        active[key] = bucket_id
        groups[bucket_id] = ([(alert, ts)], ts)
        order.append(bucket_id)
    return [_merge(groups[bucket_id][0]) for bucket_id in order]
