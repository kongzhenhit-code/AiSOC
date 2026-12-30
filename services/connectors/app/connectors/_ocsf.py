"""OCSF Detection Finding projection for normalised AiSOC alerts.

AiSOC's connectors normalise heterogeneous vendor telemetry (HIDS, WAF, RASP,
EDR, cloud logs, ...) into one alert shape. Downstream lakes, SIEMs and
schema validators increasingly expect the Open Cybersecurity Schema Framework
(OCSF), so this module projects that common alert shape onto an OCSF
**Detection Finding** event without touching the connector contract.

Schema reference
----------------
* OCSF schema repository: https://github.com/ocsf/ocsf-schema
* Verified against release tag ``1.10`` (2026-11-20; ``version.json`` =
  ``1.10.0``) on 2026-12-27: ``events/findings/detection_finding.json``
  (``uid`` 4, extends ``finding`` → ``base_event``), ``events/findings/finding.json``,
  ``events/base_event.json``, ``objects/finding_info.json``,
  ``objects/attack.json``, ``objects/observable.json`` and ``dictionary.json``
  (``severity_id`` enum, observable ``type_id`` values 1/2/4/5/6).

Projection rules
----------------
* ``class_uid`` = 2004 (category 2 “Findings” × 100 + class 4), ``type_uid`` =
  200401 with ``activity_id`` 1 (“Create”).
* AiSOC five-tier severity maps to OCSF ``severity_id``: info→1
  (Informational), low→2 (Low), medium→3 (Medium), high→4 (High),
  critical→5 (Critical); an unknown label is 0 (“Unknown”), never a guess.
* ATT&CK technique ids (``T1190``, ``T1505.003``) become
  ``finding_info.attacks``; sub-techniques carry the parent technique plus the
  full sub-technique id, matching MITRE's id scheme.
* ``src_ip`` / ``hostname`` / ``uri`` / ``actor`` / ``actor_email`` become
  ``observables`` with the OCSF observable ``type_id`` (2, 1, 6, 4, 5) and the
  standard attribute path as ``name``.
* Source-only correlation fields (``request_id``, ``external_id``,
  ``product_family``) go into ``unmapped`` so nothing is lost.
"""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from typing import Any

#: OCSF schema version this projection was verified against.
OCSF_VERSION = "1.10.0"

CLASS_UID = 2004
CLASS_NAME = "Detection Finding"
CATEGORY_UID = 2
CATEGORY_NAME = "Findings"
ACTIVITY_ID_CREATE = 1
ACTIVITY_NAME_CREATE = "Create"
TYPE_UID_CREATE = 200401

# AiSOC five-tier severity → (OCSF severity_id, OCSF severity caption).
# Values verified in dictionary.json (severity_id enum).
_SEVERITY_MAP: dict[str, tuple[int, str]] = {
    "info": (1, "Informational"),
    "low": (2, "Low"),
    "medium": (3, "Medium"),
    "high": (4, "High"),
    "critical": (5, "Critical"),
}
_UNKNOWN_SEVERITY = (0, "Unknown")

# alert field → (observable name/path, type_id, type caption).
# type_id values verified from dictionary.json data types (hostname_t=1,
# ip_t=2, username_t=4, email_t=5, url_t=6).
_OBSERVABLES: tuple[tuple[str, str, int, str], ...] = (
    ("src_ip", "src_endpoint.ip", 2, "IP Address"),
    ("hostname", "device.hostname", 1, "Hostname"),
    ("uri", "http_request.url.url_string", 6, "URL String"),
    ("actor", "actor.user.name", 4, "User Name"),
    ("actor_email", "actor.user.email_addr", 5, "Email Address"),
)

_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _epoch_ms(value: Any) -> int | None:
    """Best-effort convert an ISO-8601 string or numeric epoch to milliseconds."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number <= 0:
            return None
        # Values below 1e11 are epoch seconds (year < 5138 in ms), the rest ms.
        return int(number * 1000) if number < 1e11 else int(number)
    text = str(value).strip()
    if not text:
        return None
    if text.lstrip("-").isdigit():
        return _epoch_ms(int(text))
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return int(parsed.timestamp() * 1000)


def _attacks(techniques: Any) -> list[dict[str, Any]]:
    """Map MITRE ATT&CK ids onto OCSF ``finding_info.attacks`` entries."""
    if not isinstance(techniques, (list, tuple)):
        return []
    attacks: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in techniques:
        if not isinstance(raw, str):
            continue
        technique_id = raw.strip().upper()
        if not _TECHNIQUE_RE.match(technique_id) or technique_id in seen:
            continue
        seen.add(technique_id)
        if "." in technique_id:
            parent = technique_id.split(".", 1)[0]
            attacks.append({
                "technique": {"uid": parent},
                "sub_technique": {"uid": technique_id},
            })
        else:
            attacks.append({"technique": {"uid": technique_id}})
    return attacks


def _observables(alert: dict[str, Any]) -> list[dict[str, Any]]:
    observables: list[dict[str, Any]] = []
    for field, path, type_id, type_name in _OBSERVABLES:
        value = alert.get(field)
        if value in (None, ""):
            continue
        observables.append({
            "name": path,
            "value": str(value),
            "type_id": type_id,
            "type": type_name,
        })
    return observables


def to_detection_finding(alert: dict[str, Any],
                         now_ms: int | None = None) -> dict[str, Any]:
    """Project a normalised AiSOC alert onto an OCSF Detection Finding.

    Args:
      alert: a dict shaped like the connectors' ``normalize()`` output
        (``source``, ``external_id``, ``title``, ``description``,
        ``severity``, ``src_ip``, ``hostname``, ``uri``, ``actor``,
        ``actor_email``, ``request_id``, ``product_family``,
        ``mitre_techniques``, ``created_at``).
      now_ms: optional current time in epoch milliseconds used for
        ``metadata.logged_time`` and as the fallback for ``time`` when
        ``created_at`` cannot be parsed. Defaults to the wall clock; pass a
        fixed value for deterministic output.

    Returns:
      A JSON-serialisable dict following the OCSF 1.10 Detection Finding
      class (``class_uid`` 2004). Unknown fields are omitted rather than
      filled with guesses.
    """
    alert = alert if isinstance(alert, dict) else {}
    logged_ms = int(now_ms) if now_ms is not None else int(time.time() * 1000)

    severity_key = str(alert.get("severity") or "").strip().lower()
    severity_id, severity_name = _SEVERITY_MAP.get(severity_key,
                                                   _UNKNOWN_SEVERITY)
    created_ms = _epoch_ms(alert.get("created_at"))
    event_ms = created_ms if created_ms is not None else logged_ms

    source = str(alert.get("source") or "aisoc")
    external_id = str(alert.get("external_id") or "").strip()
    if not external_id:
        # Findings require a uid: fall back to the content hash AiSOC puts on
        # normalised alerts, or a stable composite of available identity.
        external_id = str(alert.get("event_id") or
                          f"{source}:{alert.get('title', 'alert')}")
    title = str(alert.get("title") or "Security alert")

    finding_info: dict[str, Any] = {
        "uid": external_id,
        "title": title,
        "created_time": created_ms if created_ms is not None else event_ms,
    }
    description = str(alert.get("description") or "").strip()
    if description:
        finding_info["desc"] = description
    product_family = alert.get("product_family")
    if product_family:
        finding_info["types"] = [str(product_family)]
    attacks = _attacks(alert.get("mitre_techniques"))
    if attacks:
        finding_info["attacks"] = attacks

    metadata: dict[str, Any] = {
        "version": OCSF_VERSION,
        "product": {
            "name": "AiSOC",
            "vendor_name": "AiSOC",
        },
        "logged_time": logged_ms,
    }
    if external_id:
        metadata["original_event_uid"] = external_id

    event: dict[str, Any] = {
        "class_uid": CLASS_UID,
        "class_name": CLASS_NAME,
        "category_uid": CATEGORY_UID,
        "category_name": CATEGORY_NAME,
        "activity_id": ACTIVITY_ID_CREATE,
        "activity_name": ACTIVITY_NAME_CREATE,
        "type_uid": TYPE_UID_CREATE,
        "time": event_ms,
        "severity_id": severity_id,
        "severity": severity_name,
        "status_id": 1,
        "status": "New",
        "message": title,
        "metadata": metadata,
        "finding_info": finding_info,
    }

    observables = _observables(alert)
    if observables:
        event["observables"] = observables

    unmapped: dict[str, Any] = {"source": source}
    for key in ("external_id", "product_family", "request_id"):
        value = alert.get(key)
        if value not in (None, ""):
            unmapped[key] = value
    if external_id:
        unmapped["external_id"] = external_id
    event["unmapped"] = unmapped
    return event