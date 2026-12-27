"""Parser for ModSecurity native (text) audit logs.

ModSecurity 2.x/3.x can emit its classic multi-section audit log
(``SecAuditLogFormat Native``). Each transaction is bracketed by boundary
markers and split into single-letter sections; the ones this parser reads:

* ``--<id>-A--`` — transaction address line: ``<client_ip> <client_port>
  <server_ip> <server_port>``;
* ``--<id>-B--`` — request line (``METHOD URI PROTOCOL``) followed by request
  headers (notably ``Host:``);
* ``--<id>-F--`` — response status line (kept for reference only);
* ``--<id>-H--`` — audit log trailer with one or more ``Message:`` lines, each
  carrying bracketed descriptors such as ``[id "942100"]``,
  ``[msg "SQL Injection Attack Detected"]``, ``[severity "CRITICAL"]``,
  ``[tag "attack-sqli"]``, ``[hostname "shop"]``, ``[uri "/login"]``,
  ``[unique_id "1700000000"]``.

Older configurations omit the boundary token (``--H--``); both forms are
accepted. Anything that does not expose audit sections with at least one
descriptor-bearing ``Message:`` line is rejected (the caller then falls back
to generic normalisation), so plain application logs are never mistaken for
audit records.
"""

from __future__ import annotations

import re
from typing import Any

_BOUNDARY_RE = re.compile(r"^--([0-9A-Za-z]+)-([A-Z])--\s*$")
_BARE_SECTION_RE = re.compile(r"^--([A-Z])--\s*$")
_DESCRIPTOR_RE = re.compile(r'\[(\w+)\s+"((?:[^"\\]|\\.)*)"\]')
_REQUEST_LINE_RE = re.compile(
    r"^(?P<method>[A-Z]{3,12})\s+(?P<uri>\S+)\s+HTTP/\d(?:\.\d)?\s*$")

# ModSecurity severity labels (same ordering as the numeric 0-7 codes:
# EMERGENCY, ALERT, CRITICAL, ERROR, WARNING, NOTICE, INFO, DEBUG) mapped to
# AiSOC's five tiers, mirroring the numeric table in the audit connector.
_SEVERITY_BY_LABEL = {
    "emergency": "critical",
    "alert": "critical",
    "critical": "critical",
    "error": "high",
    "warning": "medium",
    "notice": "low",
    "info": "info",
    "debug": "info",
}
# ModSecurity also emits numeric severity codes (0-7, same order as the
# labels above); CRS rules on 2.x/3.x commonly log ``[severity "2"]``.
_SEVERITY_BY_CODE = {
    "0": "critical",
    "1": "critical",
    "2": "critical",
    "3": "high",
    "4": "medium",
    "5": "low",
    "6": "info",
    "7": "info",
}
SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def split_sections(text: str) -> dict[str, list[str]]:
    """Split an audit log body into ``{"A": lines, "B": lines, ...}``."""
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        boundary = _BOUNDARY_RE.match(line)
        if boundary:
            letter = boundary.group(2)
            if letter == "Z":
                current = None
                continue
            current = letter
            sections.setdefault(current, [])
            continue
        bare = _BARE_SECTION_RE.match(line)
        if bare:
            letter = bare.group(1)
            if letter == "Z":
                current = None
                continue
            current = letter
            sections.setdefault(current, [])
            continue
        if current is not None:
            sections[current].append(line)
    return sections


def _parse_section_a(lines: list[str]) -> dict[str, Any]:
    """Parse the address line: client ip/port and server ip/port."""
    for line in lines:
        tokens = line.split()
        if len(tokens) >= 1 and tokens[0]:
            result: dict[str, Any] = {"src_ip": tokens[0]}
            if len(tokens) >= 3:
                result["dst_ip"] = tokens[2]
            if len(tokens) >= 2 and tokens[1].isdigit():
                result["src_port"] = int(tokens[1])
            return result
    return {}


def _parse_section_b(lines: list[str]) -> dict[str, Any]:
    """Parse request line (method/uri) and the Host header."""
    out: dict[str, Any] = {}
    seen_request_line = False
    for line in lines:
        if not seen_request_line and line.strip():
            match = _REQUEST_LINE_RE.match(line.strip())
            if match:
                out["method"] = match.group("method")
                out["uri"] = match.group("uri")
                seen_request_line = True
                continue
        if line.strip():
            seen_request_line = True
        if ":" in line:
            name, _, value = line.partition(":")
            if name.strip().lower() == "host" and value.strip():
                out["host"] = value.strip()
                break
    return out


def parse_message_line(line: str) -> dict[str, Any] | None:
    """Parse one ``Message:`` trailer line into structured descriptors."""
    body = line.strip()
    if body.startswith("Message:"):
        body = body[len("Message:"):].strip()
    descriptors: dict[str, list[str]] = {}
    for match in _DESCRIPTOR_RE.finditer(body):
        key = match.group(1).lower()
        value = match.group(2).replace('\\"', '"').replace("\\\\", "\\")
        descriptors.setdefault(key, []).append(value)
    if not descriptors:
        return None
    tags = descriptors.get("tag", [])
    label = (descriptors.get("severity") or [""])[0].strip().lower()
    severity = _SEVERITY_BY_LABEL.get(label) or _SEVERITY_BY_CODE.get(label)
    return {
        "rule_id": (descriptors.get("id") or [None])[0],
        "message": (descriptors.get("msg") or [None])[0],
        "severity": severity,
        "severity_label": label or None,
        "tags": tags,
        "data": (descriptors.get("data") or [None])[0],
        "hostname": (descriptors.get("hostname") or [None])[0],
        "uri": (descriptors.get("uri") or [None])[0],
        "unique_id": (descriptors.get("unique_id") or [None])[0],
        "file": (descriptors.get("file") or [None])[0],
    }


def parse_native_audit(text: str) -> dict[str, Any] | None:
    """Parse a native ModSecurity audit log body.

    Returns a dict with ``src_ip``, ``host``, ``method``, ``request_uri``,
    ``status_line`` and ``messages`` (list of descriptor dicts, in log order),
    or ``None`` when ``text`` is not a recognisable audit record.
    """
    if not isinstance(text, str) or "Message:" not in text:
        return None
    sections = split_sections(text)
    if not sections or "H" not in sections:
        return None
    messages: list[dict[str, Any]] = []
    for line in sections.get("H", []):
        stripped = line.strip()
        if not stripped.startswith("Message:"):
            continue
        parsed = parse_message_line(stripped)
        if parsed and (parsed["rule_id"] or parsed["message"]):
            messages.append(parsed)
    if not messages:
        return None
    section_a = _parse_section_a(sections.get("A", []))
    section_b = _parse_section_b(sections.get("B", []))
    status_line = next(
        (line.strip() for line in sections.get("F", []) if line.strip()), None)
    return {
        "src_ip": section_a.get("src_ip"),
        "dst_ip": section_a.get("dst_ip"),
        "host": section_b.get("host"),
        "method": section_b.get("method"),
        "request_uri": section_b.get("uri"),
        "status_line": status_line,
        "messages": messages,
    }


def attack_class_labels(tags: list[str]) -> list[str]:
    """``attack-*`` tags → attack-class labels (e.g. attack-sqli → sqli)."""
    labels: list[str] = []
    for tag in tags:
        text = str(tag).strip()
        if text.lower().startswith("attack-"):
            label = text[len("attack-"):].strip()
            if label:
                labels.append(label)
    return labels


def split_transactions(text: str) -> list[str]:
    """Split a concatenated native audit log into per-transaction bodies.

    ModSecurity appends every transaction to the same audit file, so a
    forwarder may deliver several consecutive records in one payload. A new
    chunk starts when the boundary token changes or when a fresh ``A`` section
    begins after content has already been collected. A single-transaction log
    is returned as a one-element list.
    """
    if not isinstance(text, str) or "--" not in text:
        return []
    chunks: list[list[str]] = []
    chunk_ids: list[str | None] = []
    saw_boundary = False
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        boundary = _BOUNDARY_RE.match(line)
        bare = _BARE_SECTION_RE.match(line) if not boundary else None
        if boundary or bare:
            token = boundary.group(1) if boundary else None
            letter = boundary.group(2) if boundary else bare.group(1)
            if not chunks:
                chunks.append([])
                chunk_ids.append(token)
            else:
                current_id = chunk_ids[-1]
                id_changed = (token is not None and current_id is not None
                              and token != current_id)
                new_a = letter == "A" and saw_boundary
                if id_changed or new_a:
                    chunks.append([])
                    chunk_ids.append(token)
                elif current_id is None and token is not None:
                    chunk_ids[-1] = token
            chunks[-1].append(line)
            saw_boundary = True
            continue
        if chunks:
            chunks[-1].append(line)
    return ["\n".join(chunk) for chunk in chunks if any(l.strip() for l in chunk)]
