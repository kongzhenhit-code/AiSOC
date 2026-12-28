"""Tests for deterministic alert fusion (app.connectors._fusion)."""

from __future__ import annotations

from app.connectors._fusion import fuse_alerts, fusion_key


def _alert(**kw):
    base = {"source": "hids_waf_rasp_audit", "title": "SQLi blocked",
            "severity": "medium", "src_ip": "203.0.113.5",
            "hostname": "shop.local", "uri": "/login?q=1",
            "created_at": "2026-12-28T01:00:00Z",
            "mitre_techniques": ["T1190"]}
    base.update(kw)
    return base


def test_same_key_same_window_is_fused() -> None:
    alerts = [
        _alert(severity="medium"),
        _alert(severity="high", created_at="2026-12-28T01:00:30Z"),
        _alert(severity="low", created_at="2026-12-28T01:01:00Z",
               mitre_techniques=["T1190", "T1059"]),
    ]
    out = fuse_alerts(alerts, window_seconds=300)
    assert len(out) == 1
    fused = out[0]
    assert fused["fused_count"] == 3
    assert fused["severity"] == "high"
    assert fused["mitre_techniques"] == ["T1190", "T1059"]
    assert fused["fused_first_seen"] == "2026-12-28T01:00:00Z"
    assert fused["fused_last_seen"] == "2026-12-28T01:01:00Z"


def test_query_string_variation_still_fuses() -> None:
    out = fuse_alerts([_alert(uri="/login?q=1"), _alert(uri="/login?q=2")])
    assert len(out) == 1 and out[0]["fused_count"] == 2


def test_different_source_ip_or_path_not_fused() -> None:
    out = fuse_alerts([
        _alert(src_ip="203.0.113.5"),
        _alert(src_ip="203.0.113.6"),
        _alert(uri="/admin"),
    ])
    assert len(out) == 3
    assert all(a["fused_count"] == 1 for a in out)


def test_outside_window_opens_new_bucket() -> None:
    out = fuse_alerts([
        _alert(created_at="2026-12-28T01:00:00Z"),
        _alert(created_at="2026-12-28T01:10:00Z"),
        _alert(created_at="2026-12-28T01:10:30Z"),
    ], window_seconds=300)
    assert [a["fused_count"] for a in out] == [1, 2]


def test_missing_timestamp_merges_into_current_bucket() -> None:
    out = fuse_alerts([_alert(created_at=None), _alert(created_at="2026-12-28T01:00:00Z")])
    assert len(out) == 1 and out[0]["fused_count"] == 2


def test_numeric_epoch_timestamps_supported() -> None:
    t0 = 1798419600  # 2026-12-28T01:00:00Z
    out = fuse_alerts([
        _alert(created_at=t0),
        _alert(created_at=t0 + 10),
        _alert(created_at=t0 + 900),
    ], window_seconds=300)
    assert [a["fused_count"] for a in out] == [2, 1]


def test_non_dict_entries_ignored_and_key_stable() -> None:
    a = _alert()
    assert fusion_key(a) == fusion_key(dict(a))
    assert fusion_key(a) != fusion_key(_alert(hostname="other.local"))
    out = fuse_alerts(["junk", None, a])
    assert len(out) == 1 and out[0]["fused_count"] == 1
