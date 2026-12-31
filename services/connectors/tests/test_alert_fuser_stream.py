"""Stateful streaming alert fuser (AlertFuser) tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.connectors._fusion import AlertFuser, fuse_alerts


def _at(seconds: float) -> str:
    base = datetime(2026, 12, 31, 10, 0, 0, tzinfo=UTC)
    return (base + timedelta(seconds=seconds)).isoformat()


def _alert(seconds: float, severity: str = "medium", **extra):
    rec = {
        "source": "connector:1",
        "product_family": "waf",
        "event_type": "attack",
        "title": "[WAF] SQLi",
        "src_ip": "203.0.113.9",
        "hostname": "app-1",
        "uri": "/login?a=1",
        "severity": severity,
        "mitre_techniques": ["T1190"],
        "created_at": _at(seconds),
    }
    rec.update(extra)
    return rec


def test_stream_flush_matches_batch_fusion_for_chronological_input() -> None:
    alerts = [
        _alert(0, "medium"),
        _alert(5, "critical", mitre_techniques=["T1190", "T1059"]),
        _alert(400, "low"),
        _alert(410, "high", src_ip="198.51.100.4"),
    ]
    fuser = AlertFuser(window_seconds=300)
    streamed = []
    for alert in alerts:
        streamed.extend(fuser.add(alert))
    streamed.extend(fuser.flush())
    assert streamed == fuse_alerts(alerts, window_seconds=300)


def test_bucket_emitted_when_window_closes() -> None:
    fuser = AlertFuser(window_seconds=60)
    assert fuser.add(_alert(0, "medium")) == []
    assert fuser.add(_alert(10, "high")) == []
    out = fuser.add(_alert(61, "low"))
    assert len(out) == 1
    assert out[0]["fused_count"] == 2
    assert out[0]["severity"] == "high"
    assert out[0]["mitre_techniques"] == ["T1190"]
    assert fuser.pending_buckets == 1  # the new low alert's bucket
    tail = fuser.flush()
    assert len(tail) == 1 and tail[0]["fused_count"] == 1
    assert fuser.pending_buckets == 0


def test_different_keys_are_independent_and_flush_in_creation_order() -> None:
    fuser = AlertFuser(window_seconds=10)
    fuser.add(_alert(0, src_ip="203.0.113.1"))
    fuser.add(_alert(1, src_ip="203.0.113.2"))
    fuser.add(_alert(20, src_ip="203.0.113.3"))
    # A later alert for key .1 closes only that key's bucket.
    first = fuser.add(_alert(21, src_ip="203.0.113.1"))
    assert len(first) == 1 and first[0]["src_ip"] == "203.0.113.1"
    assert first[0]["fused_count"] == 1
    tail = fuser.flush()
    assert [a["src_ip"] for a in tail] == [
        "203.0.113.2", "203.0.113.3", "203.0.113.1"]
    assert all(a["fused_count"] == 1 for a in tail)


def test_missing_timestamp_stays_open_until_flush() -> None:
    fuser = AlertFuser(window_seconds=5)
    no_ts = _alert(0)
    no_ts.pop("created_at")
    assert fuser.add(no_ts) == []
    assert fuser.add({**no_ts, "severity": "high"}) == []
    out = fuser.flush()
    assert len(out) == 1
    assert out[0]["fused_count"] == 2
    assert out[0]["severity"] == "high"


def test_out_of_order_old_alert_does_not_merge_into_future_bucket() -> None:
    fuser = AlertFuser(window_seconds=10)
    fuser.add(_alert(100))
    fuser.add(_alert(200))  # closes first bucket at 100? diff=100>10 -> finalizes
    pending = fuser.pending_buckets
    out = fuser.add(_alert(50))  # older than open bucket 200 by 150s
    assert out == []
    assert fuser.pending_buckets == pending + 1
    flushed = fuser.flush()
    assert len(flushed) == 2
    assert sorted(a["fused_count"] for a in flushed) == [1, 1]


def test_non_dict_and_empty_flush_are_safe() -> None:
    fuser = AlertFuser(window_seconds=30)
    assert fuser.add(None) == []  # type: ignore[arg-type]
    assert fuser.add("alert") == []  # type: ignore[arg-type]
    assert fuser.flush() == []
