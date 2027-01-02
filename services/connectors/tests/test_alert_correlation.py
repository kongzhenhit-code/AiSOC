"""Tests for deterministic threshold correlation (_correlation.py)."""

from __future__ import annotations

import pytest

from app.connectors._correlation import CorrelationEngine, CorrelationRule

RULE = CorrelationRule(
    rule_id="waf-burst-same-src-ip",
    group_by=("src_ip",),
    threshold=3,
    window_seconds=60,
    sources=("hids_waf_rasp_audit",),
    title="WAF rule burst from single source",
)


def _alert(n: int, **overrides):
    alert = {
        "source": "hids_waf_rasp_audit",
        "external_id": f"waf-{n}",
        "title": f"WAF rule {n}",
        "severity": "low",
        "src_ip": "203.0.113.9",
        "hostname": "shop.local",
        "created_at": f"2027-01-02T01:00:0{n}Z",
        "mitre_techniques": ["T1190"],
    }
    alert.update(overrides)
    return alert


def test_threshold_fires_on_nth_alert_with_merged_fields() -> None:
    engine = CorrelationEngine([RULE])
    assert engine.add(_alert(1)) == []
    assert engine.add(_alert(2, severity="high",
                             mitre_techniques=["T1059"])) == []
    fired = engine.add(_alert(3, severity="medium"))
    assert len(fired) == 1
    corr = fired[0]
    assert corr["correlation_rule"] == "waf-burst-same-src-ip"
    assert corr["correlation_count"] == 3
    assert corr["correlation_window_seconds"] == 60.0
    assert corr["title"] == "WAF rule burst from single source"
    assert corr["severity"] == "high"
    assert corr["mitre_techniques"] == ["T1190", "T1059"]
    assert corr["correlation_first_seen"] == "2027-01-02T01:00:01Z"
    assert corr["correlation_last_seen"] == "2027-01-02T01:00:03Z"
    assert corr["correlation_child_ids"] == ["waf-1", "waf-2", "waf-3"]
    assert engine.fired_count == 1


def test_below_threshold_never_emits() -> None:
    engine = CorrelationEngine([RULE])
    for n in (1, 2):
        assert engine.add(_alert(n)) == []
    assert engine.flush() == []
    assert engine.fired_count == 0
    assert engine.pending_buckets == 0


def test_different_group_values_are_independent() -> None:
    engine = CorrelationEngine([RULE])
    engine.add(_alert(1, src_ip="198.51.100.1"))
    engine.add(_alert(2, src_ip="198.51.100.2"))
    fired = engine.add(_alert(3, src_ip="198.51.100.1"))
    assert fired == []
    assert engine.pending_buckets == 2
    fired = engine.add(_alert(4, src_ip="198.51.100.1"))
    assert len(fired) == 1
    assert fired[0]["src_ip"] == "198.51.100.1"
    assert fired[0]["correlation_count"] == 3


def test_window_expiry_starts_new_bucket_and_allows_refire() -> None:
    engine = CorrelationEngine([RULE])
    assert engine.add(_alert(1)) == []
    assert engine.add(_alert(2)) == []
    assert len(engine.add(_alert(3))) == 1
    # A later alert beyond the window closes the fired bucket.
    assert engine.add(_alert(4, created_at="2027-01-02T01:02:00Z")) == []
    assert engine.add(_alert(5, created_at="2027-01-02T01:02:10Z")) == []
    fired = engine.add(_alert(6, created_at="2027-01-02T01:02:20Z"))
    assert len(fired) == 1
    assert fired[0]["correlation_child_ids"] == ["waf-4", "waf-5", "waf-6"]


def test_expired_unfinished_bucket_is_dropped() -> None:
    engine = CorrelationEngine([RULE])
    assert engine.add(_alert(1)) == []
    # New era resets the count: the single earlier alert does not count.
    assert engine.add(_alert(2, created_at="2027-01-02T01:02:00Z")) == []
    assert engine.add(_alert(3, created_at="2027-01-02T01:02:05Z")) == []
    # Only two alerts belong to the new window, so the threshold is not met.
    assert engine.fired_count == 0
    assert engine.pending_buckets == 1


def test_one_firing_per_window_suppresses_further_alerts() -> None:
    engine = CorrelationEngine([RULE])
    emitted = []
    for n in range(1, 6):
        emitted.extend(engine.add(_alert(n)))
    assert len(emitted) == 1
    assert emitted[0]["correlation_count"] == 3
    assert engine.fired_count == 1


def test_rule_filters_skip_non_matching_alerts() -> None:
    rule = CorrelationRule(
        rule_id="failed-then-success",
        group_by=("hostname",),
        threshold=2,
        event_types=("auth_failure",),
        min_severity="medium",
    )
    engine = CorrelationEngine([rule])
    assert engine.add(_alert(1, event_type="auth_failure",
                             severity="low")) == []
    assert engine.add(_alert(2, event_type="file_read",
                             severity="high")) == []
    assert engine.add(_alert(3, event_type="auth_failure",
                             severity="medium")) == []
    fired = engine.add(_alert(4, event_type="auth_failure",
                              severity="high"))
    assert len(fired) == 1
    assert fired[0]["hostname"] == "shop.local"
    assert fired[0]["correlation_count"] == 2


def test_missing_group_field_is_ignored() -> None:
    engine = CorrelationEngine([RULE])
    for n in (1, 2, 3):
        alert = _alert(n)
        del alert["src_ip"]
        assert engine.add(alert) == []
    assert engine.pending_buckets == 0


def test_severity_override_and_extra_techniques() -> None:
    rule = CorrelationRule(
        rule_id="scan-burst",
        group_by=("src_ip", "hostname"),
        threshold=2,
        severity="critical",
        title="Path scan",
        mitre_techniques=("T1595",),
    )
    engine = CorrelationEngine([rule])
    assert engine.add(_alert(1, hostname="SHOP.local")) == []
    fired = engine.add(_alert(2, hostname="shop.local"))
    assert len(fired) == 1
    assert fired[0]["severity"] == "critical"
    assert fired[0]["title"] == "Path scan"
    assert fired[0]["mitre_techniques"] == ["T1190", "T1595"]
    assert fired[0]["correlation_child_ids"] == ["waf-1", "waf-2"]


def test_unparseable_timestamps_stay_in_current_bucket() -> None:
    engine = CorrelationEngine([RULE])
    assert engine.add(_alert(1, created_at="")) == []
    assert engine.add(_alert(2, created_at="")) == []
    fired = engine.add(_alert(3, created_at=""))
    assert len(fired) == 1
    assert fired[0]["correlation_count"] == 3
    assert fired[0]["correlation_first_seen"] == ""
    assert fired[0]["correlation_last_seen"] == ""


def test_non_dict_and_no_rules_are_noops() -> None:
    assert CorrelationEngine([]).add(_alert(1)) == []
    engine = CorrelationEngine([RULE])
    assert engine.add("not a dict") == []
    assert engine.add(None) == []


def test_invalid_threshold_rejected() -> None:
    with pytest.raises(ValueError):
        CorrelationEngine([CorrelationRule(rule_id="bad", group_by=("src_ip",),
                                           threshold=0)])


def test_hostname_grouping_is_case_insensitive() -> None:
    rule = CorrelationRule(rule_id="host-burst", group_by=("hostname",),
                           threshold=2)
    engine = CorrelationEngine([rule])
    assert engine.add(_alert(1, hostname="Shop.Local")) == []
    fired = engine.add(_alert(2, hostname="shop.local"))
    assert len(fired) == 1
