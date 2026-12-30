"""CRS 4 anomaly-scoring contract for the unified HIDS/WAF/RASP connector.

CRS 4 moved the running anomaly total from ``tx.anomaly_score`` into
per-paranoia-level accumulators plus ``blocking_``/``detection_`` aggregates
(official migration series part 4, 2026-04-20:
https://coreruleset.org/20260420/migrating-crs-3-to-4-part-4-scoring/).

These tests pin: blocking aggregates drive the normal anomaly ladder, a
detection-only near-miss never escalates past ``medium``, the variables that
are actually present are surfaced as ``crs_scoring`` (nothing back-filled),
and legacy CRS 3 records keep their exact old behaviour.
"""

from __future__ import annotations

import pytest
from app.connectors import HidsWafRaspAuditConnector
from app.connectors.hids_waf_rasp_audit import (
    _crs4_scoring,
    _crs_blocking_severity,
    _score_number,
)


def _connector(**kwargs) -> HidsWafRaspAuditConnector:
    return HidsWafRaspAuditConnector(**kwargs)


# ------------------------------ value parsing ------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (7, 7.0),
        (7.5, 7.5),
        ("15", 15.0),
        (" 3 ", 3.0),
        (0, 0.0),
        (None, None),
        (True, None),
        (False, None),
        ("", None),
        ("abc", None),
        ([], None),
        ({}, None),
    ],
)
def test_score_number(value, expected) -> None:
    assert _score_number(value) == expected


def test_no_crs4_variables_returns_none() -> None:
    assert _crs4_scoring({"anomaly_score": 7, "rule_id": "942100"}) is None
    assert _crs4_scoring({}) is None


def test_flat_blocking_aggregate_collected() -> None:
    view = _crs4_scoring({"blocking_anomaly_score": 8})
    assert view == {"schema": "crs4", "blocking_anomaly_score": 8.0}


def test_tx_prefixed_and_nested_forms() -> None:
    prefixed = _crs4_scoring({"tx.blocking_anomaly_score": "9"})
    assert prefixed is not None
    assert prefixed["blocking_anomaly_score"] == 9.0
    nested = _crs4_scoring({"tx": {"detection_anomaly_score": 4}})
    assert nested is not None
    assert nested["detection_anomaly_score"] == 4.0


def test_per_pl_breakdown_only_present_levels() -> None:
    view = _crs4_scoring({
        "inbound_anomaly_score_pl1": 5,
        "inbound_anomaly_score_pl3": 10,
        "outbound_anomaly_score_pl2": 2,
    })
    assert view is not None
    assert view["inbound_anomaly_score_pl"] == {"pl1": 5.0, "pl3": 10.0}
    assert view["outbound_anomaly_score_pl"] == {"pl2": 2.0}
    # Nothing is back-filled for absent levels or aggregates.
    assert "blocking_anomaly_score" not in view
    assert "detection_anomaly_score" not in view


def test_garbage_values_are_not_collected() -> None:
    assert _crs4_scoring({"blocking_anomaly_score": "high"}) is None
    assert _crs4_scoring({"blocking_anomaly_score": True}) is None


# ------------------------------ severity policy ----------------------------


@pytest.mark.parametrize(
    ("score", "tier"),
    [(15, "critical"), (20, "critical"), (5, "high"), (7, "high"),
     (2, "medium"), (1, "info"), (0, "info")],
)
def test_blocking_aggregate_uses_normal_ladder(score, tier) -> None:
    view = _crs4_scoring({"blocking_anomaly_score": score})
    assert view is not None
    assert _crs_blocking_severity(view) == tier


def test_blocking_direction_sum_when_combined_absent() -> None:
    view = _crs4_scoring({
        "blocking_inbound_anomaly_score": 3,
        "blocking_outbound_anomaly_score": 4,
    })
    assert view is not None
    assert _crs_blocking_severity(view) == "high"  # 3 + 4 = 7


@pytest.mark.parametrize("score", [2, 5, 15, 40])
def test_detection_only_near_miss_capped_at_medium(score) -> None:
    view = _crs4_scoring({"detection_anomaly_score": score})
    assert view is not None
    assert _crs_blocking_severity(view) == "medium"


def test_detection_only_low_score_stays_info() -> None:
    view = _crs4_scoring({"detection_anomaly_score": 1})
    assert view is not None
    assert _crs_blocking_severity(view) == "info"


def test_blocking_wins_over_detection() -> None:
    view = _crs4_scoring({
        "blocking_anomaly_score": 15,
        "detection_anomaly_score": 40,
    })
    assert view is not None
    assert _crs_blocking_severity(view) == "critical"


def test_pl_only_record_stays_info() -> None:
    view = _crs4_scoring({"inbound_anomaly_score_pl4": 30})
    assert view is not None
    assert _crs_blocking_severity(view) == "info"


# ------------------------------ normalization ------------------------------


def test_normalize_crs4_block_is_waf_with_scoring_detail() -> None:
    conn = _connector()
    out = conn.normalize({
        "product_type": "waf",
        "rule_id": "942100",
        "uri": "/login",
        "blocking_anomaly_score": 16,
        "inbound_anomaly_score_pl1": 10,
        "inbound_anomaly_score_pl2": 6,
    })
    assert out["product_family"] == "waf"
    assert out["severity"] == "critical"
    assert out["crs_scoring"]["blocking_anomaly_score"] == 16.0
    assert out["crs_scoring"]["inbound_anomaly_score_pl"] == {
        "pl1": 10.0, "pl2": 6.0,
    }


def test_auto_family_detects_crs4_record_as_waf() -> None:
    conn = _connector()
    out = conn.normalize({"detection_anomaly_score": 7, "uri": "/api"})
    assert out["product_family"] == "waf"
    assert out["severity"] == "medium"  # near-miss cap
    assert "crs_scoring" in out


def test_explicit_label_still_wins_over_crs4() -> None:
    conn = _connector()
    out = conn.normalize({
        "product_type": "waf",
        "severity": "critical",
        "blocking_anomaly_score": 1,
    })
    assert out["severity"] == "critical"


def test_legacy_crs3_record_unchanged() -> None:
    conn = _connector()
    out = conn.normalize({"product_type": "waf", "anomaly_score": 15})
    assert out["severity"] == "critical"
    assert "crs_scoring" not in out


def test_crs4_takes_precedence_over_legacy_score() -> None:
    conn = _connector()
    out = conn.normalize({
        "product_type": "waf",
        "anomaly_score": 15,          # legacy derived value
        "blocking_anomaly_score": 2,  # CRS 4 enforced aggregate
    })
    assert out["severity"] == "medium"


def test_hids_record_gets_no_crs_scoring_key() -> None:
    conn = _connector()
    out = conn.normalize({
        "product_type": "hids",
        "rule": {"level": 12, "description": "sshd brute force"},
        "blocking_anomaly_score": 20,
    })
    assert out["product_family"] == "hids"
    assert "crs_scoring" not in out


def test_nested_tx_record_normalizes() -> None:
    conn = _connector()
    out = conn.normalize({
        "product_type": "waf",
        "tx": {
            "blocking_inbound_anomaly_score": 3,
            "blocking_outbound_anomaly_score": 12,
        },
    })
    assert out["severity"] == "critical"  # 3 + 12 = 15
    assert out["crs_scoring"]["schema"] == "crs4"
