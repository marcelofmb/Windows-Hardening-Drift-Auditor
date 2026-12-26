"""Cross-platform unit tests for drift detection, scoring, and HTML reporting."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine.drift import (
    DRIFT_CHANGED,
    DRIFT_IMPROVEMENT,
    DRIFT_NEW,
    DRIFT_NO_BASELINE,
    DRIFT_REGRESSION,
    DRIFT_UNCHANGED,
    classify_drift,
    detect_drift,
)
from engine.scorer import build_report, calculate_score
from reporting.generator import render_html


def _sample_scan(
    hostname: str = "WORKSTATION-LAB01",
    fw_status: str = "PASS",
    fw_value: str = "Domain=True, Private=True, Public=True",
    av_status: str = "PASS",
    smb_status: str = "PASS",
    uac_status: str = "PASS",
    bit_status: str = "PASS",
) -> dict:
    return {
        "timestamp": "2026-12-20T10:15:00Z",
        "hostname": hostname,
        "os_version": "Windows 11 Pro 24H2",
        "checks": [
            {
                "check_id": "WIN-FW-01",
                "status": fw_status,
                "current_value": fw_value,
                "expected_value": "Domain=True, Private=True, Public=True",
            },
            {
                "check_id": "WIN-AV-01",
                "status": av_status,
                "current_value": "RealTimeProtectionEnabled=True",
                "expected_value": "RealTimeProtectionEnabled=True",
            },
            {
                "check_id": "WIN-SMB-01",
                "status": smb_status,
                "current_value": "EnableSMB1Protocol=False",
                "expected_value": "EnableSMB1Protocol=False",
            },
            {
                "check_id": "WIN-UAC-01",
                "status": uac_status,
                "current_value": "EnableLUA=1",
                "expected_value": "EnableLUA=1",
            },
            {
                "check_id": "WIN-BIT-01",
                "status": bit_status,
                "current_value": "ProtectionStatus=On",
                "expected_value": "ProtectionStatus=On",
            },
        ],
    }


@pytest.mark.parametrize(
    ("baseline_status", "current_status", "expected"),
    [
        ("PASS", "FAIL", DRIFT_REGRESSION),
        ("PASS", "ERROR", DRIFT_REGRESSION),
        ("FAIL", "PASS", DRIFT_IMPROVEMENT),
        ("ERROR", "PASS", DRIFT_IMPROVEMENT),
        ("PASS", "PASS", DRIFT_UNCHANGED),
        ("FAIL", "FAIL", DRIFT_UNCHANGED),
        (None, "PASS", DRIFT_NEW),
        ("FAIL", "ERROR", DRIFT_CHANGED),
    ],
)
def test_classify_drift_transitions(
    baseline_status: str | None, current_status: str, expected: str
) -> None:
    assert classify_drift(baseline_status, current_status) == expected


def test_detect_drift_without_baseline(tmp_path: Path) -> None:
    result = detect_drift(_sample_scan(), baseline_path=tmp_path / "missing.json")
    assert result["baseline_exists"] is False
    assert result["has_regressions"] is False
    assert result["has_improvements"] is False
    assert all(
        entry["drift_status"] == DRIFT_NO_BASELINE
        for entry in result["checks"].values()
    )


def test_detect_drift_identifies_regression_and_improvement(tmp_path: Path) -> None:
    baseline = _sample_scan(fw_status="PASS", bit_status="FAIL")
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")

    current = _sample_scan(
        fw_status="FAIL",
        fw_value="Domain=True, Private=True, Public=False",
        bit_status="PASS",
    )
    result = detect_drift(current, baseline_path=baseline_path)

    assert result["baseline_exists"] is True
    assert result["has_regressions"] is True
    assert result["has_improvements"] is True
    assert result["summary"][DRIFT_REGRESSION] == 1
    assert result["summary"][DRIFT_IMPROVEMENT] == 1
    assert result["summary"][DRIFT_UNCHANGED] == 3
    assert result["checks"]["WIN-FW-01"]["value_changed"] is True


def test_calculate_score_excludes_errors_from_denominator() -> None:
    checks = [
        {"status": "PASS", "weight": 25},
        {"status": "PASS", "weight": 25},
        {"status": "FAIL", "weight": 20},
        {"status": "ERROR", "weight": 30},
    ]
    score = calculate_score(checks)
    # Evaluated weight = 25 + 25 + 20 = 70; passed = 50 -> 71.4%
    assert score["compliance_score"] == 71.4
    assert score["coverage_percent"] == 70.0
    assert score["evaluated_count"] == 3
    assert score["error_count"] == 1
    assert score["rating"] == "FAIR"


@pytest.mark.parametrize(
    ("checks", "expected_rating"),
    [
        ([{"status": "ERROR", "weight": 100}], "INCOMPLETE"),
        ([{"status": "PASS", "weight": 95}, {"status": "FAIL", "weight": 5}], "EXCELLENT"),
        ([{"status": "PASS", "weight": 80}, {"status": "FAIL", "weight": 20}], "GOOD"),
        ([{"status": "PASS", "weight": 50}, {"status": "FAIL", "weight": 50}], "FAIR"),
        ([{"status": "PASS", "weight": 25}, {"status": "FAIL", "weight": 75}], "POOR"),
    ],
)
def test_calculate_score_ratings(checks: list[dict], expected_rating: str) -> None:
    assert calculate_score(checks)["rating"] == expected_rating


def test_build_report_merges_alerts_and_rules(tmp_path: Path) -> None:
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(_sample_scan()), encoding="utf-8")

    current = _sample_scan(
        fw_status="FAIL",
        fw_value="Domain=True, Private=True, Public=False",
    )
    drift = detect_drift(current, baseline_path=baseline_path)
    minimal_rules = Path(__file__).resolve().parent.parent / "config" / "profiles" / "minimal.json"
    report = build_report(current, drift, rules_path=minimal_rules)

    assert report["score"]["compliance_score"] == 80.0
    assert report["score"]["rating"] == "GOOD"
    assert len(report["alerts"]["regressions"]) == 1
    assert report["alerts"]["regressions"][0]["check_id"] == "WIN-FW-01"


def test_render_html_escapes_untrusted_values(tmp_path: Path) -> None:
    payload = "<script>alert('xss')</script>"
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(_sample_scan()), encoding="utf-8")

    current = _sample_scan(hostname=payload, fw_status="FAIL", fw_value=payload)
    drift = detect_drift(current, baseline_path=baseline_path)
    report = build_report(current, drift)
    html = render_html(report)

    assert "<script>alert('xss')</script>" not in html
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in html
