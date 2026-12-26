"""Compliance scoring and unified report builder combining scan, drift, and rule metadata."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from engine.drift import DRIFT_IMPROVEMENT, DRIFT_NO_BASELINE, DRIFT_REGRESSION
from engine.paths import RULES_PATH

DEFAULT_RULES_PATH = RULES_PATH


class ScorerError(RuntimeError):
    """Raised when config/rules.json is missing, unreadable, or malformed."""


def load_rules(rules_path: Path = DEFAULT_RULES_PATH) -> dict[str, Any]:
    """Load and validate rule metadata from config/rules.json."""
    rules_path = Path(rules_path)
    if not rules_path.is_file():
        raise ScorerError(f"Rules configuration file not found: {rules_path}")

    try:
        raw_text = rules_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ScorerError(f"Unable to read rules file '{rules_path}': {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ScorerError(
            f"Rules file '{rules_path}' contains malformed JSON "
            f"(line {exc.lineno}, col {exc.colno}: {exc.msg})."
        ) from exc

    if not isinstance(data, dict) or not isinstance(data.get("rules"), dict):
        raise ScorerError(
            f"Rules file '{rules_path}' must contain a top-level 'rules' object."
        )

    return data


def calculate_score(merged_checks: list[dict[str, Any]]) -> dict[str, Any]:
    """Calculate weighted 0-100% compliance score over evaluated checks (PASS vs PASS+FAIL)."""
    pass_count = 0
    fail_count = 0
    error_count = 0

    passed_weight = 0
    evaluated_weight = 0
    total_weight = 0

    for check in merged_checks:
        raw_weight = check.get("weight", 10)
        try:
            weight = int(raw_weight)
        except (TypeError, ValueError):
            weight = 10

        total_weight += weight
        status = str(check.get("status", "ERROR")).upper()

        if status == "PASS":
            pass_count += 1
            passed_weight += weight
            evaluated_weight += weight
        elif status == "FAIL":
            fail_count += 1
            evaluated_weight += weight
        else:
            error_count += 1

    evaluated_count = pass_count + fail_count
    total_checks = len(merged_checks)

    compliance_score = (
        round((passed_weight / evaluated_weight) * 100.0, 1)
        if evaluated_weight > 0
        else 0.0
    )
    coverage_percent = (
        round((evaluated_weight / total_weight) * 100.0, 1)
        if total_weight > 0
        else 0.0
    )

    if evaluated_count == 0:
        rating = "INCOMPLETE"
    elif compliance_score >= 90.0:
        rating = "EXCELLENT"
    elif compliance_score >= 75.0:
        rating = "GOOD"
    elif compliance_score >= 50.0:
        rating = "FAIR"
    else:
        rating = "POOR"

    return {
        "compliance_score": compliance_score,
        "passed_weight": passed_weight,
        "evaluated_weight": evaluated_weight,
        "total_weight": total_weight,
        "coverage_percent": coverage_percent,
        "pass_count": pass_count,
        "fail_count": fail_count,
        "error_count": error_count,
        "evaluated_count": evaluated_count,
        "total_checks": total_checks,
        "rating": rating,
    }


def build_report(
    scan_data: dict[str, Any],
    drift_result: dict[str, Any],
    rules_path: Path = DEFAULT_RULES_PATH,
    scan_file: Path | str | None = None,
    history: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Merge scan data, drift results, rules metadata, and history into one unified report dict."""
    rules_config = load_rules(rules_path)
    rules_by_id: dict[str, dict[str, Any]] = rules_config["rules"]
    strict_filter = bool(rules_config.get("strict_rule_filter", False))
    drift_by_id: dict[str, dict[str, Any]] = drift_result.get("checks", {})

    merged_checks: list[dict[str, Any]] = []
    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []

    for check in scan_data.get("checks", []):
        check_id = str(check["check_id"])
        if strict_filter and check_id not in rules_by_id:
            continue

        rule_meta = rules_by_id.get(check_id, {})
        drift_meta = drift_by_id.get(check_id, {})

        status = str(check.get("status", "ERROR")).upper()
        drift_status = str(drift_meta.get("drift_status", DRIFT_NO_BASELINE))

        merged_entry = {
            "check_id": check_id,
            "title": rule_meta.get("title", check_id),
            "category": rule_meta.get("category", "Uncategorized"),
            "severity": rule_meta.get("severity", "MEDIUM"),
            "weight": rule_meta.get("weight", 10),
            "requires_admin": bool(rule_meta.get("requires_admin", False)),
            "status": status,
            "current_value": check.get("current_value", ""),
            "expected_value": check.get("expected_value")
            or rule_meta.get("expected_value", ""),
            "description": rule_meta.get(
                "description", "No rule description defined in config/rules.json."
            ),
            "risk_and_attack_prevented": rule_meta.get(
                "risk_and_attack_prevented",
                "No risk context defined in config/rules.json.",
            ),
            "mitre_or_cis_reference": rule_meta.get("mitre_or_cis_reference", ""),
            "remediation_steps": list(rule_meta.get("remediation_steps", [])),
            "drift_status": drift_status,
            "baseline_status": drift_meta.get("baseline_status"),
            "baseline_value": drift_meta.get("baseline_value"),
            "value_changed": bool(drift_meta.get("value_changed", False)),
        }

        merged_checks.append(merged_entry)

        if drift_status == DRIFT_REGRESSION:
            regressions.append(merged_entry)
        elif drift_status == DRIFT_IMPROVEMENT:
            improvements.append(merged_entry)

        if status == "ERROR":
            errors.append(merged_entry)
        elif status == "FAIL":
            failures.append(merged_entry)

    score_summary = calculate_score(merged_checks)

    filtered_summary = dict(drift_result.get("summary", {}))
    if strict_filter:
        filtered_summary = {
            "REGRESSION": sum(1 for c in merged_checks if c["drift_status"] == "REGRESSION"),
            "IMPROVEMENT": sum(1 for c in merged_checks if c["drift_status"] == "IMPROVEMENT"),
            "UNCHANGED": sum(1 for c in merged_checks if c["drift_status"] == "UNCHANGED"),
            "NEW": sum(1 for c in merged_checks if c["drift_status"] == "NEW"),
            "CHANGED": sum(1 for c in merged_checks if c["drift_status"] == "CHANGED"),
        }

    default_integrity = {
        "status": "NO_BASELINE",
        "manifest_path": None,
        "expected_sha256": None,
        "actual_sha256": None,
        "hmac_verified": None,
        "tampered": False,
        "message": "No baseline integrity data available.",
    }
    integrity = dict(drift_result.get("integrity") or default_integrity)

    removed_checks = [
        item
        for item in drift_result.get("removed_checks", [])
        if not strict_filter or item.get("check_id") in rules_by_id
    ]

    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scan_file": str(scan_file) if scan_file is not None else None,
        "profile": rules_config.get("profile", "Windows Hardening Profile"),
        "host": {
            "hostname": scan_data.get("hostname", "UNKNOWN"),
            "os_version": scan_data.get("os_version", "Unknown Windows Version"),
            "scan_timestamp": scan_data.get("timestamp", ""),
        },
        "score": score_summary,
        "drift": {
            "baseline_exists": bool(drift_result.get("baseline_exists", False)),
            "baseline_path": drift_result.get("baseline_path"),
            "baseline_timestamp": drift_result.get("baseline_timestamp"),
            "baseline_hostname": drift_result.get("baseline_hostname"),
            "integrity": integrity,
            "summary": filtered_summary,
            "has_regressions": len(regressions) > 0,
            "has_improvements": len(improvements) > 0,
            "removed_checks": removed_checks,
        },
        "alerts": {
            "regressions": regressions,
            "improvements": improvements,
            "errors": errors,
            "failures": failures,
        },
        "history": list(history or []),
        "checks": merged_checks,
    }
