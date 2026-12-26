"""Configuration drift detection against the saved baseline snapshot."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from engine.integrity import verify_baseline_integrity
from engine.paths import BASELINE_PATH

DEFAULT_BASELINE_PATH = BASELINE_PATH

DRIFT_REGRESSION = "REGRESSION"
DRIFT_IMPROVEMENT = "IMPROVEMENT"
DRIFT_UNCHANGED = "UNCHANGED"
DRIFT_NEW = "NEW"
DRIFT_CHANGED = "CHANGED"
DRIFT_NO_BASELINE = "NO_BASELINE"


class DriftError(RuntimeError):
    """Raised when reading or validating baseline JSON fails."""


def classify_drift(baseline_status: str | None, current_status: str) -> str:
    """Classify the status transition for a single security check."""
    current_norm = str(current_status).upper()
    if baseline_status is None:
        return DRIFT_NEW

    baseline_norm = str(baseline_status).upper()
    if baseline_norm == "PASS" and current_norm in ("FAIL", "ERROR"):
        return DRIFT_REGRESSION
    if baseline_norm in ("FAIL", "ERROR") and current_norm == "PASS":
        return DRIFT_IMPROVEMENT
    if baseline_norm == current_norm:
        return DRIFT_UNCHANGED
    return DRIFT_CHANGED


def load_baseline(baseline_path: Path = DEFAULT_BASELINE_PATH) -> dict[str, Any] | None:
    """Load and validate a baseline JSON file, returning None if no baseline is set yet."""
    baseline_path = Path(baseline_path)
    if not baseline_path.is_file():
        return None

    try:
        raw_text = baseline_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise DriftError(f"Unable to read baseline file '{baseline_path}': {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise DriftError(
            f"Baseline file '{baseline_path}' contains malformed JSON "
            f"(line {exc.lineno}, col {exc.colno}: {exc.msg}). "
            "Run '--set-baseline' to regenerate a valid baseline."
        ) from exc

    if not isinstance(data, dict) or not isinstance(data.get("checks"), list):
        raise DriftError(
            f"Baseline file '{baseline_path}' has an invalid format (expected a JSON object "
            "with a 'checks' array). Run '--set-baseline' to regenerate it."
        )

    return data


def detect_drift(
    current_scan: dict[str, Any],
    baseline_path: Path = DEFAULT_BASELINE_PATH,
    hmac_key: str | None = None,
) -> dict[str, Any]:
    """Compare current_scan checks against baseline_path and verify baseline integrity."""
    baseline_path = Path(baseline_path)
    integrity = verify_baseline_integrity(baseline_path, hmac_key=hmac_key)
    baseline = load_baseline(baseline_path)

    summary = {
        DRIFT_REGRESSION: 0,
        DRIFT_IMPROVEMENT: 0,
        DRIFT_UNCHANGED: 0,
        DRIFT_NEW: 0,
        DRIFT_CHANGED: 0,
    }

    current_checks = current_scan.get("checks", [])

    if baseline is None:
        checks_map: dict[str, dict[str, Any]] = {}
        for check in current_checks:
            check_id = str(check["check_id"])
            checks_map[check_id] = {
                "check_id": check_id,
                "drift_status": DRIFT_NO_BASELINE,
                "baseline_status": None,
                "current_status": str(check["status"]).upper(),
                "baseline_value": None,
                "current_value": check.get("current_value", ""),
                "value_changed": False,
            }

        return {
            "baseline_exists": False,
            "baseline_path": str(baseline_path),
            "baseline_timestamp": None,
            "baseline_hostname": None,
            "integrity": integrity,
            "summary": summary,
            "has_regressions": False,
            "has_improvements": False,
            "checks": checks_map,
            "removed_checks": [],
        }

    baseline_by_id: dict[str, dict[str, Any]] = {
        str(item["check_id"]): item
        for item in baseline.get("checks", [])
        if isinstance(item, dict) and "check_id" in item
    }

    checks_map = {}
    seen_ids: set[str] = set()

    for check in current_checks:
        check_id = str(check["check_id"])
        seen_ids.add(check_id)
        current_status = str(check["status"]).upper()
        current_value = check.get("current_value", "")

        baseline_entry = baseline_by_id.get(check_id)
        if baseline_entry is None:
            baseline_status = None
            baseline_value = None
        else:
            raw_b_status = baseline_entry.get("status")
            baseline_status = str(raw_b_status).upper() if raw_b_status is not None else None
            baseline_value = baseline_entry.get("current_value")

        drift_status = classify_drift(baseline_status, current_status)
        summary[drift_status] += 1

        checks_map[check_id] = {
            "check_id": check_id,
            "drift_status": drift_status,
            "baseline_status": baseline_status,
            "current_status": current_status,
            "baseline_value": baseline_value,
            "current_value": current_value,
            "value_changed": (baseline_value is not None and baseline_value != current_value),
        }

    removed_checks = [
        {
            "check_id": check_id,
            "baseline_status": str(entry.get("status", "UNKNOWN")).upper(),
            "baseline_value": entry.get("current_value"),
        }
        for check_id, entry in baseline_by_id.items()
        if check_id not in seen_ids
    ]

    return {
        "baseline_exists": True,
        "baseline_path": str(baseline_path),
        "baseline_timestamp": baseline.get("timestamp"),
        "baseline_hostname": baseline.get("hostname"),
        "integrity": integrity,
        "summary": summary,
        "has_regressions": summary[DRIFT_REGRESSION] > 0,
        "has_improvements": summary[DRIFT_IMPROVEMENT] > 0,
        "checks": checks_map,
        "removed_checks": removed_checks,
    }
