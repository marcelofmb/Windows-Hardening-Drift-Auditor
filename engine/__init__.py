"""Core orchestration, drift detection, and compliance scoring engine."""

from engine.drift import DriftError, classify_drift, detect_drift, load_baseline
from engine.paths import APP_ROOT, BUNDLE_ROOT, get_app_root, get_bundle_root, is_frozen
from engine.runner import (
    CollectorError,
    collect_scan,
    execute_scan,
    run_audit,
    save_baseline,
    save_scan,
)
from engine.scorer import ScorerError, build_report, calculate_score, load_rules

__all__ = [
    "APP_ROOT",
    "BUNDLE_ROOT",
    "CollectorError",
    "DriftError",
    "ScorerError",
    "build_report",
    "calculate_score",
    "classify_drift",
    "collect_scan",
    "detect_drift",
    "execute_scan",
    "get_app_root",
    "get_bundle_root",
    "is_frozen",
    "load_baseline",
    "load_rules",
    "run_audit",
    "save_baseline",
    "save_scan",
]
