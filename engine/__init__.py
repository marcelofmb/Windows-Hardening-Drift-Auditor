"""Core orchestration, drift detection, integrity, history, fleet, and scoring engine."""

from engine.drift import DriftError, classify_drift, detect_drift, load_baseline
from engine.fleet import build_fleet_report
from engine.history import load_host_history
from engine.integrity import (
    INTEGRITY_NO_BASELINE,
    INTEGRITY_TAMPERED,
    INTEGRITY_UNVERIFIED,
    INTEGRITY_VERIFIED,
    compute_file_hmac,
    compute_file_sha256,
    get_manifest_path,
    verify_baseline_integrity,
    write_baseline_manifest,
)
from engine.paths import (
    APP_ROOT,
    BASELINE_PATH,
    BASELINES_DIR,
    BUNDLE_ROOT,
    get_app_root,
    get_bundle_root,
    get_host_baseline_path,
    get_host_scans_dir,
    is_frozen,
    list_available_profiles,
    resolve_rules_path,
    sanitize_hostname,
)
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
    "BASELINES_DIR",
    "BASELINE_PATH",
    "BUNDLE_ROOT",
    "CollectorError",
    "DriftError",
    "INTEGRITY_NO_BASELINE",
    "INTEGRITY_TAMPERED",
    "INTEGRITY_UNVERIFIED",
    "INTEGRITY_VERIFIED",
    "ScorerError",
    "build_fleet_report",
    "build_report",
    "calculate_score",
    "classify_drift",
    "collect_scan",
    "compute_file_hmac",
    "compute_file_sha256",
    "detect_drift",
    "execute_scan",
    "get_app_root",
    "get_bundle_root",
    "get_host_baseline_path",
    "get_host_scans_dir",
    "get_manifest_path",
    "is_frozen",
    "list_available_profiles",
    "load_baseline",
    "load_host_history",
    "load_rules",
    "resolve_rules_path",
    "run_audit",
    "sanitize_hostname",
    "save_baseline",
    "save_scan",
    "verify_baseline_integrity",
    "write_baseline_manifest",
]
