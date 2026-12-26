"""Multi-machine fleet posture aggregator across archived USB scans."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from engine.drift import detect_drift
from engine.history import load_host_history
from engine.paths import (
    BASELINE_PATH,
    BASELINES_DIR,
    RULES_PATH,
    SCANS_DIR,
    get_host_baseline_path,
    sanitize_hostname,
)
from engine.scorer import build_report, load_rules


def _read_scan_file(scan_file: Path) -> dict[str, Any] | None:
    """Safely load a scan JSON file, returning None if invalid."""
    try:
        data = json.loads(scan_file.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("checks"), list):
        return None
    return data


def _resolve_fleet_baseline(
    hostname: str,
    baselines_dir: Path,
    legacy_baseline_path: Path | None,
) -> Path:
    """Prefer per-host baseline, falling back to matching legacy data/baseline.json."""
    per_host_path = get_host_baseline_path(hostname, baselines_dir=baselines_dir)
    if per_host_path.is_file():
        return per_host_path

    if legacy_baseline_path is not None and Path(legacy_baseline_path).is_file():
        legacy_data = _read_scan_file(Path(legacy_baseline_path))
        if legacy_data and sanitize_hostname(legacy_data.get("hostname")) == sanitize_hostname(hostname):
            return Path(legacy_baseline_path)

    return per_host_path


def _discover_host_scans(scans_root: Path) -> dict[str, list[Path]]:
    """Group scan_*.json files by sanitized hostname from per-host folders and legacy root."""
    grouped: dict[str, list[Path]] = {}
    if not scans_root.is_dir():
        return grouped

    # Per-host subdirectories: data/scans/<HOSTNAME>/scan_*.json
    for child in sorted(scans_root.iterdir()):
        if child.is_dir():
            files = sorted(child.glob("scan_*.json"))
            if files:
                grouped.setdefault(sanitize_hostname(child.name), []).extend(files)

    # Legacy flat layout: data/scans/scan_*.json
    for scan_file in sorted(scans_root.glob("scan_*.json")):
        data = _read_scan_file(scan_file)
        if data is None:
            continue
        host_key = sanitize_hostname(data.get("hostname"))
        grouped.setdefault(host_key, []).append(scan_file)

    for host_key in grouped:
        grouped[host_key] = sorted(grouped[host_key], key=lambda p: p.name)

    return grouped


def build_fleet_report(
    scans_root: Path = SCANS_DIR,
    baselines_dir: Path = BASELINES_DIR,
    rules_path: Path = RULES_PATH,
    legacy_baseline_path: Path | None = BASELINE_PATH,
    hmac_key: str | None = None,
) -> dict[str, Any]:
    """Aggregate the latest scan per audited host into a unified fleet comparison dashboard dict."""
    scans_root = Path(scans_root)
    baselines_dir = Path(baselines_dir)
    rules_config = load_rules(rules_path)
    rules_by_id: dict[str, dict[str, Any]] = rules_config["rules"]

    grouped = _discover_host_scans(scans_root)
    hosts: list[dict[str, Any]] = []
    matrix_map: dict[str, dict[str, Any]] = {}

    for host_key, scan_files in sorted(grouped.items()):
        latest_file = None
        latest_data = None
        for candidate in reversed(scan_files):
            parsed = _read_scan_file(candidate)
            if parsed is not None:
                latest_file = candidate
                latest_data = parsed
                break
        if latest_data is None or latest_file is None:
            continue

        actual_hostname = str(latest_data.get("hostname", host_key))
        baseline_path = _resolve_fleet_baseline(
            actual_hostname,
            baselines_dir=baselines_dir,
            legacy_baseline_path=legacy_baseline_path,
        )
        drift_result = detect_drift(
            latest_data,
            baseline_path=baseline_path,
            hmac_key=hmac_key,
        )
        host_dir = latest_file.parent
        history = load_host_history(host_dir, rules_path=rules_path, limit=10) if host_dir != scans_root else []
        report = build_report(
            scan_data=latest_data,
            drift_result=drift_result,
            rules_path=rules_path,
            scan_file=latest_file,
            history=history,
        )

        check_statuses: dict[str, str] = {}
        for chk in report["checks"]:
            cid = chk["check_id"]
            st = chk["status"]
            check_statuses[cid] = st
            entry = matrix_map.setdefault(
                cid,
                {
                    "check_id": cid,
                    "title": chk["title"],
                    "severity": chk["severity"],
                    "pass_count": 0,
                    "fail_count": 0,
                    "error_count": 0,
                    "host_statuses": {},
                },
            )
            entry["host_statuses"][actual_hostname] = st
            if st == "PASS":
                entry["pass_count"] += 1
            elif st == "FAIL":
                entry["fail_count"] += 1
            else:
                entry["error_count"] += 1

        integrity = report["drift"].get("integrity", {})
        hosts.append(
            {
                "host_key": host_key,
                "hostname": actual_hostname,
                "os_version": report["host"]["os_version"],
                "scan_timestamp": report["host"]["scan_timestamp"],
                "scan_count": len(scan_files),
                "score": report["score"]["compliance_score"],
                "rating": report["score"]["rating"],
                "coverage_percent": report["score"]["coverage_percent"],
                "pass_count": report["score"]["pass_count"],
                "fail_count": report["score"]["fail_count"],
                "error_count": report["score"]["error_count"],
                "regression_count": report["drift"]["summary"].get("REGRESSION", 0),
                "baseline_exists": report["drift"]["baseline_exists"],
                "integrity_status": integrity.get("status", "NO_BASELINE"),
                "tampered": bool(integrity.get("tampered", False)),
                "check_statuses": check_statuses,
            }
        )

    # Sort worst-offending hosts first: tampered -> regressions -> lowest score -> hostname
    hosts.sort(
        key=lambda h: (
            0 if h["tampered"] else 1,
            -h["regression_count"],
            h["score"],
            h["hostname"],
        )
    )

    host_count = len(hosts)
    avg_score = round(sum(h["score"] for h in hosts) / host_count, 1) if host_count else 0.0
    total_regressions = sum(h["regression_count"] for h in hosts)
    total_failures = sum(h["fail_count"] for h in hosts)
    total_errors = sum(h["error_count"] for h in hosts)
    tampered_baselines = sum(1 for h in hosts if h["tampered"])

    # Preserve rule order from rules.json, then append any extra observed checks
    ordered_matrix: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for cid in rules_by_id:
        if cid in matrix_map:
            ordered_matrix.append(matrix_map[cid])
            seen_ids.add(cid)
    for cid in sorted(matrix_map):
        if cid not in seen_ids:
            ordered_matrix.append(matrix_map[cid])

    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile": rules_config.get("profile", "Windows Hardening Profile"),
        "scans_root": str(scans_root),
        "summary": {
            "host_count": host_count,
            "average_score": avg_score,
            "total_regressions": total_regressions,
            "total_failures": total_failures,
            "total_errors": total_errors,
            "tampered_baselines": tampered_baselines,
        },
        "hosts": hosts,
        "control_matrix": ordered_matrix,
    }
