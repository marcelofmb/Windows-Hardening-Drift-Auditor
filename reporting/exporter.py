"""Machine-readable audit exporters (Excel-safe CSV and SIEM-ready enriched JSON)."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from engine.paths import REPORTS_DIR, sanitize_hostname

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _sanitize_csv_cell(value: Any) -> str:
    """Neutralize CSV formula injection (CWE-1236) for spreadsheet viewers."""
    text = "" if value is None else str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def _build_export_path(
    report: dict[str, Any],
    reports_dir: Path,
    extension: str,
) -> Path:
    """Generate a unique reports/report_<HOST>_YYYYMMDD_HHMMSS.<ext> output path."""
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    host_tag = sanitize_hostname(report.get("host", {}).get("hostname", ""))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    candidate = reports_dir / f"report_{host_tag}_{stamp}.{extension}"
    counter = 1
    while candidate.exists():
        candidate = reports_dir / f"report_{host_tag}_{stamp}_{counter}.{extension}"
        counter += 1
    return candidate


def export_csv(
    report: dict[str, Any],
    reports_dir: Path = REPORTS_DIR,
    output_path: Path | None = None,
) -> Path:
    """Write an Excel-ready UTF-8-SIG CSV summary of every check in the report."""
    target_path = Path(output_path) if output_path is not None else _build_export_path(report, reports_dir, "csv")
    target_path.parent.mkdir(parents=True, exist_ok=True)

    host = report.get("host", {})
    score = report.get("score", {})
    integrity = report.get("drift", {}).get("integrity", {})

    fieldnames = [
        "scan_timestamp",
        "hostname",
        "os_version",
        "profile",
        "compliance_score",
        "baseline_integrity",
        "check_id",
        "title",
        "category",
        "severity",
        "weight",
        "status",
        "drift_status",
        "baseline_status",
        "current_value",
        "expected_value",
        "mitre_or_cis_reference",
        "risk_and_attack_prevented",
    ]

    with target_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for check in report.get("checks", []):
            row = {
                "scan_timestamp": host.get("scan_timestamp", ""),
                "hostname": host.get("hostname", ""),
                "os_version": host.get("os_version", ""),
                "profile": report.get("profile", ""),
                "compliance_score": score.get("compliance_score", ""),
                "baseline_integrity": integrity.get("status", ""),
                "check_id": check.get("check_id", ""),
                "title": check.get("title", ""),
                "category": check.get("category", ""),
                "severity": check.get("severity", ""),
                "weight": check.get("weight", ""),
                "status": check.get("status", ""),
                "drift_status": check.get("drift_status", ""),
                "baseline_status": check.get("baseline_status") or "",
                "current_value": check.get("current_value", ""),
                "expected_value": check.get("expected_value", ""),
                "mitre_or_cis_reference": check.get("mitre_or_cis_reference", ""),
                "risk_and_attack_prevented": check.get("risk_and_attack_prevented", ""),
            }
            writer.writerow({k: _sanitize_csv_cell(v) for k, v in row.items()})

    return target_path


def export_json(
    report: dict[str, Any],
    reports_dir: Path = REPORTS_DIR,
    output_path: Path | None = None,
) -> Path:
    """Write an enriched, SIEM-ready UTF-8 JSON report."""
    target_path = Path(output_path) if output_path is not None else _build_export_path(report, reports_dir, "json")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return target_path
