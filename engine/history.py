"""Historical scan trend loader for offline compliance score visualization."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from engine.paths import RULES_PATH
from engine.scorer import calculate_score, load_rules


def _format_short_label(timestamp: str, fallback: str) -> str:
    """Turn an ISO-8601 UTC string into a compact MM-DD HH:MM chart label."""
    text = str(timestamp or "").strip()
    if len(text) >= 16 and "T" in text:
        return f"{text[5:10]} {text[11:16]}"
    return fallback


def _score_scan_with_rules(scan_data: dict[str, Any], rules_config: dict[str, Any]) -> dict[str, Any]:
    """Compute a compliance score dict for a single archived scan."""
    rules_by_id: dict[str, dict[str, Any]] = rules_config["rules"]
    strict_filter = bool(rules_config.get("strict_rule_filter", False))

    checks_for_score: list[dict[str, Any]] = []
    for check in scan_data.get("checks", []):
        if not isinstance(check, dict) or "check_id" not in check:
            continue
        check_id = str(check["check_id"])
        if strict_filter and check_id not in rules_by_id:
            continue
        rule_meta = rules_by_id.get(check_id, {})
        checks_for_score.append(
            {
                "check_id": check_id,
                "status": str(check.get("status", "ERROR")).upper(),
                "weight": rule_meta.get("weight", 10),
            }
        )

    return calculate_score(checks_for_score)


def load_host_history(
    scans_dir: Path,
    rules_path: Path = RULES_PATH,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Load up to the most recent `limit` archived scans and return chronological score points."""
    scans_dir = Path(scans_dir)
    if not scans_dir.is_dir() or limit <= 0:
        return []

    rules_config = load_rules(rules_path)
    scan_files = sorted(scans_dir.glob("scan_*.json"))
    recent_files = scan_files[-limit:]

    points: list[dict[str, Any]] = []
    for scan_file in recent_files:
        try:
            raw = scan_file.read_text(encoding="utf-8-sig")
            data = json.loads(raw)
        except (OSError, json.JSONDecodeError):
            continue

        if not isinstance(data, dict) or not isinstance(data.get("checks"), list):
            continue

        score = _score_scan_with_rules(data, rules_config)
        ts = str(data.get("timestamp", ""))
        points.append(
            {
                "scan_file": scan_file.name,
                "timestamp": ts,
                "label": _format_short_label(ts, scan_file.stem.replace("scan_", "")),
                "score": score["compliance_score"],
                "pass_count": score["pass_count"],
                "fail_count": score["fail_count"],
                "error_count": score["error_count"],
                "coverage_percent": score["coverage_percent"],
            }
        )

    return points
