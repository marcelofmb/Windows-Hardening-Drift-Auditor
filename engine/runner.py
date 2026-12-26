"""Subprocess runner for invoking the read-only PowerShell collector and persisting scans."""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from engine.integrity import write_baseline_manifest
from engine.paths import BASELINE_PATH, COLLECTOR_PATH, SCANS_DIR, get_host_scans_dir

DEFAULT_COLLECTOR_PATH = COLLECTOR_PATH
DEFAULT_SCANS_DIR = SCANS_DIR
DEFAULT_BASELINE_PATH = BASELINE_PATH

VALID_CHECK_STATUSES = frozenset({"PASS", "FAIL", "ERROR"})


class CollectorError(RuntimeError):
    """Raised when invoking or parsing output from the PowerShell collector fails."""


def _validate_scan_payload(data: Any) -> dict[str, Any]:
    """Validate that parsed collector JSON conforms to the standardized scan contract."""
    if not isinstance(data, dict):
        raise CollectorError("Collector output must be a JSON object at the top level.")

    required_root_keys = ("timestamp", "hostname", "os_version", "checks")
    missing_root = [key for key in required_root_keys if key not in data]
    if missing_root:
        raise CollectorError(
            f"Collector output is missing required top-level key(s): {', '.join(missing_root)}"
        )

    checks = data["checks"]
    if not isinstance(checks, list):
        raise CollectorError("Collector field 'checks' must be a JSON array.")

    required_check_keys = ("check_id", "status", "current_value", "expected_value")
    for idx, check in enumerate(checks):
        if not isinstance(check, dict):
            raise CollectorError(f"Check entry at index {idx} must be a JSON object.")

        missing_check = [key for key in required_check_keys if key not in check]
        if missing_check:
            raise CollectorError(
                f"Check entry at index {idx} is missing key(s): {', '.join(missing_check)}"
            )

        status = str(check["status"]).upper()
        if status not in VALID_CHECK_STATUSES:
            raise CollectorError(
                f"Check '{check['check_id']}' returned invalid status '{check['status']}'. "
                f"Expected one of: {', '.join(sorted(VALID_CHECK_STATUSES))}."
            )
        check["status"] = status

    return data


def collect_scan(
    collector_path: Path = DEFAULT_COLLECTOR_PATH,
    timeout: int = 60,
    powershell_bin: str = "powershell",
) -> dict[str, Any]:
    """Run collector/audit.ps1 in read-only mode and return the validated scan dictionary."""
    collector_path = Path(collector_path)
    if not collector_path.is_file():
        raise CollectorError(f"PowerShell collector script not found: {collector_path}")

    cmd = [
        powershell_bin,
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(collector_path),
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise CollectorError(
            f"PowerShell executable '{powershell_bin}' was not found in PATH. "
            "Ensure Windows PowerShell is installed and available."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise CollectorError(
            f"PowerShell collector timed out after {timeout} seconds."
        ) from exc
    except OSError as exc:
        raise CollectorError(f"Failed to launch PowerShell collector: {exc}") from exc

    if result.returncode != 0:
        stderr_preview = (result.stderr or "").strip()
        stdout_preview = (result.stdout or "").strip()
        detail = stderr_preview or stdout_preview or "No error output captured."
        raise CollectorError(
            f"PowerShell collector exited with code {result.returncode}: {detail[:300]}"
        )

    raw_output = (result.stdout or "").lstrip("\ufeff").strip()
    if not raw_output:
        stderr_preview = (result.stderr or "").strip()
        extra = f" Stderr: {stderr_preview[:200]}" if stderr_preview else ""
        raise CollectorError(f"PowerShell collector produced empty stdout.{extra}")

    try:
        parsed = json.loads(raw_output)
    except json.JSONDecodeError as exc:
        preview = raw_output[:200].replace("\n", " ").replace("\r", "")
        raise CollectorError(
            f"Malformed JSON from collector (line {exc.lineno}, col {exc.colno}: {exc.msg}). "
            f"Output preview: {preview!r}"
        ) from exc

    return _validate_scan_payload(parsed)


def save_scan(
    scan_data: dict[str, Any],
    scans_dir: Path = DEFAULT_SCANS_DIR,
    per_host: bool = False,
) -> Path:
    """Persist a validated scan dictionary as scan_YYYYMMDD_HHMMSS.json."""
    target_dir = Path(scans_dir)
    if per_host:
        target_dir = get_host_scans_dir(str(scan_data.get("hostname", "")), scans_root=target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    candidate = target_dir / f"scan_{stamp}.json"
    counter = 1
    while candidate.exists():
        candidate = target_dir / f"scan_{stamp}_{counter}.json"
        counter += 1

    candidate.write_text(json.dumps(scan_data, indent=2) + "\n", encoding="utf-8")
    return candidate


def execute_scan(
    collector_path: Path = DEFAULT_COLLECTOR_PATH,
    scans_dir: Path = DEFAULT_SCANS_DIR,
    timeout: int = 60,
    powershell_bin: str = "powershell",
    per_host: bool = False,
) -> tuple[dict[str, Any], Path]:
    """Run the PowerShell collector, save the timestamped JSON scan, and return (data, path)."""
    scan_data = collect_scan(
        collector_path=collector_path,
        timeout=timeout,
        powershell_bin=powershell_bin,
    )
    scan_path = save_scan(scan_data, scans_dir=scans_dir, per_host=per_host)
    return scan_data, scan_path


def run_audit(
    collector_path: Path = DEFAULT_COLLECTOR_PATH,
    scans_dir: Path = DEFAULT_SCANS_DIR,
    timeout: int = 60,
    powershell_bin: str = "powershell",
    per_host: bool = False,
) -> dict[str, Any]:
    """Convenience wrapper that executes a scan, saves it, and returns the parsed dictionary."""
    scan_data, _ = execute_scan(
        collector_path=collector_path,
        scans_dir=scans_dir,
        timeout=timeout,
        powershell_bin=powershell_bin,
        per_host=per_host,
    )
    return scan_data


def save_baseline(
    scan_data: dict[str, Any],
    baseline_path: Path = DEFAULT_BASELINE_PATH,
    write_manifest: bool = True,
    hmac_key: str | None = None,
) -> Path:
    """Write the given scan dictionary as a baseline snapshot and record its integrity manifest."""
    baseline_path = Path(baseline_path)
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(json.dumps(scan_data, indent=2) + "\n", encoding="utf-8")
    if write_manifest:
        write_baseline_manifest(
            baseline_path,
            hostname=str(scan_data.get("hostname", "")),
            hmac_key=hmac_key,
        )
    return baseline_path
