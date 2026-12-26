"""Baseline integrity verification using SHA-256 checksums and optional keyed HMAC-SHA256."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

INTEGRITY_VERIFIED = "VERIFIED"
INTEGRITY_TAMPERED = "TAMPERED"
INTEGRITY_UNVERIFIED = "UNVERIFIED_NO_MANIFEST"
INTEGRITY_NO_BASELINE = "NO_BASELINE"

HMAC_ENV_VAR = "WIN_DRIFT_HMAC_KEY"


def get_manifest_path(baseline_path: Path) -> Path:
    """Return the companion integrity manifest path for a baseline JSON file."""
    baseline_path = Path(baseline_path)
    return baseline_path.with_suffix(".integrity.json")


def compute_file_sha256(file_path: Path) -> str:
    """Return the lowercase SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with Path(file_path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compute_file_hmac(file_path: Path, secret_key: str) -> str:
    """Return the lowercase HMAC-SHA256 hex digest of a file using secret_key."""
    mac = hmac.new(secret_key.encode("utf-8"), digestmod=hashlib.sha256)
    with Path(file_path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            mac.update(chunk)
    return mac.hexdigest()


def _resolve_hmac_key(hmac_key: str | None) -> str | None:
    if hmac_key is not None:
        return hmac_key if hmac_key != "" else None
    env_val = os.environ.get(HMAC_ENV_VAR, "")
    return env_val if env_val else None


def write_baseline_manifest(
    baseline_path: Path,
    hostname: str | None = None,
    hmac_key: str | None = None,
) -> Path:
    """Create or overwrite the SHA-256 (and optional HMAC-SHA256) manifest for a baseline."""
    baseline_path = Path(baseline_path)
    manifest_path = get_manifest_path(baseline_path)
    secret_key = _resolve_hmac_key(hmac_key)

    payload = {
        "baseline_file": baseline_path.name,
        "hostname": hostname,
        "sha256": compute_file_sha256(baseline_path),
        "hmac_sha256": compute_file_hmac(baseline_path, secret_key) if secret_key else None,
        "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    manifest_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return manifest_path


def verify_baseline_integrity(
    baseline_path: Path,
    hmac_key: str | None = None,
) -> dict[str, Any]:
    """Verify baseline SHA-256 (and optional HMAC-SHA256) against its companion manifest."""
    baseline_path = Path(baseline_path)
    manifest_path = get_manifest_path(baseline_path)

    if not baseline_path.is_file():
        return {
            "status": INTEGRITY_NO_BASELINE,
            "manifest_path": str(manifest_path),
            "expected_sha256": None,
            "actual_sha256": None,
            "hmac_verified": None,
            "tampered": False,
            "message": "No baseline file present.",
        }

    actual_sha256 = compute_file_sha256(baseline_path)
    if not manifest_path.is_file():
        return {
            "status": INTEGRITY_UNVERIFIED,
            "manifest_path": str(manifest_path),
            "expected_sha256": None,
            "actual_sha256": actual_sha256,
            "hmac_verified": None,
            "tampered": False,
            "message": (
                "No integrity manifest found for this baseline. "
                "Re-run with --set-baseline to record a SHA-256 integrity manifest."
            ),
        }

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "status": INTEGRITY_TAMPERED,
            "manifest_path": str(manifest_path),
            "expected_sha256": None,
            "actual_sha256": actual_sha256,
            "hmac_verified": False if _resolve_hmac_key(hmac_key) else None,
            "tampered": True,
            "message": f"Baseline integrity manifest is unreadable or malformed: {exc}",
        }

    if not isinstance(manifest, dict) or not isinstance(manifest.get("sha256"), str):
        return {
            "status": INTEGRITY_TAMPERED,
            "manifest_path": str(manifest_path),
            "expected_sha256": None,
            "actual_sha256": actual_sha256,
            "hmac_verified": False if _resolve_hmac_key(hmac_key) else None,
            "tampered": True,
            "message": "Baseline integrity manifest is missing a valid 'sha256' digest.",
        }

    expected_sha256 = manifest["sha256"].strip().lower()
    if not hmac.compare_digest(expected_sha256, actual_sha256.lower()):
        return {
            "status": INTEGRITY_TAMPERED,
            "manifest_path": str(manifest_path),
            "expected_sha256": expected_sha256,
            "actual_sha256": actual_sha256,
            "hmac_verified": None,
            "tampered": True,
            "message": (
                "Baseline SHA-256 mismatch! The baseline file was modified outside "
                "--set-baseline. Investigate before trusting UNCHANGED drift results."
            ),
        }

    secret_key = _resolve_hmac_key(hmac_key)
    expected_hmac = manifest.get("hmac_sha256")
    hmac_verified: bool | None = None

    if secret_key:
        if not isinstance(expected_hmac, str) or not expected_hmac.strip():
            return {
                "status": INTEGRITY_TAMPERED,
                "manifest_path": str(manifest_path),
                "expected_sha256": expected_sha256,
                "actual_sha256": actual_sha256,
                "hmac_verified": False,
                "tampered": True,
                "message": (
                    f"{HMAC_ENV_VAR} is configured, but the baseline manifest has no "
                    "HMAC-SHA256 signature (possible manifest tampering)."
                ),
            }
        actual_hmac = compute_file_hmac(baseline_path, secret_key)
        if not hmac.compare_digest(expected_hmac.strip().lower(), actual_hmac.lower()):
            return {
                "status": INTEGRITY_TAMPERED,
                "manifest_path": str(manifest_path),
                "expected_sha256": expected_sha256,
                "actual_sha256": actual_sha256,
                "hmac_verified": False,
                "tampered": True,
                "message": (
                    "Baseline HMAC-SHA256 signature mismatch! The baseline or manifest "
                    "was modified without the signing key."
                ),
            }
        hmac_verified = True

    return {
        "status": INTEGRITY_VERIFIED,
        "manifest_path": str(manifest_path),
        "expected_sha256": expected_sha256,
        "actual_sha256": actual_sha256,
        "hmac_verified": hmac_verified,
        "tampered": False,
        "message": (
            "Baseline integrity verified (SHA-256 + HMAC-SHA256)."
            if hmac_verified
            else "Baseline integrity verified (SHA-256)."
        ),
    }
