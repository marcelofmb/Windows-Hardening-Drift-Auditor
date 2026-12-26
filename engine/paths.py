"""Centralized path resolution for source execution, frozen .exe builds, per-host USB storage, and profiles."""

from __future__ import annotations

import re
import sys
from pathlib import Path


def is_frozen() -> bool:
    """Return True when executing from a frozen PyInstaller binary."""
    return bool(getattr(sys, "frozen", False))


def get_bundle_root() -> Path:
    """Return the read-only root containing bundled assets (audit.ps1, config/, templates)."""
    if is_frozen():
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass).resolve()
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_app_root() -> Path:
    """Return the writable root next to the .exe (or repository root in source mode)."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


BUNDLE_ROOT = get_bundle_root()
APP_ROOT = get_app_root()

# Read-only bundled resources
COLLECTOR_PATH = BUNDLE_ROOT / "collector" / "audit.ps1"
RULES_PATH = BUNDLE_ROOT / "config" / "rules.json"
PROFILES_DIR = BUNDLE_ROOT / "config" / "profiles"
TEMPLATES_DIR = BUNDLE_ROOT / "reporting"

# Persistent writable runtime directories beside the .exe (or repo root)
DATA_DIR = APP_ROOT / "data"
SCANS_DIR = DATA_DIR / "scans"
BASELINES_DIR = DATA_DIR / "baselines"
BASELINE_PATH = DATA_DIR / "baseline.json"  # Legacy single-host baseline path
REPORTS_DIR = APP_ROOT / "reports"

_SAFE_HOST_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_hostname(hostname: str | None) -> str:
    """Normalize a hostname into a safe single-segment filename/folder identifier."""
    cleaned = _SAFE_HOST_RE.sub("_", str(hostname or "").strip()).strip("._-")
    return cleaned.upper() if cleaned else "UNKNOWN-HOST"


def get_host_baseline_path(
    hostname: str,
    baselines_dir: Path = BASELINES_DIR,
) -> Path:
    """Return the per-host baseline JSON path under data/baselines/<HOSTNAME>.json."""
    return Path(baselines_dir) / f"{sanitize_hostname(hostname)}.json"


def get_host_scans_dir(
    hostname: str,
    scans_root: Path = SCANS_DIR,
) -> Path:
    """Return the per-host scan archive directory under data/scans/<HOSTNAME>/."""
    return Path(scans_root) / sanitize_hostname(hostname)


def list_available_profiles(
    app_root: Path | None = None,
    bundle_root: Path | None = None,
) -> list[str]:
    """Return sorted profile names available locally (USB override) or bundled."""
    app_base = Path(app_root) if app_root is not None else APP_ROOT
    bundle_base = Path(bundle_root) if bundle_root is not None else BUNDLE_ROOT

    names: set[str] = {"workstation"}
    for profiles_dir in (
        bundle_base / "config" / "profiles",
        app_base / "config" / "profiles",
    ):
        if profiles_dir.is_dir():
            for path in profiles_dir.glob("*.json"):
                names.add(path.stem)

    return sorted(names)


def resolve_rules_path(
    profile: str | None = None,
    app_root: Path | None = None,
    bundle_root: Path | None = None,
) -> Path:
    """Resolve a hardening profile name or explicit JSON file path (supporting USB overrides)."""
    app_base = Path(app_root) if app_root is not None else APP_ROOT
    bundle_base = Path(bundle_root) if bundle_root is not None else BUNDLE_ROOT

    raw = (profile or "").strip()
    if not raw or raw.lower() in {"default", "workstation"}:
        override = app_base / "config" / "rules.json"
        if override.is_file():
            return override
        return bundle_base / "config" / "rules.json"

    candidate = Path(raw)
    if candidate.suffix.lower() == ".json" or "/" in raw or "\\" in raw:
        if candidate.is_file():
            return candidate.resolve()
        raise FileNotFoundError(f"Custom rules profile file not found: {candidate}")

    profile_name = raw[:-5] if raw.lower().endswith(".json") else raw
    for search_path in (
        app_base / "config" / "profiles" / f"{profile_name}.json",
        bundle_base / "config" / "profiles" / f"{profile_name}.json",
    ):
        if search_path.is_file():
            return search_path

    available = ", ".join(list_available_profiles(app_root=app_base, bundle_root=bundle_base))
    raise FileNotFoundError(
        f"Unknown hardening profile '{raw}'. Available profiles: {available} "
        "(or pass a path to a custom .json rules file)."
    )
