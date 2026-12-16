"""Centralized path resolution for both source execution and frozen PyInstaller .exe builds."""

from __future__ import annotations

import sys
from pathlib import Path


def is_frozen() -> bool:
    """Return True when executing from a frozen PyInstaller binary."""
    return bool(getattr(sys, "frozen", False))


def get_bundle_root() -> Path:
    """Return the read-only root containing bundled assets (audit.ps1, rules.json, template.html)."""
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
TEMPLATES_DIR = BUNDLE_ROOT / "reporting"

# Persistent writable runtime directories beside the .exe (or repo root)
DATA_DIR = APP_ROOT / "data"
SCANS_DIR = DATA_DIR / "scans"
BASELINE_PATH = DATA_DIR / "baseline.json"
REPORTS_DIR = APP_ROOT / "reports"
