"""CLI entry point for the Windows Hardening & Drift Auditor."""

from __future__ import annotations

import argparse
import ctypes
import sys
import webbrowser
from pathlib import Path
from typing import Any

from engine.drift import DriftError, detect_drift
from engine.paths import (
    APP_ROOT,
    BASELINE_PATH,
    COLLECTOR_PATH,
    REPORTS_DIR,
    RULES_PATH,
    SCANS_DIR,
    is_frozen,
)
from engine.runner import (
    CollectorError,
    execute_scan,
    save_baseline,
)
from engine.scorer import ScorerError, build_report
from reporting.generator import ReportError, generate_html_report


def _format_rel_path(path_value: Path | str | None) -> str:
    """Display path relative to APP_ROOT when possible for clean terminal output."""
    if path_value is None:
        return "N/A"
    path_obj = Path(path_value)
    try:
        return str(path_obj.resolve().relative_to(APP_ROOT))
    except ValueError:
        return str(path_obj)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI flags for the Windows Hardening & Drift Auditor."""
    parser = argparse.ArgumentParser(
        prog="WinDriftAuditor.exe" if is_frozen() else "main.py",
        description=(
            "Windows Hardening & Drift Auditor: executes the read-only PowerShell "
            "collector, scores compliance against config/rules.json, detects "
            "configuration drift against data/baseline.json, and generates a "
            "standalone HTML report."
        ),
    )
    parser.add_argument(
        "--set-baseline",
        action="store_true",
        help=(
            "Run a scan, archive it under data/scans/, and save it as the new "
            "known-good baseline in data/baseline.json."
        ),
    )
    parser.add_argument(
        "--open",
        action="store_true",
        help="Open the generated HTML dashboard report in the default web browser.",
    )
    parser.add_argument(
        "--no-open",
        action="store_true",
        help=(
            "Do not automatically open the HTML report in the browser "
            "(useful when scripting WinDriftAuditor.exe)."
        ),
    )
    return parser.parse_args(argv)


def print_report(
    report: dict[str, Any],
    baseline_updated: bool = False,
    report_path: Path | None = None,
) -> None:
    """Print an ASCII-safe compliance, warning, and drift summary to stdout."""
    host = report["host"]
    score = report["score"]
    drift = report["drift"]
    alerts = report["alerts"]
    checks = report["checks"]

    sep = "=" * 72
    sub_sep = "-" * 72

    print(sep)
    print("  WINDOWS HARDENING & DRIFT AUDITOR")
    print(sep)
    print(f"Profile      : {report['profile']}")
    print(f"Hostname     : {host['hostname']}")
    print(f"OS Version   : {host['os_version']}")
    print(f"Scan Time    : {host['scan_timestamp']}")
    print(f"Saved Scan   : {_format_rel_path(report['scan_file'])}")
    if report_path is not None:
        print(f"HTML Report  : {_format_rel_path(report_path)}")
    print()

    print("COMPLIANCE SCORE")
    print(sub_sep)
    print(f"Score        : {score['compliance_score']:.1f}% ({score['rating']})")
    print(
        f"Check Counts : {score['pass_count']} PASS | "
        f"{score['fail_count']} FAIL | {score['error_count']} ERROR "
        f"({score['total_checks']} total)"
    )
    print(
        f"Weight Scope : {score['passed_weight']}/{score['evaluated_weight']} pts passed "
        f"({score['coverage_percent']:.1f}% of {score['total_weight']} total weight evaluated)"
    )

    if score["error_count"] > 0:
        error_ids = ", ".join(item["check_id"] for item in alerts["errors"])
        print()
        print(
            f"[WARNING] {score['error_count']} check(s) returned ERROR ({error_ids}) "
            "and were excluded from the score denominator."
        )
        print(
            "          Privileged checks (such as BitLocker or SMBv1) require an "
            "Administrator PowerShell session."
        )

    print()
    print("DRIFT & BASELINE STATUS")
    print(sub_sep)
    if baseline_updated:
        print(
            f"[OK] Baseline updated successfully at: {_format_rel_path(BASELINE_PATH)}"
        )
        if score["error_count"] > 0:
            print(
                "[TIP] Re-run 'python main.py --set-baseline' as Administrator so "
                "all 5 checks are captured cleanly in your baseline."
            )
    elif not drift["baseline_exists"]:
        print("[INFO] No baseline is configured yet (data/baseline.json not found).")
        print("       Run 'python main.py --set-baseline' to capture your initial baseline.")
    else:
        summary = drift["summary"]
        print(f"Baseline Time: {drift['baseline_timestamp']}")
        print(
            "Drift Summary: "
            f"{summary['REGRESSION']} REGRESSION | "
            f"{summary['IMPROVEMENT']} IMPROVEMENT | "
            f"{summary['UNCHANGED']} UNCHANGED | "
            f"{summary['NEW']} NEW | "
            f"{summary['CHANGED']} CHANGED"
        )

        if alerts["regressions"]:
            print()
            for item in alerts["regressions"]:
                print(
                    f"[!] REGRESSION  : {item['check_id']} ({item['title']}) "
                    f"[{item['baseline_status']} -> {item['status']}]"
                )
        if alerts["improvements"]:
            print()
            for item in alerts["improvements"]:
                print(
                    f"[+] IMPROVEMENT : {item['check_id']} ({item['title']}) "
                    f"[{item['baseline_status']} -> {item['status']}]"
                )
        if not alerts["regressions"] and not alerts["improvements"]:
            if summary["NEW"] == 0 and summary["CHANGED"] == 0:
                print("[*] No drift detected: all checks UNCHANGED since baseline.")

        if drift["removed_checks"]:
            removed_ids = ", ".join(item["check_id"] for item in drift["removed_checks"])
            print(f"[INFO] Checks in baseline missing from current scan: {removed_ids}")

    print()
    print("CHECK DETAILS")
    print(sub_sep)
    for item in checks:
        print(
            f"[{item['status']:<5}] {item['check_id']:<10} | "
            f"Severity: {item['severity']:<8} | "
            f"Drift: {item['drift_status']:<11} | {item['title']}"
        )
        print(f"         Current : {item['current_value']}")
        if item["status"] == "FAIL":
            print(f"         Expected: {item['expected_value']}")

    print(sep)
    if report_path is not None:
        print(f"[OK] HTML report saved to: {_format_rel_path(report_path)}")


def _should_open_report(args: argparse.Namespace) -> bool:
    """Return True if the HTML dashboard should be opened automatically."""
    if getattr(args, "no_open", False):
        return False
    if getattr(args, "open", False):
        return True
    return is_frozen()


def _launched_from_explorer() -> bool:
    """Return True only when a frozen Windows .exe was launched directly from Explorer."""
    if not is_frozen() or sys.platform != "win32":
        return False
    if sys.stdin is None or sys.stdout is None:
        return False
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return False
    try:
        process_ids = (ctypes.c_ulong * 2)()
        count = ctypes.windll.kernel32.GetConsoleProcessList(process_ids, 2)  # type: ignore[attr-defined]
        return count <= 1
    except (AttributeError, OSError):
        return False


def main(argv: list[str] | None = None) -> int:
    """Orchestrate scan collection, baseline comparison, scoring, and HTML reporting."""
    args = parse_args(argv)

    try:
        scan_data, scan_path = execute_scan(
            collector_path=COLLECTOR_PATH,
            scans_dir=SCANS_DIR,
        )

        if args.set_baseline:
            save_baseline(scan_data, baseline_path=BASELINE_PATH)

        drift_result = detect_drift(scan_data, baseline_path=BASELINE_PATH)
        report = build_report(
            scan_data=scan_data,
            drift_result=drift_result,
            rules_path=RULES_PATH,
            scan_file=scan_path,
        )
        report_path = generate_html_report(
            report=report,
            reports_dir=REPORTS_DIR,
            baseline_updated=args.set_baseline,
        )
        print_report(
            report,
            baseline_updated=args.set_baseline,
            report_path=report_path,
        )

        if _should_open_report(args):
            opened = webbrowser.open(report_path.resolve().as_uri())
            if opened:
                print(
                    f"[OK] Opened HTML report in default browser: {_format_rel_path(report_path)}"
                )
            else:
                print(
                    "[INFO] Could not launch a web browser automatically. "
                    f"Open this file manually: {report_path.resolve()}"
                )

        return 0
    except (CollectorError, DriftError, ScorerError, ReportError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    finally:
        if not args.no_open and _launched_from_explorer():
            print()
            try:
                input("Press Enter to close this window...")
            except (EOFError, KeyboardInterrupt):
                pass


if __name__ == "__main__":
    raise SystemExit(main())
