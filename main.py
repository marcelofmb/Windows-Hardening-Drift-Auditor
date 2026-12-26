"""CLI entry point and Explorer USB menu for the Windows Hardening & Drift Auditor."""

from __future__ import annotations

import argparse
import ctypes
import json
import sys
import webbrowser
from pathlib import Path
from typing import Any

from engine.drift import DriftError, detect_drift
from engine.fleet import build_fleet_report
from engine.history import load_host_history
from engine.paths import (
    APP_ROOT,
    BASELINE_PATH,
    BASELINES_DIR,
    BUNDLE_ROOT,
    COLLECTOR_PATH,
    REPORTS_DIR,
    SCANS_DIR,
    get_host_baseline_path,
    get_host_scans_dir,
    is_frozen,
    list_available_profiles,
    resolve_rules_path,
    sanitize_hostname,
)
from engine.runner import (
    CollectorError,
    execute_scan,
    save_baseline,
)
from engine.scorer import ScorerError, build_report
from reporting.exporter import export_csv, export_json
from reporting.generator import ReportError, generate_fleet_report, generate_html_report

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_POLICY_FAIL = 2


def _format_rel_path(path_value: Path | str | None) -> str:
    """Display path relative to APP_ROOT when possible for clean terminal output."""
    if path_value is None:
        return "N/A"
    path_obj = Path(path_value)
    try:
        return str(path_obj.resolve().relative_to(APP_ROOT))
    except ValueError:
        return str(path_obj)


def _resolve_baseline_for_read(hostname: str, explicit_baseline: str | None) -> Path:
    """Use explicit --baseline, else per-host baseline, else matching legacy data/baseline.json."""
    if explicit_baseline:
        return Path(explicit_baseline)

    per_host = get_host_baseline_path(hostname, baselines_dir=BASELINES_DIR)
    if per_host.is_file() or not BASELINE_PATH.is_file():
        return per_host

    try:
        legacy = json.loads(BASELINE_PATH.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return per_host

    if isinstance(legacy, dict) and sanitize_hostname(legacy.get("hostname")) == sanitize_hostname(hostname):
        return BASELINE_PATH
    return per_host


def _resolve_baseline_for_write(hostname: str, explicit_baseline: str | None) -> Path:
    """Save baselines per host unless --baseline overrides the destination."""
    if explicit_baseline:
        return Path(explicit_baseline)
    return get_host_baseline_path(hostname, baselines_dir=BASELINES_DIR)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI flags for the Windows Hardening & Drift Auditor."""
    profiles = ", ".join(list_available_profiles())
    parser = argparse.ArgumentParser(
        prog="WinDriftAuditor.exe" if is_frozen() else "main.py",
        description=(
            "Windows Hardening & Drift Auditor: executes the read-only PowerShell "
            "collector, scores compliance against selectable hardening profiles, "
            "detects configuration drift with SHA-256 baseline integrity checks, "
            "and generates standalone offline HTML/CSV/JSON reports."
        ),
    )
    parser.add_argument(
        "--set-baseline",
        action="store_true",
        help=(
            "Run a scan, archive it under data/scans/<HOST>/, and save it with an "
            "integrity manifest under data/baselines/<HOST>.json."
        ),
    )
    parser.add_argument(
        "--profile",
        default="workstation",
        help=f"Hardening profile name ({profiles}) or path to a custom .json rules file.",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="Optional explicit baseline JSON path overriding per-host baseline resolution.",
    )
    parser.add_argument(
        "--open",
        action="store_true",
        help="Open the generated HTML dashboard report in the default web browser.",
    )
    parser.add_argument(
        "--no-open",
        action="store_true",
        help="Do not automatically open the HTML report in the browser.",
    )
    parser.add_argument(
        "--export-csv",
        action="store_true",
        help="Export an Excel-safe CSV summary alongside the HTML dashboard.",
    )
    parser.add_argument(
        "--export-json",
        action="store_true",
        help="Export an enriched SIEM-ready JSON report alongside the HTML dashboard.",
    )
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Return exit code 2 if regressions or baseline tampering are detected.",
    )
    parser.add_argument(
        "--fail-on-fail",
        action="store_true",
        help="Return exit code 2 if any evaluated check returns FAIL.",
    )
    parser.add_argument(
        "--fleet",
        action="store_true",
        help="Generate a multi-machine fleet summary HTML report from archived scans (no PowerShell call).",
    )
    return parser.parse_args(argv)


def print_report(
    report: dict[str, Any],
    baseline_updated: bool = False,
    baseline_path: Path | None = None,
    report_path: Path | None = None,
    exported_paths: list[Path] | None = None,
) -> None:
    """Print an ASCII-safe compliance, integrity, warning, and drift summary to stdout."""
    host = report["host"]
    score = report["score"]
    drift = report["drift"]
    integrity = drift.get("integrity", {})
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
    for exp_path in exported_paths or []:
        print(f"Exported     : {_format_rel_path(exp_path)}")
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
            "          Privileged checks (BitLocker, SMBv1, Secure Boot) require an "
            "Administrator PowerShell session."
        )

    print()
    print("DRIFT & BASELINE STATUS")
    print(sub_sep)
    integrity_status = integrity.get("status", "NO_BASELINE")
    if integrity.get("tampered"):
        print(f"[!] INTEGRITY TAMPERED: {integrity.get('message', '')}")
    elif integrity_status == "UNVERIFIED_NO_MANIFEST":
        print(f"[WARNING] Integrity   : {integrity_status} ({integrity.get('message', '')})")
    elif integrity_status == "VERIFIED":
        print(f"Integrity    : {integrity_status} ({integrity.get('message', '')})")

    if baseline_updated:
        print(
            f"[OK] Baseline updated successfully at: {_format_rel_path(baseline_path)}"
        )
        if score["error_count"] > 0:
            print(
                "[TIP] Re-run '--set-baseline' as Administrator so privileged checks "
                "are captured cleanly in your baseline."
            )
    elif not drift["baseline_exists"]:
        print(f"[INFO] No baseline is configured yet for {host['hostname']}.")
        print("       Run with '--set-baseline' to capture your initial baseline.")
    else:
        summary = drift["summary"]
        print(f"Baseline File: {_format_rel_path(drift.get('baseline_path'))}")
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
            f"[{item['status']:<5}] {item['check_id']:<11} | "
            f"Severity: {item['severity']:<8} | "
            f"Drift: {item['drift_status']:<11} | {item['title']}"
        )
        print(f"         Current : {item['current_value']}")
        if item["status"] == "FAIL":
            print(f"         Expected: {item['expected_value']}")

    print(sep)
    if report_path is not None:
        print(f"[OK] HTML report saved to: {_format_rel_path(report_path)}")


def print_fleet_summary(fleet_report: dict[str, Any], report_path: Path) -> None:
    """Print an ASCII-safe summary for multi-machine fleet audits."""
    summary = fleet_report["summary"]
    sep = "=" * 72
    print(sep)
    print("  WINDOWS HARDENING & DRIFT AUDITOR - FLEET SUMMARY")
    print(sep)
    print(f"Profile      : {fleet_report['profile']}")
    print(f"Hosts Audited: {summary['host_count']}")
    print(f"Average Score: {summary['average_score']:.1f}%")
    print(f"Regressions  : {summary['total_regressions']}")
    print(f"Failures     : {summary['total_failures']}")
    print(f"Errors       : {summary['total_errors']}")
    print(f"Tampered     : {summary['tampered_baselines']}")
    for host in fleet_report["hosts"]:
        print(
            f"  - {host['hostname']:<20} | {host['score']:5.1f}% ({host['rating']:<10}) | "
            f"REG:{host['regression_count']} FAIL:{host['fail_count']} ERR:{host['error_count']} | "
            f"Integrity:{host['integrity_status']}"
        )
    print(sep)
    print(f"[OK] Fleet HTML report saved to: {_format_rel_path(report_path)}")


def _should_open_report(args: argparse.Namespace) -> bool:
    """Return True if the HTML dashboard should be opened automatically."""
    if getattr(args, "no_open", False):
        return False
    if getattr(args, "open", False):
        return True
    return is_frozen()


def _open_in_browser(report_path: Path) -> None:
    opened = webbrowser.open(report_path.resolve().as_uri())
    if opened:
        print(f"[OK] Opened HTML report in default browser: {_format_rel_path(report_path)}")
    else:
        print(
            "[INFO] Could not launch a web browser automatically. "
            f"Open this file manually: {report_path.resolve()}"
        )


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


def _run_fleet_workflow(args: argparse.Namespace) -> int:
    rules_path = resolve_rules_path(args.profile, app_root=APP_ROOT, bundle_root=BUNDLE_ROOT)
    fleet_report = build_fleet_report(
        scans_root=SCANS_DIR,
        baselines_dir=BASELINES_DIR,
        rules_path=rules_path,
        legacy_baseline_path=BASELINE_PATH,
    )
    report_path = generate_fleet_report(fleet_report, reports_dir=REPORTS_DIR)
    print_fleet_summary(fleet_report, report_path)
    if _should_open_report(args):
        _open_in_browser(report_path)
    if args.fail_on_regression and (
        fleet_report["summary"]["total_regressions"] > 0
        or fleet_report["summary"]["tampered_baselines"] > 0
    ):
        return EXIT_POLICY_FAIL
    if args.fail_on_fail and fleet_report["summary"]["total_failures"] > 0:
        return EXIT_POLICY_FAIL
    return EXIT_OK


def _run_single_audit(args: argparse.Namespace) -> int:
    rules_path = resolve_rules_path(args.profile, app_root=APP_ROOT, bundle_root=BUNDLE_ROOT)
    scan_data, scan_path = execute_scan(
        collector_path=COLLECTOR_PATH,
        scans_dir=SCANS_DIR,
        per_host=True,
    )
    hostname = str(scan_data.get("hostname", ""))

    if args.set_baseline:
        baseline_path = _resolve_baseline_for_write(hostname, args.baseline)
        save_baseline(scan_data, baseline_path=baseline_path, write_manifest=True)
    else:
        baseline_path = _resolve_baseline_for_read(hostname, args.baseline)

    drift_result = detect_drift(scan_data, baseline_path=baseline_path)
    history = load_host_history(
        get_host_scans_dir(hostname, scans_root=SCANS_DIR),
        rules_path=rules_path,
        limit=10,
    )
    report = build_report(
        scan_data=scan_data,
        drift_result=drift_result,
        rules_path=rules_path,
        scan_file=scan_path,
        history=history,
    )
    report_path = generate_html_report(
        report=report,
        reports_dir=REPORTS_DIR,
        baseline_updated=args.set_baseline,
    )

    exported_paths: list[Path] = []
    if args.export_csv:
        exported_paths.append(export_csv(report, reports_dir=REPORTS_DIR))
    if args.export_json:
        exported_paths.append(export_json(report, reports_dir=REPORTS_DIR))

    print_report(
        report,
        baseline_updated=args.set_baseline,
        baseline_path=baseline_path,
        report_path=report_path,
        exported_paths=exported_paths,
    )

    if _should_open_report(args):
        _open_in_browser(report_path)

    tampered = bool(report["drift"].get("integrity", {}).get("tampered", False))
    if args.fail_on_regression and (report["drift"]["has_regressions"] or tampered):
        return EXIT_POLICY_FAIL
    if args.fail_on_fail and report["score"]["fail_count"] > 0:
        return EXIT_POLICY_FAIL
    return EXIT_OK


def _run_usb_menu() -> int:
    """Interactive menu shown ONLY when WinDriftAuditor.exe is double-clicked in Explorer."""
    last_code = EXIT_OK
    while True:
        print()
        print("=" * 60)
        print("  WINDOWS HARDENING & DRIFT AUDITOR - USB MENU")
        print("=" * 60)
        print("  [1] Run Drift Audit & Open HTML Dashboard")
        print("  [2] Capture / Update Baseline for This PC")
        print("  [3] Run Strict CIS Audit & Open HTML Dashboard")
        print("  [4] Generate Multi-PC Fleet Summary Report")
        print("  [5] Exit")
        print("=" * 60)
        try:
            choice = input("Select an option [1-5]: ").strip()
        except (EOFError, KeyboardInterrupt):
            return last_code

        if choice == "1":
            last_code = _run_single_audit(parse_args(["--open"]))
        elif choice == "2":
            last_code = _run_single_audit(parse_args(["--set-baseline", "--open"]))
        elif choice == "3":
            last_code = _run_single_audit(parse_args(["--profile", "strict_cis", "--open"]))
        elif choice == "4":
            last_code = _run_fleet_workflow(parse_args(["--fleet", "--open"]))
        elif choice == "5":
            return last_code
        else:
            print("[INFO] Please enter a number from 1 to 5.")


def main(argv: list[str] | None = None) -> int:
    """Orchestrate scan collection, baseline comparison, scoring, exports, and reporting."""
    if argv is None and len(sys.argv) == 1 and _launched_from_explorer():
        try:
            return _run_usb_menu()
        except (CollectorError, DriftError, ScorerError, ReportError, FileNotFoundError, OSError) as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            try:
                input("Press Enter to close this window...")
            except (EOFError, KeyboardInterrupt):
                pass
            return EXIT_ERROR

    args = parse_args(argv)

    try:
        if args.fleet:
            return _run_fleet_workflow(args)
        return _run_single_audit(args)
    except (CollectorError, DriftError, ScorerError, ReportError, FileNotFoundError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        if not args.no_open and _launched_from_explorer():
            print()
            try:
                input("Press Enter to close this window...")
            except (EOFError, KeyboardInterrupt):
                pass


if __name__ == "__main__":
    raise SystemExit(main())
