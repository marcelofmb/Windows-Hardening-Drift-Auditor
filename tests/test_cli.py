"""End-to-end CLI tests for main.py covering profiles, per-host baselines, exports, exit codes, and fleet mode."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import main as cli

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
ALL_11_IDS = [
    "WIN-FW-01",
    "WIN-AV-01",
    "WIN-AV-02",
    "WIN-SMB-01",
    "WIN-UAC-01",
    "WIN-BIT-01",
    "WIN-RDP-01",
    "WIN-CRED-01",
    "WIN-ACC-01",
    "WIN-PS-01",
    "WIN-BOOT-01",
]


def _make_scan(overrides: dict[str, str] | None = None, hostname: str = "CLI-PC01") -> dict:
    overrides = overrides or {}
    return {
        "timestamp": "2026-12-26T16:00:00Z",
        "hostname": hostname,
        "os_version": "Microsoft Windows 11 Pro (10.0.26100)",
        "checks": [
            {
                "check_id": cid,
                "status": overrides.get(cid, "PASS"),
                "current_value": f"Observed={overrides.get(cid, 'PASS')}",
                "expected_value": f"Expected {cid}",
            }
            for cid in ALL_11_IDS
        ],
    }


class TestCLI(unittest.TestCase):
    def test_help_works_from_unrelated_cwd(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "main.py"), "--help"],
            cwd=tempfile.gettempdir(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        for flag in ("--set-baseline", "--profile", "--export-csv", "--export-json", "--fail-on-regression", "--fleet", "--no-open"):
            self.assertIn(flag, proc.stdout)

    def test_should_open_report_defaults(self) -> None:
        with mock.patch("main.is_frozen", return_value=False):
            self.assertFalse(cli._should_open_report(cli.parse_args([])))
            self.assertTrue(cli._should_open_report(cli.parse_args(["--open"])))
            self.assertFalse(cli._should_open_report(cli.parse_args(["--open", "--no-open"])))
        with mock.patch("main.is_frozen", return_value=True):
            self.assertTrue(cli._should_open_report(cli.parse_args([])))
            self.assertFalse(cli._should_open_report(cli.parse_args(["--no-open"])))

    def test_end_to_end_baseline_drift_exports_exit_codes_and_fleet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            scans_dir = tmp_path / "data" / "scans"
            baselines_dir = tmp_path / "data" / "baselines"
            legacy_bl = tmp_path / "data" / "baseline.json"
            reports_dir = tmp_path / "reports"

            with mock.patch.object(cli, "SCANS_DIR", scans_dir), \
                 mock.patch.object(cli, "BASELINES_DIR", baselines_dir), \
                 mock.patch.object(cli, "BASELINE_PATH", legacy_bl), \
                 mock.patch.object(cli, "REPORTS_DIR", reports_dir), \
                 mock.patch("engine.runner.subprocess.run") as m_run, \
                 mock.patch("main.webbrowser.open", return_value=True) as m_open:

                # 1. Baseline capture + CSV/JSON exports + --open
                m_run.return_value = subprocess.CompletedProcess(
                    args=["powershell"], returncode=0, stdout=json.dumps(_make_scan()), stderr=""
                )
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli.main(["--set-baseline", "--export-csv", "--export-json", "--open"])
                self.assertEqual(rc, cli.EXIT_OK)
                self.assertTrue((baselines_dir / "CLI-PC01.json").is_file())
                self.assertTrue((baselines_dir / "CLI-PC01.integrity.json").is_file())
                self.assertEqual(len(list((scans_dir / "CLI-PC01").glob("scan_*.json"))), 1)
                self.assertEqual(len(list(reports_dir.glob("report_CLI-PC01_*.csv"))), 1)
                self.assertEqual(len(list(reports_dir.glob("report_CLI-PC01_*.json"))), 1)
                self.assertIn("VERIFIED", buf.getvalue())
                m_open.assert_called_once()

                # 2. Regression triggers exit code 2 with --fail-on-regression
                m_run.return_value = subprocess.CompletedProcess(
                    args=["powershell"], returncode=0, stdout=json.dumps(_make_scan({"WIN-FW-01": "FAIL"})), stderr=""
                )
                buf2 = io.StringIO()
                with contextlib.redirect_stdout(buf2):
                    rc2 = cli.main(["--fail-on-regression", "--no-open"])
                self.assertEqual(rc2, cli.EXIT_POLICY_FAIL)
                self.assertIn("REGRESSION", buf2.getvalue())

                # 3. Minimal profile filters to 5 checks cleanly
                buf3 = io.StringIO()
                with contextlib.redirect_stdout(buf3):
                    rc3 = cli.main(["--profile", "minimal", "--fail-on-fail", "--no-open"])
                self.assertEqual(rc3, cli.EXIT_POLICY_FAIL)
                self.assertIn("(5 total)", buf3.getvalue())

                # 4. Tampered baseline triggers exit code 2 even if checks match
                bl_file = baselines_dir / "CLI-PC01.json"
                bl_file.write_text(bl_file.read_text(encoding="utf-8") + " ", encoding="utf-8")
                m_run.return_value = subprocess.CompletedProcess(
                    args=["powershell"], returncode=0, stdout=json.dumps(_make_scan()), stderr=""
                )
                buf4 = io.StringIO()
                with contextlib.redirect_stdout(buf4):
                    rc4 = cli.main(["--fail-on-regression", "--no-open"])
                self.assertEqual(rc4, cli.EXIT_POLICY_FAIL)
                self.assertIn("INTEGRITY TAMPERED", buf4.getvalue())

                # 5. Fleet report runs offline without invoking PowerShell
                m_run.reset_mock()
                buf5 = io.StringIO()
                with contextlib.redirect_stdout(buf5):
                    rc5 = cli.main(["--fleet", "--no-open"])
                self.assertEqual(rc5, cli.EXIT_OK)
                m_run.assert_not_called()
                self.assertEqual(len(list(reports_dir.glob("fleet_report_*.html"))), 1)


if __name__ == "__main__":
    unittest.main()
