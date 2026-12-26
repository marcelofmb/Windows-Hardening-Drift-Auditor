"""Unit tests for HTML rendering, SVG trend charts, XSS protection, offline hygiene, fleet HTML, and CSV/JSON exports."""

from __future__ import annotations

import csv
import json
import pathlib
import tempfile
import unittest

from engine import build_fleet_report, build_report, detect_drift, save_baseline, save_scan
from reporting import (
    build_trend_chart,
    export_csv,
    export_json,
    generate_fleet_report,
    generate_html_report,
    order_checks,
    render_fleet_html,
    render_html,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES_PATH = REPO_ROOT / "config" / "rules.json"


def _make_scan(hostname: str = "WIN11-TEST", os_version: str = "Windows 11 Pro (10.0.26100)") -> dict:
    return {
        "timestamp": "2026-12-26T15:00:00Z",
        "hostname": hostname,
        "os_version": os_version,
        "checks": [
            {"check_id": "WIN-FW-01", "status": "PASS", "current_value": "Domain=True, Private=True, Public=True", "expected_value": "Domain=True, Private=True, Public=True"},
            {"check_id": "WIN-AV-01", "status": "FAIL", "current_value": "RealTimeProtectionEnabled=False", "expected_value": "RealTimeProtectionEnabled=True"},
            {"check_id": "WIN-SMB-01", "status": "ERROR", "current_value": "Access denied", "expected_value": "SMBv1 Disabled"},
            {"check_id": "WIN-UAC-01", "status": "FAIL", "current_value": "EnableLUA=0", "expected_value": "EnableLUA=1"},
            {"check_id": "WIN-BIT-01", "status": "PASS", "current_value": "C: On", "expected_value": "C: On"},
        ],
    }


class TestReporting(unittest.TestCase):
    def test_trend_chart_math(self) -> None:
        empty = build_trend_chart([])
        self.assertFalse(empty["has_points"])
        self.assertFalse(empty["has_trend"])

        single = build_trend_chart([{"timestamp": "2026-12-25T10:00:00Z", "label": "12-25 10:00", "score": 80.0}])
        self.assertTrue(single["has_points"])
        self.assertFalse(single["has_trend"])

        multi = build_trend_chart([
            {"timestamp": "2026-12-25T10:00:00Z", "label": "12-25 10:00", "score": 60.0},
            {"timestamp": "2026-12-26T10:00:00Z", "label": "12-26 10:00", "score": 85.0},
        ])
        self.assertTrue(multi["has_trend"])
        self.assertEqual(multi["delta_label"], "+25.0%")
        self.assertIn("M ", multi["area_path"])

    def test_single_report_banners_ordering_and_svg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bl = tmp_path / "WIN11-TEST.json"
            reports_dir = tmp_path / "reports"

            baseline = _make_scan()
            baseline["checks"][3]["status"] = "PASS"  # WIN-UAC-01 will regress PASS -> FAIL
            save_baseline(baseline, baseline_path=bl, write_manifest=True)
            # Tamper baseline to trigger tamper alert banner
            bl.write_text(bl.read_text(encoding="utf-8") + " ", encoding="utf-8")

            current = _make_scan()
            drift = detect_drift(current, baseline_path=bl)
            history = [
                {"timestamp": "2026-12-25T10:00:00Z", "label": "12-25 10:00", "score": 90.0},
                {"timestamp": "2026-12-26T15:00:00Z", "label": "12-26 15:00", "score": 60.0},
            ]
            report = build_report(current, drift, rules_path=RULES_PATH, history=history)

            ordered_ids = [c["check_id"] for c in order_checks(report["checks"])]
            self.assertEqual(ordered_ids, ["WIN-UAC-01", "WIN-AV-01", "WIN-SMB-01", "WIN-BIT-01", "WIN-FW-01"])

            out_path = generate_html_report(report, reports_dir=reports_dir)
            self.assertTrue(out_path.name.startswith("report_WIN11-TEST_"))
            html = out_path.read_text(encoding="utf-8")
            self.assertIn("Baseline Integrity Alert: Possible Tampering Detected!", html)
            self.assertIn("Configuration Drift Alert: 1 Security Regression(s) Detected", html)
            self.assertIn("Incomplete Host Visibility: 1 Check(s) Returned ERROR", html)
            self.assertIn("Compliance Score History (2 recent scans)", html)
            self.assertIn("-30.0%", html)
            self.assertIn("<svg", html)

    def test_xss_and_offline_hygiene_both_templates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bl = tmp_path / "none.json"
            xss_scan = _make_scan(
                hostname="<script>alert('xss')</script>",
                os_version='<img src=x onerror=alert(1)>',
            )
            xss_scan["checks"][1]["current_value"] = '" onmouseover="alert(2)'
            report = build_report(xss_scan, detect_drift(xss_scan, bl), rules_path=RULES_PATH)
            html = render_html(report)

            self.assertNotIn("<script>alert('xss')</script>", html)
            self.assertNotIn("<img src=x onerror=alert(1)>", html)
            self.assertNotIn('" onmouseover="alert(2)', html)
            self.assertIn("&lt;script&gt;", html)
            self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html)

            # Fleet dashboard XSS check
            scans_root = tmp_path / "scans"
            save_scan(xss_scan, scans_dir=scans_root, per_host=True)
            fleet = build_fleet_report(scans_root=scans_root, baselines_dir=tmp_path / "baselines", rules_path=RULES_PATH, legacy_baseline_path=None)
            fleet_html = render_fleet_html(fleet)
            self.assertNotIn("<script>alert('xss')</script>", fleet_html)
            self.assertIn("&lt;script&gt;", fleet_html)

            fleet_file = generate_fleet_report(fleet, reports_dir=tmp_path / "reports")
            self.assertTrue(fleet_file.is_file())

            # Zero-CDN / Zero-JS / Zero-external-URL audit
            for label, src in [
                ("template.html", (REPO_ROOT / "reporting" / "template.html").read_text(encoding="utf-8")),
                ("fleet_template.html", (REPO_ROOT / "reporting" / "fleet_template.html").read_text(encoding="utf-8")),
                ("rendered_html", html),
                ("rendered_fleet_html", fleet_html),
            ]:
                lower = src.lower()
                self.assertNotIn("http://", lower, f"http:// found in {label}")
                self.assertNotIn("https://", lower, f"https:// found in {label}")
                self.assertNotIn("<script", lower, f"<script found in {label}")
                self.assertNotIn('<link rel="stylesheet"', lower, f"external css in {label}")

    def test_csv_formula_sanitization_and_json_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bl = tmp_path / "none.json"
            scan = _make_scan()
            scan["checks"][1]["current_value"] = "=cmd|'/C calc'!A0"
            scan["checks"][2]["current_value"] = "+SUM(1,2)"
            report = build_report(scan, detect_drift(scan, bl), rules_path=RULES_PATH)

            csv_path = export_csv(report, reports_dir=tmp_path)
            with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.DictReader(handle))
            by_id = {r["check_id"]: r for r in rows}
            self.assertEqual(by_id["WIN-AV-01"]["current_value"], "'=cmd|'/C calc'!A0")
            self.assertEqual(by_id["WIN-SMB-01"]["current_value"], "'+SUM(1,2)")

            json_path = export_json(report, reports_dir=tmp_path)
            loaded = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["host"]["hostname"], "WIN11-TEST")
            self.assertEqual(len(loaded["checks"]), 5)


if __name__ == "__main__":
    unittest.main()
