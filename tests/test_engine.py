"""Unit tests for engine modules (paths, integrity, runner, drift, scorer, history, fleet) and PowerShell contract."""

from __future__ import annotations

import importlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import engine.paths as paths
from engine import (
    INTEGRITY_NO_BASELINE,
    INTEGRITY_TAMPERED,
    INTEGRITY_UNVERIFIED,
    INTEGRITY_VERIFIED,
    CollectorError,
    DriftError,
    build_fleet_report,
    build_report,
    classify_drift,
    collect_scan,
    detect_drift,
    execute_scan,
    get_manifest_path,
    load_baseline,
    load_host_history,
    load_rules,
    resolve_rules_path,
    sanitize_hostname,
    save_baseline,
    save_scan,
    verify_baseline_integrity,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES_PATH = REPO_ROOT / "config" / "rules.json"
STRICT_PATH = REPO_ROOT / "config" / "profiles" / "strict_cis.json"
MINIMAL_PATH = REPO_ROOT / "config" / "profiles" / "minimal.json"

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


def make_scan(
    statuses: dict[str, str] | None = None,
    hostname: str = "LAB-PC01",
    timestamp: str = "2026-12-26T12:00:00Z",
) -> dict:
    status_map = statuses or {cid: "PASS" for cid in ALL_11_IDS}
    return {
        "timestamp": timestamp,
        "hostname": hostname,
        "os_version": "Microsoft Windows 11 Pro (10.0.26100)",
        "checks": [
            {
                "check_id": cid,
                "status": st,
                "current_value": f"Observed={st}",
                "expected_value": f"Expected for {cid}",
            }
            for cid, st in status_map.items()
        ],
    }


class TestPathsAndProfiles(unittest.TestCase):
    def test_sanitize_hostname(self) -> None:
        self.assertEqual(sanitize_hostname("laptop-01"), "LAPTOP-01")
        self.assertEqual(sanitize_hostname("..\\evil/host name!"), "EVIL_HOST_NAME")
        self.assertEqual(sanitize_hostname("   "), "UNKNOWN-HOST")

    def test_frozen_paths_split_bundle_and_app_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bundle = tmp_path / "_MEI999"
            usb = tmp_path / "USB"
            bundle.mkdir()
            usb.mkdir()
            exe = usb / "WinDriftAuditor.exe"
            exe.write_bytes(b"MZ")

            with mock.patch.object(sys, "frozen", True, create=True), \
                 mock.patch.object(sys, "_MEIPASS", str(bundle), create=True), \
                 mock.patch.object(sys, "executable", str(exe)):
                importlib.reload(paths)
                self.assertTrue(paths.is_frozen())
                self.assertEqual(paths.BUNDLE_ROOT, bundle.resolve())
                self.assertEqual(paths.APP_ROOT, usb.resolve())
                self.assertEqual(paths.BASELINES_DIR, usb.resolve() / "data" / "baselines")
                self.assertEqual(paths.SCANS_DIR, usb.resolve() / "data" / "scans")
                self.assertEqual(paths.REPORTS_DIR, usb.resolve() / "reports")

            importlib.reload(paths)
            self.assertFalse(paths.is_frozen())

    def test_profile_resolution_and_usb_override(self) -> None:
        self.assertEqual(resolve_rules_path("workstation"), RULES_PATH)
        self.assertEqual(resolve_rules_path("strict_cis"), STRICT_PATH)
        self.assertEqual(resolve_rules_path("minimal"), MINIMAL_PATH)

        with tempfile.TemporaryDirectory() as tmp:
            usb_root = pathlib.Path(tmp)
            override_file = usb_root / "config" / "rules.json"
            override_file.parent.mkdir(parents=True)
            override_file.write_text('{"profile":"USB Override","rules":{}}', encoding="utf-8")
            self.assertEqual(resolve_rules_path("workstation", app_root=usb_root), override_file)

        with self.assertRaises(FileNotFoundError):
            resolve_rules_path("nonexistent_profile")


class TestIntegrity(unittest.TestCase):
    def test_sha256_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bl = pathlib.Path(tmp) / "HOST1.json"
            self.assertEqual(verify_baseline_integrity(bl)["status"], INTEGRITY_NO_BASELINE)

            # Baseline without manifest -> UNVERIFIED_NO_MANIFEST
            save_baseline(make_scan(), baseline_path=bl, write_manifest=False)
            unverified = verify_baseline_integrity(bl)
            self.assertEqual(unverified["status"], INTEGRITY_UNVERIFIED)
            self.assertFalse(unverified["tampered"])

            # Baseline with manifest -> VERIFIED
            save_baseline(make_scan(), baseline_path=bl, write_manifest=True)
            verified = verify_baseline_integrity(bl)
            self.assertEqual(verified["status"], INTEGRITY_VERIFIED)
            self.assertFalse(verified["tampered"])
            self.assertTrue(get_manifest_path(bl).is_file())

            # Edit baseline externally -> TAMPERED
            bl.write_text(bl.read_text(encoding="utf-8") + " ", encoding="utf-8")
            tampered = verify_baseline_integrity(bl)
            self.assertEqual(tampered["status"], INTEGRITY_TAMPERED)
            self.assertTrue(tampered["tampered"])

    def test_hmac_verification_and_strip_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bl = pathlib.Path(tmp) / "HOST2.json"
            save_baseline(make_scan(), baseline_path=bl, write_manifest=True, hmac_key="lab-secret")
            ok = verify_baseline_integrity(bl, hmac_key="lab-secret")
            self.assertEqual(ok["status"], INTEGRITY_VERIFIED)
            self.assertTrue(ok["hmac_verified"])

            wrong_key = verify_baseline_integrity(bl, hmac_key="wrong-secret")
            self.assertEqual(wrong_key["status"], INTEGRITY_TAMPERED)
            self.assertTrue(wrong_key["tampered"])

            # Stripping hmac_sha256 while key is active must fail verification
            manifest_path = get_manifest_path(bl)
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["hmac_sha256"] = None
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            stripped = verify_baseline_integrity(bl, hmac_key="lab-secret")
            self.assertEqual(stripped["status"], INTEGRITY_TAMPERED)
            self.assertTrue(stripped["tampered"])


class TestRunnerDriftScorer(unittest.TestCase):
    def test_runner_bom_per_host_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            ps1 = tmp_path / "audit.ps1"
            ps1.write_text("# mock\n", encoding="utf-8")
            scans_root = tmp_path / "scans"

            sample = make_scan(hostname="Office-PC")
            with mock.patch("engine.runner.subprocess.run") as m_run:
                m_run.return_value = subprocess.CompletedProcess(
                    args=["powershell"], returncode=0, stdout="\ufeff" + json.dumps(sample), stderr=""
                )
                data, saved = execute_scan(collector_path=ps1, scans_dir=scans_root, per_host=True)
                self.assertEqual(data["hostname"], "Office-PC")
                self.assertEqual(saved.parent.name, "OFFICE-PC")
                self.assertTrue(saved.is_file())

            with mock.patch("engine.runner.subprocess.run") as m_run:
                m_run.return_value = subprocess.CompletedProcess(args=["powershell"], returncode=1, stdout="", stderr="boom")
                with self.assertRaises(CollectorError):
                    collect_scan(collector_path=ps1)

            with mock.patch("engine.runner.subprocess.run") as m_run:
                m_run.return_value = subprocess.CompletedProcess(args=["powershell"], returncode=0, stdout="{bad", stderr="")
                with self.assertRaises(CollectorError):
                    collect_scan(collector_path=ps1)

            with mock.patch("engine.runner.subprocess.run", side_effect=FileNotFoundError("powershell")):
                with self.assertRaises(CollectorError):
                    collect_scan(collector_path=ps1)

    def test_drift_classifications_and_corrupt_baseline(self) -> None:
        self.assertEqual(classify_drift(None, "PASS"), "NEW")
        self.assertEqual(classify_drift("PASS", "FAIL"), "REGRESSION")
        self.assertEqual(classify_drift("PASS", "ERROR"), "REGRESSION")
        self.assertEqual(classify_drift("FAIL", "PASS"), "IMPROVEMENT")
        self.assertEqual(classify_drift("ERROR", "PASS"), "IMPROVEMENT")
        self.assertEqual(classify_drift("PASS", "PASS"), "UNCHANGED")
        self.assertEqual(classify_drift("FAIL", "ERROR"), "CHANGED")

        with tempfile.TemporaryDirectory() as tmp:
            bl = pathlib.Path(tmp) / "baseline.json"
            missing = detect_drift(make_scan(), baseline_path=bl)
            self.assertFalse(missing["baseline_exists"])
            self.assertEqual(missing["integrity"]["status"], INTEGRITY_NO_BASELINE)

            save_baseline(make_scan({"WIN-FW-01": "PASS", "WIN-AV-01": "FAIL"}), baseline_path=bl)
            drift = detect_drift(make_scan({"WIN-FW-01": "FAIL", "WIN-AV-01": "PASS", "WIN-RDP-01": "PASS"}), baseline_path=bl)
            self.assertEqual(drift["checks"]["WIN-FW-01"]["drift_status"], "REGRESSION")
            self.assertEqual(drift["checks"]["WIN-AV-01"]["drift_status"], "IMPROVEMENT")
            self.assertEqual(drift["checks"]["WIN-RDP-01"]["drift_status"], "NEW")
            self.assertEqual(drift["integrity"]["status"], INTEGRITY_VERIFIED)

            bl.write_text("{corrupt", encoding="utf-8")
            with self.assertRaises(DriftError):
                load_baseline(bl)

    def test_rules_weights_and_strict_profile_filtering(self) -> None:
        for path in (RULES_PATH, STRICT_PATH, MINIMAL_PATH):
            cfg = load_rules(path)
            total = sum(r["weight"] for r in cfg["rules"].values())
            self.assertEqual(total, 100, f"Profile {path} weight sum was {total}")

        with tempfile.TemporaryDirectory() as tmp:
            bl = pathlib.Path(tmp) / "none.json"
            scan_11 = make_scan({cid: ("FAIL" if cid == "WIN-RDP-01" else "PASS") for cid in ALL_11_IDS})
            drift = detect_drift(scan_11, baseline_path=bl)

            workstation_rep = build_report(scan_11, drift, rules_path=RULES_PATH)
            self.assertEqual(workstation_rep["score"]["total_checks"], 11)
            self.assertEqual(workstation_rep["score"]["compliance_score"], 90.0)

            minimal_rep = build_report(scan_11, drift, rules_path=MINIMAL_PATH)
            self.assertEqual(minimal_rep["score"]["total_checks"], 5)
            self.assertEqual(minimal_rep["score"]["compliance_score"], 100.0)

    def test_history_and_fleet_aggregation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            scans_root = tmp_path / "scans"
            baselines_dir = tmp_path / "baselines"

            # Host A: 2 scans showing score drop from 100% to 90%
            s_a1 = make_scan(hostname="HOST-A", timestamp="2026-12-25T10:00:00Z")
            s_a2 = make_scan(
                {cid: ("FAIL" if cid == "WIN-FW-01" else "PASS") for cid in ALL_11_IDS},
                hostname="HOST-A",
                timestamp="2026-12-26T10:00:00Z",
            )
            save_scan(s_a1, scans_dir=scans_root, per_host=True)
            save_scan(s_a2, scans_dir=scans_root, per_host=True)
            save_baseline(s_a1, baseline_path=baselines_dir / "HOST-A.json")

            # Corrupt scan file should be ignored cleanly
            (scans_root / "HOST-A" / "scan_99999999_999999.json").write_text("{bad", encoding="utf-8")

            hist_a = load_host_history(scans_root / "HOST-A", rules_path=RULES_PATH, limit=10)
            self.assertEqual(len(hist_a), 2)
            self.assertEqual(hist_a[0]["score"], 100.0)
            self.assertEqual(hist_a[1]["score"], 90.0)

            # Host B: legacy flat scan directly under scans_root
            s_b = make_scan(hostname="HOST-B", timestamp="2026-12-26T11:00:00Z")
            save_scan(s_b, scans_dir=scans_root, per_host=False)

            fleet = build_fleet_report(scans_root=scans_root, baselines_dir=baselines_dir, rules_path=RULES_PATH, legacy_baseline_path=None)
            self.assertEqual(fleet["summary"]["host_count"], 2)
            self.assertEqual(fleet["summary"]["total_regressions"], 1)
            self.assertEqual(fleet["hosts"][0]["hostname"], "HOST-A")  # worst host first
            self.assertEqual(len(fleet["control_matrix"]), 11)


class TestPowerShellContracts(unittest.TestCase):
    def test_all_ps1_files_are_pure_ascii(self) -> None:
        ps1_files = [
            REPO_ROOT / "collector" / "audit.ps1",
            REPO_ROOT / "build_exe.ps1",
            REPO_ROOT / "tools" / "sign_artifacts.ps1",
            REPO_ROOT / "tools" / "register_scheduled_audit.ps1",
        ]
        for ps1 in ps1_files:
            self.assertTrue(ps1.is_file(), f"Missing script: {ps1}")
            ps1.read_bytes().decode("ascii")

    def test_collector_is_read_only_and_matches_all_11_rules(self) -> None:
        text = (REPO_ROOT / "collector" / "audit.ps1").read_text(encoding="ascii")
        rules = load_rules(RULES_PATH)["rules"]
        for cid in rules:
            self.assertIn(cid, text, f"Missing check_id {cid} in collector/audit.ps1")

        no_block = re.sub(r"<#.*?#>", "", text, flags=re.DOTALL)
        code_only = "\n".join(line for line in no_block.splitlines() if not line.strip().startswith("#"))
        forbidden = re.compile(
            r"(?<![.\w])(Set-|Enable-|Disable-|Remove-|Add-|Stop-Service|Start-Service|New-Item|New-NetFirewall|reg\s+add|reg\s+delete|manage-bde)",
            re.IGNORECASE,
        )
        self.assertEqual(forbidden.findall(code_only), [])


if __name__ == "__main__":
    unittest.main()
