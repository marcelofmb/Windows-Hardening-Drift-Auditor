# Windows Hardening & Drift Auditor

A modular, portable **Windows 11 security baseline auditing and configuration drift detection tool** built for a **BTS Cybersecurity** project. It pairs a **strictly read-only PowerShell collector (11 checks)** with a lightweight **Python** engine featuring per-host USB baselines, SHA-256/HMAC tamper detection, selectable hardening profiles, offline inline SVG trend charts, multi-machine fleet summaries, Excel-safe CSV & SIEM JSON exports, and a double-click Explorer USB menu.

![Offline HTML Drift Report Preview](docs/report-preview.png)
*Sample offline HTML report generated from mocked Windows 11 scan data showing a `WIN-FW-01` regression.*

---

## Core Security & Engineering Principles

- **Strictly Read-Only Collection:** Every check in `collector/audit.ps1` only inspects system posture (`Get-*`, `Confirm-SecureBootUEFI`, and read-only registry reads). The auditor **never** modifies registry keys, firewall profiles, Defender preferences, local accounts, or system settings. Optional admin utilities (`sign_artifacts.ps1`, `register_scheduled_audit.ps1`) are isolated under `tools/`.
- **Multi-Host USB Drift Detection:** Saves scans under `data/scans/<HOSTNAME>/` and baselines under `data/baselines/<HOSTNAME>.json` so a single USB drive can audit multiple PCs cleanly without baseline collisions.
- **Baseline Tamper Detection:** Every `--set-baseline` records a companion SHA-256 integrity manifest (`.integrity.json`), with optional keyed **HMAC-SHA256** verification when `WIN_DRIFT_HMAC_KEY` is set. Any external edit triggers a red tamper alert banner and exit code `2` with `--fail-on-regression`.
- **Minimal Dependencies:** Built with the Python 3 standard library plus `Jinja2` only.
- **Offline & XSS-Safe Reporting:** Both HTML templates embed all CSS and inline SVG charts directly (zero CDNs, zero remote fonts, zero JavaScript) and use Jinja2 `autoescape=select_autoescape(["html", "xml"])` without `|safe`. CSV exports neutralize formula injection (`CWE-1236`).

---

## Project Structure

```text
Windows-Hardening-Drift-Auditor/
├── main.py                         # CLI entry point & Explorer double-click USB menu
├── build_exe.ps1                   # Local PyInstaller --onefile Windows build script
├── config/
│   ├── rules.json                  # Default workstation profile (11 checks, weight = 100)
│   └── profiles/
│       ├── strict_cis.json         # Stricter CIS-aligned severities/weights (11 checks)
│       └── minimal.json            # Fast triage baseline (original 5 checks)
├── collector/
│   └── audit.ps1                   # Strictly read-only PowerShell collector (11 checks)
├── engine/
│   ├── paths.py                    # Frozen/source roots, per-host paths, profile resolution
│   ├── integrity.py                # SHA-256 & optional HMAC-SHA256 baseline verification
│   ├── runner.py                   # Subprocess runner, BOM handling, scan & baseline storage
│   ├── drift.py                    # Status transition classification + integrity check
│   ├── scorer.py                   # Weighted 0-100% score & unified report builder
│   ├── history.py                  # Chronological scan trend loader
│   └── fleet.py                    # Multi-machine posture & control-matrix aggregator
├── reporting/
│   ├── generator.py                # Jinja2 HTML & fleet rendering + inline SVG chart math
│   ├── exporter.py                 # Excel-safe CSV (CWE-1236) & SIEM-ready JSON exports
│   ├── template.html               # Single-host offline dashboard (with SVG trend chart)
│   └── fleet_template.html         # Multi-machine fleet comparison dashboard
├── tools/                          # Optional admin helpers (never called by auditor)
│   ├── sign_artifacts.ps1          # Lab/enterprise Authenticode signing helper
│   └── register_scheduled_audit.ps1# Windows Task Scheduler registration helper
├── docs/
│   └── report-preview.png          # Sample HTML dashboard screenshot
├── tests/                          # Automated unittest & pytest suites (run in CI)
├── .github/workflows/
│   ├── build-exe.yml               # Windows CI: unittest -> PyInstaller -> USB smoke test
│   └── tests.yml                   # Linux CI: pytest across all test modules
├── LICENSE                         # MIT License
├── requirements.txt                # Jinja2 only
└── README.md
```

---

## The 11 Windows 11 Hardening Checks (`config/rules.json`)

| Check ID | Control | Severity | Weight | Admin? | Attack / Risk Prevented |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `WIN-FW-01` | Windows Defender Firewall (All Profiles) | `HIGH` | 10 | No | Inbound port scanning, lateral movement, exposed local services. |
| `WIN-AV-01` | Microsoft Defender Real-Time Protection | `CRITICAL` | 12 | No | Silent malware/ransomware execution (MITRE `T1562.001`). |
| `WIN-AV-02` | Tamper Protection & Signature Freshness (`<=7d`) | `HIGH` | 8 | No | Disabling Defender protections & stale AV signatures (`T1562.001`). |
| `WIN-SMB-01` | SMBv1 Legacy Protocol Disabled | `CRITICAL` | 12 | Yes | Wormable RCE (EternalBlue / MS17-010 / WannaCry) & SMB relay. |
| `WIN-UAC-01` | User Account Control (UAC) Enabled | `HIGH` | 9 | No | Silent privilege escalation (`MITRE T1548.002`). |
| `WIN-BIT-01` | BitLocker OS Drive Encryption (`C:`) | `HIGH` | 9 | Yes | Physical theft & offline SAM/SYSTEM credential extraction. |
| `WIN-RDP-01` | Remote Desktop Disabled or NLA Required | `CRITICAL` | 10 | No | Exposed RDP brute-force & pre-auth exploits (e.g., BlueKeep, `T1021.001`). |
| `WIN-CRED-01` | LSA Protection (`RunAsPPL`) Enabled | `HIGH` | 8 | No | Mimikatz-style LSASS credential dumping (`MITRE T1003.001`). |
| `WIN-ACC-01` | Built-in Guest Disabled & Local Admins Count | `HIGH` | 8 | No | Anonymous/guest persistence & rogue local admin accounts (`T1078.001`). |
| `WIN-PS-01` | PowerShell Script Block Logging & Exec Policy | `MEDIUM` | 7 | No | Blind spots for obfuscated PowerShell attacks (`Event ID 4104`, `T1059.001`). |
| `WIN-BOOT-01` | UEFI Secure Boot Enabled | `HIGH` | 7 | Yes | Bootkits, rootkits, and pre-OS tampering (`MITRE T1542.003`). |

*(Total weight = **100**. Unverified `ERROR` checks are excluded from the denominator and flagged separately via `coverage_percent` and amber warning banners.)*

---

## Installation & CLI Usage

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Common commands:

```powershell
# Capture a per-host baseline + SHA-256 integrity manifest (run as Admin for all 11 checks)
python main.py --set-baseline --open

# Run a drift scan using the default workstation profile
python main.py --open

# Use a different built-in profile (workstation, strict_cis, minimal) or custom .json path
python main.py --profile strict_cis --open
python main.py --profile minimal --open

# Export Excel-safe CSV and SIEM-ready JSON alongside HTML
python main.py --export-csv --export-json --no-open

# Automation / Task Scheduler mode (exit code 2 on regression, tamper, or FAIL)
python main.py --no-open --fail-on-regression
python main.py --no-open --fail-on-fail

# Aggregate all hosts archived on a USB stick into one Fleet HTML dashboard (offline)
python main.py --fleet --open

# Optional keyed HMAC-SHA256 baseline signing (in addition to SHA-256)
$env:WIN_DRIFT_HMAC_KEY = "your-lab-secret-key"
python main.py --set-baseline
python main.py --fail-on-regression
```

---

## Portable Offline Windows `.exe` (USB Usage)

1. **Download:** Open **Actions** -> **Build Portable Windows EXE** -> download **`WinDriftAuditor-Windows-x64`** (`WinDriftAuditor.exe` + `WinDriftAuditor.exe.sha256`).
2. **Or build locally on Windows:** `.\build_exe.ps1`
3. **Verify integrity (optional):**
   ```powershell
   Get-FileHash .\WinDriftAuditor.exe -Algorithm SHA256
   Get-Content .\WinDriftAuditor.exe.sha256
   ```
4. **Run from USB (no Git, Python, or internet needed):**
   - Right-click `WinDriftAuditor.exe` -> **Run as administrator** to open the **interactive USB menu** (`[1]` Audit, `[2]` Capture Baseline, `[3]` Strict CIS Audit, `[4]` Multi-PC Fleet Report, `[5]` Exit).
   - Persistent `data/` and `reports/` folders are created directly next to `WinDriftAuditor.exe` on the USB stick.
   - Drop a custom `config\rules.json` (or `config\profiles\<name>.json`) next to `WinDriftAuditor.exe` on the USB drive to override bundled rules without rebuilding.

---

## Automated Tests & Optional Admin Tools

Run the stdlib `unittest` suite (zero extra test dependencies):

```powershell
python -m unittest tests.test_engine tests.test_reporting tests.test_cli -v
```

Or run all test modules (including `pytest`-based tests from PR #1) via `pytest`:

```bash
pip install -r requirements.txt pytest
python -m pytest -v
```

Optional administrator helpers (never executed by the auditor):

```powershell
# Lab self-signed Authenticode signing demo
.\tools\sign_artifacts.ps1 -CreateSelfSignedCert

# Schedule daily headless drift audits via Windows Task Scheduler
.\tools\register_scheduled_audit.ps1 -Schedule Daily -Time 09:00
```

---

## License

[MIT](LICENSE)
