# Windows Hardening & Drift Auditor

A clean, modular **Windows 11 security baseline auditing and configuration drift detection tool** built for a **BTS Cybersecurity** project. It pairs a **strictly read-only PowerShell collector** with a lightweight **Python** orchestration, drift-comparison, scoring, and plain-English HTML reporting engine.

---

## Core Design & Security Principles

- **Strictly Read-Only Collection:** Every script in `collector/` only inspects system posture (`Get-*` cmdlets and read-only registry queries). The auditor **never** modifies registry keys, firewall profiles, Windows features, or system settings—remediation steps are documented for the human administrator only.
- **Configuration Drift Detection:** Captures a known-good security snapshot (`data/baseline.json`) and compares subsequent scans against it to surface `REGRESSION`, `IMPROVEMENT`, `UNCHANGED`, `NEW`, and `CHANGED` states.
- **Minimal Dependencies:** Built with the Python 3 standard library plus `Jinja2` for standalone HTML dashboard templating.
- **Auditable Data Contract:** Separates platform-specific data collection (`collector/audit.ps1`) from platform-agnostic scoring, drift analysis, and reporting (`engine/` and `reporting/`).
- **Reporting Security Design:**
  - **XSS Prevention:** [`reporting/generator.py`](reporting/generator.py) configures Jinja2 with `autoescape=select_autoescape(["html", "xml"])` and avoids `|safe`, neutralizing HTML/JavaScript injection in hostnames, registry values, or error strings.
  - **Offline & Self-Contained HTML:** [`reporting/template.html`](reporting/template.html) embeds all CSS inline with zero external CDNs, remote fonts, or external scripts—preventing supply-chain exposure or outbound network leakage and ensuring reports open cleanly in air-gapped labs.

---

## Project Structure

```text
Windows-Hardening-Drift-Auditor/
├── main.py                     # CLI entry point (--set-baseline, --open, default scan)
├── config/
│   └── rules.json              # Plain-English metadata, severity, weights, and fix steps
├── collector/
│   └── audit.ps1               # Read-only PowerShell script outputting standardized JSON
├── engine/
│   ├── __init__.py
│   ├── runner.py               # Invokes audit.ps1 via subprocess and saves timestamped JSON
│   ├── drift.py                # Compares latest scan vs. data/baseline.json
│   └── scorer.py               # Calculates 0–100% compliance score and unified report dict
├── reporting/
│   ├── __init__.py
│   ├── generator.py            # Renders HTML report via Jinja2 with autoescaping
│   └── template.html           # Offline, print-friendly, standalone dashboard template
├── data/
│   ├── baseline.json           # Saved baseline snapshot (generated at runtime)
│   └── scans/                  # Timestamped JSON scan outputs (generated at runtime)
├── reports/                    # Generated HTML audit reports (generated at runtime)
├── requirements.txt            # Minimal Python dependencies (Jinja2 only)
└── README.md                   # Project documentation
```

---

## Standardized Collector JSON Contract

`collector/audit.ps1` writes UTF-8 JSON to stdout conforming to this schema:

```json
{
  "timestamp": "ISO-8601 UTC string",
  "hostname": "COMPUTERNAME",
  "os_version": "Windows 11 ...",
  "checks": [
    {
      "check_id": "WIN-FW-01",
      "status": "PASS | FAIL | ERROR",
      "current_value": "Observed state",
      "expected_value": "Target secure state"
    }
  ]
}
```

---

## Foundational Windows 11 Hardening Checks

Defined in [`config/rules.json`](config/rules.json) (total scoring weight = **100**):

| Check ID | Control | Severity | Weight | Attack / Risk Prevented |
| :--- | :--- | :--- | :---: | :--- |
| `WIN-FW-01` | Windows Defender Firewall (All Profiles) | `HIGH` | 20 | Unauthorized inbound connections, port scanning, lateral movement, and direct exposure of local services (SMB, RDP, WinRM). |
| `WIN-AV-01` | Microsoft Defender Real-Time Protection | `CRITICAL` | 25 | Silent malware/ransomware execution and attacker Defense Evasion (MITRE ATT&CK T1562.001). |
| `WIN-SMB-01` | SMBv1 Legacy Protocol Disabled | `CRITICAL` | 25 | Wormable RCE exploits such as EternalBlue (MS17-010 / WannaCry / NotPetya) and unencrypted legacy SMB relay attacks. |
| `WIN-UAC-01` | User Account Control (UAC) Enabled | `HIGH` | 15 | Silent privilege escalation when malicious apps run under an administrator's standard token (MITRE ATT&CK T1548.002). |
| `WIN-BIT-01` | BitLocker OS Drive Encryption (`C:`) | `HIGH` | 15 | Offline data theft, SAM/SYSTEM credential dumping, and offline tampering following laptop loss or physical drive extraction. |

---

## Prerequisites & Installation

- **Target OS:** Windows 11 (for PowerShell collection; Python engine and HTML reporting also run cross-platform on saved/mocked scans)
- **PowerShell:** Windows PowerShell 5.1 or PowerShell 7+ (run as **Administrator** to query BitLocker `WIN-BIT-01` and SMB `WIN-SMB-01`; non-admin runs safely return `ERROR` and exclude unverified checks from the score denominator with an explicit warning)
- **Python:** Python 3.10+

Install the minimal dependency (`Jinja2`) inside a virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

---

## Usage (Windows PowerShell)

1. **Capture a known-good baseline** (recommended from an Administrator PowerShell prompt):
   ```powershell
   python main.py --set-baseline
   ```
   Saves a timestamped scan under `data\scans\`, updates `data\baseline.json`, and generates an HTML report under `reports\`.

2. **Run a drift & compliance scan:**
   ```powershell
   python main.py
   ```
   Compares the live system posture against `data\baseline.json`, prints a terminal summary, and writes `reports\report_YYYYMMDD_HHMMSS.html`.

3. **Run a scan and open the HTML dashboard automatically:**
   ```powershell
   python main.py --open
   ```

4. **Safely simulate a `REGRESSION` drift alert (without weakening Windows settings):**
   ```powershell
   Copy-Item data\baseline.json data\baseline.json.bak
   $bl = Get-Content data\baseline.json -Raw | ConvertFrom-Json
   ($bl.checks | Where-Object { $_.check_id -eq 'WIN-FW-01' }).status = 'PASS'
   # If WIN-FW-01 already passes, change a failing/ERROR check (e.g. WIN-BIT-01 in a standard shell) to 'PASS':
   ($bl.checks | Where-Object { $_.check_id -eq 'WIN-BIT-01' }).status = 'PASS'
   $bl | ConvertTo-Json -Depth 4 | Set-Content data\baseline.json -Encoding UTF8
   python main.py --open
   Move-Item data\baseline.json.bak data\baseline.json -Force
   ```

---

## Portable Offline Windows `.exe` (USB Usage)

To audit a Windows 11 laptop that has **no Git, no Python, and no internet connection**, use the standalone `WinDriftAuditor.exe` binary built via PyInstaller (`--onefile`).

### 1. Get `WinDriftAuditor.exe`
- **From GitHub Actions (Automated Build):** Open the repository's **Actions** tab -> **Build Portable Windows EXE** -> download the `WinDriftAuditor-Windows-x64` artifact (contains `WinDriftAuditor.exe` and `WinDriftAuditor.exe.sha256`).
- **Or build locally on Windows:**
  ```powershell
  .\build_exe.ps1
  ```

### 2. Verify Integrity (Optional)
```powershell
Get-FileHash .\WinDriftAuditor.exe -Algorithm SHA256
Get-Content .\WinDriftAuditor.exe.sha256
```

### 3. Run Directly From a USB Drive
Copy `WinDriftAuditor.exe` onto a USB drive and plug it into the target Windows 11 laptop:
- **Zero-CLI / Explorer usage:** Right-click `WinDriftAuditor.exe` -> **Run as administrator** (recommended so BitLocker and SMBv1 are evaluated). It runs the read-only audit, automatically opens the HTML dashboard in the default browser, and pauses before closing the window.
- **CLI usage from PowerShell on the USB drive:**
  ```powershell
  # Capture a baseline on the target laptop (saved next to the .exe)
  .\WinDriftAuditor.exe --set-baseline

  # Run a drift comparison scan and open the HTML dashboard
  .\WinDriftAuditor.exe

  # Run headless / scripted without opening the browser
  .\WinDriftAuditor.exe --no-open
  ```

All persistent outputs (`data\baseline.json`, `data\scans\`, and `reports\`) are automatically created **next to `WinDriftAuditor.exe`** on the USB drive, while bundled read-only templates and scripts stay isolated inside the package.

> **Security Note (BTS Defense):** Because this binary is unsigned, Windows Defender SmartScreen may display an "Unknown publisher" warning when run on another PC; in production environments, internal security tools are signed with an Authenticode code-signing certificate.

---

## Build Milestones

- [x] **Milestone 1 — Scaffolding & Rules:** Folder layout, `.gitignore`, `requirements.txt`, `README.md`, and `config/rules.json` with 5 foundational Windows 11 checks.
- [x] **Milestone 2 — PowerShell Collector:** Read-only `collector/audit.ps1` handling permission errors gracefully and outputting the standardized JSON contract.
- [x] **Milestone 3 — Python Engine & Drift Logic:** `engine/runner.py`, `engine/drift.py`, `engine/scorer.py`, and `main.py` (`--set-baseline` and default scan).
- [x] **Milestone 4 — Plain-English HTML Dashboard:** Standalone `reporting/template.html`, `reporting/generator.py` with Jinja2 autoescaping, and `main.py --open` integration.
