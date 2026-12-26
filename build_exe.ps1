<#
.SYNOPSIS
    Builds a standalone, offline Windows executable (dist\WinDriftAuditor.exe) using PyInstaller.

.DESCRIPTION
    Packages main.py, engine/, reporting/, collector/audit.ps1, config/ (including all
    selectable profiles), and HTML templates into a single portable .exe suitable for
    USB usage on Windows 11 machines without Git, Python, or internet connectivity.
#>

$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $scriptRoot

try {
    Write-Host '[1/3] Installing runtime and build dependencies (Jinja2 + PyInstaller)...'
    python -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed with exit code $LASTEXITCODE" }

    python -m pip install -r requirements.txt pyinstaller
    if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed with exit code $LASTEXITCODE" }

    Write-Host '[2/3] Building portable WinDriftAuditor.exe (--onefile)...'
    python -m PyInstaller `
        --noconfirm `
        --clean `
        --onefile `
        --console `
        --name WinDriftAuditor `
        --add-data 'collector\audit.ps1;collector' `
        --add-data 'config;config' `
        --add-data 'reporting\template.html;reporting' `
        --add-data 'reporting\fleet_template.html;reporting' `
        --hidden-import jinja2 `
        --hidden-import markupsafe `
        main.py
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed with exit code $LASTEXITCODE" }

    $exePath = Join-Path $scriptRoot 'dist\WinDriftAuditor.exe'
    if (-not (Test-Path $exePath)) {
        throw "Expected executable not found at $exePath"
    }

    Write-Host '[3/3] Generating SHA-256 checksum...'
    $hashObj = Get-FileHash -Path $exePath -Algorithm SHA256
    $checksumLine = "$($hashObj.Hash.ToLowerInvariant())  WinDriftAuditor.exe"
    $checksumPath = Join-Path $scriptRoot 'dist\WinDriftAuditor.exe.sha256'
    [System.IO.File]::WriteAllText($checksumPath, "$checksumLine`r`n", [System.Text.ASCIIEncoding]::new())

    Write-Host ''
    Write-Host '[OK] Build complete:'
    Write-Host "     Executable : $exePath"
    Write-Host "     SHA-256    : $checksumPath"
    Write-Host "     Hash       : $($hashObj.Hash.ToLowerInvariant())"
}
finally {
    Pop-Location
}
