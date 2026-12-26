<#
.SYNOPSIS
    Optional helper to register or remove a scheduled read-only drift audit task.

.DESCRIPTION
    Configures Windows Task Scheduler to run WinDriftAuditor.exe periodically in
    headless mode (--no-open) so drift reports accumulate automatically.

    This script is strictly an optional administrator helper under tools\ and is never
    invoked by the read-only auditor itself.
#>

param (
    [string]$ExePath = '',
    [ValidateSet('Daily', 'Weekly')]
    [string]$Schedule = 'Daily',
    [string]$Time = '09:00',
    [string]$TaskName = 'WinDriftAuditor',
    [string]$ExtraArgs = '--no-open --export-json --fail-on-regression',
    [switch]$Unregister
)

$ErrorActionPreference = 'Stop'

if ($Unregister) {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        Write-Host "[INFO] Scheduled task '$TaskName' does not exist."
    }
    else {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "[OK] Removed scheduled task '$TaskName'."
    }
    return
}

if (-not $ExePath) {
    $scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
    $ExePath = Join-Path (Split-Path -Parent $scriptRoot) 'dist\WinDriftAuditor.exe'
}

if (-not (Test-Path $ExePath)) {
    throw "Executable not found at '$ExePath'. Pass -ExePath or build dist\WinDriftAuditor.exe first."
}

$resolvedExe = (Resolve-Path $ExePath).Path
$workingDir = Split-Path -Parent $resolvedExe

$action = New-ScheduledTaskAction -Execute $resolvedExe -Argument $ExtraArgs -WorkingDirectory $workingDir
if ($Schedule -eq 'Daily') {
    $trigger = New-ScheduledTaskTrigger -Daily -At $Time
}
else {
    $trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At $Time
}

$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Description 'Periodic read-only Windows hardening and drift audit.' `
    -Force | Out-Null

Write-Host "[OK] Registered scheduled task '$TaskName' ($Schedule at $Time)."
Write-Host "     Command : `"$resolvedExe`" $ExtraArgs"
Write-Host "     WorkDir : $workingDir"
Write-Host "     Remove  : .\tools\register_scheduled_audit.ps1 -TaskName '$TaskName' -Unregister"
