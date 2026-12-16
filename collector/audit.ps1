<#
.SYNOPSIS
    Read-only Windows 11 hardening posture collector for the Windows Hardening & Drift Auditor.

.DESCRIPTION
    Audits five foundational Windows 11 security controls defined in config/rules.json
    and emits standardized UTF-8 JSON to stdout:
      - WIN-FW-01  : Windows Defender Firewall profiles (Domain, Private, Public)
      - WIN-AV-01  : Microsoft Defender Antivirus real-time protection
      - WIN-SMB-01 : Legacy SMBv1 protocol disabled
      - WIN-UAC-01 : User Account Control (UAC) enabled and prompting admins
      - WIN-BIT-01 : BitLocker OS drive encryption status

    STRICTLY READ-ONLY: This script never modifies registry keys, firewall rules,
    Defender preferences, Windows features, or any other system configuration.
    Individual check failures (for example, missing Administrator privileges or
    unavailable cmdlets) are caught per check and reported as "status": "ERROR".
#>

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'

try {
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
}
catch {
    # Ignore if the host environment restricts reassigning console output encoding.
}

function New-CheckResult {
    param (
        [Parameter(Mandatory = $true)]
        [string]$CheckId,

        [Parameter(Mandatory = $true)]
        [ValidateSet('PASS', 'FAIL', 'ERROR')]
        [string]$Status,

        [Parameter(Mandatory = $true)]
        [string]$CurrentValue,

        [Parameter(Mandatory = $true)]
        [string]$ExpectedValue
    )

    return [ordered]@{
        check_id       = $CheckId
        status         = $Status
        current_value  = $CurrentValue
        expected_value = $ExpectedValue
    }
}

function Format-CheckError {
    param (
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.ErrorRecord]$ErrorRecord,

        [Parameter(Mandatory = $true)]
        [string]$Context
    )

    $rawMessage = if ($null -ne $ErrorRecord -and $null -ne $ErrorRecord.Exception) {
        $ErrorRecord.Exception.Message
    }
    else {
        [string]$ErrorRecord
    }

    $cleanMessage = ($rawMessage -replace '\s+', ' ').Trim()

    if ($cleanMessage -match 'Access is denied|AccessDenied|UnauthorizedAccess|0x80070005|requires elevation|Administrator|privilege') {
        return "Access denied (Administrator privileges required to query $Context)"
    }

    if (
        ($null -ne $ErrorRecord.Exception -and $ErrorRecord.Exception -is [System.Management.Automation.CommandNotFoundException]) -or
        ($cleanMessage -match 'not recognized as the name of a cmdlet|not recognized as a name of a cmdlet')
    ) {
        return "Cmdlet unavailable (unable to query $Context on this Windows edition)"
    }

    if ($cleanMessage.Length -gt 160) {
        $cleanMessage = $cleanMessage.Substring(0, 157) + '...'
    }

    if (-not $cleanMessage) {
        $cleanMessage = 'Unexpected error'
    }

    return "Error querying ${Context}: $cleanMessage"
}

# --- Host Metadata (Read-Only) ---
$timestamp = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
$hostname = if ($env:COMPUTERNAME) {
    $env:COMPUTERNAME
}
else {
    [System.Net.Dns]::GetHostName()
}

$osVersion = 'Unknown Windows Version'
try {
    $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    if ($null -ne $osInfo) {
        $caption = if ($osInfo.Caption) { $osInfo.Caption.Trim() } else { 'Windows' }
        $version = if ($osInfo.Version) { $osInfo.Version.Trim() } else { '' }
        if ($version) {
            $osVersion = "$caption ($version)"
        }
        else {
            $osVersion = $caption
        }
    }
}
catch {
    $errMsg = ($_.Exception.Message -replace '\s+', ' ').Trim()
    if ($errMsg.Length -gt 120) {
        $errMsg = $errMsg.Substring(0, 117) + '...'
    }
    $osVersion = "Unknown (CIM query failed: $errMsg)"
}

$checks = [System.Collections.Generic.List[object]]::new()

# --- Check 1: WIN-FW-01 (Windows Defender Firewall Profiles) ---
$fwExpected = 'Domain=True, Private=True, Public=True'
try {
    $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
    if ($profiles.Count -eq 0) {
        throw 'No firewall profiles returned'
    }

    $profileStates = [ordered]@{}
    $allEnabled = $true
    foreach ($profileName in @('Domain', 'Private', 'Public')) {
        $matched = $profiles | Where-Object { $_.Name -ieq $profileName } | Select-Object -First 1
        if ($null -eq $matched) {
            $profileStates[$profileName] = 'Missing'
            $allEnabled = $false
        }
        elseif (($null -ne $matched.Enabled) -and ($matched.Enabled.ToString() -ieq 'True')) {
            $profileStates[$profileName] = 'True'
        }
        else {
            $profileStates[$profileName] = 'False'
            $allEnabled = $false
        }
    }

    $fwCurrent = "Domain=$($profileStates['Domain']), Private=$($profileStates['Private']), Public=$($profileStates['Public'])"
    $fwStatus = if ($allEnabled) { 'PASS' } else { 'FAIL' }
    $checks.Add((New-CheckResult -CheckId 'WIN-FW-01' -Status $fwStatus -CurrentValue $fwCurrent -ExpectedValue $fwExpected))
}
catch {
    $fwErr = Format-CheckError -ErrorRecord $_ -Context 'Windows Defender Firewall profiles'
    $checks.Add((New-CheckResult -CheckId 'WIN-FW-01' -Status 'ERROR' -CurrentValue $fwErr -ExpectedValue $fwExpected))
}

# --- Check 2: WIN-AV-01 (Microsoft Defender Real-Time Protection) ---
$avExpected = 'RealTimeProtectionEnabled=True'
try {
    $mpStatus = Get-MpComputerStatus -ErrorAction Stop
    if ($null -eq $mpStatus -or $null -eq $mpStatus.RealTimeProtectionEnabled) {
        $avErr = 'Unable to determine RealTimeProtectionEnabled (Defender service may be inactive or replaced by third-party AV)'
        $checks.Add((New-CheckResult -CheckId 'WIN-AV-01' -Status 'ERROR' -CurrentValue $avErr -ExpectedValue $avExpected))
    }
    else {
        $rtpEnabled = ($mpStatus.RealTimeProtectionEnabled -eq $true)
        $avStatus = if ($rtpEnabled) { 'PASS' } else { 'FAIL' }
        $avCurrent = "RealTimeProtectionEnabled=$rtpEnabled"
        $checks.Add((New-CheckResult -CheckId 'WIN-AV-01' -Status $avStatus -CurrentValue $avCurrent -ExpectedValue $avExpected))
    }
}
catch {
    $avErr = Format-CheckError -ErrorRecord $_ -Context 'Microsoft Defender status'
    $checks.Add((New-CheckResult -CheckId 'WIN-AV-01' -Status 'ERROR' -CurrentValue $avErr -ExpectedValue $avExpected))
}

# --- Check 3: WIN-SMB-01 (SMBv1 Legacy Protocol Disabled) ---
$smbExpected = 'SMBv1 Disabled (EnableSMB1Protocol=False)'
try {
    $smbConfig = Get-SmbServerConfiguration -ErrorAction Stop
    if ($null -eq $smbConfig -or $null -eq $smbConfig.EnableSMB1Protocol) {
        $smbErr = 'Unable to read EnableSMB1Protocol from SMB server configuration'
        $checks.Add((New-CheckResult -CheckId 'WIN-SMB-01' -Status 'ERROR' -CurrentValue $smbErr -ExpectedValue $smbExpected))
    }
    else {
        $smb1Enabled = ($smbConfig.EnableSMB1Protocol -eq $true)
        if (-not $smb1Enabled) {
            $checks.Add((New-CheckResult -CheckId 'WIN-SMB-01' -Status 'PASS' -CurrentValue 'SMBv1 Disabled (EnableSMB1Protocol=False)' -ExpectedValue $smbExpected))
        }
        else {
            $checks.Add((New-CheckResult -CheckId 'WIN-SMB-01' -Status 'FAIL' -CurrentValue 'SMBv1 Enabled (EnableSMB1Protocol=True)' -ExpectedValue $smbExpected))
        }
    }
}
catch {
    $smbErr = Format-CheckError -ErrorRecord $_ -Context 'SMB server configuration'
    $checks.Add((New-CheckResult -CheckId 'WIN-SMB-01' -Status 'ERROR' -CurrentValue $smbErr -ExpectedValue $smbExpected))
}

# --- Check 4: WIN-UAC-01 (User Account Control via Registry) ---
$uacExpected = 'EnableLUA=1, ConsentPromptBehaviorAdmin!=0'
$uacPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
try {
    $uacProps = Get-ItemProperty -Path $uacPath -ErrorAction Stop
    $enableLUA = $uacProps.EnableLUA
    $consentAdmin = $uacProps.ConsentPromptBehaviorAdmin

    if ($null -eq $enableLUA) {
        $checks.Add((New-CheckResult -CheckId 'WIN-UAC-01' -Status 'ERROR' -CurrentValue 'EnableLUA value missing in UAC registry key' -ExpectedValue $uacExpected))
    }
    else {
        $luaInt = [int]$enableLUA
        if ($null -ne $consentAdmin) {
            $consentInt = [int]$consentAdmin
            $uacCurrent = "EnableLUA=$luaInt, ConsentPromptBehaviorAdmin=$consentInt"
            $uacStatus = if (($luaInt -eq 1) -and ($consentInt -ne 0)) { 'PASS' } else { 'FAIL' }
        }
        else {
            $uacCurrent = "EnableLUA=$luaInt, ConsentPromptBehaviorAdmin=NotSet"
            $uacStatus = if ($luaInt -eq 1) { 'PASS' } else { 'FAIL' }
        }

        $checks.Add((New-CheckResult -CheckId 'WIN-UAC-01' -Status $uacStatus -CurrentValue $uacCurrent -ExpectedValue $uacExpected))
    }
}
catch {
    $uacErr = Format-CheckError -ErrorRecord $_ -Context 'UAC registry configuration'
    $checks.Add((New-CheckResult -CheckId 'WIN-UAC-01' -Status 'ERROR' -CurrentValue $uacErr -ExpectedValue $uacExpected))
}

# --- Check 5: WIN-BIT-01 (BitLocker OS Drive Encryption) ---
$systemDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
$bitExpected = "$systemDrive ProtectionStatus=On, VolumeStatus=FullyEncrypted"
try {
    $blVolume = Get-BitLockerVolume -MountPoint $systemDrive -ErrorAction Stop
    if ($null -eq $blVolume) {
        $checks.Add((New-CheckResult -CheckId 'WIN-BIT-01' -Status 'ERROR' -CurrentValue "No BitLocker volume returned for $systemDrive" -ExpectedValue $bitExpected))
    }
    else {
        $protStatus = if ($null -ne $blVolume.ProtectionStatus) { $blVolume.ProtectionStatus.ToString() } else { 'Unknown' }
        $volStatus = if ($null -ne $blVolume.VolumeStatus) { $blVolume.VolumeStatus.ToString() } else { 'Unknown' }

        if ($protStatus -eq '1') {
            $protStatus = 'On'
        }
        elseif ($protStatus -eq '0') {
            $protStatus = 'Off'
        }

        $isProtected = ($protStatus -ieq 'On')
        $bitStatus = if ($isProtected) { 'PASS' } else { 'FAIL' }
        $bitCurrent = "$systemDrive ProtectionStatus=$protStatus, VolumeStatus=$volStatus"
        $checks.Add((New-CheckResult -CheckId 'WIN-BIT-01' -Status $bitStatus -CurrentValue $bitCurrent -ExpectedValue $bitExpected))
    }
}
catch {
    $bitErr = Format-CheckError -ErrorRecord $_ -Context "BitLocker status for $systemDrive"
    $checks.Add((New-CheckResult -CheckId 'WIN-BIT-01' -Status 'ERROR' -CurrentValue $bitErr -ExpectedValue $bitExpected))
}

# --- Emit Standardized JSON ---
$report = [ordered]@{
    timestamp  = $timestamp
    hostname   = $hostname
    os_version = $osVersion
    checks     = @($checks.ToArray())
}

$report | ConvertTo-Json -Depth 4
