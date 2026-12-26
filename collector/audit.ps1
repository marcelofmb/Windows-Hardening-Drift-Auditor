<#
.SYNOPSIS
    Read-only Windows 11 hardening posture collector for the Windows Hardening & Drift Auditor.

.DESCRIPTION
    Audits eleven foundational Windows 11 security controls defined in config/rules.json
    and emits standardized UTF-8 JSON to stdout:
      - WIN-FW-01   : Windows Defender Firewall profiles (Domain, Private, Public)
      - WIN-AV-01   : Microsoft Defender Antivirus real-time protection
      - WIN-AV-02   : Microsoft Defender Tamper Protection & signature freshness
      - WIN-SMB-01  : Legacy SMBv1 protocol disabled
      - WIN-UAC-01  : User Account Control (UAC) enabled and prompting admins
      - WIN-BIT-01  : BitLocker OS drive encryption status
      - WIN-RDP-01  : Remote Desktop exposure and Network Level Authentication (NLA)
      - WIN-CRED-01 : LSA Protection (RunAsPPL) enabled
      - WIN-ACC-01  : Built-in Guest account disabled & local Administrators count
      - WIN-PS-01   : PowerShell Script Block Logging & LocalMachine execution policy
      - WIN-BOOT-01 : UEFI Secure Boot enabled

    STRICTLY READ-ONLY: This script never modifies registry keys, firewall rules,
    Defender preferences, Windows features, local accounts, or system configuration.
    Individual check failures (for example, missing Administrator privileges or
    unsupported cmdlets/platforms) are caught per check and reported as "status": "ERROR".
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

    if ($cleanMessage -match 'Cmdlet not supported on this platform|not supported on this platform|not supported on this computer') {
        return "Platform unsupported (feature or firmware not available on this host for $Context)"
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

function Get-OptionalPropertyValue {
    param (
        [Parameter(Mandatory = $false)]
        $InputObject,

        [Parameter(Mandatory = $true)]
        [string]$PropertyName
    )

    if ($null -eq $InputObject) {
        return $null
    }

    $prop = $InputObject.PSObject.Properties[$PropertyName]
    if ($null -eq $prop) {
        return $null
    }

    return $prop.Value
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
$mpStatus = $null
$mpError = $null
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
    $mpError = $_
    $avErr = Format-CheckError -ErrorRecord $_ -Context 'Microsoft Defender status'
    $checks.Add((New-CheckResult -CheckId 'WIN-AV-01' -Status 'ERROR' -CurrentValue $avErr -ExpectedValue $avExpected))
}

# --- Check 3: WIN-AV-02 (Defender Tamper Protection & Signature Freshness) ---
$av2Expected = 'IsTamperProtected=True, AntivirusSignatureAge<=7d'
try {
    if ($null -eq $mpStatus -and $null -ne $mpError) {
        throw $mpError
    }
    if ($null -eq $mpStatus) {
        $mpStatus = Get-MpComputerStatus -ErrorAction Stop
    }

    $tamperRaw = Get-OptionalPropertyValue -InputObject $mpStatus -PropertyName 'IsTamperProtected'
    $sigAgeRaw = Get-OptionalPropertyValue -InputObject $mpStatus -PropertyName 'AntivirusSignatureAge'

    if ($null -eq $tamperRaw -or $null -eq $sigAgeRaw) {
        $av2Err = 'Unable to read IsTamperProtected or AntivirusSignatureAge from Microsoft Defender'
        $checks.Add((New-CheckResult -CheckId 'WIN-AV-02' -Status 'ERROR' -CurrentValue $av2Err -ExpectedValue $av2Expected))
    }
    else {
        $tamperOn = ($tamperRaw -eq $true)
        $sigAge = [int64]$sigAgeRaw
        $av2Status = if ($tamperOn -and ($sigAge -le 7)) { 'PASS' } else { 'FAIL' }
        $av2Current = "IsTamperProtected=$tamperOn, AntivirusSignatureAge=${sigAge}d"
        $checks.Add((New-CheckResult -CheckId 'WIN-AV-02' -Status $av2Status -CurrentValue $av2Current -ExpectedValue $av2Expected))
    }
}
catch {
    $av2Err = Format-CheckError -ErrorRecord $_ -Context 'Defender tamper protection and signatures'
    $checks.Add((New-CheckResult -CheckId 'WIN-AV-02' -Status 'ERROR' -CurrentValue $av2Err -ExpectedValue $av2Expected))
}

# --- Check 4: WIN-SMB-01 (SMBv1 Legacy Protocol Disabled) ---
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

# --- Check 5: WIN-UAC-01 (User Account Control via Registry) ---
$uacExpected = 'EnableLUA=1, ConsentPromptBehaviorAdmin!=0'
$uacPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
try {
    $uacProps = Get-ItemProperty -Path $uacPath -ErrorAction Stop
    $enableLUA = Get-OptionalPropertyValue -InputObject $uacProps -PropertyName 'EnableLUA'
    $consentAdmin = Get-OptionalPropertyValue -InputObject $uacProps -PropertyName 'ConsentPromptBehaviorAdmin'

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

# --- Check 6: WIN-BIT-01 (BitLocker OS Drive Encryption) ---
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

# --- Check 7: WIN-RDP-01 (Remote Desktop Exposure & NLA) ---
$rdpExpected = 'RDP Disabled (fDenyTSConnections=1) OR NLA Required (UserAuthentication=1)'
$rdpBasePath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdpTcpPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
try {
    $tsProps = Get-ItemProperty -Path $rdpBasePath -ErrorAction Stop
    $denyRaw = Get-OptionalPropertyValue -InputObject $tsProps -PropertyName 'fDenyTSConnections'

    if ($null -eq $denyRaw) {
        $checks.Add((New-CheckResult -CheckId 'WIN-RDP-01' -Status 'ERROR' -CurrentValue 'fDenyTSConnections value missing in Terminal Server registry key' -ExpectedValue $rdpExpected))
    }
    else {
        $denyVal = [int]$denyRaw
        if ($denyVal -eq 1) {
            $checks.Add((New-CheckResult -CheckId 'WIN-RDP-01' -Status 'PASS' -CurrentValue 'RDP Disabled (fDenyTSConnections=1)' -ExpectedValue $rdpExpected))
        }
        elseif ($denyVal -eq 0) {
            $nlaRaw = $null
            if (Test-Path -Path $rdpTcpPath) {
                $tcpProps = Get-ItemProperty -Path $rdpTcpPath -ErrorAction Stop
                $nlaRaw = Get-OptionalPropertyValue -InputObject $tcpProps -PropertyName 'UserAuthentication'
            }

            if ($null -ne $nlaRaw -and ([int]$nlaRaw -eq 1)) {
                $checks.Add((New-CheckResult -CheckId 'WIN-RDP-01' -Status 'PASS' -CurrentValue 'RDP Enabled with NLA (fDenyTSConnections=0, UserAuthentication=1)' -ExpectedValue $rdpExpected))
            }
            else {
                $nlaDisplay = if ($null -ne $nlaRaw) { "$([int]$nlaRaw)" } else { 'NotSet' }
                $checks.Add((New-CheckResult -CheckId 'WIN-RDP-01' -Status 'FAIL' -CurrentValue "RDP Enabled WITHOUT NLA (fDenyTSConnections=0, UserAuthentication=$nlaDisplay)" -ExpectedValue $rdpExpected))
            }
        }
        else {
            $checks.Add((New-CheckResult -CheckId 'WIN-RDP-01' -Status 'ERROR' -CurrentValue "Unexpected fDenyTSConnections value: $denyVal" -ExpectedValue $rdpExpected))
        }
    }
}
catch {
    $rdpErr = Format-CheckError -ErrorRecord $_ -Context 'Remote Desktop (RDP) registry settings'
    $checks.Add((New-CheckResult -CheckId 'WIN-RDP-01' -Status 'ERROR' -CurrentValue $rdpErr -ExpectedValue $rdpExpected))
}

# --- Check 8: WIN-CRED-01 (LSA Protection / RunAsPPL) ---
$credExpected = 'RunAsPPL in {1, 2} (LSA Protected Process Light enabled)'
$lsaPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
try {
    $lsaProps = Get-ItemProperty -Path $lsaPath -ErrorAction Stop
    $pplRaw = Get-OptionalPropertyValue -InputObject $lsaProps -PropertyName 'RunAsPPL'
    $pplBootRaw = Get-OptionalPropertyValue -InputObject $lsaProps -PropertyName 'RunAsPPLBoot'

    $pplDisplay = if ($null -ne $pplRaw) { "$([int]$pplRaw)" } else { 'NotSet' }
    $pplBootDisplay = if ($null -ne $pplBootRaw) { "$([int]$pplBootRaw)" } else { 'NotSet' }

    $pplInt = if ($null -ne $pplRaw) { [int]$pplRaw } else { 0 }
    $pplBootInt = if ($null -ne $pplBootRaw) { [int]$pplBootRaw } else { 0 }

    $pplOn = (($pplInt -eq 1) -or ($pplInt -eq 2) -or ($pplBootInt -eq 1) -or ($pplBootInt -eq 2))
    $credStatus = if ($pplOn) { 'PASS' } else { 'FAIL' }
    $credCurrent = "RunAsPPL=$pplDisplay, RunAsPPLBoot=$pplBootDisplay"
    $checks.Add((New-CheckResult -CheckId 'WIN-CRED-01' -Status $credStatus -CurrentValue $credCurrent -ExpectedValue $credExpected))
}
catch {
    $credErr = Format-CheckError -ErrorRecord $_ -Context 'LSA RunAsPPL registry settings'
    $checks.Add((New-CheckResult -CheckId 'WIN-CRED-01' -Status 'ERROR' -CurrentValue $credErr -ExpectedValue $credExpected))
}

# --- Check 9: WIN-ACC-01 (Built-in Guest Account & Local Admins Audit) ---
$accExpected = 'GuestEnabled=False'
try {
    $guest = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
    if ($null -eq $guest) {
        $checks.Add((New-CheckResult -CheckId 'WIN-ACC-01' -Status 'ERROR' -CurrentValue 'Built-in Guest account (SID *-501) not found' -ExpectedValue $accExpected))
    }
    else {
        $adminCountDisplay = 'Unknown'
        try {
            $adminMembers = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
            $adminCountDisplay = "$($adminMembers.Count)"
        }
        catch {
            $adminCountDisplay = 'Unavailable'
        }

        $guestEnabled = ($guest.Enabled -eq $true)
        $accStatus = if (-not $guestEnabled) { 'PASS' } else { 'FAIL' }
        $accCurrent = "GuestEnabled=$guestEnabled ($($guest.Name)), LocalAdminsCount=$adminCountDisplay"
        $checks.Add((New-CheckResult -CheckId 'WIN-ACC-01' -Status $accStatus -CurrentValue $accCurrent -ExpectedValue $accExpected))
    }
}
catch {
    $accErr = Format-CheckError -ErrorRecord $_ -Context 'local Guest and Administrators accounts'
    $checks.Add((New-CheckResult -CheckId 'WIN-ACC-01' -Status 'ERROR' -CurrentValue $accErr -ExpectedValue $accExpected))
}

# --- Check 10: WIN-PS-01 (PowerShell Script Block Logging & Execution Policy) ---
$psExpected = 'EnableScriptBlockLogging=1, LocalMachinePolicy not Bypass/Unrestricted'
$sblPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
try {
    $sblRaw = $null
    if (Test-Path -Path $sblPath) {
        $sblProps = Get-ItemProperty -Path $sblPath -ErrorAction Stop
        $sblRaw = Get-OptionalPropertyValue -InputObject $sblProps -PropertyName 'EnableScriptBlockLogging'
    }

    $sblDisplay = if ($null -ne $sblRaw) { "$([int]$sblRaw)" } else { 'NotSet' }
    $sblEnabled = ($null -ne $sblRaw -and ([int]$sblRaw -eq 1))

    $lmPolicyObj = Get-ExecutionPolicy -Scope LocalMachine -ErrorAction SilentlyContinue
    $lmPolicy = if ($null -ne $lmPolicyObj) { $lmPolicyObj.ToString() } else { 'Undefined' }
    $policySafe = ($lmPolicy -ine 'Bypass') -and ($lmPolicy -ine 'Unrestricted')

    $psStatus = if ($sblEnabled -and $policySafe) { 'PASS' } else { 'FAIL' }
    $psCurrent = "EnableScriptBlockLogging=$sblDisplay, LocalMachinePolicy=$lmPolicy"
    $checks.Add((New-CheckResult -CheckId 'WIN-PS-01' -Status $psStatus -CurrentValue $psCurrent -ExpectedValue $psExpected))
}
catch {
    $psErr = Format-CheckError -ErrorRecord $_ -Context 'PowerShell logging and execution policy'
    $checks.Add((New-CheckResult -CheckId 'WIN-PS-01' -Status 'ERROR' -CurrentValue $psErr -ExpectedValue $psExpected))
}

# --- Check 11: WIN-BOOT-01 (UEFI Secure Boot Enabled) ---
$bootExpected = 'SecureBootEnabled=True'
try {
    $sbRaw = Confirm-SecureBootUEFI -ErrorAction Stop
    $sbEnabled = ($sbRaw -eq $true)
    $bootStatus = if ($sbEnabled) { 'PASS' } else { 'FAIL' }
    $bootCurrent = "SecureBootEnabled=$sbEnabled"
    $checks.Add((New-CheckResult -CheckId 'WIN-BOOT-01' -Status $bootStatus -CurrentValue $bootCurrent -ExpectedValue $bootExpected))
}
catch {
    $bootErr = Format-CheckError -ErrorRecord $_ -Context 'UEFI Secure Boot status'
    $checks.Add((New-CheckResult -CheckId 'WIN-BOOT-01' -Status 'ERROR' -CurrentValue $bootErr -ExpectedValue $bootExpected))
}

# --- Emit Standardized JSON ---
$report = [ordered]@{
    timestamp  = $timestamp
    hostname   = $hostname
    os_version = $osVersion
    checks     = @($checks.ToArray())
}

$report | ConvertTo-Json -Depth 4
