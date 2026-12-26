<#
.SYNOPSIS
    Optional Authenticode signing helper for lab demos and enterprise deployment.

.DESCRIPTION
    Creates a self-signed code-signing certificate (when -CreateSelfSignedCert is set)
    or uses an existing certificate thumbprint to sign collector\audit.ps1 and/or
    dist\WinDriftAuditor.exe, then prints signature verification status.

    This script is strictly an optional administrator helper under tools\ and is never
    invoked by the read-only auditor itself.
#>

param (
    [switch]$CreateSelfSignedCert,
    [string]$CertThumbprint = '',
    [string]$Subject = 'CN=WinDriftAuditor Lab Code Signing',
    [string[]]$TargetPaths = @('collector\audit.ps1', 'dist\WinDriftAuditor.exe')
)

$ErrorActionPreference = 'Stop'

$cert = $null
if ($CreateSelfSignedCert) {
    Write-Host "Creating self-signed Code Signing certificate in CurrentUser\My: $Subject"
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $Subject `
        -CertStoreLocation 'Cert:\CurrentUser\My' `
        -NotAfter (Get-Date).AddYears(2)
    Write-Host "[OK] Created certificate thumbprint: $($cert.Thumbprint)"
}
elseif ($CertThumbprint) {
    $cert = Get-ChildItem 'Cert:\CurrentUser\My', 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -ieq $CertThumbprint } |
        Select-Object -First 1
    if ($null -eq $cert) {
        throw "Certificate with thumbprint '$CertThumbprint' was not found in My stores."
    }
}
else {
    throw 'Specify either -CreateSelfSignedCert or -CertThumbprint <thumbprint>.'
}

foreach ($path in $TargetPaths) {
    if (-not (Test-Path $path)) {
        Write-Host "[SKIP] File not found: $path"
        continue
    }

    Write-Host "Signing: $path"
    Set-AuthenticodeSignature -FilePath $path -Certificate $cert -HashAlgorithm SHA256 | Out-Null
    $sig = Get-AuthenticodeSignature -FilePath $path
    Write-Host "  Status : $($sig.Status) ($($sig.StatusMessage))"
}

Write-Host ''
Write-Host 'Note: For a self-signed lab cert to show Status=Valid on other PCs, export the'
Write-Host 'public certificate (.cer) and import it into Trusted Root Certification Authorities'
Write-Host 'and Trusted Publishers on your lab machines only.'
