<#
.SYNOPSIS
    Creates and verifies an offline Visual Studio / Build Tools network layout for EndpointOps.

.DESCRIPTION
    Exports or consumes a .vsconfig file covering installed components, verifies the
    Microsoft Authenticode signature of the bootstrapper, builds the layout in a path < 80 chars,
    and runs --verify to confirm all manifests and payloads are intact before deployment.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('BuildTools2026', 'BuildTools2022', 'Auto')]
    [string]$Product = 'Auto',

    [Parameter(Mandatory = $false)]
    [string]$ConfigFile,

    [Parameter(Mandatory = $false)]
    [string]$LayoutPath,

    [Parameter(Mandatory = $false)]
    [string]$BootstrapperPath,

    [Parameter(Mandatory = $false)]
    [string]$Lang = 'en-US',

    [Parameter(Mandatory = $false)]
    [switch]$VerifyOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$KNOWN_BOOTSTRAPPERS = @{
    'BuildTools2026' = @{
        'Url' = 'https://download.visualstudio.microsoft.com/download/pr/e07fb79d-d4ec-45bc-b19d-200bc819ee8d/3b21743cfbd0458e7f4dba87981fb8b99602a974c7439b857878cfa3e9fba5f2/vs_BuildTools.exe'
        'Sha256' = '3B21743CFBD0458E7F4DBA87981FB8B99602A974C7439B857878CFA3E9FBA5F2'
        'DefaultLayoutName' = 'vs-buildtools-18'
    }
    'BuildTools2022' = @{
        'Url' = 'https://download.visualstudio.microsoft.com/download/pr/c95450be-0a45-4779-b142-33f567ccfd6e/68978bb28916156802e60e04c5ee50b94348d802fe151a3ca24433f27984187b/vs_BuildTools.exe'
        'Sha256' = '68978BB28916156802E60E04C5EE50B94348D802FE151A3CA24433F27984187B'
        'DefaultLayoutName' = 'vs-buildtools-17'
    }
}

function Assert-MicrosoftSignature {
    param([Parameter(Mandatory = $true)][string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath)) {
        throw "File not found for signature verification: $FilePath"
    }
    $sig = Get-AuthenticodeSignature -FilePath $FilePath
    if ($sig.Status -ne 'Valid') {
        throw "Authenticode signature verification failed for '$FilePath' with status '$($sig.Status)': $($sig.StatusMessage)"
    }
    $subject = [string]$sig.SignerCertificate.Subject
    if ($subject -notmatch 'CN=Microsoft Corporation') {
        throw "Signer certificate subject '$subject' does not match Microsoft Corporation for '$FilePath'"
    }
}

function Get-VswhereExe {
    $candidates = @(
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe",
        "$env:ProgramFiles\Microsoft Visual Studio\Installer\vswhere.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { return $c }
    }
    return $null
}

# 1. Resolve Product & Configuration
if ($Product -eq 'Auto') {
    $Product = 'BuildTools2026'
}

$productMeta = $KNOWN_BOOTSTRAPPERS[$Product]

if ([string]::IsNullOrWhiteSpace($LayoutPath)) {
    # Default to C:\EndpointOpsLayouts\<name> (under 80 chars)
    $LayoutPath = "C:\EndpointOpsLayouts\$($productMeta.DefaultLayoutName)"
}

# Check path length: Microsoft Visual Studio Installer hard requirement (< 80 chars)
if ($LayoutPath.Length -ge 80) {
    throw "The layout directory path '$LayoutPath' is $($LayoutPath.Length) characters. Microsoft Visual Studio Installer requires layout paths to be strictly under 80 characters."
}

if ($VerifyOnly) {
    Write-Host "Verifying layout at '$LayoutPath'..." -ForegroundColor Cyan
    $setupExe = Join-Path $LayoutPath 'vs_setup.exe'
    if (-not (Test-Path -LiteralPath $setupExe)) {
        throw "vs_setup.exe not found in layout directory '$LayoutPath'"
    }
    Assert-MicrosoftSignature -FilePath $setupExe
    $proc = Start-Process -FilePath $setupExe -ArgumentList "--layout `"$LayoutPath`" --verify --quiet --wait" -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
        throw "Layout verification failed with exit code $($proc.ExitCode). Manifest or payloads may be corrupt or tampered."
    }
    Write-Host "Layout at '$LayoutPath' verified successfully (exit code 0)." -ForegroundColor Green
    return
}

# Resolve or export .vsconfig
if ([string]::IsNullOrWhiteSpace($ConfigFile)) {
    $vswhere = Get-VswhereExe
    $setupExe = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\setup.exe"
    if ($vswhere -and (Test-Path $setupExe)) {
        Write-Host "No --ConfigFile specified; attempting to export configuration from installed $Product..." -ForegroundColor Cyan
        $targetVersion = if ($Product -eq 'BuildTools2026') { '[18.0,19.0)' } else { '[17.0,18.0)' }
        $vswhereJson = & $vswhere -all -products * -version $targetVersion -format json | ConvertFrom-Json
        if ($vswhereJson -and $vswhereJson.Count -gt 0) {
            $instPath = $vswhereJson[0].installationPath
            $tempConfig = Join-Path $env:TEMP ("vsconfig-{0}-{1}.vsconfig" -f $Product, (Get-Date -Format 'yyyyMMddHHmmss'))
            Write-Host "Exporting configuration from '$instPath' to '$tempConfig'..."
            $exportProc = Start-Process -FilePath $setupExe -ArgumentList "export --installPath `"$instPath`" --config `"$tempConfig`" --passive" -Wait -PassThru
            if ($exportProc.ExitCode -eq 0 -and (Test-Path -LiteralPath $tempConfig)) {
                $ConfigFile = $tempConfig
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($ConfigFile)) {
        throw "No -ConfigFile supplied and could not automatically export .vsconfig from an installed instance."
    }
}

if (-not (Test-Path -LiteralPath $ConfigFile)) {
    throw "Configuration file not found: $ConfigFile"
}

# Resolve or download bootstrapper
if ([string]::IsNullOrWhiteSpace($BootstrapperPath)) {
    $tempBootstrapper = Join-Path $env:TEMP ("vs_BuildTools_{0}.exe" -f $Product)
    if (-not (Test-Path -LiteralPath $tempBootstrapper)) {
        Write-Host "Downloading $Product bootstrapper from Microsoft..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri $productMeta.Url -OutFile $tempBootstrapper -UseBasicParsing
    }
    $BootstrapperPath = $tempBootstrapper
}

Write-Host "Verifying bootstrapper Authenticode signature..." -ForegroundColor Cyan
Assert-MicrosoftSignature -FilePath $BootstrapperPath

$actualHash = (Get-FileHash -Path $BootstrapperPath -Algorithm SHA256).Hash
if ($productMeta.Sha256 -and $actualHash -ne $productMeta.Sha256) {
    Write-Warning "Bootstrapper SHA256 ($actualHash) differs from pinned reference ($($productMeta.Sha256)). Validating Authenticode signature..."
    Assert-MicrosoftSignature -FilePath $BootstrapperPath
}

if (-not (Test-Path -LiteralPath $LayoutPath)) {
    New-Item -ItemType Directory -Path $LayoutPath -Force | Out-Null
}

Write-Host "Building Visual Studio layout at '$LayoutPath'..." -ForegroundColor Cyan
$layoutArgs = "--layout `"$LayoutPath`" --config `"$ConfigFile`" --lang $Lang --quiet --wait"
$layoutProc = Start-Process -FilePath $BootstrapperPath -ArgumentList $layoutArgs -Wait -PassThru
if ($layoutProc.ExitCode -ne 0) {
    throw "Layout build failed with exit code $($layoutProc.ExitCode)"
}

Write-Host "Running cryptographic integrity verification on the generated layout..." -ForegroundColor Cyan
$vsSetup = Join-Path $LayoutPath 'vs_setup.exe'
Assert-MicrosoftSignature -FilePath $vsSetup
$verifyProc = Start-Process -FilePath $vsSetup -ArgumentList "--layout `"$LayoutPath`" --verify --quiet --wait" -Wait -PassThru
if ($verifyProc.ExitCode -ne 0) {
    throw "Layout integrity check failed with exit code $($verifyProc.ExitCode)"
}

$files = Get-ChildItem -Path $LayoutPath -Recurse -File
$totalBytes = ($files | Measure-Object -Property Length -Sum).Sum
$totalMB = [math]::Round($totalBytes / 1MB, 2)

Write-Host "Layout build complete and verified successfully." -ForegroundColor Green
Write-Host "  Directory : $LayoutPath"
Write-Host "  Files     : $($files.Count)"
Write-Host "  Total Size: $totalMB MB"
Write-Host ""
Write-Host "To deploy to an EndpointOps Proxy/Cache node:"
Write-Host "  Copy '$LayoutPath' to the node under /var/cache/endpointops-proxy-cache/layouts/$($productMeta.DefaultLayoutName)/"
Write-Host "  Ensure files are owned by the cache service and readable by the proxy-cache daemon."

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDxSZ2PtpNTML7V
# 9Jlkk+FML8AwaJoYkoMEYePbx7PFyaCCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
# jkwDd9Ji2oERMA0GCSqGSIb3DQEBCwUAMCMxITAfBgNVBAMMGEVuZHBvaW50T3Bz
# IENvZGUgU2lnbmluZzAeFw0yNjA3MTgxNzM2NTRaFw0zMTA3MTgxNzQ2NTRaMCMx
# ITAfBgNVBAMMGEVuZHBvaW50T3BzIENvZGUgU2lnbmluZzCCASIwDQYJKoZIhvcN
# AQEBBQADggEPADCCAQoCggEBAON/nh5fXUEJSdYFwVxQmTb6AIoJ+fWwHGVCEtXb
# fxqc+6QRwt61tyAUMsaY43WEcWeyVexk2hAXG/WGuBiujFbu8rKYjuJGiQoGQdjm
# ofwReaP6OCaGSGvyU/pt5LTZTgiCv8LN00TaNo+4goIuGN9n29qQQCsJe4tJHYuX
# 8qnsl9SKWa0MCrCK2j/1recJtJVewEm0YwDyEVOWjsCK33pssD6QFIHb7lyqXWJg
# 6wZIJK+SXB3BePXIflwgyY8Z0Q1zzGW6tlTU0dwUQpqD295neXMXHVNER4IeIATJ
# j3GcoshTrJRiYID7Irv173bcghX2iWeT6mEgyqYNifkbztkCAwEAAaNGMEQwDgYD
# VR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMDMB0GA1UdDgQWBBQo14gc
# ocyiw/wTaxorIGTmX53ipTANBgkqhkiG9w0BAQsFAAOCAQEAs0VsZU5sOASGe3Ek
# xKbGprT8xiXMrl7VUJ2r6f35s6ffxzARX1c2c+XCI4hYb8f1tMet5i5Wrfa/YuJd
# 4zpI7JADdUNhCZE6/5uUZWLUqC/4HzPn8jh5yuo1cGau3kLqBGUwynzfDI7s+KN5
# l7J1gQY89tvckM0bRUOSilw6OsW0EU6qkoeqhtjHv7HrQIEpmcdHzhH6KhyMYuQt
# Lu64g79glhTAu74B3h4QPbxkmmz4Wx2c31Tcu2wSW1qgQUVTTXRvuPki+++QD4KE
# mFHfgrHTyrkQgNca5mar/jpgeGfCYiRxEJgikpdR3oa4vQX3w/wbv6hQe49e7JIZ
# cl+KIzGCAekwggHlAgEBMDcwIzEhMB8GA1UEAwwYRW5kcG9pbnRPcHMgQ29kZSBT
# aWduaW5nAhAd3AO4yQeWjkwDd9Ji2oERMA0GCWCGSAFlAwQCAQUAoIGEMBgGCisG
# AQQBgjcCAQwxCjAIoAKAAKECgAAwGQYJKoZIhvcNAQkDMQwGCisGAQQBgjcCAQQw
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIChJ
# 6bZSsQS8qXYdNkdGlnlvBs2xCRrDPpGDFZ6BqUWzMA0GCSqGSIb3DQEBAQUABIIB
# AFm46qF/DhPcux60zC6RvmCxqH5J57/SHFomx0EjnK5ARPRCdfl9dml/lE+88nBv
# CrD07SaoHtUKlgfHU4EDIWD61LfDxZqzMPr4qjkvqgfr4YRErQU8ezODTr6JPn4b
# ZapeF+dq6mz6TctIxeuCq9hCqFVQ9moH1jMFHZqJKB5uu9SYlmELhf1Bk1iQ7qON
# c1bbq7AmT+3l8mZ3s1n9Nu9bAm0/xSKBZpTGgyZJk3pIU7AbYK/YNnfRA50XOIcD
# rCo3SPgZ/SvjKU/ophiO3r2RM8vIFypOhTC0oI+H8v4OyoKOLokGNKfTdmh4sHWu
# J0yGhULdbWFCipysHX+hBSk=
# SIG # End signature block
