#requires -version 5.1
<#
Install-EndpointOpsStandardLocalUpdater.ps1

Deploys the full EndpointOps updater (EndpointOps.ps1) onto a standalone
Standard endpoint so the tray companion / user prompt "Update" button
actually applies WinGet updates and reports results to the Standard server.

What it does:
1. Copies the updater, manifest, prompt script, agent script, and task
   installers from the toolkit checkout into the Standard agent install root.
2. Installs EndpointOps.config.json from the standard-local example
   (kept if one already exists, unless -Force).
3. Optionally writes C:\ProgramData\EndpointOps\local-security-policy.json
   with signing NOT required (-AllowUnsignedConfig). Only use this for
   pilot/test endpoints; production should sign the config and CSVs.
4. Registers the main \EndpointOps\EndpointOps updater task (SYSTEM, daily)
   and the \EndpointOps\EndpointOpsPromptRequestProcessor task (SYSTEM,
   15-minute interval) with standard-user start rights so the tray/prompt
   can signal it immediately after the user approves updates.

Run from an elevated PowerShell prompt.
#>
[CmdletBinding()]
param(
    [string]$InstallRoot = "$env:ProgramData\EndpointOpsStandard",
    [switch]$AllowUnsignedConfig,
    [switch]$Force
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This installer must run from an elevated PowerShell prompt.'
}

$scriptDir = Split-Path -Parent $PSCommandPath
$repoRoot = Split-Path -Parent (Split-Path -Parent $scriptDir)

$toolkitFiles = @(
    'EndpointOps.ps1',
    'EndpointOps.manifest.json',
    'EndpointOpsUserPrompt.ps1',
    'Install-EndpointOpsScheduledTask.ps1',
    'Install-EndpointOpsRequestProcessorTask.ps1'
)
foreach ($name in $toolkitFiles) {
    $src = Join-Path $repoRoot $name
    if (-not (Test-Path -LiteralPath $src)) { throw "Toolkit file not found: $src" }
}

if (-not (Test-Path -LiteralPath $InstallRoot)) { New-Item -Path $InstallRoot -ItemType Directory -Force | Out-Null }
foreach ($name in $toolkitFiles) {
    Copy-Item -LiteralPath (Join-Path $repoRoot $name) -Destination (Join-Path $InstallRoot $name) -Force
    Write-Host "Copied $name -> $InstallRoot"
}

# Refresh the Standard agent itself so tray-config regeneration picks up the current settings.
$agentSrc = Join-Path $scriptDir 'EndpointOpsStandardAgent.ps1'
if (Test-Path -LiteralPath $agentSrc) {
    Copy-Item -LiteralPath $agentSrc -Destination (Join-Path $InstallRoot 'EndpointOpsStandardAgent.ps1') -Force
    Write-Host "Copied EndpointOpsStandardAgent.ps1 -> $InstallRoot"
}

$configDst = Join-Path $InstallRoot 'EndpointOps.config.json'
$configSrc = Join-Path $scriptDir 'EndpointOps.standard-local.config.example.json'
if ((Test-Path -LiteralPath $configDst) -and -not $Force) {
    Write-Host "Keeping existing $configDst (use -Force to replace)." -ForegroundColor Yellow
} else {
    Copy-Item -LiteralPath $configSrc -Destination $configDst -Force
    Write-Host "Installed updater config: $configDst"
}

$queueDir = Join-Path $InstallRoot 'UserPromptRequests'
if (-not (Test-Path -LiteralPath $queueDir)) { New-Item -Path $queueDir -ItemType Directory -Force | Out-Null }

if ($AllowUnsignedConfig) {
    $policyDir = Join-Path $env:ProgramData 'EndpointOps'
    $policyPath = Join-Path $policyDir 'local-security-policy.json'
    if ((Test-Path -LiteralPath $policyPath) -and -not $Force) {
        Write-Host "Keeping existing $policyPath (use -Force to replace)." -ForegroundColor Yellow
    } else {
        if (-not (Test-Path -LiteralPath $policyDir)) { New-Item -Path $policyDir -ItemType Directory -Force | Out-Null }
        [ordered]@{
            RequireSignedConfig = $false
            RequireSignedRequiredFilesManifest = $false
            RequireSignedComplianceCsv = $false
        } | ConvertTo-Json | Set-Content -LiteralPath $policyPath -Encoding UTF8
        Write-Host "WARNING: wrote $policyPath with signing NOT required. Pilot/test use only; sign configs for production." -ForegroundColor Yellow
    }
}

$manifestPath = Join-Path $InstallRoot 'EndpointOps.manifest.json'
$updaterPath = Join-Path $InstallRoot 'EndpointOps.ps1'

& (Join-Path $InstallRoot 'Install-EndpointOpsScheduledTask.ps1') -ManifestPath $manifestPath -ConfigPath $configDst -UpdaterPath $updaterPath
& (Join-Path $InstallRoot 'Install-EndpointOpsRequestProcessorTask.ps1') -ManifestPath $manifestPath -ConfigPath $configDst -UpdaterPath $updaterPath

Write-Host ''
Write-Host 'Local updater deployment complete.' -ForegroundColor Green
Write-Host 'Flow: tray/prompt Update click -> request queued -> EndpointOpsPromptRequestProcessor validates it (runs on its interval, every 15 min by default; standard users cannot start it) -> one-shot elevated EndpointOps run ~1 min later -> winget upgrade --all (silent) -> results reported to the Standard server.'

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBUcj5cRvkABfGC
# XY3Hlupz94xRJXoeoq0uVKPh2ZcOLKCCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEILBA
# d85rGIQa17UkgiinBgOCaGwnkqNpzS/7NereOjGDMA0GCSqGSIb3DQEBAQUABIIB
# ADeERYxOKJvbSHF8W/yGVvz7hRUabA39/IFVn3kQbnMXHQE/x+LPMF9FdBp61Xws
# M1wSxH8rHwP8KGPAD84APLrRc3OcL+9D/oEYEpdIajycGuDQ2ORqpY3QjvxUZJ6z
# jTwfsFfQEFYL4wPuDK9ZVkgScxwBHnUadnWGv3J2yCgd1dRiatv06Kcx5/IX0Ony
# GynGQFjcph5iS178C6rNbkB3SSq2f6UUvh1dY9lccLovQUQxe8BnNhU6CLSLhDpC
# Xpg1Cei2LwVGmfxwhX+HJAw4ej9KYa+EOmU+YK5tcfm4HzH7OtwSvzm+mlEaTVVA
# 4AToPIHGs12/NdkO4u307m8=
# SIG # End signature block
