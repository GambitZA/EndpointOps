# EndpointOps Standard endpoint repair helper
#
# Re-runs the Standard installer from an enrollment package you already
# downloaded, to fix scheduled-task/identity issues on an existing endpoint
# without re-enrolling it. The package itself must come from the
# Core's Deploy Agents tab (Download package) -- there is no static,
# anonymously-downloadable package file to fetch here: enrollment packages
# are generated per-token by an admin-authenticated API call
# (/api/admin/standard/enrollment-package), the same way a first-time
# deployment gets one.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ServerUrl,

    [Parameter(Mandatory = $true)]
    [string]$PackagePath,

    # Passed through to the installer so it configures the endpoint's own
    # ongoing check-in behavior to match; this script makes no network
    # requests of its own, so there is nothing here for it to gate.
    [switch]$AllowSelfSignedCertificate,

    # Off by default. Set only for a genuine unsigned development build of the
    # installer; a deliberate, visible opt-out.
    [switch]$AllowUnsignedDevBuild
)

$ErrorActionPreference = 'Stop'

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this repair helper from an elevated Administrator PowerShell window.'
    }
}

function Test-InstallerSignatureTrusted {
    # Pins the signature to the CN=EndpointOps Code Signing subject, the stable
    # identity of the code-signing cert across rotations, rather than accepting any
    # certificate that chains to a trusted root. The installer is run with
    # -ExecutionPolicy Bypass, so this is the only signature enforcement.
    param([Parameter(Mandatory)][string]$Path)
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid') { return $false }
    if (-not $signature.SignerCertificate) { return $false }
    return ($signature.SignerCertificate.Subject -eq 'CN=EndpointOps Code Signing')
}

function Show-TaskInfo {
    param([string]$TaskPath,[string]$TaskName)
    try {
        $task = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop
        $info = Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop
        [pscustomobject]@{
            TaskPath = $task.TaskPath
            TaskName = $task.TaskName
            State = $task.State
            LastRunTime = $info.LastRunTime
            LastTaskResult = $info.LastTaskResult
            NextRunTime = $info.NextRunTime
            Action = (($task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ')
        }
    } catch {
        [pscustomobject]@{
            TaskPath = $TaskPath
            TaskName = $TaskName
            State = 'NotFound'
            LastRunTime = $null
            LastTaskResult = $null
            NextRunTime = $null
            Action = $_.Exception.Message
        }
    }
}

Assert-Admin

$server = $ServerUrl.TrimEnd('/')

if (-not (Test-Path -LiteralPath $PackagePath)) {
    throw "Package not found: $PackagePath. Generate one from Core's Deploy Agents tab (Download package) and pass its path here with -PackagePath."
}

$workDir = Join-Path $env:TEMP ('EndpointOpsStandardRepair-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $workDir -Force | Out-Null

try {
Write-Host "EndpointOps Standard endpoint repair"
Write-Host "Server: $server"
Write-Host "Package: $PackagePath"
Write-Host ''
Write-Host 'Existing Endpoint tasks:'
Get-ScheduledTask | Where-Object { $_.TaskPath -like '*Endpoint*' -or $_.TaskName -like '*Endpoint*' } |
    Select-Object TaskPath,TaskName,State |
    Format-Table -AutoSize

Write-Host ''
Write-Host "Expanding package to $workDir"
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::ExtractToDirectory($PackagePath, $workDir)

$installer = Join-Path $workDir 'Standard\windows\Install-EndpointOpsStandardAgent.ps1'
if (-not (Test-Path -LiteralPath $installer)) {
    throw "Installer not found in package: $installer"
}

$installerTrusted = Test-InstallerSignatureTrusted -Path $installer
if (-not $installerTrusted -and -not $AllowUnsignedDevBuild) {
    throw "Refusing to run the extracted installer at '$installer': it is not Authenticode-signed by the EndpointOps Code Signing certificate. If this is a genuine unsigned development build, re-run with -AllowUnsignedDevBuild (see SETUP-GUIDE.md)."
}

Write-Host 'Running EndpointOps Standard installer. Existing EndpointUpdater identity will be preserved when present.'
$powershellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$execPolicy = if ($installerTrusted) { 'AllSigned' } else { 'Bypass' }
$installerArgs = [System.Collections.Generic.List[string]]::new()
foreach ($item in @('-NoProfile','-ExecutionPolicy',$execPolicy,'-File',$installer,'-ServerUrl',$server)) { [void]$installerArgs.Add($item) }
if ($AllowSelfSignedCertificate) { [void]$installerArgs.Add('-AllowSelfSignedCertificate') }
& $powershellExe @($installerArgs.ToArray())
if ($LASTEXITCODE -ne 0) {
    throw "EndpointOps Standard installer failed with exit code $LASTEXITCODE."
}

Write-Host ''
Write-Host 'Starting new EndpointOps task.'
Start-ScheduledTask -TaskPath '\EndpointOps\' -TaskName 'EndpointOpsStandardAgent'
Start-Sleep -Seconds 8

Write-Host ''
Write-Host 'New task status:'
Show-TaskInfo -TaskPath '\EndpointOps\' -TaskName 'EndpointOpsStandardAgent' | Format-List *

Write-Host ''
Write-Host 'Old task status after repair:'
Show-TaskInfo -TaskPath '\EndpointUpdater\' -TaskName 'EndpointUpdaterWorkgroupAgent' | Format-List *

$log = Join-Path $env:ProgramData 'EndpointOpsStandard\Logs\EndpointOpsStandardAgent.log'
if (Test-Path -LiteralPath $log) {
    Write-Host ''
    Write-Host "Last EndpointOps agent log lines from $log"
    Get-Content -LiteralPath $log -Tail 80
}

Write-Host ''
Write-Host 'Repair helper completed.'
} finally {
    # The extracted package carries this endpoint's enrollment material; it must not outlive the run,
    # whether the installer succeeded or threw.
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
}

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCChs0+R+GaTNTPE
# /EjcDMVm5QCx6r3KNZqaSGCeH7pCp6CCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIK0i
# NtYrOUFDdfgra60tDtnxaNudZrgHNtSqsDbgzfmYMA0GCSqGSIb3DQEBAQUABIIB
# AMEhe3FjyAKCZR9JVniVteRwS7UlEHudnUXx6fjv0G/LUtjFSzM9yhVidNk8nl2Y
# IZjPR7OI1L/eYL20hS2QHqfi4L8F0FWyBT6Kpk6CJU6AjTgfIhyB/hVnnQBxRBMg
# A9c9uWTkj4z6MlaIl5r2zqJgNiYiwQj7T2qrJC36zrVLb2C4AH3yVx4XeR2Ci8Er
# L9OayETxkbkm+VDv0Mgx4OilpVghlMJBgToLtskUPiZBFiXRho+JCWu2AL0/QaSx
# b/rWK4FdX1A/6E1K585yqm74cdF3upToEd+EFqFd9QztvdMVXBgt0rYlQITZvWo1
# lnvbGz0ZZ8js68iCt6w61GI=
# SIG # End signature block
