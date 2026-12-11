# EndpointOps Standard agent uninstaller
#
# Removes every artifact a Windows Standard agent install leaves on this
# machine: the agent + Tray Companion scheduled tasks, the Tray Companion's
# HKLM Run-key fallback and common Startup shortcut, the machine-wide install
# root (agent script, config, logs, state), and the per-user Tray Companion
# state under %LOCALAPPDATA%. Mirrors exactly what the agent's own
# server-triggered self-uninstall does (New-AgentSelfUninstallPlan in
# EndpointOpsStandardAgent.ps1) so there is a no-agent-required equivalent
# for a machine that was never enrolled, is unreachable, or you just want to
# wipe locally without going through the server.
#
# Usage (elevated PowerShell):
#   .\Uninstall-EndpointOpsStandardAgent.ps1
#   .\Uninstall-EndpointOpsStandardAgent.ps1 -WhatIf        # preview only, changes nothing
#   .\Uninstall-EndpointOpsStandardAgent.ps1 -AllUserProfiles  # also clean other users' LOCALAPPDATA state
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    # By default only the current user's %LOCALAPPDATA%\EndpointOps (Tray
    # Companion log/icon cache) is cleaned, since that's the profile that was
    # actually running the tray. Pass this to also sweep every other local
    # user profile on this machine for the same folder.
    [switch]$AllUserProfiles
)

$ErrorActionPreference = 'Stop'

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this uninstaller from an elevated Administrator PowerShell window.'
    }
}

function Invoke-Cleanup {
    param([string]$Description, [scriptblock]$Action)
    $result = [pscustomobject]@{ Step = $Description; Outcome = 'Skipped (WhatIf)' }
    if ($PSCmdlet.ShouldProcess($Description, 'Remove')) {
        try {
            & $Action
            $result.Outcome = 'OK'
        } catch {
            $result.Outcome = "FAILED: $($_.Exception.Message)"
        }
    }
    return $result
}

Assert-Admin

$results = [System.Collections.Generic.List[object]]::new()

# EndpointOpsWorkgroupAgent is a legacy task name.
foreach ($taskName in @('EndpointOpsStandardAgent', 'EndpointOpsStandardAgent-PolicyCheck', 'EndpointOpsStandardAgent-Telemetry', 'EndpointOpsWorkgroupAgent', 'EndpointOpsTray')) {
    foreach ($taskPath in @('\EndpointOps\', '\')) {
        $results.Add((Invoke-Cleanup "Scheduled task $taskPath$taskName" {
            $task = Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction SilentlyContinue
            if ($task) {
                Stop-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction SilentlyContinue
                Unregister-ScheduledTask -TaskName $taskName -TaskPath $taskPath -Confirm:$false
            }
        }))
    }
}

# Tasks registered under the original EndpointUpdater identity (for example
# EndpointUpdaterWorkgroupAgent); the installer sweeps the same folder on every reinstall.
$results.Add((Invoke-Cleanup 'Legacy scheduled tasks (\EndpointUpdater\)' {
    $legacy = @(Get-ScheduledTask -TaskPath '\EndpointUpdater\' -ErrorAction SilentlyContinue |
        Where-Object { $_.TaskName -match '^Endpoint(Updater|Ops)' })
    foreach ($task in $legacy) {
        Stop-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Confirm:$false
    }
}))

$results.Add((Invoke-Cleanup 'HKLM Run key fallback (EndpointOpsTray)' {
    $key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
    if (Test-Path -LiteralPath $key) {
        Remove-ItemProperty -LiteralPath $key -Name 'EndpointOpsTray' -ErrorAction SilentlyContinue
    }
}))

$results.Add((Invoke-Cleanup 'Common Startup shortcut (EndpointOpsTray.lnk)' {
    $shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup\EndpointOpsTray.lnk'
    if (Test-Path -LiteralPath $shortcut) {
        Remove-Item -LiteralPath $shortcut -Force
    }
}))

foreach ($rootName in @('EndpointOpsStandard', 'EndpointOpsWorkgroup')) {
    $results.Add((Invoke-Cleanup "Install root (%ProgramData%\$rootName)" {
        $installRoot = Join-Path $env:ProgramData $rootName
        if (Test-Path -LiteralPath $installRoot) {
            Remove-Item -LiteralPath $installRoot -Recurse -Force
        }
    }.GetNewClosure()))
}

$localAppDataTargets = @((Join-Path $env:LOCALAPPDATA 'EndpointOps'))
if ($AllUserProfiles) {
    $localAppDataTargets = @(
        Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName 'AppData\Local\EndpointOps' } |
            Where-Object { Test-Path -LiteralPath $_ }
    )
}
foreach ($path in ($localAppDataTargets | Select-Object -Unique)) {
    $results.Add((Invoke-Cleanup "Tray Companion user state ($path)" {
        Remove-Item -LiteralPath $path -Recurse -Force
    }.GetNewClosure()))
}

Write-Host ''
Write-Host 'EndpointOps Standard agent uninstall summary:'
$results | Format-Table -AutoSize

if (-not $AllUserProfiles) {
    Write-Host ''
    Write-Host 'Note: only cleaned the current user''s Tray Companion state (%LOCALAPPDATA%\EndpointOps). Re-run with -AllUserProfiles to sweep other local profiles on this machine too.' -ForegroundColor Yellow
}

Write-Host ''
Write-Host 'Uninstall complete. This does not remove the endpoint''s record from the server -- retire or delete it from Operate > Endpoint Inventory if it should stop appearing there.'

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDkhKD2MbuQH+Vu
# fF1ttAyRPoHDIljb7QbiODEg7mECaKCCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIKyS
# 7ADURlXCcRrpm54UW8oD4PSbZgQsjHaV58RR3yq8MA0GCSqGSIb3DQEBAQUABIIB
# AM7QPmauJPMC4ADSPJ4t1pYe1TqauXYF7R/fwglrOxbmtGI5odCaY/qBzx/EmVdS
# H9otVcZ9LAK43xd70jkbGpiCIhamLy9eAxqJt+ZmFqIx6hoZaYutT+a8Ir2WiLsi
# +RobPqcMXm8nOZdWHnCeE84WsP+sqhBIzOGjwdqHTWxVS5DtoWoYsESA1LqfKib4
# IyrmvZU7MIZxUpExS/1Aq1NEmxfgLCpaS6Fi9pNDgMkD6Fa/y6at9IZlpy4QTpEg
# XfXtuAQvTVpW1CLDsbP4hBelO81MxnUSgzWUwHPt9Lb8js3PbeJsmtaCNQeQTs0M
# zEFVZEbrboJCaPAsnDrl9pg=
# SIG # End signature block
