#requires -version 5.1
<#
Install-EndpointOpsScheduledTask.ps1

Creates or replaces the Scheduled Task that runs the UPDATER.
Reads non-secret task settings from the configured JSON config.

The script can discover renamed toolkit files from EndpointOps.manifest.json.
For a gMSA, set ScheduledTask.RunAsAccount to something like DOMAIN\gmsaEndpointOps$.
For a normal domain service account, use -PromptForPassword so the password is entered interactively
and stored by Windows Task Scheduler, not in this script or config file.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$ManifestPath,
    [string]$ConfigPath,
    [string]$UpdaterPath,
    [switch]$PromptForPassword,
    [switch]$DryRunUpdater
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'


function Resolve-ToolkitRoot {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { return $PSScriptRoot }
    if (-not [string]::IsNullOrWhiteSpace($PSCommandPath)) { return (Split-Path -Parent $PSCommandPath) }
    $invocationPath = $MyInvocation.MyCommand.Path
    if (-not [string]::IsNullOrWhiteSpace($invocationPath)) { return (Split-Path -Parent $invocationPath) }
    return (Get-Location).ProviderPath
}

$Script:ToolkitRoot = Resolve-ToolkitRoot
if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    $ManifestPath = Join-Path $Script:ToolkitRoot 'EndpointOps.manifest.json'
}

function Read-JsonFile {
    param([Parameter(Mandatory)][string]$Path)
    return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json)
}

function New-DefaultManifest {
    return [pscustomobject]@{
        SchemaVersion = '12.26.07.0.7'
        FileNames = [pscustomobject]@{
            ConfigFile = 'EndpointOps.config.json'
            UpdaterScript = 'EndpointOps.ps1'
        }
    }
}

function Load-ManifestOrDefault {
    param([Parameter(Mandatory)][string]$Path)
    if (Test-Path -LiteralPath $Path) { return (Read-JsonFile -Path $Path) }
    return (New-DefaultManifest)
}

function Get-ManifestFileName {
    param($Manifest, [string]$Name, [string]$Default)
    if ($Manifest -and $Manifest.PSObject.Properties.Name -contains 'FileNames' -and $Manifest.FileNames.PSObject.Properties.Name -contains $Name) {
        $value = [string]$Manifest.FileNames.$Name
        if (-not [string]::IsNullOrWhiteSpace($value)) { return $value }
    }
    return $Default
}

function Get-Prop {
    param($Object, [string]$Name, $Default)
    if ($Object -and $Object.PSObject.Properties.Name -contains $Name -and $null -ne $Object.$Name -and -not [string]::IsNullOrWhiteSpace([string]$Object.$Name)) {
        return $Object.$Name
    }
    return $Default
}

function ConvertTo-BoundedInt {
    param($Value, [int]$Default, [int]$Minimum, [int]$Maximum)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $Default }
    try { $number = [int]$Value } catch { $number = $Default }
    if ($number -lt $Minimum) { return $Minimum }
    if ($number -gt $Maximum) { return $Maximum }
    return $number
}

function Assert-PathIsAdminOnlyWritable {
    # Requires every Allow ACE that grants a write-capable right to belong to SYSTEM or BUILTIN\Administrators,
    # checked by SID. Fails closed if a principal cannot be resolved to a SID.
    param([Parameter(Mandatory)][string]$Path)
    $trustedSids = @('S-1-5-18', 'S-1-5-32-544')  # NT AUTHORITY\SYSTEM, BUILTIN\Administrators
    $resolved = (Resolve-Path -LiteralPath $Path).ProviderPath
    $acl = Get-Acl -LiteralPath $resolved
    # Built from the individual write-capable bits: the Modify/Write/FullControl enums also carry the
    # Synchronize bit that read-only grants carry too.
    $writeRights = [System.Security.AccessControl.FileSystemRights]::WriteData -bor `
        [System.Security.AccessControl.FileSystemRights]::AppendData -bor `
        [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor `
        [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor `
        [System.Security.AccessControl.FileSystemRights]::Delete -bor `
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor `
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor `
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership
    foreach ($rule in $acl.Access) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        if (-not ([int]$rule.FileSystemRights -band [int]$writeRights)) { continue }
        try {
            if ($rule.IdentityReference -is [System.Security.Principal.SecurityIdentifier]) {
                $sidValue = $rule.IdentityReference.Value
            } else {
                $sidValue = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
            }
        } catch {
            throw "Refusing to register a scheduled task pointing at '$resolved': could not resolve ACL principal '$($rule.IdentityReference)' to a SID to verify it is SYSTEM/Administrators-only -- failing closed rather than assuming it is safe."
        }
        if ($trustedSids -notcontains $sidValue) {
            throw "Refusing to register a scheduled task pointing at '$resolved': principal '$($rule.IdentityReference)' ($sidValue) has write access, and only SYSTEM/Administrators may -- a writable path here could be used to hijack the elevated scheduled task."
        }
    }
}

function New-EndpointOpsScheduledTaskPrincipal {
    param([Parameter(Mandatory)][string]$RunAs, [Parameter(Mandatory)][string]$RunLevel)
    $normalized = $RunAs.Trim()
    switch -Regex ($normalized.ToUpperInvariant()) {
        '^(SYSTEM|NT AUTHORITY\\SYSTEM|LOCAL SYSTEM)$' { return New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel $RunLevel }
        '^(LOCAL SERVICE|NT AUTHORITY\\LOCAL SERVICE)$' { return New-ScheduledTaskPrincipal -UserId 'LOCAL SERVICE' -LogonType ServiceAccount -RunLevel $RunLevel }
        '^(NETWORK SERVICE|NT AUTHORITY\\NETWORK SERVICE)$' { return New-ScheduledTaskPrincipal -UserId 'NETWORK SERVICE' -LogonType ServiceAccount -RunLevel $RunLevel }
        '\$$' { return New-ScheduledTaskPrincipal -UserId $normalized -LogonType Password -RunLevel $RunLevel } # gMSA
        default { return New-ScheduledTaskPrincipal -UserId $normalized -LogonType Password -RunLevel $RunLevel }
    }
}

$manifest = Load-ManifestOrDefault -Path $ManifestPath
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $Script:ToolkitRoot (Get-ManifestFileName -Manifest $manifest -Name 'ConfigFile' -Default 'EndpointOps.config.json')
}
if ([string]::IsNullOrWhiteSpace($UpdaterPath)) {
    $UpdaterPath = Join-Path $Script:ToolkitRoot (Get-ManifestFileName -Manifest $manifest -Name 'UpdaterScript' -Default 'EndpointOps.ps1')
}

if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "Config not found: $ConfigPath" }
if (-not (Test-Path -LiteralPath $UpdaterPath)) { throw "Updater not found: $UpdaterPath" }

Assert-PathIsAdminOnlyWritable -Path $Script:ToolkitRoot
Assert-PathIsAdminOnlyWritable -Path $UpdaterPath
Assert-PathIsAdminOnlyWritable -Path $ConfigPath
if (Test-Path -LiteralPath $ManifestPath) { Assert-PathIsAdminOnlyWritable -Path $ManifestPath }

$config = Read-JsonFile -Path $ConfigPath

$taskName = [string]$config.ScheduledTask.TaskName
$taskPath = [string]$config.ScheduledTask.TaskPath
$runAs = [string]$config.ScheduledTask.RunAsAccount
$runLevel = if ([bool]$config.ScheduledTask.RunLevelHighest) { 'Highest' } else { 'Limited' }

if ([string]::IsNullOrWhiteSpace($taskName)) { throw 'ScheduledTask.TaskName is blank.' }
if ([string]::IsNullOrWhiteSpace($runAs)) { throw 'ScheduledTask.RunAsAccount is blank.' }

$psExe = [string]$config.PowerShell.Executable
if ([string]::IsNullOrWhiteSpace($psExe)) { $psExe = 'powershell.exe' }

$psArgs = New-Object System.Collections.Generic.List[string]
if ($config.PowerShell.NoProfile) { [void]$psArgs.Add('-NoProfile') }
if ($config.PowerShell.ExecutionPolicyBypass) { [void]$psArgs.Add('-ExecutionPolicy'); [void]$psArgs.Add('Bypass') }
[void]$psArgs.Add('-File')
[void]$psArgs.Add(('"{0}"' -f $UpdaterPath))
[void]$psArgs.Add('-ManifestPath')
[void]$psArgs.Add(('"{0}"' -f $ManifestPath))
[void]$psArgs.Add('-ConfigPath')
[void]$psArgs.Add(('"{0}"' -f $ConfigPath))
if ($DryRunUpdater) { [void]$psArgs.Add('-DryRun') }

$action = New-ScheduledTaskAction -Execute $psExe -Argument ($psArgs -join ' ')

function Get-ValidatedTriggerType {
    # Manual is the one value that means no schedule; any other unrecognised value is rejected.
    param($ScheduledTaskConfig)
    $value = ([string]$ScheduledTaskConfig.Trigger).Trim().ToLowerInvariant()
    if (@('daily', 'atlogon', 'manual') -notcontains $value) {
        throw "ScheduledTask.Trigger '$($ScheduledTaskConfig.Trigger)' is not recognised. Use Daily, AtLogon or Manual; refusing to register a task that would never run."
    }
    return $value
}

$triggers = @()
$triggerType = Get-ValidatedTriggerType -ScheduledTaskConfig $config.ScheduledTask
if ($triggerType -eq 'daily') {
    $dailyTime = [string]$config.ScheduledTask.DailyTime
    if ([string]::IsNullOrWhiteSpace($dailyTime)) { $dailyTime = '03:00' }
    $parts = $dailyTime.Split(':')
    $at = (Get-Date).Date.AddHours([int]$parts[0]).AddMinutes([int]$parts[1])
    # RandomDelay spreads runs across the window. Not applied to AtLogon, which has no RandomDelay.
    $triggers += New-ScheduledTaskTrigger -Daily -At $at -RandomDelay (New-TimeSpan -Minutes 15)
}
if ($triggerType -eq 'atlogon' -or [bool]$config.ScheduledTask.AtLogon) {
    $triggers += New-ScheduledTaskTrigger -AtLogOn
}

$settings = New-ScheduledTaskSettingsSet `
    -Compatibility Win8 `
    -MultipleInstances IgnoreNew `
    -StartWhenAvailable `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Minutes (ConvertTo-BoundedInt -Value (Get-Prop $config.ScheduledTask 'ExecutionTimeLimitMinutes' 240) -Default 240 -Minimum 15 -Maximum 1440))

$taskParams = @{
    TaskName = $taskName
    TaskPath = $taskPath
    Action   = $action
    Settings = $settings
    Force    = $true
}
if ($triggers.Count -gt 0) { $taskParams.Trigger = $triggers }

if ($PromptForPassword) {
    $credential = Get-Credential -UserName $runAs -Message 'Enter the service account password for the scheduled task. It will not be written to the config file.'
    $taskParams.User = $credential.UserName
    $taskParams.Password = $credential.GetNetworkCredential().Password
    $taskParams.RunLevel = $runLevel
    Register-ScheduledTask @taskParams | Out-Null
} else {
    $principal = New-EndpointOpsScheduledTaskPrincipal -RunAs $runAs -RunLevel $runLevel
    $taskParams.Principal = $principal
    Register-ScheduledTask @taskParams | Out-Null
}

Write-Host "Scheduled task installed: $taskPath$taskName" -ForegroundColor Green
Write-Host "Action: $psExe $($psArgs -join ' ')"
Write-Host 'No password was written to the JSON config, manifest, or scripts.' -ForegroundColor Green

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCToYNHXepmQvwl
# u8murwfg4CrNkTn96bVVJO/ZzuAugaCCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIMwF
# +jfCE8Ld10p9gPokNADtTX/qbV3rwTd6ysl/h3ZuMA0GCSqGSIb3DQEBAQUABIIB
# ACClgRdKXCx1KEYFoaPH86nxX5/t8xX6Uf+RVgLOBbEy2a0WHWM3aNj7S5cZQ5UZ
# djC6iiL421OxXqKkcunFUp1N0/dEDok96jlDtVagdahVp599iNrAxzty75u9Bu8F
# YRIj0+Qt7Xfc+m+AvCU9UEN2oo6A1YZmxOU7qGukDIP7MQLRjo2sqrzddUQZbZnB
# lDn2qtSZ2lQz2J6J9jQ+wflYt9vsLMXxN6qsmr59LVIzfhGmqDYqeohEHlxJtMxS
# 8Kb5obfRsvRWRCwjbG/g2Zu3lg/cEI+iuh16CS9IiEqyinZ6k7VCi/nimwaGWINw
# Q0ls+7KmUJ1hbk1jaYUXpQ0=
# SIG # End signature block
