#requires -version 5.1
<#
Install-EndpointOpsRequestProcessorTask.ps1

Creates or replaces an elevated scheduled task that processes logged-in user prompt
request files shortly after the user-context prompt task runs. This task runs the
Updater with -ProcessUserPromptRequestsOnly so it commits validated HKLM policy
state and creates temporary one-shot updater tasks without running package updates.
#>
[CmdletBinding()]
param(
    [string]$ManifestPath,
    [string]$ConfigPath,
    [string]$UpdaterPath,
    [switch]$PromptForPassword
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Resolve-ToolkitRoot { if($PSScriptRoot){return $PSScriptRoot}; if($PSCommandPath){return Split-Path -Parent $PSCommandPath}; if($MyInvocation.MyCommand.Path){return Split-Path -Parent $MyInvocation.MyCommand.Path}; return (Get-Location).ProviderPath }
function Read-JsonFile([string]$Path){ Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json }
function Get-Prop($Object,[string]$Name,$Default){ if($Object -and $Object.PSObject.Properties.Name -contains $Name -and $null -ne $Object.$Name -and -not [string]::IsNullOrWhiteSpace([string]$Object.$Name)){return $Object.$Name}; return $Default }
function Get-ManifestFileName($Manifest,[string]$Name,[string]$Default){ if($Manifest -and $Manifest.PSObject.Properties.Name -contains 'FileNames' -and $Manifest.FileNames.PSObject.Properties.Name -contains $Name -and -not [string]::IsNullOrWhiteSpace([string]$Manifest.FileNames.$Name)){return [string]$Manifest.FileNames.$Name}; return $Default }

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
function Assert-PathIsAdminOnlyWritable {
    # The task runs these paths as SYSTEM / RunLevel Highest, so every Allow ACE that
    # grants a write-capable right must belong to SYSTEM or BUILTIN\Administrators
    # (compared by SID). Fails closed if a principal cannot be resolved to a SID.
    # Individual FileSystemRights bits are tested because Modify/Write/FullControl also
    # carry Synchronize, which a read-only grant has too.
    param([Parameter(Mandatory)][string]$Path)
    $trustedSids = @('S-1-5-18', 'S-1-5-32-544')  # NT AUTHORITY\SYSTEM, BUILTIN\Administrators
    $resolved = (Resolve-Path -LiteralPath $Path).ProviderPath
    $acl = Get-Acl -LiteralPath $resolved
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

$root=Resolve-ToolkitRoot
if([string]::IsNullOrWhiteSpace($ManifestPath)){ $ManifestPath=Join-Path $root 'EndpointOps.manifest.json' }
$manifest=if(Test-Path -LiteralPath $ManifestPath){ Read-JsonFile $ManifestPath } else { [pscustomobject]@{FileNames=[pscustomobject]@{ConfigFile='EndpointOps.config.json';UpdaterScript='EndpointOps.ps1'}} }
if([string]::IsNullOrWhiteSpace($ConfigPath)){ $ConfigPath=Join-Path $root (Get-ManifestFileName $manifest 'ConfigFile' 'EndpointOps.config.json') }
if([string]::IsNullOrWhiteSpace($UpdaterPath)){ $UpdaterPath=Join-Path $root (Get-ManifestFileName $manifest 'UpdaterScript' 'EndpointOps.ps1') }
if(-not(Test-Path -LiteralPath $ConfigPath)){ throw "Config not found: $ConfigPath" }
if(-not(Test-Path -LiteralPath $UpdaterPath)){ throw "Updater script not found: $UpdaterPath" }
Assert-PathIsAdminOnlyWritable -Path $root
Assert-PathIsAdminOnlyWritable -Path $UpdaterPath
Assert-PathIsAdminOnlyWritable -Path $ConfigPath
if (Test-Path -LiteralPath $ManifestPath) { Assert-PathIsAdminOnlyWritable -Path $ManifestPath }
$config=Read-JsonFile $ConfigPath
$prompt=$config.UserPrompt
$taskName=[string](Get-Prop $prompt 'RequestProcessorTaskName' 'EndpointOpsPromptRequestProcessor')
$taskPath=[string](Get-Prop $prompt 'RequestProcessorTaskPath' (Get-Prop $config.ScheduledTask 'TaskPath' '\YourOrg\'))
$runAs=[string](Get-Prop $config.ScheduledTask 'RunAsAccount' 'SYSTEM')
$runLevel=if([bool](Get-Prop $config.ScheduledTask 'RunLevelHighest' $true)){'Highest'}else{'Limited'}
$time=[string](Get-Prop $prompt 'RequestProcessorDailyTime' '02:50')
$parts=$time.Split(':'); if($parts.Count -lt 2){ throw "Invalid RequestProcessorDailyTime: $time" }
$at=(Get-Date).Date.AddHours([int]$parts[0]).AddMinutes([int]$parts[1])
$intervalMinutes=[int](Get-Prop $prompt 'RequestProcessorIntervalMinutes' 15)
if($intervalMinutes -lt 0){ throw 'UserPrompt.RequestProcessorIntervalMinutes must be >= 0.' }
$processorAtLogon=$false
if($prompt.PSObject.Properties.Name -contains 'RequestProcessorAtLogon'){ $processorAtLogon=[bool]$prompt.RequestProcessorAtLogon }
elseif($prompt.PSObject.Properties.Name -contains 'PromptAtLogon'){ $processorAtLogon=[bool]$prompt.PromptAtLogon }
$psExe=[string](Get-Prop $config.PowerShell 'Executable' 'powershell.exe')
$args=@()
if([bool](Get-Prop $config.PowerShell 'NoProfile' $true)){ $args += '-NoProfile' }
$args += @('-File', ('"{0}"' -f $UpdaterPath), '-ManifestPath', ('"{0}"' -f $ManifestPath), '-ConfigPath', ('"{0}"' -f $ConfigPath), '-ProcessUserPromptRequestsOnly')
$action=New-ScheduledTaskAction -Execute $psExe -Argument ($args -join ' ')
$triggers=@()
if($intervalMinutes -gt 0){
    $repeatStart=(Get-Date).Date.AddMinutes(1)
    $triggers += New-ScheduledTaskTrigger -Once -At $repeatStart -RepetitionInterval (New-TimeSpan -Minutes $intervalMinutes) -RepetitionDuration (New-TimeSpan -Days 3650)
}
$triggers += New-ScheduledTaskTrigger -Daily -At $at
if($processorAtLogon){ $triggers += New-ScheduledTaskTrigger -AtLogOn }
$executionLimitMinutes=[int](Get-Prop $prompt 'RequestProcessorExecutionTimeLimitMinutes' (Get-Prop $config.ScheduledTask 'ExecutionTimeLimitMinutes' 60))
if($executionLimitMinutes -lt 5){ $executionLimitMinutes=5 }
if($executionLimitMinutes -gt 240){ $executionLimitMinutes=240 }
$settings=New-ScheduledTaskSettingsSet -Compatibility Win8 -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes $executionLimitMinutes)
$params=@{TaskName=$taskName;TaskPath=$taskPath;Action=$action;Trigger=$triggers;Settings=$settings;Force=$true}
if($PromptForPassword){
    $cred=Get-Credential -UserName $runAs -Message 'Enter password for request processor task account.'
    $params.User=$cred.UserName; $params.Password=$cred.GetNetworkCredential().Password; $params.RunLevel=$runLevel
} else {
    $params.Principal=New-EndpointOpsScheduledTaskPrincipal -RunAs $runAs -RunLevel $runLevel
}
Register-ScheduledTask @params | Out-Null
Write-Host "Request processor task installed: $taskPath$taskName" -ForegroundColor Green
Write-Host "Request processor interval: $intervalMinutes minute(s); AtLogon trigger: $processorAtLogon" -ForegroundColor Green
Write-Host "Action: $psExe $($args -join ' ')"

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCB5AJFDrOYzOoND
# eknnahiGidGls8yon1lCdBpLqdOp3aCCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIKZp
# zI/Cy0gXmPxdhlG68X+vqdVSRcgnq3zsiPcxf3RxMA0GCSqGSIb3DQEBAQUABIIB
# AByRRkgSLUNRj3vvThLOGGBFM3OmyObrX6wdC9YjDDQ7u5DqFpfIPgUttAQ0nD5X
# v5BQhvRI5e0DS0xZxBw0B7rDKCnHGz3Eg3wBAjJpJCVOiNbNVkjurF3ih7UqZPHj
# nxB4rVVZPN+Ggu273wVrlrkbgx4UNywr08/flN277+UAifzEmUgXrdQDppBlQoEo
# MAwfw19FTWMqX+ICkASVM/2OSm70J5NqhXUsa0ZYa+9IyktsK2auAE1kHQH2r9TT
# qI7R8ZzyxCKsq9FAVTSLBMMX6PhrKLHnXyNGX355yLzf/pJ6Ku1kM2cEug9/7ia3
# P9EtQ3OU0TZKJEGC+vvrgqY=
# SIG # End signature block
