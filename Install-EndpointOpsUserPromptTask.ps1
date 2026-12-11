#requires -version 5.1
<#
Install-EndpointOpsUserPromptTask.ps1

Creates or replaces a current-user Scheduled Task that displays the interactive update prompt.
This is intended for pilots or single-machine testing. For production, prefer deploying this
user-context task with Group Policy Preferences, Intune, or your endpoint-management platform.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$ManifestPath,
    [string]$ConfigPath,
    [string]$PromptScriptPath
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
if ([string]::IsNullOrWhiteSpace($ManifestPath)) { $ManifestPath = Join-Path $Script:ToolkitRoot 'EndpointOps.manifest.json' }

function Read-JsonFile { param([string]$Path) return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json) }
function Get-ManifestFileName {
    param($Manifest, [string]$Name, [string]$Default)
    if ($Manifest -and $Manifest.PSObject.Properties.Name -contains 'FileNames' -and $Manifest.FileNames.PSObject.Properties.Name -contains $Name) {
        $value = [string]$Manifest.FileNames.$Name
        if (-not [string]::IsNullOrWhiteSpace($value)) { return $value }
    }
    return $Default
}
function Get-Prop { param($Object, [string]$Name, $Default) if($Object -and $Object.PSObject.Properties.Name -contains $Name -and -not [string]::IsNullOrWhiteSpace([string]$Object.$Name)){return $Object.$Name}; return $Default }

function New-HiddenLaunchStub {
    # The task runs a generated .vbs stub rather than powershell.exe directly: WScript.Shell.Run honours its
    # window-style parameter regardless of console host, so no console window shows behind the prompt.
    param(
        [Parameter(Mandatory)][string]$StubPath,
        [Parameter(Mandatory)][string]$PowerShellExe,
        [Parameter(Mandatory)][string]$Arguments,
        [Parameter(Mandatory)][string]$WorkingDirectory
    )
    $vbsQuote = { param($s) ($s -replace '"','""') }
    $fullCommand = '"' + $PowerShellExe + '" ' + $Arguments
    $fullCommandVbs = & $vbsQuote $fullCommand
    $workingDirectoryVbs = & $vbsQuote $WorkingDirectory
    $vbs = @"
Set EndpointOpsShell = CreateObject("WScript.Shell")
EndpointOpsShell.CurrentDirectory = "$workingDirectoryVbs"
EndpointOpsShell.Run "$fullCommandVbs", 0, False
"@
    Set-Content -LiteralPath $StubPath -Value $vbs -Encoding ASCII
    return $StubPath
}


function Test-SidIsSystemOrLocalAdministrator {
    # Group membership is resolved by SID through the WinNT provider: a directory created by an
    # elevated admin is owned by that admin's own user SID, not by the Administrators SID itself,
    # and Get-LocalGroupMember throws on domain-joined machines when a member cannot be resolved.
    param([Parameter(Mandatory)][string]$SidValue)
    if ($SidValue -eq 'S-1-5-18' -or $SidValue -eq 'S-1-5-32-544') { return $true }
    try {
        $adminGroup = [ADSI]'WinNT://./Administrators,group'
        foreach ($member in @($adminGroup.Invoke('Members'))) {
            $sidBytes = $member.GetType().InvokeMember('objectSID', 'GetProperty', $null, $member, $null)
            $memberSidValue = (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
            if ($memberSidValue -eq $SidValue) { return $true }
        }
    } catch {
        return $false
    }
    return $false
}

function Assert-PathIsGenuineAdminOwnedDirectory {
    # Get-Acl/Set-Acl follow junctions and symlinks and New-Item -Force silently no-ops on an
    # existing reparse point, so a standard user who plants one at the queue path before the
    # installer runs could redirect the ACL rewrite onto an arbitrary directory. A pre-existing
    # directory owned by someone other than SYSTEM/Administrators is refused too, because its
    # owner keeps the right to reassign permissions whatever ACL is written here.
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to prepare the request queue at '$Path': it is a reparse point (junction/symlink), not a genuine directory -- failing closed rather than following it and rewriting the ACL of whatever it points to."
    }
    if (-not $item.PSIsContainer) {
        throw "Refusing to prepare the request queue at '$Path': it exists but is not a directory."
    }
    $acl = Get-Acl -LiteralPath $Path
    $ownerSidValue = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if (-not (Test-SidIsSystemOrLocalAdministrator -SidValue $ownerSidValue)) {
        throw "Refusing to prepare the request queue at '$Path': it already exists and is owned by '$($acl.Owner)' ($ownerSidValue), which is neither SYSTEM nor a member of Administrators -- failing closed since that owner could re-grant themselves access after this installer sets the ACL."
    }
}

function Ensure-UserPromptRequestQueue {
    param($Config)
    $queue = $null
    if ($Config.PSObject.Properties.Name -contains 'UserPrompt' -and $Config.UserPrompt -and $Config.UserPrompt.PSObject.Properties.Name -contains 'RequestQueuePath' -and -not [string]::IsNullOrWhiteSpace([string]$Config.UserPrompt.RequestQueuePath)) {
        $queue = [Environment]::ExpandEnvironmentVariables([string]$Config.UserPrompt.RequestQueuePath)
    } else {
        $localRoot = [string](Get-Prop -Object $Config -Name 'LocalRoot' -Default 'C:\ProgramData\YourOrg\EndpointOps')
        $queue = Join-Path $localRoot 'UserPromptRequests'
    }
    Assert-PathIsGenuineAdminOwnedDirectory -Path $queue
    if (-not (Test-Path -LiteralPath $queue)) { New-Item -Path $queue -ItemType Directory -Force | Out-Null }
    Assert-PathIsGenuineAdminOwnedDirectory -Path $queue
    $acl = Get-Acl -LiteralPath $queue
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($ace in @($acl.Access)) { [void]$acl.RemoveAccessRuleAll($ace) }
    $authUsers = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-11' # Authenticated Users
    $creatorOwner = New-Object System.Security.Principal.SecurityIdentifier 'S-1-3-0' # Creator Owner
    $system = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18' # SYSTEM
    $admins = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544' # Administrators
    # Dropbox-style queue: users can create request files but cannot enumerate or modify other users' requests.
    $adminRights = [System.Security.AccessControl.FileSystemRights]'FullControl'
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($system, $adminRights, [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit', [System.Security.AccessControl.PropagationFlags]'None', [System.Security.AccessControl.AccessControlType]::Allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admins, $adminRights, [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit', [System.Security.AccessControl.PropagationFlags]'None', [System.Security.AccessControl.AccessControlType]::Allow)))
    $runAs = ''
    if ($Config.PSObject.Properties.Name -contains 'ScheduledTask' -and $Config.ScheduledTask) { $runAs = [string](Get-Prop -Object $Config.ScheduledTask -Name 'RunAsAccount' -Default '') }
    if (-not [string]::IsNullOrWhiteSpace($runAs) -and $runAs -notmatch '^(SYSTEM|NT AUTHORITY\\SYSTEM|LOCAL SYSTEM)$') {
        try {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($runAs, $adminRights, [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit', [System.Security.AccessControl.PropagationFlags]'None', [System.Security.AccessControl.AccessControlType]::Allow)))
            Write-Host "Granted updater/request-processor account queue access: $runAs" -ForegroundColor Green
        } catch {
            Write-Warning "Could not grant queue access to updater/request-processor account '$runAs'. Add read/delete rights manually if the task does not run as SYSTEM or local Administrators. $($_.Exception.Message)"
        }
    }
    $folderRights = [System.Security.AccessControl.FileSystemRights]'CreateFiles,AppendData,ReadAttributes,ReadPermissions,Synchronize'
    $folderRule = New-Object System.Security.AccessControl.FileSystemAccessRule($authUsers, $folderRights, [System.Security.AccessControl.InheritanceFlags]'None', [System.Security.AccessControl.PropagationFlags]'None', [System.Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($folderRule)
    $creatorRights = [System.Security.AccessControl.FileSystemRights]'Modify'
    $creatorRule = New-Object System.Security.AccessControl.FileSystemAccessRule($creatorOwner, $creatorRights, [System.Security.AccessControl.InheritanceFlags]'ObjectInherit', [System.Security.AccessControl.PropagationFlags]'InheritOnly', [System.Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($creatorRule)
    Set-Acl -LiteralPath $queue -AclObject $acl
    Write-Host "User prompt request queue prepared: $queue" -ForegroundColor Green
    Write-Host 'Authenticated Users can drop prompt requests; the elevated updater treats queue content as untrusted and enforces policy.' -ForegroundColor Yellow
}

$manifest = if (Test-Path -LiteralPath $ManifestPath) { Read-JsonFile -Path $ManifestPath } else { [pscustomobject]@{ FileNames = [pscustomobject]@{} } }
if ([string]::IsNullOrWhiteSpace($ConfigPath)) { $ConfigPath = Join-Path $Script:ToolkitRoot (Get-ManifestFileName -Manifest $manifest -Name 'ConfigFile' -Default 'EndpointOps.config.json') }
if ([string]::IsNullOrWhiteSpace($PromptScriptPath)) { $PromptScriptPath = Join-Path $Script:ToolkitRoot (Get-ManifestFileName -Manifest $manifest -Name 'UserPromptScript' -Default 'EndpointOpsUserPrompt.ps1') }

if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "Config not found: $ConfigPath" }
if (-not (Test-Path -LiteralPath $PromptScriptPath)) { throw "User prompt script not found: $PromptScriptPath" }

$config = Read-JsonFile -Path $ConfigPath
if (-not ($config.PSObject.Properties.Name -contains 'UserPrompt')) { throw 'Config does not contain a UserPrompt section.' }
Ensure-UserPromptRequestQueue -Config $config

$prompt = $config.UserPrompt
$taskName = [string](Get-Prop -Object $prompt -Name 'PromptTaskName' -Default 'EndpointOpsUserPrompt')
$taskPath = [string](Get-Prop -Object $prompt -Name 'PromptTaskPath' -Default '\YourOrg\')
$dailyTime = [string](Get-Prop -Object $prompt -Name 'PromptDailyTime' -Default (Get-Prop -Object $config.ScheduledTask -Name 'DailyTime' -Default '03:00'))
$triggerType = ([string](Get-Prop -Object $prompt -Name 'PromptTrigger' -Default 'Daily')).Trim().ToLowerInvariant()
$atLogon = $false
if ($prompt.PSObject.Properties.Name -contains 'PromptAtLogon') { $atLogon = [bool]$prompt.PromptAtLogon }

$psExe = [string](Get-Prop -Object $config.PowerShell -Name 'Executable' -Default 'powershell.exe')
$psArgs = New-Object System.Collections.Generic.List[string]
if ($config.PowerShell.NoProfile) { [void]$psArgs.Add('-NoProfile') }
if ($config.PowerShell.ExecutionPolicyBypass) { [void]$psArgs.Add('-ExecutionPolicy'); [void]$psArgs.Add('Bypass') }
[void]$psArgs.Add('-File')
[void]$psArgs.Add(('"{0}"' -f $PromptScriptPath))
[void]$psArgs.Add('-ManifestPath')
[void]$psArgs.Add(('"{0}"' -f $ManifestPath))
[void]$psArgs.Add('-ConfigPath')
[void]$psArgs.Add(('"{0}"' -f $ConfigPath))

$psArgText = ($psArgs -join ' ')
$stubPath = Join-Path (Split-Path -Parent $PromptScriptPath) 'EndpointOpsUserPromptLauncher.vbs'
New-HiddenLaunchStub -StubPath $stubPath -PowerShellExe $psExe -Arguments $psArgText -WorkingDirectory (Split-Path -Parent $PromptScriptPath) | Out-Null
$hiddenPsExe = 'wscript.exe'
$hiddenArgText = '"{0}"' -f $stubPath
$action = New-ScheduledTaskAction -Execute $hiddenPsExe -Argument $hiddenArgText
$triggers = @()
if ($triggerType -eq 'daily') {
    $parts = $dailyTime.Split(':')
    $at = (Get-Date).Date.AddHours([int]$parts[0]).AddMinutes([int]$parts[1])
    $triggers += New-ScheduledTaskTrigger -Daily -At $at
}
if ($triggerType -eq 'atlogon' -or $atLogon) { $triggers += New-ScheduledTaskTrigger -AtLogOn }

if ($triggers.Count -eq 0) { throw 'No prompt task trigger was configured.' }

$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -Compatibility Win8 -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

Register-ScheduledTask -TaskName $taskName -TaskPath $taskPath -Action $action -Trigger $triggers -Principal $principal -Settings $settings -Force | Out-Null

Write-Host "User prompt task installed for ${currentUser}: $taskPath$taskName" -ForegroundColor Green
Write-Host "Action: $hiddenPsExe $hiddenArgText (launches: $psExe $psArgText)"
Write-Host 'For production, deploy this as a user-context task through GPO/Intune/endpoint management.' -ForegroundColor Yellow

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBKuzBUgf5AIy/J
# oO89AOOn8Ch5oM0aYhNK/4aWld31TqCCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEICDo
# h2W0XNB2DeUkcPVVTt9vItm9eu9YhYi2t7Tz1TYYMA0GCSqGSIb3DQEBAQUABIIB
# AA8FXskPmhUhKElF+x1ncEfyTFrKNHZtSLx93r0LE0z6RWsAzvOAGqtvApG/MU0H
# /YDhw6JCNaY7v5MdKPyjCZLjPhsV9tx+5Adf9Psjr2az4pd32IcueZseMaeSHM8n
# XYLK8HjbcYr28r4arwoxF5qzsV+zxGXx5VicjkxHf34ggtNL7Yx1sfwDW6bd65BE
# oTSc8tjRVg0M6RlJLgwUIKRWmoLpQhbSUZvVEeiKtcItjH2hPj/JLNn6n7GT1lb4
# gpYQ+kc20M0dDu1Nz0VeGexPGO6UCzGTqWz2B1pCQtsq8f9S/SvqB6NQjakO7i8T
# nvXEe7kiL+SlQh0eN1RsJoA=
# SIG # End signature block
