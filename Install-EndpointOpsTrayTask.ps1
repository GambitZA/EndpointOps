#requires -version 5.1
<#
Install-EndpointOpsTrayTask.ps1

Installs the EndpointOps Windows tray companion as a limited user-context
Scheduled Task. The tray companion is not elevated. It reads local status and,
when enabled by policy, writes request JSON to the existing request queue.
#>

[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [string]$ManifestPath,
    [string]$ConfigPath,
    [string]$TrayScriptPath,
    [switch]$UseExecutionPolicyBypass
)

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Resolve-ToolkitRoot {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { return $PSScriptRoot }
    if (-not [string]::IsNullOrWhiteSpace($PSCommandPath)) { return (Split-Path -Parent $PSCommandPath) }
    return (Get-Location).ProviderPath
}
$Script:ToolkitRoot=Resolve-ToolkitRoot
if([string]::IsNullOrWhiteSpace($ManifestPath)){ $ManifestPath=Join-Path $Script:ToolkitRoot 'EndpointOps.manifest.json' }
function Read-JsonFile{param([string]$Path) Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json}
function Get-Prop{param($Object,[string]$Name,$Default) if($Object -and $Object.PSObject.Properties.Name -contains $Name -and $null -ne $Object.$Name){return $Object.$Name}; return $Default}
function Get-ManifestFileName{param($Manifest,[string]$Name,[string]$Default) if($Manifest -and $Manifest.PSObject.Properties.Name -contains 'FileNames' -and $Manifest.FileNames.PSObject.Properties.Name -contains $Name){$v=[string]$Manifest.FileNames.$Name;if(-not [string]::IsNullOrWhiteSpace($v)){return $v}}; return $Default}

function Normalize-TrayTaskPath{param([string]$TaskPath) if([string]::IsNullOrWhiteSpace($TaskPath) -or $TaskPath -eq '\YourOrg\' -or $TaskPath -eq 'YourOrg' -or $TaskPath -eq '\YourOrg'){ $TaskPath='\EndpointOps\' }; if(-not $TaskPath.StartsWith('\')){$TaskPath='\'+$TaskPath}; if(-not $TaskPath.EndsWith('\')){$TaskPath=$TaskPath+'\'}; return $TaskPath}
function New-HiddenLaunchStub {
    # Scheduled tasks and Run keys that directly target powershell.exe still get a
    # visible console window on Windows 11, because -WindowStyle Hidden is a hint to
    # PowerShell's own host and is not honored once the OS routes the new console
    # through Windows Terminal (the default terminal host). WScript.Shell.Run's
    # window-style parameter is honored at process-creation time regardless of
    # console host, so route the persistent launcher through a tiny generated .vbs
    # stub instead of targeting powershell.exe directly.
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
function Register-TrayTaskRobust{param([string]$TaskPath,[string]$TaskName,[string]$PowerShellExe,[string]$Arguments,[string]$WorkingDirectory)
    $errors=@()
    foreach($group in @('S-1-5-32-545','BUILTIN\Users')){
        try{
            $action=New-ScheduledTaskAction -Execute $PowerShellExe -Argument $Arguments -WorkingDirectory $WorkingDirectory
            $trigger=New-ScheduledTaskTrigger -AtLogOn
            $principal=New-ScheduledTaskPrincipal -GroupId $group -RunLevel LeastPrivilege
            $settings=New-ScheduledTaskSettingsSet -Compatibility Win8 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Days 30)
            Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'EndpointOps user-session tray companion. Runs limited and submits validated update requests through the queue.' -Force -ErrorAction Stop | Out-Null
            return "Registered with group $group"
        }catch{ $errors += "${group}: $($_.Exception.Message)" }
    }
    try{
        $tn=$TaskPath+$TaskName; $tr=('"{0}" {1}' -f $PowerShellExe,$Arguments)
        $out=& schtasks.exe /Create /TN $tn /SC ONLOGON /TR $tr /RL LIMITED /F 2>&1
        if($LASTEXITCODE -eq 0){ return (($out|Out-String).Trim()) }
        $errors += (($out|Out-String).Trim())
    }catch{ $errors += $_.Exception.Message }
    throw ($errors -join ' | ')
}
function Set-TrayRunKeyFallback{param([string]$PowerShellExe,[string]$Arguments) $key='HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'; if(-not(Test-Path -LiteralPath $key)){New-Item -Path $key -Force|Out-Null}; Set-ItemProperty -LiteralPath $key -Name 'EndpointOpsTray' -Value ('"{0}" {1}' -f $PowerShellExe,$Arguments) -Type String -Force}

function Test-SidIsSystemOrLocalAdministrator {
    # The owner of a directory created by an elevated admin's interactive run is
    # that admin's own SID, not SYSTEM or BUILTIN\Administrators, so the ownership
    # check asks whether the owning account is a member of the local
    # Administrators group. Uses the WinNT ADSI provider because it resolves
    # membership by SID and does not throw on unresolvable member names.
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
    # Get-Acl/Set-Acl follow junctions and symlinks, and New-Item -Force no-ops on
    # an existing reparse point, so a planted junction here could redirect the ACL
    # rewrite in Ensure-RequestQueue to another directory. Refuse reparse points,
    # and refuse a pre-existing directory owned by an account that is not SYSTEM
    # or an Administrators member, since an owner can always reassign permissions.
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
        throw "Refusing to prepare the request queue at '$Path': it already exists and is owned by '$($acl.Owner)' ($ownerSidValue), which is neither SYSTEM nor a member of Administrators -- failing closed since that owner could reassign permissions regardless of the ACL this script sets."
    }
}

function Ensure-RequestQueue {
    param($Config)
    $up=Get-Prop -Object $Config -Name 'UserPrompt' -Default ([pscustomobject]@{})
    $q=[string](Get-Prop -Object $up -Name 'RequestQueuePath' -Default '')
    if([string]::IsNullOrWhiteSpace($q)){ $q=Join-Path ([string](Get-Prop -Object $Config -Name 'LocalRoot' -Default 'C:\ProgramData\YourOrg\EndpointOps')) 'UserPromptRequests' }
    $q=[Environment]::ExpandEnvironmentVariables($q)
    Assert-PathIsGenuineAdminOwnedDirectory -Path $q
    if(-not(Test-Path -LiteralPath $q)){ New-Item -Path $q -ItemType Directory -Force | Out-Null }
    Assert-PathIsGenuineAdminOwnedDirectory -Path $q
    $acl=Get-Acl -LiteralPath $q
    $acl.SetAccessRuleProtection($true,$false)
    foreach($ace in @($acl.Access)){ [void]$acl.RemoveAccessRuleAll($ace) }
    $authUsers=New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-11'
    $creatorOwner=New-Object System.Security.Principal.SecurityIdentifier 'S-1-3-0'
    $system=New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'
    $admins=New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    $adminRights=[System.Security.AccessControl.FileSystemRights]'FullControl'
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($system,$adminRights,[System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',[System.Security.AccessControl.PropagationFlags]'None',[System.Security.AccessControl.AccessControlType]::Allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admins,$adminRights,[System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',[System.Security.AccessControl.PropagationFlags]'None',[System.Security.AccessControl.AccessControlType]::Allow)))
    $folderRights=[System.Security.AccessControl.FileSystemRights]'CreateFiles,AppendData,ReadAttributes,ReadPermissions,Synchronize'
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($authUsers,$folderRights,[System.Security.AccessControl.InheritanceFlags]'None',[System.Security.AccessControl.PropagationFlags]'None',[System.Security.AccessControl.AccessControlType]::Allow)))
    $creatorRights=[System.Security.AccessControl.FileSystemRights]'Modify'
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($creatorOwner,$creatorRights,[System.Security.AccessControl.InheritanceFlags]'ObjectInherit',[System.Security.AccessControl.PropagationFlags]'InheritOnly',[System.Security.AccessControl.AccessControlType]::Allow)))
    Set-Acl -LiteralPath $q -AclObject $acl
    Write-Host "Tray/request queue prepared: $q" -ForegroundColor Green
}
$manifest=if(Test-Path -LiteralPath $ManifestPath){Read-JsonFile $ManifestPath}else{[pscustomobject]@{FileNames=[pscustomobject]@{}}}
if([string]::IsNullOrWhiteSpace($ConfigPath)){ $ConfigPath=Join-Path $Script:ToolkitRoot (Get-ManifestFileName -Manifest $manifest -Name 'ConfigFile' -Default 'EndpointOps.config.json') }
if([string]::IsNullOrWhiteSpace($TrayScriptPath)){ $TrayScriptPath=Join-Path $Script:ToolkitRoot (Get-ManifestFileName -Manifest $manifest -Name 'TrayCompanionScript' -Default 'EndpointOpsTray.ps1') }
if(-not(Test-Path -LiteralPath $ConfigPath)){ throw "Config not found: $ConfigPath" }
if(-not(Test-Path -LiteralPath $TrayScriptPath)){ throw "Tray companion script not found: $TrayScriptPath" }
$config=Read-JsonFile $ConfigPath
if(-not($config.PSObject.Properties.Name -contains 'TrayCompanion')){ throw 'Config does not contain TrayCompanion.' }
$tray=$config.TrayCompanion
if($tray.PSObject.Properties.Name -contains 'UseExecutionPolicyBypass' -and [bool]$tray.UseExecutionPolicyBypass){ $UseExecutionPolicyBypass = $true }
if(-not [bool](Get-Prop -Object $tray -Name 'Enabled' -Default $false)){ Write-Warning 'TrayCompanion.Enabled=false. The task will be installed but the companion exits until enabled.' }
Ensure-RequestQueue -Config $config
$taskName=[string](Get-Prop -Object $tray -Name 'TrayTaskName' -Default 'EndpointOpsTray')
$taskPath=Normalize-TrayTaskPath ([string](Get-Prop -Object $tray -Name 'TrayTaskPath' -Default '\EndpointOps\'))
$psExe=[string](Get-Prop -Object $config.PowerShell -Name 'Executable' -Default 'powershell.exe')
$args=New-Object System.Collections.Generic.List[string]
[void]$args.Add('-NoProfile')
[void]$args.Add('-Sta')
if($UseExecutionPolicyBypass){ [void]$args.Add('-ExecutionPolicy'); [void]$args.Add('Bypass') }
[void]$args.Add('-WindowStyle'); [void]$args.Add('Hidden')
[void]$args.Add('-File'); [void]$args.Add(('"{0}"' -f $TrayScriptPath))
[void]$args.Add('-ManifestPath'); [void]$args.Add(('"{0}"' -f $ManifestPath))
[void]$args.Add('-ConfigPath'); [void]$args.Add(('"{0}"' -f $ConfigPath))
$argText=($args -join ' ')
$stubPath = Join-Path (Split-Path -Parent $TrayScriptPath) 'EndpointOpsTrayLauncher.vbs'
New-HiddenLaunchStub -StubPath $stubPath -PowerShellExe $psExe -Arguments $argText -WorkingDirectory (Split-Path -Parent $TrayScriptPath) | Out-Null
$hiddenPsExe = 'wscript.exe'
$hiddenArgText = '"{0}"' -f $stubPath
$msg=Register-TrayTaskRobust -TaskPath $taskPath -TaskName $taskName -PowerShellExe $hiddenPsExe -Arguments $hiddenArgText -WorkingDirectory (Split-Path -Parent $TrayScriptPath)
try{ Set-TrayRunKeyFallback -PowerShellExe $hiddenPsExe -Arguments $hiddenArgText; Write-Host 'Installed HKLM Run-key fallback for next user logon.' -ForegroundColor Green }catch{ Write-Warning "Could not install Run-key fallback: $($_.Exception.Message)" }
Write-Host "Installed tray companion task: $taskPath$taskName ($msg)" -ForegroundColor Green
Write-Host 'The tray companion does not run elevated. Manual update requests are validated by the existing request processor.' -ForegroundColor Yellow

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDGhhwFGkS9CBOn
# afuA7nMv4jbYErvWeEN3wVQLGGk/66CCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIEL7
# tG5rpYBT7bMIbvZejU7u5sGd3W6LKBESlnDVoP6YMA0GCSqGSIb3DQEBAQUABIIB
# AGcnPbI8Y7q9PT76NFFxZh/GVi6AX0jTQQHJMpUyTtOU+Vqar06qYo57pube3fKe
# oajr604mwi1z9b4BrlM4NQlbFj6ajfqWNwKQ6T3b04J+97sQGG9l8whqXH09xahO
# kQvefK8ezNU8UBE9F4FB53flOEugq1urTe5r0i3zhZmLVtyuJnmuq4cbHowCGPt4
# QLE2mgvl9iM7mkBTY+OYWhOvT+KNtabzDYPX4Hwvsgzkkt/8t+hu4QLehXk79Bqw
# 1pnFJLtWS42KVi78ieHUljxRBwqvcjBo3Q0fOtPCnavc2W1eL5NK/jlfkKv7LHx2
# cVwD2WqZ0vqG5anfDe1Pjto=
# SIG # End signature block
