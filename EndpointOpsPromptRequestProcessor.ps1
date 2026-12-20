#requires -version 5.1
<#
EndpointOpsPromptRequestProcessor.ps1

The elevated request processor for Standard mode, used by
EndpointOpsUserPrompt.ps1 and EndpointOpsTray.ps1. Runs as SYSTEM via a
dedicated scheduled task. Enterprise mode has an equivalent (EndpointOps.ps1
-ProcessUserPromptRequestsOnly, function Process-UserPromptRequests); the
validation and skip/defer state logic here follows that implementation,
adapted for Standard's tray-config.json and its single-recurring-task
architecture.

Consumes the untrusted request queue those two user-session scripts write to
(RequestQueuePath, a folder world-writable by any local standard user so the
unelevated prompt/tray processes can drop a request into it), and is the only
place allowed to commit protected policy state to
HKLM:\Software\Policies\EndpointOps (standard users cannot write there) or
trigger a real update run.

Skip/defer state is always recomputed here from the current registry value,
not trusted from the request file's own claimed skip count -- a standard user
can write anything into a request file, so nothing it claims about skip/defer
counts is trusted as-is, only the user's choice of button (Choice) and, for
an explicit Pick-Date-and-Time selection, the timestamp they picked.
#>

[CmdletBinding()]
param(
    [string]$ConfigPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Script:Version = '19.26.08.1.1'
$Script:SchemaVersionPattern = '^(?:v)?(?:\d{2}\.\d{2}\.\d+|(?:\d+\.)?\d{2}\.\d{2}\.[01]\.\d+)$'
$Script:Summary = @{ Found=0; Processed=0; Rejected=0; Failed=0; StaleRemoved=0; ExcessDropped=0; BadRemoved=0 }

function Write-ProcessorLog {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    try {
        $dir = "$env:ProgramData\EndpointOpsStandard\Logs"
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
        Add-Content -LiteralPath (Join-Path $dir 'EndpointOpsPromptRequestProcessor.log') -Encoding UTF8 -Value $line
    } catch { }
}

function Get-SafeLogValue {
    # Request files are attacker-controlled and this log is the audit trail of an elevated component, so values are sanitized before being interpolated into it.
    # Control characters are replaced rather than stripped, so tampering stays visible. The cap keeps one field from burying the rest of the line.
    param($Value, [int]$MaxLength = 128)
    if ($null -eq $Value) { return '' }
    $text = [string]$Value
    $text = [regex]::Replace($text, '[\p{Cc}\p{Cf}]', '?')
    if ($text.Length -gt $MaxLength) { $text = $text.Substring(0, $MaxLength) + '...(truncated)' }
    return $text
}

function Test-ObjectProperty {
    param($Object, [string]$Name)
    if ($null -eq $Object -or [string]::IsNullOrWhiteSpace($Name)) { return $false }
    foreach ($prop in $Object.PSObject.Properties) { if ($prop.Name -eq $Name) { return $true } }
    return $false
}

function Get-PropertyValue {
    param($Object, [string]$Name, $Default)
    if ((Test-ObjectProperty -Object $Object -Name $Name) -and $null -ne $Object.$Name -and -not [string]::IsNullOrWhiteSpace([string]$Object.$Name)) {
        return $Object.$Name
    }
    return $Default
}

function Get-BoolValue {
    param($Object, [string]$Name, [bool]$Default)
    if ((Test-ObjectProperty -Object $Object -Name $Name) -and $null -ne $Object.$Name) {
        try { return [bool]$Object.$Name } catch { return $Default }
    }
    return $Default
}

function Get-IntValue {
    param($Object, [string]$Name, [int]$Default)
    if ((Test-ObjectProperty -Object $Object -Name $Name) -and $null -ne $Object.$Name -and -not [string]::IsNullOrWhiteSpace([string]$Object.$Name)) {
        try { return [int]$Object.$Name } catch { return $Default }
    }
    return $Default
}

function ConvertTo-InvariantDateTime {
    param([Parameter(Mandatory)][string]$Value)
    return [datetime]::Parse($Value, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
}

$StatePath = 'HKLM:\Software\Policies\EndpointOps'

function Get-PolicyState {
    # A missing key is not a failure: there are legitimately zero skips/defers so far, and Get-PolicySkipCount returns 0.
    # A read that throws is a failure; the fallback object is tagged _ReadFailed so Get-PolicySkipCount fails closed.
    if (Test-Path -LiteralPath $StatePath) {
        try {
            return (Get-ItemProperty -LiteralPath $StatePath -ErrorAction Stop)
        } catch {
            Write-ProcessorLog "Could not read policy state from ${StatePath}: $($_.Exception.Message) -- failing closed (treating skip/defer limits as already reached)." 'ERROR'
            return [pscustomobject]@{ _ReadFailed = $true }
        }
    }
    return [pscustomobject]@{}
}

function Get-PolicySkipCount {
    param($State)
    if (Test-ObjectProperty -Object $State -Name '_ReadFailed') { return [int]::MaxValue }
    if ((Test-ObjectProperty -Object $State -Name 'SkipCount') -and -not [string]::IsNullOrWhiteSpace([string]$State.SkipCount)) {
        # A SkipCount that is not a parseable int is corrupted state, not zero, and fails closed the same way.
        try { return [int]$State.SkipCount } catch { return [int]::MaxValue }
    }
    return 0
}

function Write-PolicyState {
    param([System.Collections.IDictionary]$State)
    if (-not (Test-Path -LiteralPath $StatePath)) { New-Item -Path $StatePath -Force | Out-Null }
    foreach ($key in $State.Keys) {
        $value = $State[$key]
        if ($null -eq $value) { $value = '' }
        if ($value -is [int] -or $value -is [bool]) {
            New-ItemProperty -LiteralPath $StatePath -Name $key -Value ([int]$value) -PropertyType DWord -Force | Out-Null
        } else {
            New-ItemProperty -LiteralPath $StatePath -Name $key -Value ([string]$value) -PropertyType String -Force | Out-Null
        }
    }
}

function New-ClampedDeferral {
    param($Prompt, [string]$Choice, [Nullable[datetime]]$RequestedUntil)
    $now = Get-Date
    $postponeMinutes = Get-IntValue -Object $Prompt -Name 'PostponeMinutes' -Default 240
    if ($postponeMinutes -lt 5) { $postponeMinutes = 5 }
    $maxDeferralMinutes = Get-IntValue -Object $Prompt -Name 'MaxDeferralMinutes' -Default 10080
    if ($maxDeferralMinutes -lt $postponeMinutes) { $maxDeferralMinutes = $postponeMinutes }
    $minUntil = $now.AddMinutes(5)
    $maxUntil = $now.AddMinutes($maxDeferralMinutes)
    if ($Choice -eq 'Postpone' -or $null -eq $RequestedUntil) {
        return $now.AddMinutes($postponeMinutes)
    }
    $target = $RequestedUntil.Value
    if ($target -lt $minUntil) { $target = $minUntil }
    if ($target -gt $maxUntil) { $target = $maxUntil }
    return $target
}

function Assert-ManualUpdateThrottle {
    # Throws when a tray UpdateNow request must be refused by TrayCompanion.MinimumMinutesBetweenManualRuns; returns quietly when it may proceed.
    # If the time of the previous manual run cannot be established (unreadable state, unparseable timestamp) it reads as "one just happened".
    # An unparseable value is repaired before denying, so the denial lasts one window.
    param($Tray, $State)
    $minManualMinutes = Get-IntValue -Object $Tray -Name 'MinimumMinutesBetweenManualRuns' -Default 60
    if ($minManualMinutes -lt 0) { $minManualMinutes = 0 }
    if ($minManualMinutes -eq 0) { return }
    if (Test-ObjectProperty -Object $State -Name '_ReadFailed') {
        throw "Manual update request rejected because the stored policy state could not be read, so TrayCompanion.MinimumMinutesBetweenManualRuns=$minManualMinutes cannot be verified."
    }
    if (-not ((Test-ObjectProperty -Object $State -Name 'LastManualUpdateRequestProcessedAt') -and -not [string]::IsNullOrWhiteSpace([string]$State.LastManualUpdateRequestProcessedAt))) { return }
    $lastManual = $null
    try {
        $lastManual = ConvertTo-InvariantDateTime -Value ([string]$State.LastManualUpdateRequestProcessedAt)
    } catch {
        Write-ProcessorLog "MinimumMinutesBetweenManualRuns throttle could not evaluate the prior manual-request timestamp; denying this request and resetting the stored timestamp: $($_.Exception.Message)" 'WARN'
        try { Write-PolicyState -State ([ordered]@{ LastManualUpdateRequestProcessedAt = (Get-Date).ToString('o') }) }
        catch { Write-ProcessorLog "Could not reset the stored manual-request timestamp: $($_.Exception.Message)" 'ERROR' }
        throw "Manual update request rejected because the prior manual-request timestamp could not be evaluated, so TrayCompanion.MinimumMinutesBetweenManualRuns=$minManualMinutes cannot be verified. The stored timestamp has been reset; a new request will be accepted after that interval."
    }
    if ($lastManual.ToUniversalTime() -gt (Get-Date).ToUniversalTime().AddMinutes(-1 * $minManualMinutes)) {
        throw "Manual update request rejected because TrayCompanion.MinimumMinutesBetweenManualRuns=$minManualMinutes."
    }
}

function Start-RealUpdateRun {
    # Re-triggers the endpoint's own recurring task, which this agent creates and owns.
    param($Config)
    $taskName = 'EndpointOpsStandardAgent'
    $taskPath = '\EndpointOps\'
    if (Test-ObjectProperty -Object $Config -Name 'ScheduledTask') {
        $taskName = [string](Get-PropertyValue -Object $Config.ScheduledTask -Name 'TaskName' -Default $taskName)
        $taskPath = [string](Get-PropertyValue -Object $Config.ScheduledTask -Name 'TaskPath' -Default $taskPath)
    }
    try {
        Start-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction Stop
        Write-ProcessorLog "Triggered $taskPath$taskName for an approved request."
    } catch {
        Write-ProcessorLog "Could not trigger $taskPath$taskName`: $($_.Exception.Message)" 'ERROR'
    }
}

function Add-OneShotUpdateTrigger {
    # Used for an explicit Pick-Date-and-Time choice so the update runs at the picked time. Clones the recurring task's action/principal into a bounded one-shot task; the recurring task is not modified.
    param($Config, [datetime]$RunAt)
    $taskName = 'EndpointOpsStandardAgent'
    $taskPath = '\EndpointOps\'
    if (Test-ObjectProperty -Object $Config -Name 'ScheduledTask') {
        $taskName = [string](Get-PropertyValue -Object $Config.ScheduledTask -Name 'TaskName' -Default $taskName)
        $taskPath = [string](Get-PropertyValue -Object $Config.ScheduledTask -Name 'TaskPath' -Default $taskPath)
    }
    try {
        Import-Module ScheduledTasks -ErrorAction Stop
        $sourceTask = Get-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction Stop
        $prefix = ($taskName + '-OneShot-')
        $cleanupBefore = (Get-Date).AddDays(-7)
        Get-ScheduledTask -TaskPath $taskPath -ErrorAction SilentlyContinue |
            Where-Object { $_.TaskName -like ($prefix + '*') } |
            ForEach-Object {
                $remove = $false
                foreach ($tr in @($_.Triggers)) {
                    try { if ($tr.StartBoundary -and ([datetime]$tr.StartBoundary) -lt $cleanupBefore) { $remove = $true } } catch { }
                }
                if ($remove) {
                    try { Unregister-ScheduledTask -TaskPath $taskPath -TaskName $_.TaskName -Confirm:$false -ErrorAction Stop }
                    catch { Write-ProcessorLog "Could not remove expired one-shot task $($_.TaskName): $($_.Exception.Message)" 'WARN' }
                }
            }
        $safeStamp = $RunAt.ToString('yyyyMMddHHmmss')
        $oneShotName = ($prefix + $safeStamp)
        if ($oneShotName.Length -gt 238) { $oneShotName = $oneShotName.Substring(0, 238) }
        $trigger = New-ScheduledTaskTrigger -Once -At $RunAt
        $settings = New-ScheduledTaskSettingsSet -Compatibility Win8 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -StartWhenAvailable
        Register-ScheduledTask -TaskPath $taskPath -TaskName $oneShotName -Action $sourceTask.Actions -Trigger $trigger -Principal $sourceTask.Principal -Settings $settings -Description 'EndpointOps one-shot run requested by a Pick Date and Time choice. Main recurring task was not modified.' -Force -ErrorAction Stop | Out-Null
        Write-ProcessorLog "Created one-shot task $taskPath$oneShotName for $($RunAt.ToString('o'))."
    } catch {
        Write-ProcessorLog "Could not create one-shot update trigger for $($RunAt.ToString('o')): $($_.Exception.Message)" 'WARN'
    }
}

$Script:RestartArmExpiryHours = 72

function Get-UpdaterTaskStatus {
    # $null means "could not tell", which the caller treats as not safe to restart.
    param($Config)
    $taskName = 'EndpointOpsStandardAgent'
    $taskPath = '\EndpointOps\'
    if (Test-ObjectProperty -Object $Config -Name 'ScheduledTask') {
        $taskName = [string](Get-PropertyValue -Object $Config.ScheduledTask -Name 'TaskName' -Default $taskName)
        $taskPath = [string](Get-PropertyValue -Object $Config.ScheduledTask -Name 'TaskPath' -Default $taskPath)
    }
    try {
        $task = Get-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction Stop
        $info = Get-ScheduledTaskInfo -TaskPath $taskPath -TaskName $taskName -ErrorAction Stop
        return [pscustomobject]@{ State = [string]$task.State; LastRunTime = [datetime]$info.LastRunTime }
    } catch {
        Write-ProcessorLog "Could not read the state of $taskPath$taskName`: $($_.Exception.Message)" 'WARN'
        return $null
    }
}

function Test-RebootPending {
    # Only the two component-servicing signals that mean an installed update is
    # waiting on a restart. PendingFileRenameOperations is deliberately not
    # consulted: ordinary installers set it constantly, and this check exists so
    # a restart is never forced for nothing.
    foreach ($key in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) {
        if (Test-Path -LiteralPath $key) { return $true }
    }
    return $false
}

function ConvertTo-RestartClockTime {
    param([string]$Value)
    $m = [regex]::Match($Value, '^\s*([01]?\d|2[0-3]):([0-5]\d)\s*$')
    if (-not $m.Success) { return $null }
    return [timespan]::new([int]$m.Groups[1].Value, [int]$m.Groups[2].Value, 0)
}

function Test-InsideBusinessHours {
    # Start == End is read as "the whole day is business hours", so a
    # misconfigured window can only ever suppress a restart, never cause one.
    param([datetime]$Now, [timespan]$Start, [timespan]$End)
    $t = $Now.TimeOfDay
    if ($Start -eq $End) { return $true }
    if ($Start -lt $End) { return ($t -ge $Start -and $t -lt $End) }
    return ($t -ge $Start -or $t -lt $End)
}

function Invoke-ShutdownExe {
    param([string[]]$Arguments)
    & "$env:SystemRoot\System32\shutdown.exe" @Arguments | Out-Null
    return $LASTEXITCODE
}

function Invoke-SkipExhaustionRestart {
    # Runs on EVERY processor run, not only when a request is queued: the update
    # run that makes a restart necessary finishes long after the request that
    # armed it was handled. The decision is made from SYSTEM-owned policy state
    # and the machine itself; nothing a standard user can write is consulted.
    # Every uncertain input (unreadable state, unreadable task, unparseable
    # window) resolves to "do not restart".
    param($Config, [datetime]$Now = (Get-Date))
    $prompt = $Config.UserPrompt
    $state = Get-PolicyState
    if (Test-ObjectProperty -Object $state -Name '_ReadFailed') { return 'StateUnreadable' }

    $armed = $false
    if (Test-ObjectProperty -Object $state -Name 'RestartArmed') { try { $armed = ([int]$state.RestartArmed -eq 1) } catch { $armed = $false } }
    if (-not $armed) { return 'NotArmed' }

    if (-not (Get-BoolValue -Object $prompt -Name 'RestartAfterMaxSkips' -Default $false)) {
        Write-ProcessorLog 'AUDIT RestartDisarmed reason=FeatureDisabled: UserPrompt.RestartAfterMaxSkips is false, so a restart armed earlier is cancelled rather than left to fire after the feature is switched back on.' 'WARN'
        Write-PolicyState -State ([ordered]@{ RestartArmed = 0; LastRestartOutcome = 'Disabled' })
        return 'Disabled'
    }

    $armedAt = $null
    if (Test-ObjectProperty -Object $state -Name 'RestartArmedAt') { try { $armedAt = ConvertTo-InvariantDateTime -Value ([string]$state.RestartArmedAt) } catch { $armedAt = $null } }
    if ($null -eq $armedAt -or ($Now - $armedAt).TotalHours -gt $Script:RestartArmExpiryHours -or $armedAt -gt $Now.AddMinutes(5)) {
        Write-ProcessorLog "AUDIT RestartDisarmed reason=Expired: armed at '$(if ($null -eq $armedAt) { 'unreadable' } else { $armedAt.ToString('o') })', limit $($Script:RestartArmExpiryHours) hours. No restart performed." 'WARN'
        Write-PolicyState -State ([ordered]@{ RestartArmed = 0; LastRestartOutcome = 'Expired' })
        return 'Expired'
    }

    $updater = Get-UpdaterTaskStatus -Config $Config
    if ($null -eq $updater) { Write-ProcessorLog 'RestartAfterMaxSkips: updater state unknown, no restart this run.' 'WARN'; return 'UpdaterStateUnknown' }
    if ($updater.State -eq 'Running') { Write-ProcessorLog 'RestartAfterMaxSkips: updater is still running, waiting.'; return 'UpdaterRunning' }
    if ($updater.LastRunTime -lt $armedAt) { Write-ProcessorLog 'RestartAfterMaxSkips: the updater has not run since the postpone limit was reached, waiting.'; return 'UpdaterNotRunYet' }

    if (-not (Test-RebootPending)) {
        Write-ProcessorLog 'AUDIT RestartDisarmed reason=NoRebootPending: the updater finished and no restart is required, so none is performed.'
        Write-PolicyState -State ([ordered]@{ RestartArmed = 0; LastRestartOutcome = 'NoRebootPending' })
        return 'NoRebootPending'
    }

    $start = ConvertTo-RestartClockTime -Value ([string](Get-PropertyValue -Object $prompt -Name 'RestartBusinessHoursStart' -Default '08:00'))
    $end = ConvertTo-RestartClockTime -Value ([string](Get-PropertyValue -Object $prompt -Name 'RestartBusinessHoursEnd' -Default '18:00'))
    if ($null -eq $start -or $null -eq $end) {
        Write-ProcessorLog 'RestartAfterMaxSkips: RestartBusinessHoursStart/End are not valid HH:mm times, so no restart is performed.' 'ERROR'
        return 'BusinessHoursUnreadable'
    }
    if (Test-InsideBusinessHours -Now $Now -Start $start -End $end) {
        Write-ProcessorLog "RestartAfterMaxSkips: a restart is pending but it is inside business hours ($($start.ToString('hh\:mm'))-$($end.ToString('hh\:mm'))), waiting."
        return 'InsideBusinessHours'
    }

    $seconds = Get-IntValue -Object $prompt -Name 'RestartCountdownSeconds' -Default 900
    if ($seconds -lt 300) { $seconds = 300 }
    if ($seconds -gt 3600) { $seconds = 3600 }
    $message = "EndpointOps: updates were approved because the postpone limit was reached, and this computer must restart to finish installing them. It will restart in $([int][math]::Ceiling($seconds / 60)) minutes. Please save your work now. Contact IT if you need help."
    $exit = Invoke-ShutdownExe -Arguments @('/r', '/t', [string]$seconds, '/c', $message)
    if ($exit -ne 0 -and $exit -ne 1190) {
        Write-ProcessorLog "AUDIT RestartFailed: shutdown.exe returned $exit. The restart stays armed and is retried on the next run." 'ERROR'
        return 'ShutdownFailed'
    }
    $outcome = if ($exit -eq 1190) { 'AlreadyScheduled' } else { 'Scheduled' }
    Write-ProcessorLog "AUDIT Restart$outcome countdown=${seconds}s armedAt=$($armedAt.ToString('o')) now=$($Now.ToString('o')). The logged-on user is shown the warning; an administrator can cancel with 'shutdown /a'."
    Write-PolicyState -State ([ordered]@{ RestartArmed = 0; RestartScheduledAt = $Now.ToString('o'); RestartScheduledFor = $Now.AddSeconds($seconds).ToString('o'); LastRestartOutcome = $outcome })
    return $outcome
}

$Script:InteractiveUserSids = $null
$Script:InteractiveSessionLookupFailed = $false

function Update-InteractiveUserSidCache {
    # Populates $Script:InteractiveUserSids rather than returning it: PowerShell unrolls a returned collection, so an empty HashSet becomes $null and a one-element one a bare string whose .Contains() is a substring test.
    # Enumerated once per run and cached, since it costs a WMI round trip.
    # LogonType 2 (Interactive), 10 (RemoteInteractive) and 11 (CachedInteractive) are the logons a prompt can have been shown in. Service, network and batch logons are excluded.
    # HKEY_USERS is not used: loaded hives include service SIDs that are not interactive logons.
    if ($null -ne $Script:InteractiveUserSids) { return }
    $sids = New-Object System.Collections.Generic.HashSet[string]
    try {
        foreach ($session in @(Get-CimInstance Win32_LogonSession -Filter 'LogonType=2 OR LogonType=10 OR LogonType=11' -ErrorAction Stop)) {
            foreach ($account in @(Get-CimAssociatedInstance -InputObject $session -ResultClassName Win32_Account -ErrorAction SilentlyContinue)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$account.SID)) { [void]$sids.Add([string]$account.SID) }
            }
        }
        $Script:InteractiveSessionLookupFailed = $false
    } catch {
        Write-ProcessorLog "Could not enumerate interactive logon sessions: $($_.Exception.Message)" 'ERROR'
        $Script:InteractiveSessionLookupFailed = $true
    }
    $Script:InteractiveUserSids = $sids
}

function Test-InteractiveUserSid {
    param([string]$Sid)
    Update-InteractiveUserSidCache
    if ($null -eq $Script:InteractiveUserSids) { return $false }
    return $Script:InteractiveUserSids.Contains($Sid)
}

function Get-FileOwnerSid {
    # The owner is set by the kernel to whoever created the file, and a standard
    # user cannot create a file owned by somebody else (that needs
    # SeRestorePrivilege). It is therefore a stronger binding than any token the
    # request could carry.
    param([string]$Path)
    try {
        return [string](Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        Write-ProcessorLog "Could not read the owner of ${Path}: $($_.Exception.Message)" 'WARN'
        return ''
    }
}

function Resolve-AccountSid {
    param([string]$Account)
    if ([string]::IsNullOrWhiteSpace($Account)) { return '' }
    try {
        return [string](New-Object System.Security.Principal.NTAccount($Account)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        return ''
    }
}

function Assert-RequestAuthorship {
    # Binds a queued request to the account that actually wrote it. ComputerName, Source and Choice are all user-writable, so they cannot authenticate a request.
    # The file owner is set by the kernel and cannot be set to another principal. An HMAC would add nothing: the tray and prompt run unelevated, so any key they can read to sign a request a user can read to forge one.
    param($Request, [System.IO.FileInfo]$RequestFile, [string]$Choice)

    $ownerSid = Get-FileOwnerSid -Path $RequestFile.FullName
    if ([string]::IsNullOrWhiteSpace($ownerSid)) { throw 'Could not determine the request file owner.' }
    if ($ownerSid -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')) {
        throw "Request file is owned by a service account ($ownerSid), not an interactive user."
    }

    # A request may not claim to be somebody else's: UserName is recorded as the audit trail of who chose what, so an unchecked claim would make it worthless.
    $claimed = [string](Get-PropertyValue -Object $Request -Name 'UserName' -Default '')
    if (-not [string]::IsNullOrWhiteSpace($claimed)) {
        $claimedSid = Resolve-AccountSid -Account $claimed
        if ([string]::IsNullOrWhiteSpace($claimedSid)) {
            Write-ProcessorLog "Request claims UserName '$(Get-SafeLogValue -Value $claimed)', which does not resolve to an account on this machine. Proceeding on the file owner ($ownerSid), which is authoritative." 'WARN'
        } elseif ($claimedSid -ne $ownerSid) {
            throw "Request claims UserName '$(Get-SafeLogValue -Value $claimed)' ($claimedSid) but was written by $ownerSid."
        }
    }

    $ownerIsInteractive = Test-InteractiveUserSid -Sid $ownerSid
    if ($Script:InteractiveSessionLookupFailed) {
        # Asymmetric: a choice that leads to patching is allowed with a warning, and only a choice that suppresses patching is refused when its authorship cannot be established.
        if ($Choice -in @('Postpone', 'PickDateTime', 'CheckInNow')) {
            throw "Cannot verify interactive logon sessions, so a '$Choice' request is refused."
        }
        Write-ProcessorLog "Cannot verify interactive logon sessions; allowing '$Choice' from $ownerSid because it leads to patching rather than suppressing it." 'WARN'
        return $ownerSid
    }

    if (-not $ownerIsInteractive) {
        if ($Choice -in @('Postpone', 'PickDateTime', 'CheckInNow')) {
            throw "Request was written by $ownerSid, which has no interactive logon session, so a '$Choice' request is refused."
        }
        Write-ProcessorLog "Request was written by $ownerSid, which has no interactive logon session; allowing '$Choice' because it leads to patching rather than suppressing it." 'WARN'
    }
    return $ownerSid
}

function Test-SidIsSystemOrLocalAdministrator {
    # A directory created by an elevated admin's install run is normally owned by that admin's user SID, so this asks whether the owner is a member of the local Administrators group rather than matching two well-known SIDs.
    # Uses the WinNT ADSI provider because it resolves membership by SID and does not throw on unresolvable member names, unlike Get-LocalGroupMember.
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

function Assert-RequestQueueIsGenuine {
    # Get-Acl/Set-Acl follow junctions and symlinks, and New-Item -Force no-ops on an existing reparse point, so a planted one could redirect this SYSTEM process into rewriting an arbitrary directory's ACL.
    # A pre-existing directory owned by a non-administrator is refused too: its owner can reassign permissions regardless of the ACL written onto it.
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Request queue '$Path' is a reparse point (junction/symlink), not a genuine directory."
    }
    if (-not $item.PSIsContainer) {
        throw "Request queue '$Path' exists but is not a directory."
    }
    $ownerSid = (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if (-not (Test-SidIsSystemOrLocalAdministrator -SidValue $ownerSid)) {
        throw "Request queue '$Path' is owned by $ownerSid, which is neither SYSTEM nor a member of Administrators -- that owner could reassign permissions regardless of the ACL set here."
    }
}

function Initialize-RequestQueue {
    # Creates and hardens the queue every run rather than relying on an installer. A queue created on demand by the unelevated tray or prompt would inherit ProgramData's read access for every user and be owned by a standard user, which Assert-RequestQueueIsGenuine refuses.
    # Dropbox semantics: a user may create a request and modify their own, but cannot enumerate, read, overwrite or delete anyone else's. That keeps the owner check meaningful.
    param([Parameter(Mandatory)][string]$Path)
    Assert-RequestQueueIsGenuine -Path $Path
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -Path $Path -ItemType Directory -Force | Out-Null
        Write-ProcessorLog "Created the request queue directory: $Path"
    }
    # Re-checked after creation: a reparse point could have appeared in between.
    Assert-RequestQueueIsGenuine -Path $Path

    # A fresh descriptor with only its access section populated, written through DirectoryInfo.SetAccessControl rather than Set-Acl. Set-Acl on a Get-Acl descriptor also writes the SACL, which needs SeSecurityPrivilege; writing only the DACL keeps this re-runnable without elevation.
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $system = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'
    $admins = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    $authUsers = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-11'
    $creatorOwner = New-Object System.Security.Principal.SecurityIdentifier 'S-1-3-0'
    $full = [System.Security.AccessControl.FileSystemRights]'FullControl'
    foreach ($principal in @($system, $admins)) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $principal, $full,
            [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
            [System.Security.AccessControl.PropagationFlags]'None',
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    # Folder-only, no inheritance: create a file here, learn nothing about what
    # is already here. AppendData on a container is add-subdirectory, not append
    # to a file, and FILE_DELETE_CHILD is deliberately absent so one user cannot
    # delete another's pending request.
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $authUsers, ([System.Security.AccessControl.FileSystemRights]'CreateFiles,AppendData,ReadAttributes,ReadPermissions,Synchronize'),
        [System.Security.AccessControl.InheritanceFlags]'None',
        [System.Security.AccessControl.PropagationFlags]'None',
        [System.Security.AccessControl.AccessControlType]::Allow)))
    # Inherit-only onto files, so the creator can finish writing and tidy up
    # their own request and nobody else's.
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $creatorOwner, ([System.Security.AccessControl.FileSystemRights]'Modify'),
        [System.Security.AccessControl.InheritanceFlags]'ObjectInherit',
        [System.Security.AccessControl.PropagationFlags]'InheritOnly',
        [System.Security.AccessControl.AccessControlType]::Allow)))

    $dirInfo = Get-Item -LiteralPath $Path -Force
    if ($dirInfo.PSObject.Methods['SetAccessControl']) {
        $dirInfo.SetAccessControl($acl)
    } else {
        # PowerShell 7 dropped the instance method; the extension class that
        # replaced it ships with Microsoft.PowerShell.Security on Windows.
        [System.IO.FileSystemAclExtensions]::SetAccessControl($dirInfo, $acl)
    }
}

function Get-RequestQueuePath {
    param($Config)
    $configured = [string](Get-PropertyValue -Object $Config.UserPrompt -Name 'RequestQueuePath' -Default '')
    if (-not [string]::IsNullOrWhiteSpace($configured)) { return [Environment]::ExpandEnvironmentVariables($configured) }
    return "$env:ProgramData\EndpointOpsStandard\UserPromptRequests"
}

function Invoke-QueuedRequest {
    param($Config, [System.IO.FileInfo]$RequestFile, [datetime]$CutoffUtc)
    $queue = Split-Path -Parent $RequestFile.FullName
    try {
        # $RequestFile.Length is a stale stat from the queue enumeration, and the queue is writable by any local user, so content could be swapped for something larger before this read.
        # Open the file once with FileShare.Read, check .Length on that same handle, and read from it.
        $requestStream = [System.IO.File]::Open($RequestFile.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        try {
            if ($requestStream.Length -gt 8192) { throw 'Request file is too large.' }
            $requestReader = New-Object System.IO.StreamReader($requestStream, [System.Text.Encoding]::UTF8, $true)
            $requestJson = $requestReader.ReadToEnd()
        } finally {
            $requestStream.Dispose()
        }
        $request = $requestJson | ConvertFrom-Json

        $schemaVersion = [string](Get-PropertyValue -Object $request -Name 'SchemaVersion' -Default '')
        if ([string]::IsNullOrWhiteSpace($schemaVersion)) { throw 'Request missing SchemaVersion.' }
        if ($schemaVersion -notmatch $Script:SchemaVersionPattern) { throw "Unsupported request SchemaVersion '$(Get-SafeLogValue -Value $schemaVersion)'." }

        $requestSource = [string](Get-PropertyValue -Object $request -Name 'Source' -Default '')
        if ($requestSource -notin @('EndpointOpsUserPrompt', 'EndpointOpsTray')) { throw "Unsupported request source '$(Get-SafeLogValue -Value $requestSource)'." }
        if ($requestSource -eq 'EndpointOpsTray') {
            $tray = $Config.TrayCompanion
            if (-not (Get-BoolValue -Object $tray -Name 'Enabled' -Default $false)) { throw 'Tray request rejected because TrayCompanion.Enabled=false.' }
            if (-not (Get-BoolValue -Object $tray -Name 'AllowStandardUsersToRequestUpdate' -Default $true)) { throw 'Tray request rejected because TrayCompanion.AllowStandardUsersToRequestUpdate=false.' }
        }

        $requestComputer = [string](Get-PropertyValue -Object $request -Name 'ComputerName' -Default '')
        if ([string]::IsNullOrWhiteSpace($requestComputer)) { throw 'Request missing ComputerName.' }
        if ($requestComputer -ne $env:COMPUTERNAME) {
            Write-ProcessorLog "Ignoring queued request for a different computer ($(Get-SafeLogValue -Value $requestComputer)): $($RequestFile.Name)" 'WARN'
            $Script:Summary.Rejected++
            return
        }

        $selectedAtRaw = [string](Get-PropertyValue -Object $request -Name 'SelectedAt' -Default '')
        if (-not [string]::IsNullOrWhiteSpace($selectedAtRaw)) {
            $selectedAt = ConvertTo-InvariantDateTime -Value $selectedAtRaw
            if ($selectedAt.ToUniversalTime() -lt $CutoffUtc) { throw 'Request SelectedAt is stale.' }
            if ($selectedAt.ToUniversalTime() -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { throw 'Request SelectedAt is in the future.' }
        }

        $prompt = $Config.UserPrompt
        $allowPick = Get-BoolValue -Object $prompt -Name 'AllowPickDateTime' -Default $true
        $choice = [string](Get-PropertyValue -Object $request -Name 'Choice' -Default '')
        if ($choice -eq 'PickDateTime' -and -not $allowPick) { throw 'PickDateTime request rejected because UserPrompt.AllowPickDateTime=false.' }
        if ($requestSource -eq 'EndpointOpsTray' -and $choice -notin @('CheckInNow', 'UpdateNow')) { throw "Tray request choice '$(Get-SafeLogValue -Value $choice)' is not allowed. Use CheckInNow." }
        if ($requestSource -eq 'EndpointOpsTray' -and $choice -eq 'UpdateNow' -and -not (Get-BoolValue -Object $Config.TrayCompanion -Name 'AllowManualUpdate' -Default $false)) { throw 'Tray UpdateNow request rejected because TrayCompanion.AllowManualUpdate is not set; the tray sends CheckInNow.' }
        if ($requestSource -eq 'EndpointOpsUserPrompt' -and $choice -in @('UpdateNow', 'CheckInNow')) { throw "$choice is reserved for tray requests." }
        if ($choice -notin @('Update', 'UpdateNow', 'CheckInNow', 'Postpone', 'PickDateTime', 'MaxSkipsReached')) { throw "Unsupported request Choice '$(Get-SafeLogValue -Value $choice)'." }

        # Authorship is checked once the choice is known, because the response to
        # an unverifiable author depends on what the request would DO.
        $ownerSid = Assert-RequestAuthorship -Request $request -RequestFile $RequestFile -Choice $choice

        # A check-in request changes no skip or deferral state. It only asks the agent's own task to run now, at most once a minute, and only for a request written by an interactive user.
        if ($choice -eq 'CheckInNow') {
            $checkInState = Get-PolicyState
            if (Test-ObjectProperty -Object $checkInState -Name '_ReadFailed') { throw 'Check-in request rejected because the stored policy state could not be read, so the rate limit cannot be verified.' }
            if ((Test-ObjectProperty -Object $checkInState -Name 'LastCheckInRequestProcessedAt') -and -not [string]::IsNullOrWhiteSpace([string]$checkInState.LastCheckInRequestProcessedAt)) {
                $lastCheckIn = $null
                try { $lastCheckIn = ConvertTo-InvariantDateTime -Value ([string]$checkInState.LastCheckInRequestProcessedAt) } catch { $lastCheckIn = (Get-Date) }
                if ($lastCheckIn.ToUniversalTime() -gt (Get-Date).ToUniversalTime().AddMinutes(-1)) { throw 'Check-in request rejected because one was processed less than a minute ago.' }
            }
            Write-PolicyState -State ([ordered]@{ LastChoice = $choice; LastPromptRequestProcessedAt = (Get-Date).ToString('o'); LastPromptRequestOwnerSid = $ownerSid; LastCheckInRequestProcessedAt = (Get-Date).ToString('o') })
            Start-RealUpdateRun -Config $Config
            Write-ProcessorLog "Processed 'CheckInNow' request from $($RequestFile.Name)."
            $Script:Summary.Processed++
            try { Remove-Item -LiteralPath $RequestFile.FullName -Force -ErrorAction Stop } catch { }
            return
        }

        $maxSkips = Get-IntValue -Object $prompt -Name 'MaxSkips' -Default 2
        $countPick = Get-BoolValue -Object $prompt -Name 'CountPickDateTimeAsSkip' -Default $true
        $policyState = Get-PolicyState
        $stateReadFailed = Test-ObjectProperty -Object $policyState -Name '_ReadFailed'
        $skipCount = Get-PolicySkipCount -State $policyState
        # Decided from the registry value read here, never from the request: any
        # local user can queue a 'MaxSkipsReached' file, and a forged one must not
        # be able to arm a restart. An unreadable state counts as NOT exhausted.
        $budgetExhaustedByState = ($maxSkips -ge 0 -and -not $stateReadFailed -and $skipCount -ge $maxSkips)
        $armRestart = $false
        # Before any state is written or any task started, so a refused UpdateNow
        # changes nothing. $Config.TrayCompanion is present here: an UpdateNow
        # request only gets this far from a Tray source, which was validated above.
        if ($choice -eq 'UpdateNow') { Assert-ManualUpdateThrottle -Tray $Config.TrayCompanion -State $policyState }

        # Which values this request actually decided, as opposed to merely read. Only a decided value is written back, because Write-PolicyState writes every key it is handed.
        # DeferredUntil: an ignored Postpone/PickDateTime must not wipe a deferral the user holds.
        # SkipCount: Get-PolicySkipCount returns [int]::MaxValue when the key cannot be read; that sentinel is a decision, not a value to persist.
        $deferredUntil = ''
        $deferralDecided = $false
        $skipCountDecided = $false
        $ignoredByPolicy = $false
        $pendingUpdateRun = $false
        $pendingOneShotRunAt = $null

        switch ($choice) {
            { $_ -in @('Update', 'UpdateNow', 'MaxSkipsReached') } {
                # Zero is a repair as well as a reset: it overwrites a sentinel a failed read may have stored, so it is decided unconditionally.
                $skipCount = 0
                $skipCountDecided = $true
                $deferredUntil = ''
                $deferralDecided = $true
                $startOnUpdate = if ($choice -eq 'UpdateNow') { $true } else { Get-BoolValue -Object $prompt -Name 'StartUpdaterTaskOnUpdate' -Default $true }
                if ($choice -eq 'MaxSkipsReached') {
                    $startOnUpdate = Get-BoolValue -Object $prompt -Name 'RunUpdaterWhenMaxSkipsReached' -Default $true
                    if ($startOnUpdate -and (Get-BoolValue -Object $prompt -Name 'RestartAfterMaxSkips' -Default $false)) {
                        if ($budgetExhaustedByState) {
                            $armRestart = $true
                        } else {
                            Write-ProcessorLog "AUDIT RestartNotArmed: a MaxSkipsReached request arrived but the stored SkipCount is $(if ($stateReadFailed) { 'unreadable' } else { "$skipCount/$maxSkips" }), so the postpone limit is not established and no restart is armed." 'WARN'
                        }
                    }
                }
                $pendingUpdateRun = $startOnUpdate
            }
            'Postpone' {
                if ($maxSkips -ge 0 -and $skipCount -ge $maxSkips) {
                    $ignoredByPolicy = $true
                    Write-ProcessorLog "Postpone request ignored because maximum skips already reached: $skipCount/$maxSkips. Stored SkipCount and DeferredUntil left untouched." 'WARN'
                } else {
                    # Reachable with an unreadable key only when MaxSkips is negative (unlimited postponement), where the count gates nothing.
                    # The count is left alone and only the deferral is decided, since there is no honest number to write.
                    if (-not $stateReadFailed) {
                        $skipCount++
                        $skipCountDecided = $true
                    }
                    $until = New-ClampedDeferral -Prompt $prompt -Choice 'Postpone' -RequestedUntil $null
                    $deferredUntil = $until.ToString('o')
                    $deferralDecided = $true
                }
            }
            'PickDateTime' {
                if ($maxSkips -ge 0 -and $skipCount -ge $maxSkips) {
                    $ignoredByPolicy = $true
                    Write-ProcessorLog "PickDateTime request ignored because maximum skips already reached: $skipCount/$maxSkips. Stored SkipCount and DeferredUntil left untouched." 'WARN'
                } else {
                    $requestedRaw = [string](Get-PropertyValue -Object $request -Name 'DeferredUntil' -Default '')
                    if ([string]::IsNullOrWhiteSpace($requestedRaw)) { throw 'PickDateTime request missing DeferredUntil.' }
                    $requested = ConvertTo-InvariantDateTime -Value $requestedRaw
                    if ($countPick -and -not $stateReadFailed) {
                        $skipCount++
                        $skipCountDecided = $true
                    }
                    $until = New-ClampedDeferral -Prompt $prompt -Choice 'PickDateTime' -RequestedUntil $requested
                    $deferredUntil = $until.ToString('o')
                    $deferralDecided = $true
                    $pendingOneShotRunAt = $until
                }
            }
        }

        # State is committed before the privileged actions, so a failed state write is a request that did nothing and quarantining it is accurate.
        # Both helpers below swallow and log their own failures, so neither can reach this catch.
        $state = [ordered]@{
            LastChoice = $choice
            LastPromptRequestProcessedAt = (Get-Date).ToString('o')
            # The verified author, not the claimed one. A SID cannot carry
            # control characters, so this is the one identity in the record that
            # needs no sanitizing and can be trusted after the fact.
            LastPromptRequestOwnerSid = $ownerSid
        }
        if ($skipCountDecided) { $state['SkipCount'] = $skipCount }
        if ($deferralDecided) { $state['DeferredUntil'] = $deferredUntil }
        if ($choice -eq 'UpdateNow') { $state['LastManualUpdateRequestProcessedAt'] = (Get-Date).ToString('o') }
        if ($armRestart) {
            $state['RestartArmed'] = 1
            $state['RestartArmedAt'] = (Get-Date).ToString('o')
        }
        Write-PolicyState -State $state
        if ($armRestart) { Write-ProcessorLog "AUDIT RestartArmed: SkipCount $skipCount/$maxSkips reached. A restart will be scheduled only after the updater has finished, a restart is genuinely pending, and the time is outside business hours." }

        if ($pendingUpdateRun) { Start-RealUpdateRun -Config $Config }
        if ($null -ne $pendingOneShotRunAt) { Add-OneShotUpdateTrigger -Config $Config -RunAt $pendingOneShotRunAt }

        if ($ignoredByPolicy) {
            # Refused by policy, not processed.
            Write-ProcessorLog "Refused '$choice' request from $($RequestFile.Name) at the skip limit. SkipCount=$skipCount/$maxSkips"
            $Script:Summary.Rejected++
        } else {
            $recordedSkips = if ($skipCountDecided) { "$skipCount/$maxSkips" } else { "(unchanged)/$maxSkips" }
            $recordedDeferral = if ($deferralDecided) { $deferredUntil } else { '(unchanged)' }
            Write-ProcessorLog "Processed '$choice' request from $($RequestFile.Name). SkipCount=$recordedSkips DeferredUntil=$recordedDeferral"
            $Script:Summary.Processed++
        }
    } catch {
        Write-ProcessorLog "Failed to process request $($RequestFile.FullName): $($_.Exception.Message)" 'WARN'
        $Script:Summary.Failed++
        try { Move-Item -LiteralPath $RequestFile.FullName -Destination (Join-Path $queue ($RequestFile.Name + '.bad')) -Force -ErrorAction Stop } catch { }
        return
    }
    try { Remove-Item -LiteralPath $RequestFile.FullName -Force -ErrorAction Stop } catch { }
}

try {
    Write-ProcessorLog 'EndpointOpsPromptRequestProcessor run starting.'
    if ([string]::IsNullOrWhiteSpace($ConfigPath)) { $ConfigPath = "$env:ProgramData\EndpointOpsStandard\tray-config.json" }
    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        Write-ProcessorLog "Config not found: $ConfigPath. Nothing to process." 'WARN'
        exit 0
    }
    $config = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $promptEnabled = Get-BoolValue -Object $config.UserPrompt -Name 'Enabled' -Default $false
    $trayEnabled = Get-BoolValue -Object $config.TrayCompanion -Name 'Enabled' -Default $false
    if (-not $promptEnabled -and -not $trayEnabled) {
        Write-ProcessorLog 'UserPrompt and TrayCompanion are both disabled. Nothing to process.'
        exit 0
    }

    $queue = Get-RequestQueuePath -Config $config
    # Provisioned and re-hardened every run, so a queue created on demand by the unelevated tray or prompt is repaired. Done before enumeration.
    try {
        Initialize-RequestQueue -Path $queue
    } catch {
        # Fail the run rather than read a queue whose permissions could not be
        # established. Requests stay where they are and the next run retries;
        # reading them under an unknown ACL is the thing being avoided.
        Write-ProcessorLog "Refusing to process the request queue: $($_.Exception.Message)" 'ERROR'
        exit 1
    }

    $maxRequestAgeMinutes = Get-IntValue -Object $config.UserPrompt -Name 'MaxRequestAgeMinutes' -Default 1440
    if ($maxRequestAgeMinutes -lt 5) { $maxRequestAgeMinutes = 5 }
    $maxRequestsPerRun = Get-IntValue -Object $config.UserPrompt -Name 'MaxRequestsPerRun' -Default 20
    if ($maxRequestsPerRun -lt 1) { $maxRequestsPerRun = 1 }
    if ($maxRequestsPerRun -gt 100) { $maxRequestsPerRun = 100 }
    $cutoffUtc = (Get-Date).ToUniversalTime().AddMinutes(-1 * $maxRequestAgeMinutes)

    # One lazy pass over the directory with a hard cap. The queue is writable by any local standard user, so the number of waiting files is unbounded.
    # The cap is generous relative to MaxRequestsPerRun (itself capped at 100), so only a flood is truncated.
    $scanCap = [Math]::Max(500, $maxRequestsPerRun * 20)
    $scanned = New-Object System.Collections.Generic.List[System.IO.FileInfo]
    $scannedBad = New-Object System.Collections.Generic.List[System.IO.FileInfo]
    $scanTruncated = $false
    try {
        foreach ($path in [System.IO.Directory]::EnumerateFiles($queue)) {
            if (($scanned.Count + $scannedBad.Count) -ge $scanCap) { $scanTruncated = $true; break }
            $name = [System.IO.Path]::GetFileName($path)
            # Matched explicitly rather than with a -Filter wildcard, because '*.json' and '*.json.bad' can overlap under Windows wildcard matching.
            if ($name.EndsWith('.json.bad', [System.StringComparison]::OrdinalIgnoreCase)) {
                $scannedBad.Add((New-Object System.IO.FileInfo($path)))
            } elseif ($name.EndsWith('.json', [System.StringComparison]::OrdinalIgnoreCase)) {
                $scanned.Add((New-Object System.IO.FileInfo($path)))
            }
        }
    } catch {
        Write-ProcessorLog "Could not enumerate the request queue '$queue': $($_.Exception.Message)" 'ERROR'
        exit 1
    }
    if ($scanTruncated) {
        # Said out loud, because a silently truncated scan looks identical to an
        # empty queue in the summary. Stale removal still runs over what was
        # scanned, so a flood drains over successive runs rather than wedging.
        Write-ProcessorLog "Request queue holds more than $scanCap files; this run examined the first $scanCap. The queue is writable by any local user, so this is expected under a flood and the remainder is handled by later runs." 'WARN'
    }

    foreach ($bad in @($scannedBad | Where-Object { $_.LastWriteTimeUtc -lt $cutoffUtc })) {
        Write-ProcessorLog "Removing stale bad request older than $maxRequestAgeMinutes minute(s): $($bad.Name)" 'WARN'
        Remove-Item -LiteralPath $bad.FullName -Force -ErrorAction SilentlyContinue
        $Script:Summary.BadRemoved++
    }

    # Oldest first (filenames embed a sortable yyyyMMddHHmmssfff timestamp) so multiple queued choices from one session replay in the order made, each computed against the state the previous one wrote.
    # Sorted after the cap, so the sort is bounded.
    $allRequests = @($scanned | Sort-Object Name)
    $Script:Summary.Found = $allRequests.Count
    foreach ($stale in @($allRequests | Where-Object { $_.LastWriteTimeUtc -lt $cutoffUtc })) {
        Write-ProcessorLog "Removing stale request older than $maxRequestAgeMinutes minute(s): $($stale.Name)" 'WARN'
        Remove-Item -LiteralPath $stale.FullName -Force -ErrorAction SilentlyContinue
        $Script:Summary.StaleRemoved++
    }
    $requests = @($allRequests | Where-Object { $_.LastWriteTimeUtc -ge $cutoffUtc } | Select-Object -First $maxRequestsPerRun)
    $excess = @($allRequests | Where-Object { $_.LastWriteTimeUtc -ge $cutoffUtc } | Select-Object -Skip $maxRequestsPerRun)
    foreach ($extra in $excess) {
        Write-ProcessorLog "Dropping excess request due to MaxRequestsPerRun=${maxRequestsPerRun}: $($extra.Name)" 'WARN'
        Remove-Item -LiteralPath $extra.FullName -Force -ErrorAction SilentlyContinue
        $Script:Summary.ExcessDropped++
    }

    if ($requests.Count -eq 0) {
        Write-ProcessorLog 'No queued requests to process.'
    } else {
        Write-ProcessorLog "Processing $($requests.Count) queued request(s) from $queue. Requests are treated as untrusted input."
        foreach ($item in $requests) { Invoke-QueuedRequest -Config $config -RequestFile $item -CutoffUtc $cutoffUtc }
    }

    try { $null = Invoke-SkipExhaustionRestart -Config $config } catch { Write-ProcessorLog "Restart-after-skips check failed and was skipped: $($_.Exception.Message)" 'ERROR' }

    Write-ProcessorLog ("Run summary: Found={0}; Processed={1}; Rejected={2}; Failed={3}; StaleRemoved={4}; ExcessDropped={5}; BadRemoved={6}" -f $Script:Summary.Found, $Script:Summary.Processed, $Script:Summary.Rejected, $Script:Summary.Failed, $Script:Summary.StaleRemoved, $Script:Summary.ExcessDropped, $Script:Summary.BadRemoved)
} catch {
    Write-ProcessorLog "Fatal request processor error: $($_.Exception.Message)" 'ERROR'
    exit 1
}

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDhGzDoidoV3+Yi
# I+zwYpKCq4EYIPzQP8FhoqEO7snFiKCCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIJsl
# frxNEYakhzQrUv44oq1gmmqG3ZkfK3okOEYnyGNqMA0GCSqGSIb3DQEBAQUABIIB
# ANAvvd1H7vyinaQ74WWjvq/YWm8TPBa1rV5KykZPb1M+vlr9n4g3b7r3giEGuWYY
# tOvhclWNRJS7me7ekpRs5tzQTCGXQgq4gBRPFzpRazOIYiZ5/UpjV41y++/SDBPK
# QbXJaKOQhhTHgNY3Yz8xocr037Y4B51dilZrN4SUZqKNxPZhG1sn/0/6ovUmDJvT
# Pql2yOCUWHgRpQmAfXv6CNMvy+mgXinI76AEPcNGp5L+s62vl3DP9hc1C1KbYWOL
# 2ebFe+gvogtjda6LRscj7TTnlwEjEeJFEStuWO6qXxH+AxgKB26fozsmNiO6+Fw1
# dFYIVDuhMa+geok5lP1jEbI=
# SIG # End signature block
