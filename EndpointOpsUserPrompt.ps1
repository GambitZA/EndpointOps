#requires -version 5.1
<#
EndpointOpsUserPrompt.ps1

Interactive, user-session prompt for EndpointOps.

This script is intentionally separate from the elevated UPDATER:
- It is designed to run in the logged-in user's desktop session.
- It does not run WinGet directly.
- It writes untrusted user requests to a local queue. The elevated updater validates those requests and writes protected state to HKLM:\Software\Policies\EndpointOps.
- When the user chooses Update, it writes an approval request. A managed elevated request processor consumes that request and starts/schedules the updater when policy allows.
- The user can be limited to a configured number of postpones before the updater is started without another prompt.

Important:
A gMSA/service-account task normally cannot display UI on a logged-in user's desktop. Use this
script from a separate user-context Scheduled Task or deploy it as a user-side GPO/Scheduled Task.
#>

[CmdletBinding()]
param(
    [string]$ManifestPath,
    [string]$ConfigPath,
    [switch]$DebugMode
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Script:ToolkitVersion = '12.26.07.0.7'

function Hide-ConsoleWindow {
    # Hide the console window handle directly; -WindowStyle Hidden is not honored when Windows Terminal is the default host.
    try {
        if (-not ('EndpointOps.Win32ConsoleWindow' -as [type])) {
            Add-Type -Name Win32ConsoleWindow -Namespace EndpointOps -MemberDefinition @'
[DllImport("kernel32.dll")]
public static extern IntPtr GetConsoleWindow();
[DllImport("user32.dll")]
public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
'@ -ErrorAction Stop
        }
        $hwnd = [EndpointOps.Win32ConsoleWindow]::GetConsoleWindow()
        if ($hwnd -ne [IntPtr]::Zero) { [void][EndpointOps.Win32ConsoleWindow]::ShowWindow($hwnd, 0) }
    } catch { }
}
Hide-ConsoleWindow

function Resolve-ToolkitRoot {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { return $PSScriptRoot }
    if (-not [string]::IsNullOrWhiteSpace($PSCommandPath)) { return (Split-Path -Parent $PSCommandPath) }
    $invocationPath = $MyInvocation.MyCommand.Path
    if (-not [string]::IsNullOrWhiteSpace($invocationPath)) { return (Split-Path -Parent $invocationPath) }
    return (Get-Location).ProviderPath
}

$Script:ToolkitRoot = Resolve-ToolkitRoot
if ([string]::IsNullOrWhiteSpace($ManifestPath)) { $ManifestPath = Join-Path $Script:ToolkitRoot 'EndpointOps.manifest.json' }

function Write-PromptLog {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line
    try {
        $base = $env:LOCALAPPDATA
        if ([string]::IsNullOrWhiteSpace($base)) { $base = $env:TEMP }
        $dir = Join-Path $base 'EndpointOps'
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
        Add-Content -LiteralPath (Join-Path $dir 'EndpointOpsUserPrompt.log') -Encoding UTF8 -Value $line
    } catch { }
}

function Read-JsonFile {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "JSON file not found: $Path" }
    return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json)
}

function Test-ObjectProperty {
    param($Object, [string]$Name)
    if ($null -eq $Object -or [string]::IsNullOrWhiteSpace($Name)) { return $false }
    try { return ($null -ne $Object.PSObject.Properties[$Name]) } catch { return $false }
}

function ConvertTo-InvariantDateTime {
    param([Parameter(Mandatory)] [string]$Value)

    return [datetime]::Parse(
        $Value,
        [System.Globalization.CultureInfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::RoundtripKind
    )
}

function Load-ManifestOrDefault {
    param([Parameter(Mandatory)][string]$Path)
    if (Test-Path -LiteralPath $Path) { return (Read-JsonFile -Path $Path) }
    return [pscustomobject]@{ FileNames = [pscustomobject]@{ ConfigFile = 'EndpointOps.config.json' } }
}

function Get-ManifestFileName {
    param($Manifest, [string]$Name, [string]$Default)
    if ((Test-ObjectProperty -Object $Manifest -Name 'FileNames') -and (Test-ObjectProperty -Object $Manifest.FileNames -Name $Name)) {
        $value = [string]$Manifest.FileNames.$Name
        if (-not [string]::IsNullOrWhiteSpace($value)) { return $value }
    }
    return $Default
}

function Get-PropertyValue {
    param($Object, [string]$Name, $Default)
    if ((Test-ObjectProperty -Object $Object -Name $Name) -and $null -ne $Object.$Name -and -not [string]::IsNullOrWhiteSpace([string]$Object.$Name)) {
        return $Object.$Name
    }
    return $Default
}

function Ensure-Directory {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -ItemType Directory -Force | Out-Null }
}

function Get-StatePath {
    param($Config)
    # State lives under HKLM policy so standard users cannot edit it to reset skip counts.
    return 'HKLM:\Software\Policies\EndpointOps'
}


function Get-RequestQueuePath {
    param($Config)
    $configured = [string](Get-PropertyValue -Object $Config.UserPrompt -Name 'RequestQueuePath' -Default '')
    if (-not [string]::IsNullOrWhiteSpace($configured)) { return [Environment]::ExpandEnvironmentVariables($configured) }
    $localRoot = [string](Get-PropertyValue -Object $Config -Name 'LocalRoot' -Default 'C:\ProgramData\EndpointOpsStandard')
    return (Join-Path $localRoot 'UserPromptRequests')
}

function Assert-RequestQueueIsGenuine {
    # The prompt runs unelevated, so it only checks the queue and never creates it: a directory made by a standard user stays under that user's control.
    # Reparse points are refused because Get-Acl and Get-Item follow them.
    param([Parameter(Mandatory)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "The request queue '$Path' is a reparse point (junction/symlink), not a genuine directory."
    }
    if (-not $item.PSIsContainer) {
        throw "The request queue '$Path' exists but is not a directory."
    }
}

function Resolve-UsableRequestQueue {
    # The elevated request processor creates and hardens the queue. When it is missing, ask that task to run and wait briefly.
    param($Config)
    $queue = Get-RequestQueuePath -Config $Config
    if (Test-Path -LiteralPath $queue) {
        Assert-RequestQueueIsGenuine -Path $queue
        return $queue
    }

    Write-PromptLog "Request queue '$queue' does not exist. Asking the elevated request processor to provision it." 'WARN'
    Try-StartRequestProcessorTask -Config $Config -Reason 'ProvisionRequestQueue'
    # Bounded wait for the queue directory to appear.
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $queue) {
            Assert-RequestQueueIsGenuine -Path $queue
            Write-PromptLog "Request queue provisioned by the elevated request processor: $queue"
            return $queue
        }
        Start-Sleep -Milliseconds 250
    }
    throw "The request queue '$queue' is not provisioned and the elevated request processor did not create it. Install the prompt task, or run the EndpointOps request processor task once, then try again."
}

function Write-ChoiceRequest {
    param(
        $Config,
        [string]$Choice,
        [nullable[datetime]]$DeferredUntil,
        [int]$SkipCount = 0,
        [bool]$SkipLimitReached = $false
    )
    $queue = Resolve-UsableRequestQueue -Config $Config
    $safeUser = ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name -replace '[^a-zA-Z0-9_.-]', '_')
    $name = '{0}-{1}-{2}.json' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMddHHmmssfff'), $safeUser
    $path = Join-Path $queue $name
    $request = [ordered]@{
        SchemaVersion = $Script:ToolkitVersion
        ComputerName = $env:COMPUTERNAME
        UserName = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        Choice = $Choice
        SelectedAt = (Get-Date).ToString('o')
        DeferredUntil = if ($null -ne $DeferredUntil) { ([datetime]$DeferredUntil).ToString('o') } else { '' }
        RequestedSkipCount = $SkipCount
        RequestedSkipLimitReached = $SkipLimitReached
        Source = 'EndpointOpsUserPrompt'
    }
    # Exclusive create, then a non-overwriting move, so neither the staging file nor the final name may already exist.
    $json = $request | ConvertTo-Json -Depth 5
    $tmp = "$path.tmp"
    try {
        $stream = [System.IO.File]::Open($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $writer = New-Object System.IO.StreamWriter($stream, (New-Object System.Text.UTF8Encoding($true)))
            $writer.Write($json)
            $writer.Flush()
            $writer.Dispose()
        } finally {
            $stream.Dispose()
        }
        [System.IO.File]::Move($tmp, $path)
    } catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        throw "Could not write the user choice request to '$path': $($_.Exception.Message)"
    }
    Write-PromptLog "User choice request written: $path"
}

function Write-ChoiceRequestOrTellTheUser {
    # Returns $true on success; on failure the user is told and the caller stops.
    param(
        $Config,
        [string]$Choice,
        [nullable[datetime]]$DeferredUntil,
        [int]$SkipCount = 0,
        [bool]$SkipLimitReached = $false,
        [string]$UserAction
    )
    try {
        Write-ChoiceRequest -Config $Config -Choice $Choice -DeferredUntil $DeferredUntil -SkipCount $SkipCount -SkipLimitReached $SkipLimitReached
        return $true
    } catch {
        Write-PromptLog "Could not queue the '$Choice' request: $($_.Exception.Message)" 'ERROR'
        $what = if ([string]::IsNullOrWhiteSpace($UserAction)) { 'Your choice' } else { $UserAction }
        try {
            Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
            [System.Windows.Forms.MessageBox]::Show(
                "$what could not be recorded, so nothing has changed. Please try again, and contact your service desk if it keeps failing.`r`n`r`nDetail: $($_.Exception.Message)",
                'EndpointOps', 'OK', 'Warning') | Out-Null
        } catch {
            # With no usable GUI the log is all that is possible; the queue failure is what gets reported.
            Write-PromptLog "Could not display the queue failure to the user: $($_.Exception.Message)" 'WARN'
        }
        return $false
    }
}

function Read-State {
    # A missing key means no skips and no deferral yet. A key that exists but cannot be read is flagged with _ReadFailed so callers can fail closed.
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) {
        try {
            return (Get-ItemProperty -LiteralPath $Path -ErrorAction Stop)
        } catch {
            Write-PromptLog "Could not read policy state from ${Path}: $($_.Exception.Message) -- failing closed (treating skip limits as already reached)." 'ERROR'
            return [pscustomobject]@{ _ReadFailed = $true }
        }
    }
    return [pscustomobject]@{}
}


function Test-IsCurrentlyDeferred {
    param($State)
    # Fail closed here means NOT deferred: believing a deferral on unreadable state would hide the prompt indefinitely.
    if (Test-ObjectProperty -Object $State -Name '_ReadFailed') { return $false }
    if ((Test-ObjectProperty -Object $State -Name 'DeferredUntil') -and -not [string]::IsNullOrWhiteSpace([string]$State.DeferredUntil)) {
        try {
            $until = ConvertTo-InvariantDateTime -Value ([string]$State.DeferredUntil)
            return ($until -gt (Get-Date))
        } catch { return $false }
    }
    return $false
}

function Get-PromptBool {
    param($Prompt, [string]$Name, [bool]$Default)
    if ((Test-ObjectProperty -Object $Prompt -Name $Name) -and $null -ne $Prompt.$Name) {
        try { return [bool]$Prompt.$Name } catch { return $Default }
    }
    return $Default
}

function Get-PromptInt {
    param($Prompt, [string]$Name, [int]$Default)
    if ((Test-ObjectProperty -Object $Prompt -Name $Name) -and $null -ne $Prompt.$Name -and -not [string]::IsNullOrWhiteSpace([string]$Prompt.$Name)) {
        try { return [int]$Prompt.$Name } catch { return $Default }
    }
    return $Default
}

function Get-EffectivePostponeMinutes {
    # The configured postpone value with the floor applied, used for both the button label and the requested deferral.
    # The elevated processor applies the same floor.
    param($Prompt)
    $minutes = Get-PromptInt -Prompt $Prompt -Name 'PostponeMinutes' -Default 240
    if ($minutes -lt 5) { return 5 }
    return $minutes
}

function Get-StateSkipCount {
    param($State)
    if (Test-ObjectProperty -Object $State -Name '_ReadFailed') { return [int]::MaxValue }
    if ((Test-ObjectProperty -Object $State -Name 'SkipCount') -and -not [string]::IsNullOrWhiteSpace([string]$State.SkipCount)) {
        # A SkipCount that is not a parseable int is corrupted state and fails closed.
        try { return [int]$State.SkipCount } catch { return [int]::MaxValue }
    }
    return 0
}

function Get-IncrementedSkipCount {
    # Get-StateSkipCount returns [int]::MaxValue for unreadable state, so clamp to keep the value within the [int] parameter.
    # The claimed count is advisory: the elevated processor recomputes skip state itself.
    param($State)
    $current = [long](Get-StateSkipCount -State $State)
    if ($current -ge [int]::MaxValue) { return [int]::MaxValue }
    return [int]($current + 1)
}

function Test-MaxSkipsReached {
    param($Config, $State)
    $prompt = $Config.UserPrompt
    $maxSkips = Get-PromptInt -Prompt $prompt -Name 'MaxSkips' -Default 2
    # A negative MaxSkips means unlimited postponement, so this check comes before the _ReadFailed path.
    if ($maxSkips -lt 0) { return $false }
    return ((Get-StateSkipCount -State $State) -ge $maxSkips)
}


function Get-StateStringValue {
    param($State, [string]$Name, [string]$Default = '')
    if ((Test-ObjectProperty -Object $State -Name $Name) -and $null -ne $State.$Name -and -not [string]::IsNullOrWhiteSpace([string]$State.$Name)) {
        return [string]$State.$Name
    }
    return $Default
}

function Get-LastSuccessfulUpdateText {
    param($State)
    $raw = Get-StateStringValue -State $State -Name 'LastSuccessfulUpdateAt' -Default ''
    if ([string]::IsNullOrWhiteSpace($raw)) {
        $raw = Get-StateStringValue -State $State -Name 'LastSuccessfulUpdaterRunAt' -Default ''
    }
    if ([string]::IsNullOrWhiteSpace($raw)) { return 'No successful update has been recorded yet.' }
    try {
        $dt = ConvertTo-InvariantDateTime -Value $raw
        return $dt.ToString('yyyy-MM-dd HH:mm')
    } catch {
        return $raw
    }
}


function Get-BrandingLogoCandidatePath {
    param($Config)
    if (-not (Test-ObjectProperty -Object $Config -Name 'Branding') -or -not $Config.Branding) { return '' }
    $branding = $Config.Branding
    $enabled = Get-PromptBool -Prompt $branding -Name 'Enabled' -Default $false
    $promptLogo = Get-PromptBool -Prompt $branding -Name 'UserPromptLogoEnabled' -Default $true
    if (-not $enabled -or -not $promptLogo) { return '' }
    $logoPath = [string](Get-PropertyValue -Object $branding -Name 'LogoPath' -Default '')
    if (-not [string]::IsNullOrWhiteSpace($logoPath)) {
        $expanded = [Environment]::ExpandEnvironmentVariables($logoPath)
        if (Test-Path -LiteralPath $expanded -PathType Leaf) { return $expanded }
    }
    $dataUri = [string](Get-PropertyValue -Object $branding -Name 'LogoDataUri' -Default '')
    if ($dataUri -match '^data:image/(png|jpeg|jpg|gif);base64,') {
        try {
            $ext = if ($Matches[1] -eq 'jpeg') { 'jpg' } else { $Matches[1] }
            $maxBytes = Get-PromptInt -Prompt $branding -Name 'MaxLogoBytes' -Default 262144
            $base64 = $dataUri -replace '^data:image/(png|jpeg|jpg|gif);base64,',''
            # Whitespace is legal in base64 and is removed before measuring length.
            $base64 = $base64 -replace '\s',''

            # Lower bound on the decoded size, so an oversized payload is rejected without being decoded.
            $minimumDecodedBytes = [Math]::Max(0, ([Math]::Floor($base64.Length / 4) * 3) - 2)
            if ($minimumDecodedBytes -gt $maxBytes) {
                Write-PromptLog "Branding.LogoDataUri is larger than MaxLogoBytes ($maxBytes); skipping the logo without decoding it." 'WARN'
                return ''
            }

            $bytes = [Convert]::FromBase64String($base64)
            # The exact check still catches a payload just over the cap.
            if ($bytes.Length -gt $maxBytes) { return '' }
            $dir = Join-Path $env:TEMP 'EndpointOpsBranding'
            Ensure-Directory -Path $dir
            $tmpLogo = Join-Path $dir ("client-logo.$ext")
            [System.IO.File]::WriteAllBytes($tmpLogo, $bytes)
            return $tmpLogo
        } catch { return '' }
    }
    return ''
}

function Set-BorderlessFormChrome {
    # Borderless dialog: a rounded, thin-bordered panel that can be dragged.
    param(
        [Parameter(Mandatory)]$Form,
        [int]$CornerRadius = 10,
        [array]$DragControls = @()
    )
    Add-Type -AssemblyName System.Drawing -ErrorAction SilentlyContinue

    $Form.FormBorderStyle = 'None'
    $Form.ControlBox = $false

    $borderColor = [System.Drawing.Color]::FromArgb(56, 56, 60)
    $buildPath = {
        param($width, $height, $radius)
        $path = New-Object System.Drawing.Drawing2D.GraphicsPath
        $d = $radius * 2
        $path.AddArc(0, 0, $d, $d, 180, 90)
        $path.AddArc($width - $d, 0, $d, $d, 270, 90)
        $path.AddArc($width - $d, $height - $d, $d, $d, 0, 90)
        $path.AddArc(0, $height - $d, $d, $d, 90, 90)
        $path.CloseFigure()
        return $path
    }

    $Form.Add_Shown({
        $path = & $buildPath $Form.Width $Form.Height $CornerRadius
        $Form.Region = New-Object System.Drawing.Region($path)
        $path.Dispose()
    }.GetNewClosure())

    $Form.Add_Paint({
        param($sender, $e)
        $path = & $buildPath $sender.Width $sender.Height $CornerRadius
        $e.Graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $pen = New-Object System.Drawing.Pen($borderColor, 1)
        $e.Graphics.DrawPath($pen, $path)
        $pen.Dispose()
        $path.Dispose()
    }.GetNewClosure())

    $dragState = @{ Dragging = $false; StartPoint = $null; FormStart = $null }
    $dragDown = {
        param($sender, $e)
        if ($e.Button -ne [System.Windows.Forms.MouseButtons]::Left) { return }
        $dragState.Dragging = $true
        $dragState.StartPoint = [System.Windows.Forms.Cursor]::Position
        $dragState.FormStart = $Form.Location
    }.GetNewClosure()
    $dragMove = {
        param($sender, $e)
        if (-not $dragState.Dragging) { return }
        $current = [System.Windows.Forms.Cursor]::Position
        $dx = $current.X - $dragState.StartPoint.X
        $dy = $current.Y - $dragState.StartPoint.Y
        $Form.Location = New-Object System.Drawing.Point(($dragState.FormStart.X + $dx), ($dragState.FormStart.Y + $dy))
    }.GetNewClosure()
    $dragUp = { $dragState.Dragging = $false }.GetNewClosure()

    $Form.Add_MouseDown($dragDown)
    $Form.Add_MouseMove($dragMove)
    $Form.Add_MouseUp($dragUp)
    foreach ($ctrl in $DragControls) {
        $ctrl.Add_MouseDown($dragDown)
        $ctrl.Add_MouseMove($dragMove)
        $ctrl.Add_MouseUp($dragUp)
    }
}

function Add-BrandingLogoToForm {
    param($Form, $Config)
    $logoPath = Get-BrandingLogoCandidatePath -Config $Config
    if ([string]::IsNullOrWhiteSpace($logoPath)) { return 0 }
    try {
        $image = [System.Drawing.Image]::FromFile($logoPath)
        $picture = New-Object System.Windows.Forms.PictureBox
        $picture.Image = $image
        $picture.SizeMode = [System.Windows.Forms.PictureBoxSizeMode]::Zoom
        $picture.Width = 56
        $picture.Height = 56
        $picture.Location = New-Object System.Drawing.Point -ArgumentList 24, 18
        $picture.BackColor = $Form.BackColor
        $Form.Controls.Add($picture)
        return 60
    } catch {
        Write-PromptLog "Branding logo could not be loaded: $($_.Exception.Message)" 'WARN'
        return 0
    }
}

function New-PromptButton {
    param(
        [string]$Text,
        [int]$X,
        [int]$Y,
        [int]$Width = 128,
        [bool]$Primary = $false
    )
    $button = New-Object System.Windows.Forms.Button
    $button.Text = $Text
    $button.Width = $Width
    $button.Height = 36
    $button.Location = New-Object System.Drawing.Point -ArgumentList $X, $Y
    $button.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $button.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    if ($Primary) {
        $button.ForeColor = [System.Drawing.Color]::White
        $button.BackColor = [System.Drawing.Color]::FromArgb(37, 99, 235)
        $button.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(59, 130, 246)
    } else {
        $button.ForeColor = [System.Drawing.Color]::FromArgb(232, 232, 234)
        $button.BackColor = [System.Drawing.Color]::FromArgb(40, 40, 43)
        $button.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(72, 72, 77)
    }
    $button.FlatAppearance.MouseOverBackColor = [System.Drawing.Color]::FromArgb(59, 130, 246)
    $button.FlatAppearance.MouseDownBackColor = [System.Drawing.Color]::FromArgb(29, 78, 216)
    return $button
}

function Get-ServiceDeskMailToUri {
    param($Config)
    $prompt = $Config.UserPrompt
    $email = [string](Get-PropertyValue -Object $prompt -Name 'ServiceDeskEmail' -Default '')
    if ([string]::IsNullOrWhiteSpace($email)) { return $null }

    $subject = [string](Get-PropertyValue -Object $prompt -Name 'ServiceDeskSubject' -Default 'Endpoint update assistance request')
    $defaultBody = "Hello Service Desk,`r`n`r`nI need assistance with endpoint updates on computer $env:COMPUTERNAME.`r`n`r`nThank you."
    $body = [string](Get-PropertyValue -Object $prompt -Name 'ServiceDeskBody' -Default $defaultBody)
    $body = $body.Replace('%COMPUTERNAME%', $env:COMPUTERNAME)

    # The address is validated before it is placed in the mailto; a malformed address is refused like an unconfigured one.
    try {
        # MailAddress also accepts a display name ("Help Desk <help@x>"); only
        # the address itself belongs in a mailto:.
        $parsedAddress = (New-Object System.Net.Mail.MailAddress($email)).Address
    } catch {
        Write-PromptLog "UserPrompt.ServiceDeskEmail is not a valid email address, so the Contact Service Desk link is unavailable: $($_.Exception.Message)" 'WARN'
        return $null
    }
    # Only a narrow character set is accepted: '&', '?', '=' and '#' could end the recipient or add a mailto field, and '%' starts a percent-escape.
    # An address that passes needs no escaping.
    if ($parsedAddress -notmatch "^[A-Za-z0-9._+'!~-]+@[A-Za-z0-9.-]+$") {
        Write-PromptLog "UserPrompt.ServiceDeskEmail contains characters that cannot be placed in a mailto: link safely, so the Contact Service Desk link is unavailable." 'WARN'
        return $null
    }
    $encodedSubject = [System.Uri]::EscapeDataString($subject)
    $encodedBody = [System.Uri]::EscapeDataString($body)
    return "mailto:${parsedAddress}?subject=$encodedSubject&body=$encodedBody"
}

function Open-ServiceDeskEmail {
    param($Config)
    $uri = Get-ServiceDeskMailToUri -Config $Config
    if ([string]::IsNullOrWhiteSpace($uri)) {
        [System.Windows.Forms.MessageBox]::Show('No service desk email address is configured.', 'EndpointOps', 'OK', 'Information') | Out-Null
        return
    }
    try {
        Start-Process $uri | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Could not open the default email client:`r`n$($_.Exception.Message)", 'EndpointOps', 'OK', 'Warning') | Out-Null
    }
}

function Start-RequestProcessorTask {
    param($Config)
    $prompt = $Config.UserPrompt
    $taskName = [string](Get-PropertyValue -Object $prompt -Name 'RequestProcessorTaskName' -Default 'EndpointOpsPromptRequestProcessor')
    $taskPath = [string](Get-PropertyValue -Object $prompt -Name 'RequestProcessorTaskPath' -Default $Config.ScheduledTask.TaskPath)
    if ([string]::IsNullOrWhiteSpace($taskName)) { throw 'UserPrompt.RequestProcessorTaskName is blank.' }
    if ([string]::IsNullOrWhiteSpace($taskPath)) { $taskPath = '\' }
    Import-Module ScheduledTasks -ErrorAction Stop
    Start-ScheduledTask -TaskPath $taskPath -TaskName $taskName
}

function Try-StartRequestProcessorTask {
    param($Config, [string]$Reason)
    $enabled = Get-PromptBool -Prompt $Config.UserPrompt -Name 'StartRequestProcessorTaskOnUserChoice' -Default $true
    if (-not $enabled) { return }
    try {
        Start-RequestProcessorTask -Config $Config
        Write-PromptLog "Request processor task was signaled after user choice: $Reason" 'SUCCESS'
    } catch {
        # Standard users often cannot start elevated SYSTEM/gMSA tasks. This is not
        # treated as fatal; the scheduled request processor will consume the request.
        Write-PromptLog "Could not start request processor task after '$Reason'. The request remains queued for the managed processor schedule. $($_.Exception.Message)" 'WARN'
    }
}

# User-selected choices are written to the request queue and processed by the elevated updater/request processor.

function Show-DateTimePicker {
    param([datetime]$Initial)
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'Pick update date and time'
    $form.StartPosition = 'CenterScreen'
    $form.Size = New-Object System.Drawing.Size(430,190)
    $form.BackColor = [System.Drawing.Color]::FromArgb(35,35,38)
    $form.ForeColor = [System.Drawing.Color]::FromArgb(232,232,234)
    $form.MinimizeBox = $false
    $form.MaximizeBox = $false
    $form.TopMost = $true

    $label = New-Object System.Windows.Forms.Label
    $label.Text = 'Choose when updates may run on this computer:'
    $label.AutoSize = $true
    $label.ForeColor = [System.Drawing.Color]::FromArgb(232,232,234)
    $label.Location = New-Object System.Drawing.Point(18,18)
    $form.Controls.Add($label)
    Set-BorderlessFormChrome -Form $form -DragControls @($label)

    $picker = New-Object System.Windows.Forms.DateTimePicker
    $picker.Format = [System.Windows.Forms.DateTimePickerFormat]::Custom
    $picker.CustomFormat = 'yyyy-MM-dd HH:mm'
    $picker.ShowUpDown = $false
    $picker.MinDate = (Get-Date).AddMinutes(5)
    $picker.Value = if ($Initial -gt $picker.MinDate) { $Initial } else { (Get-Date).AddHours(4) }
    $picker.Width = 250
    $picker.Location = New-Object System.Drawing.Point(20,52)
    $form.Controls.Add($picker)

    # Centered as a group (110/220 for two 100px buttons with a 10px gap in the
    # 430px-wide dialog) rather than left-anchored, matching the main prompt's layout.
    $ok = New-PromptButton -Text 'Save' -X 110 -Y 100 -Width 100 -Primary $true
    $ok.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $form.AcceptButton = $ok
    $form.Controls.Add($ok)

    $cancel = New-PromptButton -Text 'Cancel' -X 220 -Y 100 -Width 100
    $cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.CancelButton = $cancel
    $form.Controls.Add($cancel)

    $result = $form.ShowDialog()
    if ($result -eq [System.Windows.Forms.DialogResult]::OK) { return $picker.Value }
    return $null
}

function Show-UpdatePrompt {
    param($Config, $State)
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    $prompt = $Config.UserPrompt
    $message = [string](Get-PropertyValue -Object $prompt -Name 'Message' -Default 'Updates will begin shortly as per the IT maintenance schedule.')
    $allowPick = $true
    if (Test-ObjectProperty -Object $prompt -Name 'AllowPickDateTime') { $allowPick = [bool]$prompt.AllowPickDateTime }

    $showLastSuccess = Get-PromptBool -Prompt $prompt -Name 'ShowLastSuccessfulUpdate' -Default $true
    $lastSuccessText = if ($showLastSuccess) { Get-LastSuccessfulUpdateText -State $State } else { '' }

    $maxSkips = Get-PromptInt -Prompt $prompt -Name 'MaxSkips' -Default 2
    $usedSkips = Get-StateSkipCount -State $State
    $remainingSkips = if ($maxSkips -lt 0) { 'Unlimited' } else { [Math]::Max(0, $maxSkips - $usedSkips).ToString() }
    # The effective postpone value, floor included.
    $postponeMinutes = Get-EffectivePostponeMinutes -Prompt $prompt
    $postponeText = "Postpone ($postponeMinutes min)"

    $contactEnabled = Get-PromptBool -Prompt $prompt -Name 'ContactServiceDeskEnabled' -Default $true
    $serviceDeskEmail = [string](Get-PropertyValue -Object $prompt -Name 'ServiceDeskEmail' -Default '')
    if ([string]::IsNullOrWhiteSpace($serviceDeskEmail)) { $contactEnabled = $false }

    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'EndpointOps Updater'
    $form.StartPosition = 'CenterScreen'
    $form.Size = New-Object System.Drawing.Size(790,210)
    $form.BackColor = [System.Drawing.Color]::FromArgb(35,35,38)
    $form.ForeColor = [System.Drawing.Color]::FromArgb(232,232,234)
    $form.MinimizeBox = $false
    $form.MaximizeBox = $false
    $form.TopMost = $true

    $logoOffset = Add-BrandingLogoToForm -Form $form -Config $Config
    if ($logoOffset -gt 0) { $form.Height = 270 }

    # Sits beside the logo when present, vertically centered in the 56px header band.
    $title = New-Object System.Windows.Forms.Label
    $title.Text = 'EndpointOps Updater'
    $title.AutoSize = $false
    $title.Width = 600
    $title.Height = 32
    $titleX = if ($logoOffset -gt 0) { 24 + 56 + 16 } else { 20 }
    $titleY = if ($logoOffset -gt 0) { 18 + [int]((56 - 32) / 2) } else { 16 }
    $title.Location = New-Object System.Drawing.Point -ArgumentList $titleX, $titleY
    $title.Font = New-Object System.Drawing.Font('Segoe UI', 16, [System.Drawing.FontStyle]::Bold)
    $title.ForeColor = [System.Drawing.Color]::FromArgb(232,232,234)
    $form.Controls.Add($title)

    $label = New-Object System.Windows.Forms.Label
    $label.Text = "Updates will begin shortly as per the IT maintenance schedule."
    if (-not [string]::IsNullOrWhiteSpace($message)) { $label.Text = $message }
    $label.AutoSize = $false
    $label.Width = 720
    $label.Height = 24
    $label.Location = New-Object System.Drawing.Point -ArgumentList 20, (38 + $logoOffset)
    $label.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $label.ForeColor = [System.Drawing.Color]::FromArgb(232,232,234)
    $form.Controls.Add($label)

    $status = New-Object System.Windows.Forms.Label
    $status.AutoSize = $false
    $status.Width = 720
    $status.Height = 40
    $status.Location = New-Object System.Drawing.Point -ArgumentList 20, (62 + $logoOffset)
    $status.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $status.ForeColor = [System.Drawing.Color]::FromArgb(161,161,166)
    if ($showLastSuccess) {
        $status.Text = "Last successful update: $lastSuccessText`r`nRemaining postpones: $remainingSkips"
    } else {
        $status.Text = "Remaining postpones: $remainingSkips"
    }
    $form.Controls.Add($status)
    Set-BorderlessFormChrome -Form $form -DragControls @($title, $label, $status)

    # Button row is centered as a group (not left-anchored at a fixed X) so it
    # looks intentional whether 3 or 4 buttons end up shown.
    $buttonY = 112 + $logoOffset
    $buttonGap = 10
    $updateWidth = 128
    $skipWidth = 148
    $pickWidth = 150
    $contactWidth = 170
    $rowWidth = $updateWidth + $buttonGap + $skipWidth + $buttonGap + $pickWidth
    if ($contactEnabled) { $rowWidth += $buttonGap + $contactWidth }
    $rowX = [Math]::Max(20, [int](($form.Width - $rowWidth) / 2))

    $update = New-PromptButton -Text 'Update' -X $rowX -Y $buttonY -Width $updateWidth -Primary $true
    $update.DialogResult = [System.Windows.Forms.DialogResult]::Yes
    $form.Controls.Add($update)

    $skipX = $rowX + $updateWidth + $buttonGap
    $skip = New-PromptButton -Text $postponeText -X $skipX -Y $buttonY -Width $skipWidth
    $skip.DialogResult = [System.Windows.Forms.DialogResult]::No
    $form.Controls.Add($skip)

    $pickX = $skipX + $skipWidth + $buttonGap
    $pick = New-PromptButton -Text 'Pick Date and Time' -X $pickX -Y $buttonY -Width $pickWidth
    $pick.Enabled = $allowPick
    $pick.DialogResult = [System.Windows.Forms.DialogResult]::Retry
    $form.Controls.Add($pick)

    if ($contactEnabled) {
        $contactX = $pickX + $pickWidth + $buttonGap
        $contact = New-PromptButton -Text 'Contact Service Desk' -X $contactX -Y $buttonY -Width $contactWidth
        $contact.Add_Click({ Open-ServiceDeskEmail -Config $Config })
        $form.Controls.Add($contact)
        $note = New-Object System.Windows.Forms.Label
        $note.Text = "Contact Service Desk will open a new email to $serviceDeskEmail."
        $note.AutoSize = $false
        $note.Width = $rowWidth
        $note.Height = 20
        $note.Location = New-Object System.Drawing.Point -ArgumentList $rowX, (154 + $logoOffset)
        $note.Font = New-Object System.Drawing.Font('Segoe UI', 8)
        $note.ForeColor = [System.Drawing.Color]::FromArgb(161,161,166)
        $form.Controls.Add($note)
    }

    $form.AcceptButton = $update
    Write-PromptLog 'Showing EndpointOps user update prompt.'
    $result = $form.ShowDialog()
    Write-PromptLog "EndpointOps user update prompt closed with result: $result."
    return $result
}

try {
    Write-PromptLog "EndpointOps user prompt starting. ConfigPath=$ConfigPath"
    $manifest = Load-ManifestOrDefault -Path $ManifestPath
    if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
        $ConfigPath = Join-Path $Script:ToolkitRoot (Get-ManifestFileName -Manifest $manifest -Name 'ConfigFile' -Default 'EndpointOps.config.json')
    }

    $config = Read-JsonFile -Path $ConfigPath
    if (-not (Test-ObjectProperty -Object $config -Name 'UserPrompt') -or -not $config.UserPrompt) {
        Write-PromptLog 'No UserPrompt section exists in config. Nothing to display.' 'WARN'
        exit 0
    }

    $enabled = $false
    if (Test-ObjectProperty -Object $config.UserPrompt -Name 'Enabled') { $enabled = [bool]$config.UserPrompt.Enabled }
    if (-not $enabled) {
        Write-PromptLog 'UserPrompt.Enabled is false. Nothing to display.'
        exit 0
    }

    $statePath = Get-StatePath -Config $config
    $state = Read-State -Path $statePath

    if (Test-IsCurrentlyDeferred -State $state) {
        Write-PromptLog "Updates are currently deferred until $($state.DeferredUntil). Prompt not shown. StateStore=$statePath SkipCount=$(Get-StateSkipCount -State $state)."
        exit 0
    }

    if (Test-MaxSkipsReached -Config $config -State $state) {
        $currentSkips = Get-StateSkipCount -State $state
        Write-PromptLog "Maximum skip count reached ($currentSkips). Queueing managed update request without showing prompt." 'WARN'
        if (-not (Write-ChoiceRequestOrTellTheUser -Config $config -Choice 'MaxSkipsReached' -DeferredUntil $null -SkipCount $currentSkips -SkipLimitReached $true -UserAction 'The managed update request')) { exit 1 }
        $runAtLimit = Get-PromptBool -Prompt $config.UserPrompt -Name 'RunUpdaterWhenMaxSkipsReached' -Default $true
        if ($runAtLimit) {
            Try-StartRequestProcessorTask -Config $config -Reason 'MaxSkipsReached'
            try { Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop } catch { }
            $limitMessage = 'The maximum number of postpones has been reached. Updates have been approved for the next managed update processing window.'
            if (Get-PromptBool -Prompt $config.UserPrompt -Name 'RestartAfterMaxSkips' -Default $false) {
                $limitMessage += ' If a restart is needed to finish them, this computer will restart outside business hours after a warning countdown, so please save your work.'
            }
            [System.Windows.Forms.MessageBox]::Show($limitMessage, 'EndpointOps', 'OK', 'Information') | Out-Null
            exit 0
        } else {
            Write-PromptLog 'RunUpdaterWhenMaxSkipsReached is disabled. Exiting without prompt.' 'WARN'
            exit 0
        }
    }

    $choice = Show-UpdatePrompt -Config $config -State $state
    switch ($choice) {
        ([System.Windows.Forms.DialogResult]::Yes) {
            if (-not (Write-ChoiceRequestOrTellTheUser -Config $config -Choice 'Update' -DeferredUntil $null -SkipCount 0 -SkipLimitReached $false -UserAction 'Your update approval')) { exit 1 }
            $startTask = $true
            if (Test-ObjectProperty -Object $config.UserPrompt -Name 'StartUpdaterTaskOnUpdate') { $startTask = [bool]$config.UserPrompt.StartUpdaterTaskOnUpdate }
            if ($startTask) {
                Try-StartRequestProcessorTask -Config $config -Reason 'Update'
            }
            [System.Windows.Forms.MessageBox]::Show('Updates have been approved. The managed updater will process this request at the next request-processor run.', 'EndpointOps', 'OK', 'Information') | Out-Null
            exit 0
        }
        ([System.Windows.Forms.DialogResult]::No) {
            $minutes = Get-EffectivePostponeMinutes -Prompt $config.UserPrompt
            $until = (Get-Date).AddMinutes($minutes)
            $newSkipCount = Get-IncrementedSkipCount -State $state
            $maxSkips = Get-PromptInt -Prompt $config.UserPrompt -Name 'MaxSkips' -Default 2
            if (-not (Write-ChoiceRequestOrTellTheUser -Config $config -Choice 'Postpone' -DeferredUntil $until -SkipCount $newSkipCount -SkipLimitReached ($newSkipCount -ge $maxSkips) -UserAction 'Your postponement')) { exit 1 }
            Try-StartRequestProcessorTask -Config $config -Reason 'Postpone'
            Write-PromptLog "Updates postponed until $($until.ToString('o')). SkipCount=$newSkipCount/$maxSkips."
            exit 0
        }
        ([System.Windows.Forms.DialogResult]::Retry) {
            $initial = (Get-Date).AddMinutes([int](Get-PropertyValue -Object $config.UserPrompt -Name 'PostponeMinutes' -Default 240))
            $runAt = Show-DateTimePicker -Initial $initial
            if ($null -eq $runAt) {
                Write-PromptLog 'Date/time selection cancelled.'
                exit 0
            }
            $countPick = Get-PromptBool -Prompt $config.UserPrompt -Name 'CountPickDateTimeAsSkip' -Default $true
            $newSkipCount = if ($countPick) { Get-IncrementedSkipCount -State $state } else { Get-StateSkipCount -State $state }
            $maxSkips = Get-PromptInt -Prompt $config.UserPrompt -Name 'MaxSkips' -Default 2
            if (-not (Write-ChoiceRequestOrTellTheUser -Config $config -Choice 'PickDateTime' -DeferredUntil $runAt -SkipCount $newSkipCount -SkipLimitReached ($newSkipCount -ge $maxSkips) -UserAction 'The time you chose')) { exit 1 }
            Try-StartRequestProcessorTask -Config $config -Reason 'PickDateTime'
            Write-PromptLog "Date/time request queued for elevated updater processing: $($runAt.ToString('o'))." 'SUCCESS'
            exit 0
        }
        default {
            Write-PromptLog 'Prompt closed with no choice.' 'WARN'
            exit 0
        }
    }
}
catch {
    Write-PromptLog "Fatal prompt error: $($_.Exception.Message)" 'ERROR'
    # Anything reaching here ends with the window closing, so tell the user why.
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        [System.Windows.Forms.MessageBox]::Show(
            "The EndpointOps update prompt could not complete, so nothing has changed. Please contact your service desk.`r`n`r`nDetail: $($_.Exception.Message)",
            'EndpointOps', 'OK', 'Error') | Out-Null
    } catch { }
    if ($DebugMode) {
        Write-Host $_.ScriptStackTrace
        Read-Host 'Press Enter to exit'
    }
    exit 1
}

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBbL7nsWzDFxoFR
# cQy/u49fD5HtGL5TgyEciSg8VyRE96CCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIFPQ
# xmjm870FSrPc6p4tTixtd1R/mlwA9nYNf+Jyhn//MA0GCSqGSIb3DQEBAQUABIIB
# AEKj1ZQO4j0G7h+yhyjmlm6tzuKNZU9HefOdzEHxCBf+ebJHApcqp5nigH6PI0cU
# 0cELqSbhDsoxtxe9XhydmdHHUXL0JsjZIIKg0B2nizzdfANLORlklxvtsup/6zXc
# Y+N9pIiIwQNND3TYDIp5WVnIohCZZLahP7E4bxDou/3pGzcUauLJsKyZ8sgI5TaT
# n5m+y/U6RgUAyZFmtD44nPfFvb7fwWGo61e25KGL2GSkmB5+6UBFQe9+wuiM0A/x
# /uLrdPnv8H1MnrssmmHvymzRgH52cixf8ewB8UoJ/O65F9KPk3gqqz7RD453A6WA
# d/yR8J/6cLhyM/sTBM1gswI=
# SIG # End signature block
