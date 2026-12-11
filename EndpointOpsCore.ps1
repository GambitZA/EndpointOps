#requires -version 5.1
<#
EndpointOpsCore.ps1 - CORE

Interactive configuration editor for EndpointOps.ps1.
It stores settings in EndpointOps.config.json and never stores service account passwords.

Modes:
  -Mode Cli   : Interactive console menu.
  -Mode Gui   : Windows Forms GUI. Falls back to CLI if WinForms is unavailable.
  -Mode Auto  : GUI when possible, otherwise CLI.
#>

[CmdletBinding()]
param(
    [ValidateSet('Auto','Cli','Gui')]
    [string]$Mode = 'Auto',

    [string]$ManifestPath,

    [string]$ConfigPath,

    [string]$TemplatePath,

    [switch]$PauseOnError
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

function Save-JsonFile {
    # Writes through a temp file in the same directory and replaces the destination
    # in one step, so an interrupted save never leaves truncated JSON.
    param(
        [Parameter(Mandatory)]$Object,
        [Parameter(Mandatory)][string]$Path
    )
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -Path $parent -ItemType Directory -Force | Out-Null
    }

    # Serialize before anything touches the destination, so a serialization
    # failure cannot be what leaves a partial file behind.
    $json = $Object | ConvertTo-Json -Depth 20

    $fullPath = [System.IO.Path]::GetFullPath($Path)
    $tmp = '{0}.{1}.tmp' -f $fullPath, [guid]::NewGuid().ToString('N')
    try {
        # Set-Content -Encoding UTF8: Windows PowerShell 5.1 emits a BOM, which every
        # reader of this file accepts.
        Set-Content -LiteralPath $tmp -Value $json -Encoding UTF8 -ErrorAction Stop
    } catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        throw "Could not write a replacement for '$fullPath': $($_.Exception.Message). The existing file was left untouched."
    }

    try {
        if (Test-Path -LiteralPath $fullPath) {
            # File.Replace is atomic and keeps the destination's security descriptor, so
            # an ACL set on the live config survives a save.
            # [NullString]::Value, not $null: PowerShell coerces $null to '' and
            # File.Replace rejects '' as a backup path.
            [System.IO.File]::Replace($tmp, $fullPath, [NullString]::Value)
        } else {
            [System.IO.File]::Move($tmp, $fullPath)
        }
    } catch {
        # No delete-then-rename fallback: a crash between the two would leave no config,
        # and Load-OrCreateConfig would recreate one from the template, discarding settings.
        throw "Could not replace '$fullPath' atomically. The fully written replacement is at '$tmp' and can be renamed into place. $($_.Exception.Message)"
    }
}

function Add-OrSetProperty {
    param(
        [Parameter(Mandatory)]$Object,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)]$Value
    )
    if ($Object.PSObject.Properties.Name -contains $Name) {
        $Object.$Name = $Value
    } else {
        $Object | Add-Member -MemberType NoteProperty -Name $Name -Value $Value
    }
}

function New-EmptyObject { [pscustomobject]@{} }

function New-DefaultManifest {
    return [pscustomobject]@{
        SchemaVersion = '26.09.6'
        FileNames = [pscustomobject]@{
            ConfiguratorScript = 'EndpointOpsCore.ps1'
            UpdaterScript = 'EndpointOps.ps1'
            ConfigFile = 'EndpointOps.config.json'
            ConfigTemplateFile = 'EndpointOps.config.template.json'
            ScheduledTaskInstallerScript = 'Install-EndpointOpsScheduledTask.ps1'
            ValidatorScript = 'Validate-EndpointOpsConfig.ps1'
            ExclusionList = 'Exclusions.csv'
            UninstallList = 'UninstallList.csv'
            RequiredFilesManifest = 'RequiredFiles.json'
            ConfiguratorHtml = 'EndpointOpsCore.html'
            HashScript = 'Get-EndpointOpsFileHashes.ps1'
            SigningScript = 'Sign-EndpointOpsScripts.ps1'
            UserPromptScript = 'EndpointOpsUserPrompt.ps1'
            UserPromptTaskInstallerScript = 'Install-EndpointOpsUserPromptTask.ps1'
            RequestProcessorTaskInstallerScript = 'Install-EndpointOpsRequestProcessorTask.ps1'
            ComplianceList = 'ComplianceSoftware.csv'
            LinuxUpdaterScript = 'Linux/LinuxEndpointOps.py'
            LinuxConfigTemplate = 'Linux/linux-endpointops.config.template.json'
            LinuxRequiredSoftware = 'Linux/LinuxRequiredSoftware.csv'
            LinuxSetupGuide = 'Linux/LINUX-SETUP-GUIDE.md'
            LinuxCheckOnlyService = 'Linux/endpointops-checkonly.service'
            MainServer = 'Server/EndpointOpsServer.py'
            ServerInstaller = 'Server/install-endpointops-server.sh'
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

function Save-ManifestFromConfig {
    param($Config, [string]$Path)
    $manifest = New-DefaultManifest
    if ($Config.PSObject.Properties.Name -contains 'FileNames' -and $Config.FileNames) {
        foreach ($prop in $manifest.FileNames.PSObject.Properties.Name) {
            if ($Config.FileNames.PSObject.Properties.Name -contains $prop -and -not [string]::IsNullOrWhiteSpace([string]$Config.FileNames.$prop)) {
                $manifest.FileNames.$prop = [string]$Config.FileNames.$prop
            }
        }
    }
    Save-JsonFile -Object $manifest -Path $Path
}

function Sync-LegacyFileNameProperties {
    param($Config)
    if ($Config.PSObject.Properties.Name -contains 'FileNames' -and $Config.FileNames) {
        if ($Config.FileNames.PSObject.Properties.Name -contains 'ExclusionList') { Add-OrSetProperty -Object $Config -Name 'ExclusionList' -Value ([string]$Config.FileNames.ExclusionList) }
        if ($Config.FileNames.PSObject.Properties.Name -contains 'UninstallList') { Add-OrSetProperty -Object $Config -Name 'UninstallList' -Value ([string]$Config.FileNames.UninstallList) }
        if ($Config.FileNames.PSObject.Properties.Name -contains 'RequiredFilesManifest') { Add-OrSetProperty -Object $Config -Name 'RequiredFilesManifest' -Value ([string]$Config.FileNames.RequiredFilesManifest) }
    }
}

function Save-ConfigAndManifest {
    param($Config)
    $Config = Ensure-ConfigShape -Config $Config
    Sync-LegacyFileNameProperties -Config $Config
    Assert-ConfigSchemaStrict -Config $Config
    Save-JsonFile -Object $Config -Path $ConfigPath
    Save-ManifestFromConfig -Config $Config -Path $ManifestPath
}


function Merge-ConfigObjectDefaults {
    param($Target, $Defaults)
    if (-not $Target -or -not $Defaults) { return }
    foreach ($prop in $Defaults.PSObject.Properties) {
        if (-not ($Target.PSObject.Properties.Name -contains $prop.Name)) {
            Add-OrSetProperty -Object $Target -Name $prop.Name -Value $prop.Value
            continue
        }

        $targetValue = $Target.PSObject.Properties[$prop.Name].Value
        if ($null -eq $targetValue -and $null -ne $prop.Value) {
            # A present-but-null property is treated as absent. A scalar where the
            # template wants an object is left alone: it is administrator data, and the
            # schema assertion names the path so it can be corrected by hand.
            Add-OrSetProperty -Object $Target -Name $prop.Name -Value $prop.Value
            continue
        }

        if ($prop.Value -is [System.Management.Automation.PSCustomObject] -and $targetValue -is [System.Management.Automation.PSCustomObject]) {
            Merge-ConfigObjectDefaults -Target $targetValue -Defaults $prop.Value
        }
    }
}

function Ensure-ConfigShape {
    param([Parameter(Mandatory)]$Config)

    $defaults = Read-JsonFile -Path $TemplatePath

    # One recursive backfill over the whole template. Assert-ConfigSchemaStrict requires
    # every template property at every depth, so nested keys missing from an existing
    # config must be filled.
    Merge-ConfigObjectDefaults -Target $Config -Defaults $defaults

    return $Config
}

function Get-ConfigSchemaKind {
    param($Value)
    if ($null -eq $Value) { return 'Null' }
    if ($Value -is [System.Array]) { return 'Array' }
    if ($Value -is [System.Management.Automation.PSCustomObject]) { return 'Object' }
    return 'Scalar'
}

function Assert-ConfigSchemaNode {
    param(
        [Parameter(Mandatory)]$Candidate,
        [Parameter(Mandatory)]$Template,
        [Parameter(Mandatory)][string]$Path
    )

    $templateKind = Get-ConfigSchemaKind -Value $Template
    $candidateKind = Get-ConfigSchemaKind -Value $Candidate

    if ($templateKind -eq 'Object') {
        if ($candidateKind -ne 'Object') { throw "Config schema mismatch at $Path. Expected object, got $candidateKind." }
        $templateNames = @($Template.PSObject.Properties.Name)
        foreach ($required in $templateNames) {
            if (-not ($Candidate.PSObject.Properties.Name -contains $required)) { throw "Config schema mismatch at $Path.$required. Required property missing." }
            Assert-ConfigSchemaNode -Candidate $Candidate.$required -Template $Template.$required -Path "$Path.$required"
        }
        foreach ($actual in @($Candidate.PSObject.Properties.Name)) {
            if ($actual -notin $templateNames) { throw "Config schema mismatch at $Path.$actual. Unexpected property is not in the template." }
        }
        return
    }

    if ($templateKind -eq 'Array') {
        if ($candidateKind -ne 'Array') { throw "Config schema mismatch at $Path. Expected array, got $candidateKind." }
        if ($Path -eq 'Config.UpdateProxyCache.ProxyServers') { return }
        # If a template contains an exemplar element, validate every candidate element against it.
        if (@($Template).Count -gt 0) {
            $sample = @($Template)[0]
            $i = 0
            foreach ($item in @($Candidate)) {
                Assert-ConfigSchemaNode -Candidate $item -Template $sample -Path "$Path[$i]"
                $i++
            }
        }
        return
    }

    # Scalars are flexible because the WinForms/CLI configurator stores some numeric
    # fields as strings. The validator blocks object/array type confusion.
    if ($candidateKind -in @('Object','Array')) { throw "Config schema mismatch at $Path. Expected scalar, got $candidateKind." }
}

function Assert-ConfigSchemaStrict {
    param([Parameter(Mandatory)]$Config)
    $template = Read-JsonFile -Path $TemplatePath
    Assert-ConfigSchemaNode -Candidate $Config -Template $template -Path '$'
}

function Load-OrCreateConfig {
    if (Test-Path -LiteralPath $ConfigPath) {
        $config = Read-JsonFile -Path $ConfigPath
    } elseif (Test-Path -LiteralPath $TemplatePath) {
        $config = Read-JsonFile -Path $TemplatePath
        Save-JsonFile -Object $config -Path $ConfigPath
        Write-Host "Created config from template: $ConfigPath" -ForegroundColor Green
    } else {
        throw "Neither config nor template exists. ConfigPath=$ConfigPath TemplatePath=$TemplatePath"
    }

    return (Ensure-ConfigShape -Config $config)
}

function Get-ValueByPath {
    param($Object, [string]$Path)
    $current = $Object
    foreach ($part in $Path.Split('.')) {
        if ($null -eq $current -or -not ($current.PSObject.Properties.Name -contains $part)) { return $null }
        $current = $current.$part
    }
    return $current
}

function Set-ValueByPath {
    param($Object, [string]$Path, $Value)
    $parts = $Path.Split('.')
    $current = $Object
    for ($i = 0; $i -lt $parts.Count - 1; $i++) {
        $part = $parts[$i]
        if (-not ($current.PSObject.Properties.Name -contains $part) -or $null -eq $current.$part) {
            Add-OrSetProperty -Object $current -Name $part -Value (New-EmptyObject)
        }
        $current = $current.$part
    }
    Add-OrSetProperty -Object $current -Name $parts[-1] -Value $Value
}

function Read-BooleanChoice {
    param([string]$Prompt, [bool]$Current)
    $suffix = if ($Current) { 'Y/n' } else { 'y/N' }
    $inputValue = Read-Host "$Prompt [$suffix]"
    if ([string]::IsNullOrWhiteSpace($inputValue)) { return $Current }
    return ($inputValue.Trim().ToLowerInvariant() -in @('y','yes','true','1'))
}

function Read-StringChoice {
    param([string]$Prompt, [string]$Current)
    $inputValue = Read-Host "$Prompt [`"$Current`"]"
    if ([string]::IsNullOrWhiteSpace($inputValue)) { return $Current }
    return $inputValue
}

function Edit-StringPathsCli {
    param($Config)
    $paths = @(
        'LocalRoot',
        'NetworkRoot',
        'SupportShare',
        'ConfigShare',
        'LogShare',
        'ExclusionList',
        'UninstallList',
        'RequiredFilesManifest'
    )
    foreach ($path in $paths) {
        $current = [string](Get-ValueByPath -Object $Config -Path $path)
        Set-ValueByPath -Object $Config -Path $path -Value (Read-StringChoice -Prompt $path -Current $current)
    }
}


function Edit-FileNamesCli {
    param($Config)
    foreach ($path in @(
        'FileNames.ConfiguratorScript',
        'FileNames.UpdaterScript',
        'FileNames.ConfigFile',
        'FileNames.ConfigTemplateFile',
        'FileNames.ScheduledTaskInstallerScript',
        'FileNames.ValidatorScript',
        'FileNames.ExclusionList',
        'FileNames.UninstallList',
        'FileNames.RequiredFilesManifest',
        'FileNames.ComplianceList',
        'FileNames.ConfiguratorHtml',
        'FileNames.HashScript',
        'FileNames.SigningScript'
    )) {
        $current = [string](Get-ValueByPath -Object $Config -Path $path)
        Set-ValueByPath -Object $Config -Path $path -Value (Read-StringChoice -Prompt $path -Current $current)
    }
    Sync-LegacyFileNameProperties -Config $Config
    Write-Host 'File name references updated in config and will be written to the manifest when saved.' -ForegroundColor Green
    Write-Host 'After changing PowerShell script filenames, rename the physical files and reinstall/update the scheduled task.' -ForegroundColor Yellow
}

function Edit-WingetCli {
    param($Config)
    foreach ($path in @(
        'Winget.Silent',
        'Winget.DisableInteractivity',
        'Winget.AcceptPackageAgreements',
        'Winget.AcceptSourceAgreements',
        'Winget.IncludeUnknown',
        'Winget.IncludePinned',
        'Winget.UninstallPrevious',
        'Winget.AllowReboot',
        'Winget.ResetSourcesBeforeRun',
        'Winget.ResetSourcesForce',
        'Pinning.Enabled',
        'Pinning.ForceRefreshPins',
        'Uninstall.Enabled',
        'Uninstall.Silent',
        'Uninstall.DisableInteractivity',
        'Uninstall.AcceptSourceAgreements'
    )) {
        $current = [bool](Get-ValueByPath -Object $Config -Path $path)
        Set-ValueByPath -Object $Config -Path $path -Value (Read-BooleanChoice -Prompt $path -Current $current)
    }

    $scope = Read-StringChoice -Prompt 'Winget.Scope machine/user' -Current ([string]$Config.Winget.Scope)
    if ($scope.Trim().ToLowerInvariant() -in @('machine','user','')) { $Config.Winget.Scope = $scope.Trim().ToLowerInvariant() }

    $source = Read-StringChoice -Prompt 'Winget.Source blank/msstore/winget/custom' -Current ([string]$Config.Winget.Source)
    $Config.Winget.Source = $source

    if (-not ($Config.Winget.PSObject.Properties.Name -contains 'ExecutablePath')) { Add-Member -InputObject $Config.Winget -MemberType NoteProperty -Name ExecutablePath -Value '' }
    if (-not ($Config.Winget.PSObject.Properties.Name -contains 'ExecutableDiscoveryMode')) { Add-Member -InputObject $Config.Winget -MemberType NoteProperty -Name ExecutableDiscoveryMode -Value 'ConfiguredPathFirst' }
    $Config.Winget.ExecutablePath = Read-StringChoice -Prompt 'Winget.ExecutablePath optional full/wildcard path to winget.exe' -Current ([string]$Config.Winget.ExecutablePath)
    $mode = Read-StringChoice -Prompt 'Winget.ExecutableDiscoveryMode Auto/ConfiguredPathFirst/ConfiguredPathOnly' -Current ([string]$Config.Winget.ExecutableDiscoveryMode)
    if ($mode -in @('Auto','ConfiguredPathFirst','ConfiguredPathOnly')) { $Config.Winget.ExecutableDiscoveryMode = $mode }

    $extra = Read-StringChoice -Prompt 'Winget.ExtraArgs comma-separated' -Current (($Config.Winget.ExtraArgs -join ','))
    $Config.Winget.ExtraArgs = @($extra.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}


function Edit-UpdateProxyCacheCli {
    param($Config)
    if (-not ($Config.PSObject.Properties.Name -contains 'UpdateProxyCache') -or $null -eq $Config.UpdateProxyCache) {
        $defaults = Read-JsonFile -Path $TemplatePath
        Add-OrSetProperty -Object $Config -Name UpdateProxyCache -Value $defaults.UpdateProxyCache
    }
    Write-Host ''
    Write-Host 'Update Proxy / Cache settings' -ForegroundColor Cyan
    Write-Host 'This feature is optional and disabled by default. It does not perform TLS interception.' -ForegroundColor Yellow
    foreach ($path in @(
        'UpdateProxyCache.Enabled',
        'UpdateProxyCache.DirectInternetFallback',
        'UpdateProxyCache.RequireProxyWhenEnabled',
        'UpdateProxyCache.LoadBalancer.Enabled',
        'UpdateProxyCache.LoadBalancer.PreferSameSite',
        'UpdateProxyCache.LoadBalancer.AllowCrossSiteFallback',
        'UpdateProxyCache.LoadBalancer.RerouteWhenNearestProxyOverloaded',
        'UpdateProxyCache.Cache.Enabled',
        'UpdateProxyCache.Cache.CacheAgentPackages',
        'UpdateProxyCache.Cache.CacheMetadata',
        'UpdateProxyCache.Cache.CacheWinGetDownloadsWherePossible',
        'UpdateProxyCache.Cache.CacheLinuxPackagesWherePossible',
        'UpdateProxyCache.Security.ValidateTlsCertificates',
        'UpdateProxyCache.Security.AllowInsecureProxyTls',
        'UpdateProxyCache.Security.RequireSignedProxyMetadata'
    )) {
        $current = [bool](Get-ValueByPath -Object $Config -Path $path)
        Set-ValueByPath -Object $Config -Path $path -Value (Read-BooleanChoice -Prompt $path -Current $current)
    }
    foreach ($path in @(
        'UpdateProxyCache.Mode',
        'UpdateProxyCache.ProxySelectionMode',
        'UpdateProxyCache.PreferredProxyUrl',
        'UpdateProxyCache.LoadBalancer.Url',
        'UpdateProxyCache.LoadBalancer.HealthCheckPath',
        'UpdateProxyCache.LoadBalancer.ProxyStatusPath',
        'UpdateProxyCache.LoadBalancer.SelectionPath',
        'UpdateProxyCache.LoadBalancer.SelectionStrategy'
    )) {
        $current = [string](Get-ValueByPath -Object $Config -Path $path)
        Set-ValueByPath -Object $Config -Path $path -Value (Read-StringChoice -Prompt $path -Current $current)
    }
    foreach ($path in @(
        'UpdateProxyCache.LoadBalancer.MaxProxyLoadPercent',
        'UpdateProxyCache.LoadBalancer.FailoverAfterSeconds',
        'UpdateProxyCache.Cache.MaxSizeGB',
        'UpdateProxyCache.Cache.RetentionDays'
    )) {
        $current = [string](Get-ValueByPath -Object $Config -Path $path)
        $value = Read-StringChoice -Prompt $path -Current $current
        $n = 0
        if ([int]::TryParse([string]$value, [ref]$n)) { Set-ValueByPath -Object $Config -Path $path -Value $n }
    }
    Write-Host 'Proxy server objects are easiest to add/edit in the HTML Core. Existing ProxyServers are preserved by the CLI.' -ForegroundColor Yellow
}

function Edit-ComplianceCli {
    param($Config)
    if (-not ($Config.PSObject.Properties.Name -contains 'Compliance') -or $null -eq $Config.Compliance) {
        Add-OrSetProperty -Object $Config -Name Compliance -Value (New-EmptyObject)
    }
    foreach ($path in @(
        'Compliance.Enabled',
        'Compliance.CheckHardwareSecurity',
        'Compliance.CheckSecureBoot',
        'Compliance.SecureBootRequired',
        'Compliance.CheckBitLocker',
        'Compliance.BitLockerRequired',
        'Compliance.SoftwareChecksEnabled',
        'Compliance.InstallMissingSoftware',
        'Compliance.FailRunOnComplianceInstallFailure'
    )) {
        $current = [bool](Get-ValueByPath -Object $Config -Path $path)
        Set-ValueByPath -Object $Config -Path $path -Value (Read-BooleanChoice -Prompt $path -Current $current)
    }
    foreach ($path in @(
        'Compliance.BitLockerMountPoint',
        'Compliance.SoftwareList',
        'Compliance.InstallShare'
    )) {
        $current = [string](Get-ValueByPath -Object $Config -Path $path)
        Set-ValueByPath -Object $Config -Path $path -Value (Read-StringChoice -Prompt $path -Current $current)
    }
}

function Edit-PowerShellTaskCli {
    param($Config)
    $Config.PowerShell.Executable = Read-StringChoice -Prompt 'PowerShell.Executable' -Current ([string]$Config.PowerShell.Executable)
    $Config.PowerShell.NoProfile = Read-BooleanChoice -Prompt 'PowerShell.NoProfile' -Current ([bool]$Config.PowerShell.NoProfile)
    $Config.PowerShell.ExecutionPolicyBypass = Read-BooleanChoice -Prompt 'PowerShell.ExecutionPolicyBypass' -Current ([bool]$Config.PowerShell.ExecutionPolicyBypass)

    $Config.ScheduledTask.TaskName = Read-StringChoice -Prompt 'ScheduledTask.TaskName' -Current ([string]$Config.ScheduledTask.TaskName)
    $Config.ScheduledTask.TaskPath = Read-StringChoice -Prompt 'ScheduledTask.TaskPath' -Current ([string]$Config.ScheduledTask.TaskPath)
    $Config.ScheduledTask.RunAsAccount = Read-StringChoice -Prompt 'ScheduledTask.RunAsAccount' -Current ([string]$Config.ScheduledTask.RunAsAccount)
    $Config.ScheduledTask.RunLevelHighest = Read-BooleanChoice -Prompt 'ScheduledTask.RunLevelHighest' -Current ([bool]$Config.ScheduledTask.RunLevelHighest)
    $Config.ScheduledTask.Trigger = Read-StringChoice -Prompt 'ScheduledTask.Trigger Daily/AtLogon/Manual' -Current ([string]$Config.ScheduledTask.Trigger)
    $Config.ScheduledTask.DailyTime = Read-StringChoice -Prompt 'ScheduledTask.DailyTime HH:mm' -Current ([string]$Config.ScheduledTask.DailyTime)
    $Config.ScheduledTask.AtLogon = Read-BooleanChoice -Prompt 'ScheduledTask.AtLogon' -Current ([bool]$Config.ScheduledTask.AtLogon)
}

function Test-ConfiguratorConfig {
    param($Config)
    Write-Host ''
    Write-Host 'Validation results:' -ForegroundColor Cyan

    foreach ($path in @('LocalRoot','NetworkRoot','SupportShare','ConfigShare','LogShare')) {
        $value = [string](Get-ValueByPath -Object $Config -Path $path)
        if ([string]::IsNullOrWhiteSpace($value)) {
            Write-Host "[WARN] $path is blank" -ForegroundColor Yellow
        } elseif ($value -like '\\*') {
            if (Test-Path -LiteralPath $value) {
                Write-Host "[OK] $path reachable: $value" -ForegroundColor Green
            } else {
                Write-Host "[WARN] $path not reachable from this context: $value" -ForegroundColor Yellow
            }
        } else {
            Write-Host "[INFO] $path set to local path: $value" -ForegroundColor Gray
        }
    }

    $exclusionList = [string]$Config.ExclusionList
    $uninstallList = [string]$Config.UninstallList
    $requiredFilesManifest = [string]$Config.RequiredFilesManifest
    $complianceList = ''
    if ($Config.PSObject.Properties.Name -contains 'Compliance' -and $Config.Compliance -and $Config.Compliance.PSObject.Properties.Name -contains 'SoftwareList') { $complianceList = [string]$Config.Compliance.SoftwareList }
    if ($Config.PSObject.Properties.Name -contains 'FileNames' -and $Config.FileNames) {
        if ($Config.FileNames.PSObject.Properties.Name -contains 'ExclusionList') { $exclusionList = [string]$Config.FileNames.ExclusionList }
        if ($Config.FileNames.PSObject.Properties.Name -contains 'UninstallList') { $uninstallList = [string]$Config.FileNames.UninstallList }
        if ($Config.FileNames.PSObject.Properties.Name -contains 'RequiredFilesManifest') { $requiredFilesManifest = [string]$Config.FileNames.RequiredFilesManifest }
        if ($Config.FileNames.PSObject.Properties.Name -contains 'ComplianceList') { $complianceList = [string]$Config.FileNames.ComplianceList }
    }

    foreach ($file in @($exclusionList, $uninstallList, $requiredFilesManifest, $complianceList)) {
        if ([string]::IsNullOrWhiteSpace([string]$file)) { continue }
        $candidate = Join-Path ([string]$Config.ConfigShare) ([string]$file)
        if (Test-Path -LiteralPath $candidate) {
            Write-Host "[OK] Config file reachable: $candidate" -ForegroundColor Green
        } else {
            Write-Host "[WARN] Config file not reachable yet: $candidate" -ForegroundColor Yellow
        }
    }


    if ($Config.PSObject.Properties.Name -contains 'UpdateProxyCache' -and $Config.UpdateProxyCache) {
        $upc = $Config.UpdateProxyCache
        $enabled = [bool](Get-ValueByPath -Object $Config -Path 'UpdateProxyCache.Enabled')
        $mode = [string](Get-ValueByPath -Object $Config -Path 'UpdateProxyCache.Mode')
        $allowInsecure = [bool](Get-ValueByPath -Object $Config -Path 'UpdateProxyCache.Security.AllowInsecureProxyTls')
        if (-not $enabled) {
            Write-Host '[OK] Update Proxy / Cache is disabled; endpoint update path remains direct/backward compatible.' -ForegroundColor Green
        } else {
            Write-Host "[INFO] Update Proxy / Cache enabled. Mode=$mode DirectFallback=$($upc.DirectInternetFallback) RequireProxy=$($upc.RequireProxyWhenEnabled)" -ForegroundColor Gray
            $names = @{}
            foreach ($proxy in @($upc.ProxyServers)) {
                if (-not $proxy) { continue }
                $name = [string]$proxy.Name
                $url = [string]$proxy.Url
                if ([string]::IsNullOrWhiteSpace($name)) { Write-Host '[WARN] Proxy server has a blank Name.' -ForegroundColor Yellow }
                elseif ($names.ContainsKey($name)) { Write-Host "[WARN] Duplicate proxy server name: $name" -ForegroundColor Yellow }
                else { $names[$name] = $true }
                if ($url -and ($url -notmatch '^https://') -and -not $allowInsecure) { Write-Host "[WARN] Proxy URL should be HTTPS unless lab insecure TLS is explicitly allowed: $url" -ForegroundColor Yellow }
            }
            if ([bool]$upc.LoadBalancer.Enabled -and [string]::IsNullOrWhiteSpace([string]$upc.LoadBalancer.Url)) { Write-Host '[WARN] LoadBalancer.Enabled=true but LoadBalancer.Url is blank.' -ForegroundColor Yellow }
            if ([bool]$upc.RequireProxyWhenEnabled -and [bool]$upc.DirectInternetFallback) { Write-Host '[WARN] RequireProxyWhenEnabled=true disables direct fallback at runtime; make this policy choice clear to admins.' -ForegroundColor Yellow }
            if ((-not [bool]$upc.DirectInternetFallback) -and (-not @($upc.ProxyServers | Where-Object { $_.Enabled }).Count) -and (-not [bool]$upc.LoadBalancer.Enabled)) { Write-Host '[WARN] No proxy route is configured and direct fallback is disabled.' -ForegroundColor Yellow }
        }
    }

    foreach ($toolFile in @('ConfiguratorScript','UpdaterScript','ConfigFile','ConfigTemplateFile','ScheduledTaskInstallerScript','ValidatorScript','ConfiguratorHtml','HashScript','SigningScript')) {
        $name = [string](Get-ValueByPath -Object $Config -Path "FileNames.$toolFile")
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        $candidate = Join-Path $Script:ToolkitRoot $name
        if (Test-Path -LiteralPath $candidate) {
            Write-Host "[OK] Toolkit file reachable: $candidate" -ForegroundColor Green
        } else {
            Write-Host "[WARN] Toolkit file not reachable yet: $candidate" -ForegroundColor Yellow
        }
    }
}

function Show-CliConfigurator {
    param($Config)

    while ($true) {
        Write-Host ''
        Write-Host 'EndpointOps CORE' -ForegroundColor Cyan
        Write-Host "Config: $ConfigPath"
        Write-Host '1. Edit paths and shares'
        Write-Host '2. Edit file names and script names'
        Write-Host '3. Edit WinGet, pinning, and uninstall flags'
        Write-Host '4. Edit PowerShell and Scheduled Task settings'
        Write-Host '5. Edit Compliance settings'
        Write-Host '6. Edit Update Proxy / Cache settings'
        Write-Host '7. Validate paths/files from current context'
        Write-Host '8. Show current config'
        Write-Host '9. Save and exit'
        Write-Host '10. Exit without saving'
        $choice = Read-Host 'Choose an option'

        switch ($choice) {
            '1' { Edit-StringPathsCli -Config $Config }
            '2' { Edit-FileNamesCli -Config $Config }
            '3' { Edit-WingetCli -Config $Config }
            '4' { Edit-PowerShellTaskCli -Config $Config }
            '5' { Edit-ComplianceCli -Config $Config }
            '6' { Edit-UpdateProxyCacheCli -Config $Config }
            '7' { Test-ConfiguratorConfig -Config $Config }
            '8' { $Config | ConvertTo-Json -Depth 20 | Write-Host }
            '9' { Save-ConfigAndManifest -Config $Config; Write-Host "Saved config: $ConfigPath" -ForegroundColor Green; Write-Host "Saved manifest: $ManifestPath" -ForegroundColor Green; return }
            '10' { Write-Host 'No changes saved.' -ForegroundColor Yellow; return }
            default { Write-Host 'Invalid option.' -ForegroundColor Yellow }
        }
    }
}

function Show-GuiConfigurator {
    param($Config)

    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    [System.Windows.Forms.Application]::EnableVisualStyles()

    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'EndpointOps CORE'
    $form.Size = New-Object System.Drawing.Size(780, 620)
    $form.StartPosition = 'CenterScreen'

    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = 'Fill'
    $form.Controls.Add($tabs)

    $controls = @{}

    function Add-TabPage([string]$Name) {
        $tab = New-Object System.Windows.Forms.TabPage
        $tab.Text = $Name
        $tabs.TabPages.Add($tab) | Out-Null
        return $tab
    }

    function Add-TextRow($Tab, [string]$Label, [string]$Path, [int]$Y) {
        $lbl = New-Object System.Windows.Forms.Label
        $lbl.Text = $Label
        $lbl.Location = New-Object System.Drawing.Point(15, $Y)
        $lbl.Size = New-Object System.Drawing.Size(200, 22)
        $Tab.Controls.Add($lbl)

        $box = New-Object System.Windows.Forms.TextBox
        $box.Location = New-Object System.Drawing.Point(220, $Y)
        $box.Size = New-Object System.Drawing.Size(500, 22)
        $box.Text = [string](Get-ValueByPath -Object $Config -Path $Path)
        $Tab.Controls.Add($box)
        $controls[$Path] = $box
    }

    function Add-CheckRow($Tab, [string]$Label, [string]$Path, [int]$Y) {
        $chk = New-Object System.Windows.Forms.CheckBox
        $chk.Text = $Label
        $chk.Location = New-Object System.Drawing.Point(20, $Y)
        $chk.Size = New-Object System.Drawing.Size(350, 24)
        $chk.Checked = [bool](Get-ValueByPath -Object $Config -Path $Path)
        $Tab.Controls.Add($chk)
        $controls[$Path] = $chk
    }

    $filesTab = Add-TabPage 'Files'
    $y = 20
    foreach ($row in @(
        @('Core script','FileNames.ConfiguratorScript'),
        @('Updater script','FileNames.UpdaterScript'),
        @('Config file','FileNames.ConfigFile'),
        @('Config template file','FileNames.ConfigTemplateFile'),
        @('Scheduled task installer script','FileNames.ScheduledTaskInstallerScript'),
        @('Validator script','FileNames.ValidatorScript'),
        @('Exclusion list file','FileNames.ExclusionList'),
        @('Uninstall list file','FileNames.UninstallList'),
        @('Required files manifest','FileNames.RequiredFilesManifest'),
        @('Core executable','FileNames.ConfiguratorExecutable'),
        @('Core CMD launcher','FileNames.ConfiguratorCmdLauncher'),
        @('Static browser Core HTML','FileNames.ConfiguratorHtml'),
        @('Hash inventory script','FileNames.HashScript'),
        @('Script signing helper','FileNames.SigningScript')
    )) {
        Add-TextRow -Tab $filesTab -Label $row[0] -Path $row[1] -Y $y
        $y += 35
    }

    $pathsTab = Add-TabPage 'Paths'
    $y = 20
    foreach ($row in @(
        @('Local root','LocalRoot'),
        @('Network root','NetworkRoot'),
        @('Support share','SupportShare'),
        @('Config share','ConfigShare'),
        @('Log share','LogShare'),
        @('Exclusion list','ExclusionList'),
        @('Uninstall list','UninstallList'),
        @('Required files manifest','RequiredFilesManifest')
    )) {
        Add-TextRow -Tab $pathsTab -Label $row[0] -Path $row[1] -Y $y
        $y += 35
    }

    $wingetTab = Add-TabPage 'WinGet'
    $y = 20
    foreach ($row in @(
        @('Silent','Winget.Silent'),
        @('Disable interactivity','Winget.DisableInteractivity'),
        @('Accept package agreements','Winget.AcceptPackageAgreements'),
        @('Accept source agreements','Winget.AcceptSourceAgreements'),
        @('Include unknown versions','Winget.IncludeUnknown'),
        @('Include pinned packages','Winget.IncludePinned'),
        @('Uninstall previous version','Winget.UninstallPrevious'),
        @('Allow reboot','Winget.AllowReboot'),
        @('Reset sources before run','Winget.ResetSourcesBeforeRun'),
        @('Force source reset','Winget.ResetSourcesForce'),
        @('Enable pinning/exclusions','Pinning.Enabled'),
        @('Force refresh pins','Pinning.ForceRefreshPins')
    )) {
        Add-CheckRow -Tab $wingetTab -Label $row[0] -Path $row[1] -Y $y
        $y += 30
    }
    Add-TextRow -Tab $wingetTab -Label 'Scope machine/user' -Path 'Winget.Scope' -Y 410
    Add-TextRow -Tab $wingetTab -Label 'Source blank/winget/msstore' -Path 'Winget.Source' -Y 445
    Add-TextRow -Tab $wingetTab -Label 'WinGet executable path' -Path 'Winget.ExecutablePath' -Y 480
    Add-TextRow -Tab $wingetTab -Label 'Discovery mode' -Path 'Winget.ExecutableDiscoveryMode' -Y 515

    $uninstallTab = Add-TabPage 'Uninstall'
    $y = 20
    foreach ($row in @(
        @('Enable uninstall processing','Uninstall.Enabled'),
        @('Silent uninstall','Uninstall.Silent'),
        @('Disable uninstall interactivity','Uninstall.DisableInteractivity'),
        @('Accept source agreements','Uninstall.AcceptSourceAgreements')
    )) {
        Add-CheckRow -Tab $uninstallTab -Label $row[0] -Path $row[1] -Y $y
        $y += 30
    }
    Add-TextRow -Tab $uninstallTab -Label 'Uninstall scope machine/user' -Path 'Uninstall.Scope' -Y 170

    $taskTab = Add-TabPage 'Task'
    $y = 20
    foreach ($row in @(
        @('PowerShell executable','PowerShell.Executable'),
        @('Task name','ScheduledTask.TaskName'),
        @('Task path','ScheduledTask.TaskPath'),
        @('Run as account','ScheduledTask.RunAsAccount'),
        @('Trigger','ScheduledTask.Trigger'),
        @('Daily time HH:mm','ScheduledTask.DailyTime')
    )) {
        Add-TextRow -Tab $taskTab -Label $row[0] -Path $row[1] -Y $y
        $y += 35
    }
    Add-CheckRow -Tab $taskTab -Label 'PowerShell -NoProfile' -Path 'PowerShell.NoProfile' -Y 245
    Add-CheckRow -Tab $taskTab -Label 'PowerShell ExecutionPolicyBypass' -Path 'PowerShell.ExecutionPolicyBypass' -Y 275
    Add-CheckRow -Tab $taskTab -Label 'Run with highest privileges' -Path 'ScheduledTask.RunLevelHighest' -Y 305
    Add-CheckRow -Tab $taskTab -Label 'Also run at logon' -Path 'ScheduledTask.AtLogon' -Y 335

    $buttonsPanel = New-Object System.Windows.Forms.Panel
    $buttonsPanel.Dock = 'Bottom'
    $buttonsPanel.Height = 55
    $form.Controls.Add($buttonsPanel)
    $buttonsPanel.BringToFront()

    $saveButton = New-Object System.Windows.Forms.Button
    $saveButton.Text = 'Save'
    $saveButton.Location = New-Object System.Drawing.Point(480, 12)
    $saveButton.Size = New-Object System.Drawing.Size(90, 30)
    $buttonsPanel.Controls.Add($saveButton)

    $validateButton = New-Object System.Windows.Forms.Button
    $validateButton.Text = 'Validate'
    $validateButton.Location = New-Object System.Drawing.Point(580, 12)
    $validateButton.Size = New-Object System.Drawing.Size(90, 30)
    $buttonsPanel.Controls.Add($validateButton)

    $closeButton = New-Object System.Windows.Forms.Button
    $closeButton.Text = 'Close'
    $closeButton.Location = New-Object System.Drawing.Point(680, 12)
    $closeButton.Size = New-Object System.Drawing.Size(70, 30)
    $buttonsPanel.Controls.Add($closeButton)

    function Apply-GuiValuesToConfig {
        foreach ($key in $controls.Keys) {
            $control = $controls[$key]
            if ($control -is [System.Windows.Forms.CheckBox]) {
                Set-ValueByPath -Object $Config -Path $key -Value ([bool]$control.Checked)
            } else {
                Set-ValueByPath -Object $Config -Path $key -Value ([string]$control.Text)
            }
        }
    }

    $saveButton.Add_Click({
        try {
            Apply-GuiValuesToConfig
            Save-ConfigAndManifest -Config $Config
            [System.Windows.Forms.MessageBox]::Show("Saved config:`n$ConfigPath`n`nSaved manifest:`n$ManifestPath", 'Saved', 'OK', 'Information') | Out-Null
        } catch {
            [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Save failed', 'OK', 'Error') | Out-Null
        }
    })

    $validateButton.Add_Click({
        Apply-GuiValuesToConfig
        Test-ConfiguratorConfig -Config $Config
        [System.Windows.Forms.MessageBox]::Show('Validation output was written to the console window.', 'Validation', 'OK', 'Information') | Out-Null
    })

    $closeButton.Add_Click({ $form.Close() })

    [void]$form.ShowDialog()
}

try {
    $Script:Manifest = Load-ManifestOrDefault -Path $ManifestPath
    if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
        $ConfigPath = Join-Path $Script:ToolkitRoot (Get-ManifestFileName -Manifest $Script:Manifest -Name 'ConfigFile' -Default 'EndpointOps.config.json')
    }
    if ([string]::IsNullOrWhiteSpace($TemplatePath)) {
        $TemplatePath = Join-Path $Script:ToolkitRoot (Get-ManifestFileName -Manifest $Script:Manifest -Name 'ConfigTemplateFile' -Default 'EndpointOps.config.template.json')
    }

    $config = Load-OrCreateConfig
    Sync-LegacyFileNameProperties -Config $config

    if ($Mode -eq 'Cli') {
        Show-CliConfigurator -Config $config
    } elseif ($Mode -eq 'Gui') {
        Show-GuiConfigurator -Config $config
    } else {
        try {
            Show-GuiConfigurator -Config $config
        } catch {
            Write-Host "GUI unavailable, falling back to CLI: $($_.Exception.Message)" -ForegroundColor Yellow
            Show-CliConfigurator -Config $config
        }
    }
} catch {
    Write-Host ''
    Write-Host 'EndpointOps CORE failed before it could open.' -ForegroundColor Red
    Write-Host ''
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
    if ($_.InvocationInfo) {
        Write-Host "Script: $($_.InvocationInfo.ScriptName)"
        Write-Host "Line:   $($_.InvocationInfo.ScriptLineNumber)"
        if ($_.InvocationInfo.Line) { Write-Host "Code:   $($_.InvocationInfo.Line.Trim())" }
    }
    Write-Host ''
    Write-Host 'Try running the script directly with:' -ForegroundColor Yellow
    Write-Host "powershell.exe -STA -NoProfile -File `"$PSCommandPath`" -Mode Cli -PauseOnError"
    if ($PauseOnError) {
        Read-Host 'Press Enter to close'
    }
    exit 1
}

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDhEgxA6aKJZxs8
# vxH+q2ZHaqvtpncn4ZCOv726gCpBl6CCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIAfm
# 7x5pMsbk8EbpcwwX0gHgnogKazbVdGUihcvLHxA2MA0GCSqGSIb3DQEBAQUABIIB
# AHNsNSM01MRwvQ2bNN068mUbKGGYE5isY4jZrC1pH+H63Od5PQky9IXTmvDx8cmK
# kubr54u8xp0jkSlCciPSuK89fo+LysdD1WyB46AU9lL3hFvC3/xAhAo+HpFCrXfc
# BY+gOUpWINd78r5HHqUa7ZQYOF842Mhj98WSCaHc1sIDB2Ro6AnnYLWrhYhhpcNw
# O7MHhfCCoKkMOZXzFHp7y1F0daEClK5VsHY94FRTksNcCJ+nVTbJn+bHpPP/2YP+
# GQDWlTMN0m0f//7WqyCGfQ8/ZlW2ZnyPA+uFcAjNSYtDm6STeeyPIZ5I03gX1Tsc
# esXB7++Q6e9rbOdG7AGSm2U=
# SIG # End signature block
