#requires -version 5.1
<#
EndpointOps.ps1 - UPDATER

Unattended EndpointOps agent for domain-joined Windows endpoints.
Designed to be launched by Task Scheduler under a gMSA or domain service account.

Responsibilities:
- Load JSON config created by EndpointOpsCore.ps1.
- Sync required supporting files from a configured network share.
- Read exclusion and uninstall control lists from a configured network share.
- Apply WinGet pins for exclusions.
- Run configured WinGet uninstall and upgrade commands.
- Capture local logs and publish central logs using timestamped, append-friendly filenames by default.

This script deliberately does not contain UNC paths, usernames, or passwords.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [string]$ManifestPath,

    [Parameter(Mandatory = $false)]
    [string]$ConfigPath,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(Mandatory = $false)]
    [switch]$ProcessUserPromptRequestsOnly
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

$Script:ComputerName = $env:COMPUTERNAME
$Script:RunStart = Get-Date
$Script:RunId = $Script:RunStart.ToString('yyyyMMdd-HHmmss-fff')
$Script:ExitCode = 0
$Script:LocalLogFile = $null
$Script:RunLogFolder = $null
$Script:TranscriptStarted = $false
$Script:Config = $null
$Script:ComplianceResults = @()
$Script:ComplianceSummary = $null
$Script:UpdaterMutex = $null
$Script:ToolkitVersion = '26.12.11'
$Script:RebootRequired = $false
$Script:PromptRequestSchemaVersionPattern = '^(?:v)?(?:\d{2}\.\d{2}\.\d+|(?:\d+\.)?\d{2}\.\d{2}\.[01]\.\d+)$'
$Script:UserPromptRequestSummary = [ordered]@{ Found = 0; Processed = 0; Rejected = 0; Failed = 0; StaleRemoved = 0; ExcessDropped = 0; BadRemoved = 0; LastError = '' }
$Script:InteractiveUserSids = $null
$Script:InteractiveSessionLookupFailed = $false
$Script:WingetUpdateSummary = $null
$Script:WingetResolutionAttempted = $false
$Script:WingetExeCached = $null
$Script:SuppressCentralLogPublish = $false
$Script:WindowsUpdateSeenIds = @{}
$Script:UpdateProxyTelemetry = [ordered]@{ Enabled = $false; Mode = 'Direct'; SelectionMode = 'Direct'; SelectedProxyName = ''; SelectedProxyUrl = ''; SelectedProxySite = ''; SelectionReason = 'FeatureDisabled'; DirectFallbackAllowed = $true; DirectFallbackUsed = $false; FallbackReason = ''; ProxyHealthStatus = 'NotChecked'; LastProxyError = ''; CacheHitMiss = 'NotReported'; SameSiteMatch = $false; CrossSiteFallback = $false; AppliedEnvironmentProxy = $false }
$Script:OriginalProxyEnvironment = $null
$Script:InstalledArtifactIntegrity = [ordered]@{ Checked = $false; Ok = $false; Enforced = $false; PinEnforced = $false; Thumbprint = ''; Reason = 'not yet checked' }
$Script:ServiceCheckRows = @()
$Script:MachineGuidCache = $null

function Write-AgentLog {
    param(
        [Parameter(Mandatory)] [string]$Message,
        [ValidateSet('INFO','WARN','ERROR','SUCCESS')] [string]$Level = 'INFO'
    )

    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line
    if ($Script:LocalLogFile) {
        Add-Content -Path $Script:LocalLogFile -Value $line -Encoding UTF8
    }
}

function Ensure-Directory {
    param([Parameter(Mandatory)] [string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        if ($DryRun) {
            Write-AgentLog "DRY RUN: would create directory: $Path"
        } else {
            New-Item -Path $Path -ItemType Directory -Force | Out-Null
        }
    }
    return $Path
}

function Load-JsonFile {
    param([Parameter(Mandatory)] [string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "JSON file not found: $Path"
    }
    return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json)
}

function New-DefaultManifest {
    return [pscustomobject]@{
        SchemaVersion = $Script:ToolkitVersion
        FileNames = [pscustomobject]@{
            ConfigFile = 'EndpointOps.config.json'
            ConfigTemplateFile = 'EndpointOps.config.template.json'
            UpdaterScript = 'EndpointOps.ps1'
            ConfiguratorScript = 'EndpointOpsCore.ps1'
            ScheduledTaskInstallerScript = 'Install-EndpointOpsScheduledTask.ps1'
            ValidatorScript = 'Validate-EndpointOpsConfig.ps1'
            ExclusionList = 'Exclusions.csv'
            UninstallList = 'UninstallList.csv'
            RequiredFilesManifest = 'RequiredFiles.json'
            ComplianceList = 'ComplianceSoftware.csv'
        }
    }
}

function Load-ManifestOrDefault {
    param([Parameter(Mandatory)][string]$Path)
    if (Test-Path -LiteralPath $Path) {
        return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json)
    }
    return (New-DefaultManifest)
}

function Get-ManifestFileName {
    param(
        [Parameter(Mandatory)]$Manifest,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Default
    )
    if ($Manifest -and $Manifest.PSObject.Properties.Name -contains 'FileNames' -and $Manifest.FileNames.PSObject.Properties.Name -contains $Name) {
        $value = [string]$Manifest.FileNames.$Name
        if (-not [string]::IsNullOrWhiteSpace($value)) { return $value }
    }
    return $Default
}

function Resolve-AgentPath {
    param(
        [Parameter(Mandatory)] [string]$BasePath,
        [Parameter(Mandatory)] [string]$ChildPath
    )

    if ([System.IO.Path]::IsPathRooted($ChildPath)) {
        return $ChildPath
    }
    return (Join-Path $BasePath $ChildPath)
}

function Get-SafeFileName {
    param([Parameter(Mandatory)] [string]$Name)
    $invalid = [System.IO.Path]::GetInvalidFileNameChars() -join ''
    $regex = '[{0}]' -f [Regex]::Escape($invalid)
    return (($Name -replace $regex, '_') -replace '\s+', '_')
}

function Get-Sha256OrNull {
    param([Parameter(Mandatory)] [string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()
}

function Get-LocalSecurityPolicy {
    # Read from a LOCAL machine-only file, never from the network config share: a share writer could otherwise disable the check that protects the share's own contents.
    $path = Join-Path $env:ProgramData 'EndpointOps\local-security-policy.json'
    # RequireInstalledArtifactSignature defaults to off and an empty TrustedAuthenticodeThumbprints list means "no pin yet", so an upgrade does not take an existing fleet dark.
    # ThumbprintPinMalformed is derived, never read from the file: a pin the operator wrote but this agent cannot parse must refuse, not degrade to "no pin".
    $defaults = [pscustomobject]@{ RequireSignedConfig = $true; RequireSignedRequiredFilesManifest = $true; RequireSignedComplianceCsv = $true; RequireInstalledArtifactSignature = $false; TrustedAuthenticodeThumbprints = @(); ThumbprintPinMalformed = $false; TrustedUpdateSigningKeyIds = @(); TrustedUpdateSigningCertificates = @(); TrustedUpdateSigningCertificateFiles = @() }
    if (Test-Path -LiteralPath $path) {
        try {
            $local = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($prop in @('RequireSignedConfig','RequireSignedRequiredFilesManifest','RequireSignedComplianceCsv')) {
                if ($local.PSObject.Properties.Name -contains $prop -and $null -ne $local.$prop) {
                    $defaults.$prop = [bool]$local.$prop
                }
            }
            if ($local.PSObject.Properties.Name -contains 'RequireInstalledArtifactSignature' -and $null -ne $local.RequireInstalledArtifactSignature) {
                $defaults.RequireInstalledArtifactSignature = ConvertTo-AgentBool -Value $local.RequireInstalledArtifactSignature -Default $false
            }
            # Pins for the share-based self-update (EnterpriseAgentUpdate). An unreadable entry is not a pin; the update path refuses when no usable key id and certificate remain.
            foreach ($listProp in @('TrustedUpdateSigningKeyIds','TrustedUpdateSigningCertificates','TrustedUpdateSigningCertificateFiles')) {
                if ($local.PSObject.Properties.Name -contains $listProp -and $null -ne $local.$listProp) {
                    $defaults.$listProp = @(@($local.$listProp) | Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { [string]$_ })
                }
            }
            if ($local.PSObject.Properties.Name -contains 'TrustedAuthenticodeThumbprints' -and $null -ne $local.TrustedAuthenticodeThumbprints) {
                $rawPins = @($local.TrustedAuthenticodeThumbprints | Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) })
                $normalizedPins = @(ConvertTo-ThumbprintList -Value $rawPins)
                $defaults.TrustedAuthenticodeThumbprints = $normalizedPins
                if ($normalizedPins.Count -ne $rawPins.Count) { $defaults.ThumbprintPinMalformed = $true }
            }
        } catch {
            # An unreadable file may have held a pin, so it is treated as malformed rather than as "no pin".
            $defaults.ThumbprintPinMalformed = $true
            Write-AgentLog "Local security policy file unreadable; using fail-closed defaults: $($_.Exception.Message)" 'WARN'
        }
    }
    return $defaults
}

function Get-ConfigTrustAnchors {
    # Pinned certificates live LOCALLY under ProgramData, never on the network share, so the trust anchor is not writable by whoever can write what it verifies.
    $path = Join-Path $env:ProgramData 'EndpointOps\config-signing-trust.json'
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    try {
        $trust = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($trust.PSObject.Properties.Name -contains 'TrustedCertificates') { return @($trust.TrustedCertificates) }
        Write-AgentLog "Config trust-anchor file has no TrustedCertificates property; every signed-config check will fail closed until it is repaired: $path" 'WARN'
    } catch {
        # An empty list makes Test-SignatureWithPinnedCertificates fail closed; the cause is logged here because the downstream message only says the signature could not be verified.
        Write-AgentLog "Config trust-anchor file unreadable; signed-config/CSV checks will fail closed until it is repaired: $($_.Exception.Message)" 'WARN'
    }
    return @()
}

function Test-SignatureWithPinnedCertificates {
    param(
        [Parameter(Mandatory)][byte[]]$Data,
        [Parameter(Mandatory)][byte[]]$Signature
    )
    $certs = Get-ConfigTrustAnchors
    if ($certs.Count -eq 0) { return $false }
    foreach ($certText in $certs) {
        try {
            $cleaned = (([string]$certText) -replace '-----BEGIN CERTIFICATE-----', '') -replace '-----END CERTIFICATE-----', ''
            $certBytes = [System.Convert]::FromBase64String(($cleaned -replace '\s', ''))
            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$certBytes)
            $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
            if ($null -eq $rsa) { continue }
            if ($rsa.VerifyData($Data, $Signature, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)) {
                return $true
            }
        } catch {
            continue
        }
    }
    return $false
}

function Test-ProxyResponseHasCaseAlias {
    # The signature covers selectedProxy and reason. PowerShell reads properties without regard to case, so a response that also carries SelectedProxy or Reason could put unsigned data where the signed value is empty or null.
    param($Response)
    foreach ($signedName in @('selectedProxy', 'reason')) {
        foreach ($name in @($Response.PSObject.Properties.Name)) {
            if ($name -ieq $signedName -and $name -cne $signedName) { return $true }
        }
    }
    return $false
}

function Test-ProxySelectionSignature {
    # Verifies an /api/proxy/select response against the pinned trusted certificate(s) in UpdateProxyCache.Security.TrustedProxyMetadataSigningCertificates.
    # The signed payload is a fixed, explicit newline-joined string rather than canonical JSON, so the Python and PowerShell sides agree on byte-level serialization.
    # expiresAtEpoch is enforced so a captured response cannot be replayed indefinitely.
    param(
        [Parameter(Mandatory)]$Response,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$TrustedCertificates,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$TrustedKeyIds
    )
    if ($Response.PSObject.Properties.Name -notcontains 'signature' -or -not $Response.signature) { return $false }
    if ($Response.PSObject.Properties.Name -notcontains 'expiresAtEpoch') { return $false }
    $expiresAtEpoch = 0
    if (-not [long]::TryParse([string]$Response.expiresAtEpoch, [ref]$expiresAtEpoch)) { return $false }
    if ($expiresAtEpoch -le [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) { return $false }
    if ($TrustedCertificates.Count -eq 0) { return $false }
    $sig = $Response.signature
    $keyId = [string]$sig.keyId
    if ($TrustedKeyIds.Count -gt 0 -and $TrustedKeyIds -notcontains $keyId) { return $false }
    $selected = $Response.selectedProxy
    $name = if ($selected) { [string]$selected.name } else { '' }
    $url = if ($selected) { [string]$selected.url } else { '' }
    $site = if ($selected) { [string]$selected.site } else { '' }
    $reason = [string]$Response.reason
    $payloadString = @('endpointops-proxy-select-v1', $name, $url, $site, $reason, [string]$expiresAtEpoch) -join "`n"
    $payloadBytes = [System.Text.Encoding]::UTF8.GetBytes($payloadString)
    try {
        $signatureBytes = [System.Convert]::FromBase64String([string]$sig.value)
    } catch {
        return $false
    }
    foreach ($certText in $TrustedCertificates) {
        try {
            $cleaned = (([string]$certText) -replace '-----BEGIN CERTIFICATE-----', '') -replace '-----END CERTIFICATE-----', ''
            $certBytes = [System.Convert]::FromBase64String(($cleaned -replace '\s', ''))
            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$certBytes)
            $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
            if ($null -eq $rsa) { continue }
            if ($rsa.VerifyData($payloadBytes, $signatureBytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)) {
                return $true
            }
        } catch {
            continue
        }
    }
    return $false
}

function Test-SignedConfigFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][bool]$Required,
        [Parameter(Mandatory)][string]$Label
    )
    $sigPath = "$Path.sig"
    if (-not (Test-Path -LiteralPath $sigPath)) {
        if ($Required) { throw "$Label requires a signature verified against a locally pinned certificate, but none was found: $sigPath" }
        Write-AgentLog "$Label is unsigned (no $sigPath found); proceeding only because local policy does not require signing." 'WARN'
        return
    }
    $data = [System.IO.File]::ReadAllBytes($Path)
    try {
        $signature = [System.Convert]::FromBase64String((Get-Content -LiteralPath $sigPath -Raw).Trim())
    } catch {
        throw "$Label signature file is not valid base64: $sigPath"
    }
    if (-not (Test-SignatureWithPinnedCertificates -Data $data -Signature $signature)) {
        throw "$Label signature verification failed against locally pinned certificates: $Path"
    }
    Write-AgentLog "$Label signature verified against a locally pinned certificate ($sigPath)."
}

function ConvertTo-ThumbprintList {
    # Returns only well-formed SHA-1 thumbprints (40 hex characters), upper-case.
    # Separators and the invisible characters that survive a copy out of the
    # certificate dialog are stripped first. An entry that is not a thumbprint is
    # DROPPED, never guessed at; the caller compares counts to notice the drop.
    param($Value)
    $items = @()
    foreach ($entry in @($Value)) {
        if ($null -eq $entry) { continue }
        $text = (([string]$entry) -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
        if (([string]$entry) -match '[^0-9A-Fa-f\s:\u200E\u200F\u202A-\u202E]') { continue }
        if ($text.Length -eq 40) { $items += $text }
    }
    return @($items)
}

function Test-AuthenticodeSignerAcceptable {
    # Status=Valid alone only proves the signature chains to SOME Windows-trusted root, not to EndpointOps's own certificate. With a pin configured the signer's thumbprint must also be in it.
    # Pure decision over a signature object.
    param(
        $Signature,
        [string[]]$TrustedThumbprints = @(),
        [bool]$PinMalformed = $false
    )
    $result = [pscustomobject]@{ Ok = $false; PinEnforced = $false; Thumbprint = ''; Reason = '' }
    if ($null -eq $Signature) { $result.Reason = 'no Authenticode signature information was returned'; return $result }
    $status = ''
    try { $status = [string]$Signature.Status } catch { }
    $thumbprint = ''
    try { if ($Signature.SignerCertificate) { $thumbprint = ([string]$Signature.SignerCertificate.Thumbprint).Trim().ToUpperInvariant() } } catch { }
    $result.Thumbprint = $thumbprint
    if ($status -ne 'Valid') { $result.Reason = "Authenticode status is '$status', not 'Valid'"; return $result }
    if ($PinMalformed) { $result.PinEnforced = $true; $result.Reason = 'a signer thumbprint pin is configured but could not be read (malformed entry or unreadable local policy file); refusing rather than treating it as no pin'; return $result }
    $pins = @($TrustedThumbprints | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($pins.Count -gt 0) {
        $result.PinEnforced = $true
        if ([string]::IsNullOrWhiteSpace($thumbprint)) { $result.Reason = 'the signature carries no signer certificate to compare with the pin'; return $result }
        if (@($pins | ForEach-Object { $_.Trim().ToUpperInvariant() }) -notcontains $thumbprint) { $result.Reason = "signer thumbprint $thumbprint is not in the pinned list"; return $result }
    }
    $result.Ok = $true
    return $result
}

function Test-InstalledAgentIntegrity {
    # Verifies the script file this run is executing, as it is on disk now.
    # Distinct from the signed-config check: that covers what the share
    # delivers, this covers the agent itself.
    param(
        [Parameter(Mandatory)][string]$ScriptPath,
        [Parameter(Mandatory)]$Policy
    )
    $result = [pscustomobject]@{ Checked = $true; Ok = $false; Enforced = [bool]$Policy.RequireInstalledArtifactSignature; PinEnforced = $false; Thumbprint = ''; Reason = '' }
    try {
        if (-not (Test-Path -LiteralPath $ScriptPath -PathType Leaf)) { $result.Reason = "script file not found: $ScriptPath"; return $result }
        $signature = Get-AuthenticodeSignature -LiteralPath $ScriptPath
        $decision = Test-AuthenticodeSignerAcceptable -Signature $signature -TrustedThumbprints @($Policy.TrustedAuthenticodeThumbprints) -PinMalformed ([bool]$Policy.ThumbprintPinMalformed)
        $result.Ok = [bool]$decision.Ok
        $result.PinEnforced = [bool]$decision.PinEnforced
        $result.Thumbprint = [string]$decision.Thumbprint
        $result.Reason = [string]$decision.Reason
    } catch {
        $result.Ok = $false
        $result.Reason = "integrity check could not run: $($_.Exception.Message)"
    }
    return $result
}

function Assert-InstalledAgentIntegrity {
    # Records the outcome for the status file and central summary. When local
    # policy requires it, a failure stops the run before anything privileged
    # happens; otherwise it is reported as CRITICAL and the run continues, which
    # is the rollout-safe default (see Get-LocalSecurityPolicy).
    param(
        [Parameter(Mandatory)]$Policy,
        [string]$ScriptPath = $PSCommandPath
    )
    if ([string]::IsNullOrWhiteSpace($ScriptPath)) {
        $Script:InstalledArtifactIntegrity = [ordered]@{ Checked = $false; Ok = $false; Enforced = [bool]$Policy.RequireInstalledArtifactSignature; PinEnforced = $false; Thumbprint = ''; Reason = 'not running from a script file' }
        Write-AgentLog 'Installed-artifact integrity check skipped: not running from a script file.' 'WARN'
        if ($Policy.RequireInstalledArtifactSignature) { throw 'RequireInstalledArtifactSignature is on but the agent is not running from a script file; refusing to run unverified.' }
        return
    }
    $check = Test-InstalledAgentIntegrity -ScriptPath $ScriptPath -Policy $Policy
    $Script:InstalledArtifactIntegrity = [ordered]@{ Checked = [bool]$check.Checked; Ok = [bool]$check.Ok; Enforced = [bool]$check.Enforced; PinEnforced = [bool]$check.PinEnforced; Thumbprint = [string]$check.Thumbprint; Reason = [string]$check.Reason }
    if ($check.Ok) {
        if ($check.PinEnforced) {
            Write-AgentLog "Installed-artifact integrity verified: Authenticode valid, signer $($check.Thumbprint) is pinned."
        } else {
            Write-AgentLog "Installed-artifact integrity: Authenticode valid (signer $($check.Thumbprint)), but no signer thumbprint is pinned in local-security-policy.json, so any certificate Windows trusts would pass. Set TrustedAuthenticodeThumbprints to pin EndpointOps's own." 'WARN'
        }
        return
    }
    Write-AgentLog "CRITICAL: installed agent script failed its startup integrity self-check ($($check.Reason)). The file on disk may have been tampered with or signed by the wrong certificate." 'ERROR'
    if ($check.Enforced) { throw "Installed-artifact integrity check failed and RequireInstalledArtifactSignature is on: $($check.Reason). Refusing to run." }
}

# ===== BEGIN enterprise self-update =====
# Replaces EndpointOps.ps1 from an operator-managed share. The share is treated
# as hostile: everything that decides whether a candidate is accepted comes from
# the endpoint's own local-security-policy.json (pinned key ids and public
# certificates) and from the running script, never from the share. Any failure
# leaves the running version in place, and none of it can stop the compliance run.
$Script:EnterpriseAgentFileName = 'EndpointOps.ps1'
$Script:EnterpriseArtifactType = 'enterprise-agent'
$Script:EnterpriseUpdatePlatform = 'windows'
$Script:EnterpriseUpdateSignatureAlgorithm = 'rsa-pkcs1v15-sha256'
$Script:EnterpriseUpdateCanonicalization = 'json-sort-keys-no-whitespace-v1'
$Script:EnterpriseUpdateMaxAgentBytes = 8MB
$Script:EnterpriseUpdateMaxSidecarBytes = 64KB

function Get-EnterpriseAgentUpdateSettings {
    # Off unless the block says otherwise and names a share.
    param([object]$Config)
    $enabled = $false
    $sourceDir = ''
    $maxAge = 0
    $block = $null
    if ($Config) { $block = $Config.PSObject.Properties['EnterpriseAgentUpdate'] }
    if ($block -and $null -ne $block.Value) {
        $enabled = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $block.Value -Names @('Enabled') -Default $false) -Default $false
        $sourceDir = ([string](Get-ObjectPropertyValue -Object $block.Value -Names @('SourceDir') -Default '')).Trim()
        $maxAge = ConvertTo-BoundedInt -Value (Get-ObjectPropertyValue -Object $block.Value -Names @('MaxManifestAgeDays') -Default 0) -Default 0 -Minimum 0 -Maximum 3650
    }
    return [pscustomobject]@{ Enabled = $enabled; SourceDir = $sourceDir; MaxManifestAgeDays = $maxAge }
}

function ConvertTo-ToolkitVersionParts {
    # Release versions are YY.MM.iteration; the older toolkit series had five
    # parts. Anything else is refused rather than guessed at.
    param([string]$Version)
    $text = ([string]$Version).Trim()
    if ($text -notmatch '^\d{1,9}(\.\d{1,9}){1,5}$') { return $null }
    return ,@($text.Split('.') | ForEach-Object { [int64]$_ })
}

function Compare-ToolkitVersion {
    # 1 when A is newer, -1 when older, 0 when equal; $null when either side is not a version.
    param([string]$A, [string]$B)
    $pa = ConvertTo-ToolkitVersionParts -Version $A
    $pb = ConvertTo-ToolkitVersionParts -Version $B
    if ($null -eq $pa -or $null -eq $pb) { return $null }
    $width = [Math]::Max($pa.Count, $pb.Count)
    for ($i = 0; $i -lt $width; $i++) {
        $x = if ($i -lt $pa.Count) { $pa[$i] } else { 0 }
        $y = if ($i -lt $pb.Count) { $pb[$i] } else { 0 }
        if ($x -gt $y) { return 1 }
        if ($x -lt $y) { return -1 }
    }
    return 0
}

function ConvertFrom-FlatStringJson {
    # Parses a JSON object whose values are all strings into an ordered map, and
    # refuses everything else (nesting, numbers, null, duplicate keys, trailing
    # text). ConvertFrom-Json is not used because it turns date-like strings such
    # as CreatedAt into DateTime objects, which would change the signed bytes.
    param([Parameter(Mandatory)][string]$Text)
    $p = @{ I = 0 }
    $n = $Text.Length
    $skip = { while ($p.I -lt $n -and [char]::IsWhiteSpace($Text[$p.I])) { $p.I++ } }
    $readString = {
        if ($p.I -ge $n -or $Text[$p.I] -ne '"') { throw 'manifest is not a flat JSON object of strings' }
        $p.I++
        $sb = New-Object System.Text.StringBuilder
        while ($true) {
            if ($p.I -ge $n) { throw 'manifest has an unterminated string' }
            $c = $Text[$p.I]; $p.I++
            if ($c -eq '"') { break }
            if ([int]$c -lt 0x20) { throw 'manifest string contains a raw control character' }
            if ($c -ne '\') { [void]$sb.Append($c); continue }
            if ($p.I -ge $n) { throw 'manifest has a dangling escape' }
            $e = $Text[$p.I]; $p.I++
            switch -CaseSensitive ($e) {
                '"' { [void]$sb.Append('"') }
                '\' { [void]$sb.Append('\') }
                '/' { [void]$sb.Append('/') }
                'b' { [void]$sb.Append([char]8) }
                'f' { [void]$sb.Append([char]12) }
                'n' { [void]$sb.Append([char]10) }
                'r' { [void]$sb.Append([char]13) }
                't' { [void]$sb.Append([char]9) }
                'u' {
                    if ($p.I + 4 -gt $n) { throw 'manifest has a truncated unicode escape' }
                    $hex = $Text.Substring($p.I, 4)
                    if ($hex -notmatch '^[0-9A-Fa-f]{4}$') { throw 'manifest has a malformed unicode escape' }
                    [void]$sb.Append([char][Convert]::ToInt32($hex, 16)); $p.I += 4
                }
                default { throw 'manifest has an unknown escape' }
            }
        }
        return $sb.ToString()
    }
    & $skip
    if ($p.I -ge $n -or $Text[$p.I] -ne '{') { throw 'manifest is not a JSON object' }
    $p.I++
    $map = [ordered]@{}
    & $skip
    if ($p.I -lt $n -and $Text[$p.I] -eq '}') { $p.I++ } else {
        while ($true) {
            & $skip
            $key = & $readString
            & $skip
            if ($p.I -ge $n -or $Text[$p.I] -ne ':') { throw 'manifest is missing a colon' }
            $p.I++
            & $skip
            $value = & $readString
            if ($map.Contains($key)) { throw "manifest repeats the key '$key'" }
            $map[$key] = $value
            & $skip
            if ($p.I -ge $n) { throw 'manifest object is not closed' }
            if ($Text[$p.I] -eq ',') { $p.I++; continue }
            if ($Text[$p.I] -eq '}') { $p.I++; break }
            throw 'manifest has an unexpected character'
        }
    }
    & $skip
    if ($p.I -ne $n) { throw 'manifest has text after the object' }
    return $map
}

function ConvertTo-CanonicalManifestBytes {
    # json-sort-keys-no-whitespace-v1: keys in code-point order, no whitespace,
    # non-ASCII left literal, UTF-8. Byte-identical to Python's
    # json.dumps(sort_keys=True, separators=(',', ':'), ensure_ascii=False).
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Manifest)
    $esc = {
        param([string]$s)
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append('"')
        foreach ($ch in $s.ToCharArray()) {
            $code = [int]$ch
            if ($ch -eq '"') { [void]$sb.Append('\"') }
            elseif ($ch -eq '\') { [void]$sb.Append('\\') }
            elseif ($code -eq 10) { [void]$sb.Append('\n') }
            elseif ($code -eq 13) { [void]$sb.Append('\r') }
            elseif ($code -eq 9) { [void]$sb.Append('\t') }
            elseif ($code -eq 8) { [void]$sb.Append('\b') }
            elseif ($code -eq 12) { [void]$sb.Append('\f') }
            elseif ($code -lt 0x20) { [void]$sb.Append(('\u{0:x4}' -f $code)) }
            else { [void]$sb.Append($ch) }
        }
        [void]$sb.Append('"')
        return $sb.ToString()
    }
    $keys = [string[]]@($Manifest.Keys)
    [Array]::Sort($keys, [System.StringComparer]::Ordinal)
    $parts = foreach ($k in $keys) { (& $esc $k) + ':' + (& $esc ([string]$Manifest[$k])) }
    return [System.Text.Encoding]::UTF8.GetBytes('{' + (@($parts) -join ',') + '}')
}

function Get-PinnedUpdateCertificates {
    # Public certificates from the LOCAL policy only: inline PEM/base64 text and
    # local files. Nothing is ever loaded from the update share.
    param([object]$Policy)
    $certs = @()
    $texts = @()
    if ($Policy -and $Policy.PSObject.Properties.Name -contains 'TrustedUpdateSigningCertificates' -and $null -ne $Policy.TrustedUpdateSigningCertificates) { $texts += @($Policy.TrustedUpdateSigningCertificates) }
    if ($Policy -and $Policy.PSObject.Properties.Name -contains 'TrustedUpdateSigningCertificateFiles' -and $null -ne $Policy.TrustedUpdateSigningCertificateFiles) {
        foreach ($file in @($Policy.TrustedUpdateSigningCertificateFiles)) {
            try { $texts += (Get-Content -LiteralPath ([string]$file) -Raw -ErrorAction Stop) } catch { }
        }
    }
    foreach ($text in $texts) {
        try {
            $clean = (([string]$text) -replace '-----BEGIN CERTIFICATE-----', '') -replace '-----END CERTIFICATE-----', ''
            $bytes = [System.Convert]::FromBase64String(($clean -replace '\s', ''))
            $certs += New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$bytes)
        } catch { }
    }
    return @($certs)
}

function Read-EnterpriseUpdateFile {
    # Reads a regular, bounded file once. The bytes returned are the bytes that
    # are verified and then installed; the share is never read twice.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][long]$MaxBytes)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer) { throw "update artifact is not a file: $Path" }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw "update artifact is a link, which is not followed: $Path" }
    if ($item.Length -gt $MaxBytes) { throw "update artifact is larger than $MaxBytes bytes: $Path" }
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $buffer = New-Object byte[] ([int]$item.Length)
        $read = 0
        while ($read -lt $buffer.Length) {
            $got = $stream.Read($buffer, $read, $buffer.Length - $read)
            if ($got -le 0) { break }
            $read += $got
        }
        if ($read -ne $buffer.Length) { throw "update artifact changed while it was being read: $Path" }
        return ,$buffer
    } finally { $stream.Dispose() }
}

function Test-EnterpriseUpdateCandidate {
    # Pure decision over what the share delivered. Throws on any refusal; returns
    # the verified facts when the candidate may be installed.
    param(
        [Parameter(Mandatory)][byte[]]$AgentBytes,
        [Parameter(Mandatory)][byte[]]$ManifestBytes,
        [Parameter(Mandatory)][byte[]]$SignatureBytes,
        [Parameter(Mandatory)][string]$LocalVersion,
        [Parameter(Mandatory)][object]$Policy,
        [int]$MaxManifestAgeDays = 0
    )
    $manifest = ConvertFrom-FlatStringJson -Text ([System.Text.Encoding]::UTF8.GetString($ManifestBytes).TrimStart([char]0xFEFF))
    $sigText = ([System.Text.Encoding]::ASCII.GetString($SignatureBytes)).Trim()
    try { $signature = [System.Convert]::FromBase64String($sigText) } catch { throw 'update signature file is not valid base64' }

    $actualSha = ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($AgentBytes)) -replace '-', '').ToLowerInvariant()
    $expected = [ordered]@{
        ArtifactType = $Script:EnterpriseArtifactType
        Platform = $Script:EnterpriseUpdatePlatform
        FileName = $Script:EnterpriseAgentFileName
        Sha256 = $actualSha
        SignatureAlgorithm = $Script:EnterpriseUpdateSignatureAlgorithm
        Canonicalization = $Script:EnterpriseUpdateCanonicalization
    }
    foreach ($key in $expected.Keys) {
        $have = if ($manifest.Contains($key)) { [string]$manifest[$key] } else { '' }
        if ($key -eq 'Sha256') { $have = $have.ToLowerInvariant() }
        if ($have -cne [string]$expected[$key]) { throw "update manifest $key mismatch" }
    }

    $keyId = if ($manifest.Contains('KeyId')) { ([string]$manifest['KeyId']).Trim() } else { '' }
    $pinnedIds = @()
    if ($Policy.PSObject.Properties.Name -contains 'TrustedUpdateSigningKeyIds' -and $null -ne $Policy.TrustedUpdateSigningKeyIds) {
        $pinnedIds = @(@($Policy.TrustedUpdateSigningKeyIds) | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    }
    if ($pinnedIds.Count -eq 0) { throw 'no update signing key id is pinned in local-security-policy.json' }
    if ([string]::IsNullOrWhiteSpace($keyId) -or ($pinnedIds -cnotcontains $keyId)) { throw "update signing key is not pinned on this endpoint: '$keyId'" }
    $certs = @(Get-PinnedUpdateCertificates -Policy $Policy)
    if ($certs.Count -eq 0) { throw 'no update signing certificate is pinned in local-security-policy.json' }
    $canonical = ConvertTo-CanonicalManifestBytes -Manifest $manifest
    $verified = $false
    foreach ($cert in $certs) {
        try {
            $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
            if ($null -eq $rsa) { continue }
            if ($rsa.VerifyData($canonical, $signature, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)) { $verified = $true; break }
        } catch { continue }
    }
    if (-not $verified) { throw 'update manifest signature does not verify against the pinned certificate' }

    $offered = if ($manifest.Contains('Version')) { ([string]$manifest['Version']).Trim() } else { '' }
    if ([string]::IsNullOrWhiteSpace($offered)) { throw 'update manifest carries no Version' }
    $cmp = Compare-ToolkitVersion -A $offered -B $LocalVersion
    if ($null -eq $cmp) { throw "update version '$offered' or installed version '$LocalVersion' is not a recognised version" }
    if ($cmp -lt 0) { throw "offered version $offered is older than installed $LocalVersion; rollback refused" }
    if ($cmp -eq 0) { return [pscustomobject]@{ Current = $true; OfferedVersion = $offered; KeyId = $keyId; Sha256 = $actualSha; Manifest = $manifest } }

    if ($MaxManifestAgeDays -gt 0) {
        $created = [datetime]::MinValue
        $createdRaw = if ($manifest.Contains('CreatedAt')) { [string]$manifest['CreatedAt'] } else { '' }
        if (-not [datetime]::TryParse($createdRaw, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$created)) {
            throw 'update manifest CreatedAt is missing or unparsable; cannot verify freshness'
        }
        $ageDays = ([datetime]::UtcNow - $created).TotalDays
        if ($ageDays -gt $MaxManifestAgeDays) { throw ("update manifest is too old ({0:N1} days; MaxManifestAgeDays={1})" -f $ageDays, $MaxManifestAgeDays) }
    }

    $text = [System.Text.Encoding]::UTF8.GetString($AgentBytes).TrimStart([char]0xFEFF)
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$parseErrors)
    if ($parseErrors -and @($parseErrors).Count -gt 0) { throw 'update script does not parse as PowerShell' }
    $label = [regex]::Match($text, "(?m)^\s*\`$Script:ToolkitVersion\s*=\s*'([^']+)'")
    if (-not $label.Success -or $label.Groups[1].Value -cne $offered) { throw "update script's ToolkitVersion does not match its signed manifest" }
    return [pscustomobject]@{ Current = $false; OfferedVersion = $offered; KeyId = $keyId; Sha256 = $actualSha; Manifest = $manifest }
}

function Write-EnterpriseFileAtomic {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][byte[]]$Bytes)
    $dir = Split-Path -Parent $Path
    $tmp = Join-Path $dir ('.{0}.{1}.tmp' -f ([System.IO.Path]::GetFileName($Path)), ([guid]::NewGuid().ToString('N')))
    try {
        [System.IO.File]::WriteAllBytes($tmp, $Bytes)
        Move-Item -LiteralPath $tmp -Destination $Path -Force
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

function Invoke-EnterpriseSelfUpdate {
    # Never throws. Returns a result object; a refused or failed update leaves
    # the installed script, manifest and signature exactly as they were.
    param(
        [Parameter(Mandatory)][object]$Settings,
        [Parameter(Mandatory)][object]$Policy,
        [Parameter(Mandatory)][string]$TargetPath,
        [Parameter(Mandatory)][string]$LocalVersion,
        [scriptblock]$SignatureProvider = { param($p) Get-AuthenticodeSignature -LiteralPath $p },
        [switch]$DryRun
    )
    $result = [ordered]@{ Attempted = $false; Updated = $false; Refused = $false; Message = 'EnterpriseAgentUpdate.Enabled is false.'; OfferedVersion = ''; KeyId = ''; Sha256 = '' }
    if (-not $Settings.Enabled) { return [pscustomobject]$result }
    $result.Attempted = $true
    $tempAgent = $null
    $originals = [ordered]@{}
    try {
        $sourceDir = [string]$Settings.SourceDir
        if ([string]::IsNullOrWhiteSpace($sourceDir) -or -not [System.IO.Path]::IsPathRooted($sourceDir)) { throw 'EnterpriseAgentUpdate.SourceDir must be an absolute path' }
        if ([string]::IsNullOrWhiteSpace($TargetPath) -or -not (Test-Path -LiteralPath $TargetPath -PathType Leaf)) { throw 'the running script file could not be located for replacement' }
        $targetDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($TargetPath))
        if ([string]::Equals($targetDir.TrimEnd('\'), ([System.IO.Path]::GetFullPath($sourceDir)).TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) {
            throw 'the agent is running from the update source itself; there is nothing to copy'
        }
        $agentName = $Script:EnterpriseAgentFileName
        $agentBytes = Read-EnterpriseUpdateFile -Path (Join-Path $sourceDir $agentName) -MaxBytes $Script:EnterpriseUpdateMaxAgentBytes
        $manifestBytes = Read-EnterpriseUpdateFile -Path (Join-Path $sourceDir ($agentName + '.manifest.json')) -MaxBytes $Script:EnterpriseUpdateMaxSidecarBytes
        $signatureBytes = Read-EnterpriseUpdateFile -Path (Join-Path $sourceDir ($agentName + '.manifest.sig')) -MaxBytes $Script:EnterpriseUpdateMaxSidecarBytes

        $facts = Test-EnterpriseUpdateCandidate -AgentBytes $agentBytes -ManifestBytes $manifestBytes -SignatureBytes $signatureBytes -LocalVersion $LocalVersion -Policy $Policy -MaxManifestAgeDays ([int]$Settings.MaxManifestAgeDays)
        $result.OfferedVersion = $facts.OfferedVersion
        $result.KeyId = $facts.KeyId
        $result.Sha256 = $facts.Sha256
        if ($facts.Current) { $result.Message = "Agent is current ($LocalVersion)."; return [pscustomobject]$result }
        if ($DryRun) { $result.Message = "DRY RUN: would update the agent from $LocalVersion to $($facts.OfferedVersion)."; return [pscustomobject]$result }

        # Authenticode on the exact bytes that will be installed, with the local
        # thumbprint pin; the scheduled task runs AllSigned, so an unsigned or
        # wrongly signed replacement would stop the agent on its next run.
        $tempAgent = Join-Path $targetDir ('.EndpointOps.{0}.tmp.ps1' -f ([guid]::NewGuid().ToString('N')))
        [System.IO.File]::WriteAllBytes($tempAgent, $agentBytes)
        $signature = & $SignatureProvider $tempAgent
        $pins = @(); $malformed = $false
        if ($Policy.PSObject.Properties.Name -contains 'TrustedAuthenticodeThumbprints' -and $null -ne $Policy.TrustedAuthenticodeThumbprints) { $pins = @($Policy.TrustedAuthenticodeThumbprints) }
        if ($Policy.PSObject.Properties.Name -contains 'ThumbprintPinMalformed') { $malformed = [bool]$Policy.ThumbprintPinMalformed }
        $decision = Test-AuthenticodeSignerAcceptable -Signature $signature -TrustedThumbprints $pins -PinMalformed $malformed
        if (-not $decision.Ok) { throw "update script is not acceptably Authenticode-signed: $($decision.Reason)" }

        $manifestPath = $TargetPath + '.manifest.json'
        $sigPath = $TargetPath + '.manifest.sig'
        foreach ($path in @($TargetPath, $manifestPath, $sigPath)) {
            $originals[$path] = if (Test-Path -LiteralPath $path -PathType Leaf) { [System.IO.File]::ReadAllBytes($path) } else { $null }
        }
        try {
            if ($null -ne $originals[$TargetPath]) { Write-EnterpriseFileAtomic -Path ($TargetPath + '.bak') -Bytes $originals[$TargetPath] }
            # The script goes first so the sidecars never describe bytes that are not on disk yet.
            Move-Item -LiteralPath $tempAgent -Destination $TargetPath -Force
            $tempAgent = $null
            Write-EnterpriseFileAtomic -Path $manifestPath -Bytes $manifestBytes
            Write-EnterpriseFileAtomic -Path $sigPath -Bytes $signatureBytes
        } catch {
            $installError = $_.Exception.Message
            foreach ($path in @($originals.Keys)) {
                try {
                    if ($null -eq $originals[$path]) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force } }
                    else { Write-EnterpriseFileAtomic -Path $path -Bytes $originals[$path] }
                } catch {
                    Write-AgentLog "Self-update failed and $path could not be restored: $($_.Exception.Message). Manual intervention required." 'ERROR'
                }
            }
            throw "install failed and the previous version was restored: $installError"
        }
        $result.Updated = $true
        $result.Message = "Updated the agent from $LocalVersion to $($facts.OfferedVersion), signed by pinned key $($facts.KeyId). The new version runs at the next scheduled run."
    } catch {
        $result.Message = $_.Exception.Message
        $result.Refused = $true
    } finally {
        if ($tempAgent -and (Test-Path -LiteralPath $tempAgent)) { Remove-Item -LiteralPath $tempAgent -Force -ErrorAction SilentlyContinue }
    }
    return [pscustomobject]$result
}
# ===== END enterprise self-update =====

function Test-RowEnabled {
    param([Parameter(Mandatory)] $Row)
    $value = ''
    if ($Row.PSObject.Properties.Name -contains 'Enabled') {
        $value = [string]$Row.Enabled
    }

    if ([string]::IsNullOrWhiteSpace($value)) { return $true }
    return ($value.Trim().ToLowerInvariant() -in @('true','1','yes','y','enabled'))
}

function ConvertTo-CleanCsvString {
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    $s = [string]$Value
    # Strip null/control characters and normalize whitespace. Keep normal spaces for paths.
    $s = $s -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', ''
    $s = $s -replace '[\r\n]+', ' '
    return $s.Trim()
}

function Test-SuspiciousCsvPathValue {
    param([string]$PropertyName, [string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $pathFields = @('NetworkPath','InstallerPath','InstallerRelativePath','ScriptPath','Path','FilePath','RequiredPath')
    $argumentFields = @('Arguments','InstallerArguments')
    if ($PropertyName -in $pathFields) {
        # Path fields should never contain command separators, quote injection,
        # traversal, or redirection metacharacters.
        if ($Value -match '["'';|&<>`]' -or $Value -match '(^|[\\/])\.\.([\\/]|$)') { return $true }
        return $false
    }
    if ($PropertyName -in $argumentFields) {
        # CommandScript installer rows run through cmd.exe /c, which re-parses its
        # command line and treats &/&&/|/|| as its own separators regardless of
        # whether PowerShell earlier tokenized the value into an array, and
        # regardless of quoting in the source CSV cell (quotes get stripped by
        # tokenization before cmd.exe ever sees the joined command line, so a
        # quoted metacharacter is exactly as dangerous as a bare one -- checking
        # the raw value here, before quotes are stripped, still catches it).
        # Quote characters themselves are allowed: arguments legitimately quote
        # paths containing spaces (e.g. -Config "C:\Program Files\App"), and
        # ';' is not a cmd.exe command separator, so neither is blocked here.
        if ($Value -match '[&|<>`]') { return $true }
        return $false
    }
    return $false
}

function ConvertTo-SanitizedCsvRow {
    param(
        [Parameter(Mandatory)]$Row,
        [Parameter(Mandatory)][string]$ListName,
        [Parameter(Mandatory)][int]$RowNumber
    )
    $obj = [ordered]@{}
    foreach ($prop in $Row.PSObject.Properties) {
        $name = ([string]$prop.Name).Trim()
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        $value = ConvertTo-CleanCsvString -Value $prop.Value
        if (Test-SuspiciousCsvPathValue -PropertyName $name -Value $value) {
            throw "$ListName row $RowNumber property '$name' contains unsafe path metacharacters or traversal."
        }
        $obj[$name] = $value
    }
    return [pscustomobject]$obj
}

function Import-EnabledCsv {
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [string]$ListName
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        Write-AgentLog "$ListName not found, continuing without it: $Path" 'WARN'
        return @()
    }

    $localPolicy = if ($Script:LocalSecurityPolicy) { $Script:LocalSecurityPolicy } else { Get-LocalSecurityPolicy }
    Test-SignedConfigFile -Path $Path -Required $localPolicy.RequireSignedComplianceCsv -Label $ListName

    $sanitizedRows = @()
    $rowNumber = 1
    foreach ($row in @(Import-Csv -LiteralPath $Path)) {
        $rowNumber++
        try {
            $cleanRow = ConvertTo-SanitizedCsvRow -Row $row -ListName $ListName -RowNumber $rowNumber
            if (Test-RowEnabled $cleanRow) {
                # Active compliance rows must provide a usable detection value unless they use WinGetId with PackageId.
                if ($ListName -match 'Compliance') {
                    $validationType = [string](Get-ObjectPropertyValue -Object $cleanRow -Names @('ValidationType','DetectionType') -Default 'RegistryDisplayNameContains')
                    $detectionValue = [string](Get-ObjectPropertyValue -Object $cleanRow -Names @('DetectionValue') -Default '')
                    $packageId = [string](Get-ObjectPropertyValue -Object $cleanRow -Names @('WinGetPackageId','PackageId') -Default '')
                    if ([string]::IsNullOrWhiteSpace($detectionValue) -and -not ($validationType -eq 'WinGetId' -and -not [string]::IsNullOrWhiteSpace($packageId))) {
                        throw "$ListName row $rowNumber has a blank DetectionValue for an enabled row."
                    }
                }
                $sanitizedRows += $cleanRow
            }
        } catch {
            Write-AgentLog "Skipping unsafe/invalid $ListName row $rowNumber`: $($_.Exception.Message)" 'WARN'
        }
    }
    Write-AgentLog "Loaded $($sanitizedRows.Count) enabled sanitized row(s) from ${ListName}: $Path"
    return $sanitizedRows
}

function Test-ExplicitWildcardPath {
    param([Parameter(Mandatory)] [string]$Path)

    # Treat only * and ? as administrator-intended wildcards. Brackets can appear
    # in legitimate folder/file names and should not force wildcard expansion.
    return ($Path.IndexOfAny([char[]]@('*','?')) -ge 0)
}

function ConvertTo-SafeWildcardPath {
    param([Parameter(Mandatory)] [string]$Path)

    # When wildcard expansion is intentionally used, escape literal brackets so
    # paths like C:\Tools\[Prod]\... are not interpreted as wildcard character sets.
    return ($Path -replace '\[','`[' -replace '\]','`]')
}

function Find-WingetExe {
    param([object]$Config)

    $manualPath = ''
    $discoveryMode = 'ConfiguredPathFirst'

    if ($Config -and $Config.PSObject.Properties.Name -contains 'Winget' -and $Config.Winget) {
        if ($Config.Winget.PSObject.Properties.Name -contains 'ExecutablePath') {
            $manualPath = [string]$Config.Winget.ExecutablePath
        }
        if ($Config.Winget.PSObject.Properties.Name -contains 'ExecutableDiscoveryMode' -and -not [string]::IsNullOrWhiteSpace([string]$Config.Winget.ExecutableDiscoveryMode)) {
            $discoveryMode = [string]$Config.Winget.ExecutableDiscoveryMode
        }
    }

    $discoveryMode = $discoveryMode.Trim()
    if ($discoveryMode -notin @('Auto','ConfiguredPathFirst','ConfiguredPathOnly')) {
        Write-AgentLog "Unknown Winget.ExecutableDiscoveryMode '$discoveryMode'. Falling back to ConfiguredPathFirst." 'WARN'
        $discoveryMode = 'ConfiguredPathFirst'
    }

    if (-not [string]::IsNullOrWhiteSpace($manualPath)) {
        $expandedManualPath = [System.Environment]::ExpandEnvironmentVariables($manualPath.Trim())
        Write-AgentLog "Configured WinGet executable path: $expandedManualPath"

        $configuredCandidate = $null
        try {
            if (Test-ExplicitWildcardPath -Path $expandedManualPath) {
                $safeManualWildcardPath = ConvertTo-SafeWildcardPath -Path $expandedManualPath
                $configuredCandidate = Get-ChildItem -Path $safeManualWildcardPath -File -ErrorAction SilentlyContinue |
                    Sort-Object LastWriteTime -Descending |
                    Select-Object -First 1
            } elseif (Test-Path -LiteralPath $expandedManualPath -PathType Leaf) {
                $configuredCandidate = Get-Item -LiteralPath $expandedManualPath -ErrorAction Stop
            } else {
                $commandCandidate = Get-Command $expandedManualPath -ErrorAction SilentlyContinue
                if ($commandCandidate -and $commandCandidate.Source) {
                    $configuredCandidate = Get-Item -LiteralPath $commandCandidate.Source -ErrorAction Stop
                }
            }
        } catch {
            Write-AgentLog "Configured WinGet path could not be resolved: $($_.Exception.Message)" 'WARN'
        }

        if ($configuredCandidate) {
            return $configuredCandidate.FullName
        }

        $message = "Configured Winget.ExecutablePath was not found or is not reachable from this execution context: $expandedManualPath"
        if ($discoveryMode -eq 'ConfiguredPathOnly') {
            throw $message
        }
        Write-AgentLog "$message. Falling back to automatic discovery." 'WARN'
    } elseif ($discoveryMode -eq 'ConfiguredPathOnly') {
        throw 'Winget.ExecutableDiscoveryMode is ConfiguredPathOnly, but Winget.ExecutablePath is blank.'
    }

    $cmd = Get-Command 'winget.exe' -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) {
        return $cmd.Source
    }

    $candidatePatterns = @()
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $candidatePatterns += (Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe')
    }
    if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
        $windowsApps = Join-Path $env:ProgramFiles 'WindowsApps'
        $candidatePatterns += (Join-Path $windowsApps 'Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe')
        $candidatePatterns += (Join-Path $windowsApps 'Microsoft.DesktopAppInstaller_*_neutral__8wekyb3d8bbwe\winget.exe')
        $candidatePatterns += (Join-Path $windowsApps 'Microsoft.DesktopAppInstaller_*_arm64__8wekyb3d8bbwe\winget.exe')
    }

    $candidates = foreach ($pattern in $candidatePatterns) {
        if (Test-ExplicitWildcardPath -Path $pattern) {
            Get-ChildItem -Path (ConvertTo-SafeWildcardPath -Path $pattern) -File -ErrorAction SilentlyContinue
        } elseif (Test-Path -LiteralPath $pattern -PathType Leaf) {
            Get-Item -LiteralPath $pattern -ErrorAction SilentlyContinue
        }
    }

    $candidate = $candidates |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1

    if ($candidate) { return $candidate.FullName }

    throw "winget.exe was not found. Confirm App Installer / Windows Package Manager is available for this execution context, or set Winget.ExecutablePath in EndpointOps.config.json."
}

function Get-WingetExeOrNull {
    param([Parameter(Mandatory)] $Config)

    if ($Script:WingetResolutionAttempted) { return $Script:WingetExeCached }
    $Script:WingetResolutionAttempted = $true

    try {
        $Script:WingetExeCached = Find-WingetExe -Config $Config
        Write-AgentLog "Using WinGet executable: $($Script:WingetExeCached)"
    } catch {
        $Script:WingetExeCached = $null
        Write-AgentLog "WinGet executable could not be resolved; WinGet-dependent phases will be skipped for this run. $($_.Exception.Message)" 'WARN'
    }

    return $Script:WingetExeCached
}

function Install-MissingWinGet {
    param(
        [string]$MsixBundlePath,
        [string]$VCLibsPath,
        [string]$UiXamlPath
    )

    $result = [ordered]@{ Attempted = $true; Installed = $false; Message = '' }
    try {
        if ($VCLibsPath -and (Test-Path -LiteralPath $VCLibsPath -PathType Leaf)) {
            Add-AppxProvisionedPackage -Online -PackagePath $VCLibsPath -SkipLicense -ErrorAction Stop | Out-Null
        }
        if ($UiXamlPath -and (Test-Path -LiteralPath $UiXamlPath -PathType Leaf)) {
            Add-AppxProvisionedPackage -Online -PackagePath $UiXamlPath -SkipLicense -ErrorAction Stop | Out-Null
        }
        if ($MsixBundlePath -and (Test-Path -LiteralPath $MsixBundlePath -PathType Leaf)) {
            Add-AppxProvisionedPackage -Online -PackagePath $MsixBundlePath -SkipLicense -ErrorAction Stop | Out-Null
        } else {
            throw "WinGet installer bundle not found at $MsixBundlePath"
        }
        $result.Installed = $true
        $result.Message = 'WinGet prerequisite packages installed successfully.'
    } catch {
        $result.Message = "WinGet installation failed: $($_.Exception.Message)"
    }
    return [pscustomobject]$result
}

function Get-WinGetPrereqSettings {
    param([Parameter(Mandatory)] $Config)
    $settings = [ordered]@{
        Enabled = $false
        MsixBundleRelativePath = 'Prereqs\WinGet\Microsoft.DesktopAppInstaller.msixbundle'
        VCLibsRelativePath = 'Prereqs\WinGet\Microsoft.VCLibs.x64.14.00.Desktop.appx'
        UiXamlRelativePath = 'Prereqs\WinGet\Microsoft.UI.Xaml.2.8.appx'
    }
    if ($Config.PSObject.Properties.Name -contains 'WinGetPrereq' -and $Config.WinGetPrereq) {
        foreach ($key in @('MsixBundleRelativePath','VCLibsRelativePath','UiXamlRelativePath')) {
            if ($Config.WinGetPrereq.PSObject.Properties.Name -contains $key -and -not [string]::IsNullOrWhiteSpace([string]$Config.WinGetPrereq.$key)) {
                $settings[$key] = [string]$Config.WinGetPrereq.$key
            }
        }
        if ($Config.WinGetPrereq.PSObject.Properties.Name -contains 'Enabled') {
            $settings.Enabled = [bool]$Config.WinGetPrereq.Enabled
        }
    }
    return [pscustomobject]$settings
}

function Invoke-WinGetPrerequisiteCheck {
    param(
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] [string]$LocalRoot
    )

    $prereq = Get-WinGetPrereqSettings -Config $Config
    if (-not $prereq.Enabled) { return }

    if (-not [string]::IsNullOrWhiteSpace((Get-WingetExeOrNull -Config $Config))) {
        Write-AgentLog 'WinGet is already available; prerequisite install was not needed.'
        return
    }

    Write-AgentLog 'WinGet not detected and WinGetPrereq.Enabled=true. Attempting self-heal install from synced prerequisite artifacts.' 'WARN'

    $bundlePath = Resolve-AgentPath -BasePath $LocalRoot -ChildPath $prereq.MsixBundleRelativePath
    $vclibsPath = Resolve-AgentPath -BasePath $LocalRoot -ChildPath $prereq.VCLibsRelativePath
    $uixamlPath = Resolve-AgentPath -BasePath $LocalRoot -ChildPath $prereq.UiXamlRelativePath

    if (-not (Test-Path -LiteralPath $bundlePath -PathType Leaf)) {
        Write-AgentLog "WinGet prerequisite bundle is not present locally ($bundlePath). Confirm RequiredFiles/RequiredFilesSync is configured to sync the WinGetPrereq artifacts from the support share." 'WARN'
        return
    }

    $installResult = Install-MissingWinGet -MsixBundlePath $bundlePath -VCLibsPath $vclibsPath -UiXamlPath $uixamlPath
    if ($installResult.Installed) {
        Write-AgentLog "WinGet prerequisite self-heal succeeded: $($installResult.Message)" 'SUCCESS'
        $Script:WingetResolutionAttempted = $false
        $Script:WingetExeCached = $null
    } else {
        Write-AgentLog "WinGet prerequisite self-heal failed: $($installResult.Message)" 'WARN'
    }
}


function ConvertTo-InvariantDateTime {
    param([Parameter(Mandatory)] [string]$Value)

    return [datetime]::Parse(
        $Value,
        [System.Globalization.CultureInfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::RoundtripKind
    )
}

function ConvertTo-BoundedInt {
    param(
        $Value,
        [Parameter(Mandatory)] [int]$Default,
        [Parameter(Mandatory)] [int]$Minimum,
        [Parameter(Mandatory)] [int]$Maximum
    )

    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) {
        return $Default
    }
    try {
        $number = [int]$Value
    } catch {
        $number = $Default
    }
    if ($number -lt $Minimum) { return $Minimum }
    if ($number -gt $Maximum) { return $Maximum }
    return $number
}

function ConvertTo-ProcessArgument {
    # AllowEmptyString because the caller casts each configured argument with [string], so a null or blank element in an InstallerArguments array arrives here as ''.
    param([Parameter(Mandatory)] [AllowEmptyString()] [string]$Argument)

    # Nothing for CommandLineToArgvW to split on means no quoting is needed, and
    # backslashes outside a quoted region are already literal. An empty argument
    # is the exception: unquoted it disappears from the command line entirely.
    if ($Argument.Length -gt 0 -and $Argument -notmatch '[\s"]') { return $Argument }

    # Full Win32 CommandLineToArgvW escaping. A backslash run immediately before a quote, including the closing quote this function appends, escapes that quote instead of standing for itself, so such runs are doubled.
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append('"')
    $backslashes = 0
    foreach ($ch in $Argument.ToCharArray()) {
        if ($ch -eq '\') { $backslashes++; continue }
        if ($ch -eq '"') {
            # 2n+1: each backslash stands for itself, plus one to escape the quote.
            [void]$sb.Append('\' * (2 * $backslashes + 1)).Append('"')
        } else {
            [void]$sb.Append('\' * $backslashes).Append($ch)
        }
        $backslashes = 0
    }
    # A trailing run is doubled so it cannot escape the closing quote.
    [void]$sb.Append('\' * (2 * $backslashes)).Append('"')
    return $sb.ToString()
}

function Get-ExternalCommandTimeoutSeconds {
    $default = 3600
    $options = $null
    if ($Script:Config -and $Script:Config.PSObject.Properties.Name -contains 'UpdateOptions') {
        $options = $Script:Config.UpdateOptions
    }
    if ($options -and $options.PSObject.Properties.Name -contains 'ExternalCommandTimeoutSeconds') {
        return ConvertTo-BoundedInt -Value $options.ExternalCommandTimeoutSeconds -Default $default -Minimum 60 -Maximum 86400
    }
    return $default
}

function Invoke-ExternalCommand {
    param(
        [Parameter(Mandatory)] [string]$FilePath,
        [Parameter(Mandatory)] [string[]]$Arguments,
        [Parameter(Mandatory)] [string]$LogName,
        [int]$TimeoutSeconds = 0
    )

    $safeLogName = Get-SafeFileName $LogName
    $stdoutPath = Join-Path $Script:RunLogFolder $safeLogName
    $stderrPath = Join-Path $Script:RunLogFolder ($safeLogName -replace '\.log$', '.err.log')
    $effectiveTimeout = if ($TimeoutSeconds -gt 0) {
        ConvertTo-BoundedInt -Value $TimeoutSeconds -Default (Get-ExternalCommandTimeoutSeconds) -Minimum 60 -Maximum 86400
    } else {
        Get-ExternalCommandTimeoutSeconds
    }

    $displayArgs = ($Arguments | ForEach-Object {
        if ($_ -match '\s') { '"{0}"' -f ($_ -replace '"','\"') } else { $_ }
    }) -join ' '

    Write-AgentLog "Running with timeout ${effectiveTimeout}s: $FilePath $displayArgs"

    if ($DryRun) {
        Set-Content -LiteralPath $stdoutPath -Value "DRY RUN: $FilePath $displayArgs" -Encoding UTF8
        Set-Content -LiteralPath $stderrPath -Value '' -Encoding UTF8
        return [pscustomobject]@{ ExitCode = 0; StdOutPath = $stdoutPath; StdErrPath = $stderrPath }
    }

    try {
        $argumentLine = ($Arguments | ForEach-Object { ConvertTo-ProcessArgument -Argument ([string]$_) }) -join ' '
        $process = Start-Process -FilePath $FilePath -ArgumentList $argumentLine -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath -NoNewWindow -PassThru
        if (-not $process.WaitForExit([Math]::Min([int]::MaxValue, $effectiveTimeout * 1000))) {
            try { $process.Kill() } catch { }
            $exitCode = 124
            Add-Content -LiteralPath $stderrPath -Value "Command timed out after $effectiveTimeout seconds and was terminated." -Encoding UTF8
        } else {
            $exitCode = $process.ExitCode
            if ($null -eq $exitCode) { $exitCode = 0 }
        }
    } catch {
        $exitCode = 1
        Set-Content -LiteralPath $stderrPath -Value $_.Exception.Message -Encoding UTF8
    }

    if ($exitCode -ne 0) {
        Write-AgentLog "Command exited with code $exitCode. See $stdoutPath and $stderrPath" 'WARN'
    } else {
        Write-AgentLog "Command completed successfully. See $stdoutPath" 'SUCCESS'
    }

    return [pscustomobject]@{ ExitCode = [int]$exitCode; StdOutPath = $stdoutPath; StdErrPath = $stderrPath }
}

function Register-CommandResult {
    param(
        [Parameter(Mandatory)] $Result,
        [Parameter(Mandatory)] [string]$Context,
        [Parameter(Mandatory)] [bool]$TreatAsFailure
    )

    if ($Result.ExitCode -ne 0) {
        Write-AgentLog "$Context returned exit code $($Result.ExitCode)." 'WARN'
        if ($TreatAsFailure -and $Script:ExitCode -eq 0) {
            $Script:ExitCode = $Result.ExitCode
        }
    }
}

function Get-ConfigValueOrDefault {
    param(
        [Parameter(Mandatory)] $Object,
        [Parameter(Mandatory)] [string]$Name,
        [Parameter(Mandatory)] $Default
    )

    if ($Object -and $Object.PSObject.Properties.Name -contains $Name) {
        $value = $Object.$Name
        if ($null -ne $value -and -not [string]::IsNullOrWhiteSpace([string]$value)) {
            return $value
        }
    }
    return $Default
}

function Add-FlagIfEnabled {
    param(
        # Untyped on purpose: the parameter binder rejects an explicitly typed collection parameter when the caller's list is still empty. List[string] is a reference type, so .Add() still propagates to the caller.
        [Parameter(Mandatory)] $Args,
        [Parameter(Mandatory)] $Object,
        [Parameter(Mandatory)] [string]$PropertyName,
        [Parameter(Mandatory)] [string]$Flag
    )

    if ($Object -and $Object.PSObject.Properties.Name -contains $PropertyName -and [bool]$Object.$PropertyName) {
        [void]$Args.Add($Flag)
    }
}

function Build-WingetBaseArgs {
    param([Parameter(Mandatory)] $Settings)

    $args = [System.Collections.Generic.List[string]]::new()
    Add-FlagIfEnabled -Args $args -Object $Settings -PropertyName 'Silent' -Flag '--silent'
    Add-FlagIfEnabled -Args $args -Object $Settings -PropertyName 'DisableInteractivity' -Flag '--disable-interactivity'
    Add-FlagIfEnabled -Args $args -Object $Settings -PropertyName 'AcceptPackageAgreements' -Flag '--accept-package-agreements'
    Add-FlagIfEnabled -Args $args -Object $Settings -PropertyName 'AcceptSourceAgreements' -Flag '--accept-source-agreements'

    if ($Settings -and $Settings.PSObject.Properties.Name -contains 'Scope' -and ([string]$Settings.Scope).Trim().ToLowerInvariant() -in @('machine','user')) {
        [void]$args.Add('--scope')
        [void]$args.Add(([string]$Settings.Scope).Trim().ToLowerInvariant())
    }

    if ($Settings -and $Settings.PSObject.Properties.Name -contains 'Source' -and -not [string]::IsNullOrWhiteSpace([string]$Settings.Source)) {
        [void]$args.Add('--source')
        [void]$args.Add(([string]$Settings.Source).Trim())
    }

    if ($Settings -and $Settings.PSObject.Properties.Name -contains 'ExtraArgs' -and $Settings.ExtraArgs) {
        foreach ($extraArg in @($Settings.ExtraArgs)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$extraArg)) { [void]$args.Add([string]$extraArg) }
        }
    }

    return [string[]]$args.ToArray()
}



function Get-UpdateOptions {
    param([Parameter(Mandatory)] $Config)

    $defaults = [ordered]@{
        Enabled = $true
        PatchWinGetApplications = $true
        PatchWindowsUpdate = $false
        PatchOtherMicrosoftSoftware = $false
        WindowsUpdateMode = 'ScanOnly'
        OtherMicrosoftSoftwareMode = 'ScanOnly'
        UseMicrosoftUpdateService = $false
        OnlyApplyNMinusOne = $false
        NMinusOneDelayDays = 30
        MinimumPatchAgeDays = 0
        IncludeDrivers = $false
        IncludeFirmware = $false
        AutoReboot = $false
        MaxUpdatesPerRun = 0
        ExternalCommandTimeoutSeconds = 3600
        WindowsUpdateTimeoutSeconds = 7200
        TreatWindowsUpdateFailuresAsFatal = $true
    }

    $source = Get-RemoteUpdateOptions -Config $Config
    if (-not $source -and $Config -and $Config.PSObject.Properties.Name -contains 'UpdateOptions' -and $Config.UpdateOptions) {
        $source = $Config.UpdateOptions
    }

    $out = [ordered]@{}
    foreach ($key in $defaults.Keys) {
        if ($source -and $source.PSObject.Properties.Name -contains $key -and $null -ne $source.$key) {
            $out[$key] = $source.$key
        } else {
            $out[$key] = $defaults[$key]
        }
    }
    return [pscustomobject]$out
}


function Get-UpdateProxyObjectProperty {
    param($Object, [string]$Name, $Default)
    if ($Object -and $Object.PSObject.Properties.Name -contains $Name -and $null -ne $Object.$Name) { return $Object.$Name }
    return $Default
}

function Get-EndpointProxySite {
    param($Config)
    foreach ($path in @('EndpointSite','Site')) {
        if ($Config -and $Config.PSObject.Properties.Name -contains $path -and -not [string]::IsNullOrWhiteSpace([string]$Config.$path)) { return [string]$Config.$path }
    }
    if ($env:ENDPOINTOPS_SITE) { return [string]$env:ENDPOINTOPS_SITE }
    return ''
}

function Get-UpdateProxyCacheSettings {
    param([Parameter(Mandatory)]$Config)
    $src = $null
    if ($Config.PSObject.Properties.Name -contains 'UpdateProxyCache' -and $Config.UpdateProxyCache) { $src = $Config.UpdateProxyCache }
    $lbSrc = if ($src -and $src.PSObject.Properties.Name -contains 'LoadBalancer' -and $src.LoadBalancer) { $src.LoadBalancer } else { $null }
    $secSrc = if ($src -and $src.PSObject.Properties.Name -contains 'Security' -and $src.Security) { $src.Security } else { $null }
    $telSrc = if ($src -and $src.PSObject.Properties.Name -contains 'Telemetry' -and $src.Telemetry) { $src.Telemetry } else { $null }
    $cacheSrc = if ($src -and $src.PSObject.Properties.Name -contains 'Cache' -and $src.Cache) { $src.Cache } else { $null }
    $settings = [pscustomobject]@{
        Enabled = [bool](Get-UpdateProxyObjectProperty $src 'Enabled' $false)
        Mode = [string](Get-UpdateProxyObjectProperty $src 'Mode' 'Direct')
        DirectInternetFallback = [bool](Get-UpdateProxyObjectProperty $src 'DirectInternetFallback' $true)
        RequireProxyWhenEnabled = [bool](Get-UpdateProxyObjectProperty $src 'RequireProxyWhenEnabled' $false)
        ProxySelectionMode = [string](Get-UpdateProxyObjectProperty $src 'ProxySelectionMode' 'Static')
        PreferredProxyUrl = [string](Get-UpdateProxyObjectProperty $src 'PreferredProxyUrl' '')
        ProxyServers = @()
        LoadBalancer = [pscustomobject]@{
            Enabled = [bool](Get-UpdateProxyObjectProperty $lbSrc 'Enabled' $false)
            Url = [string](Get-UpdateProxyObjectProperty $lbSrc 'Url' '')
            PreferSameSite = [bool](Get-UpdateProxyObjectProperty $lbSrc 'PreferSameSite' $true)
            AllowCrossSiteFallback = [bool](Get-UpdateProxyObjectProperty $lbSrc 'AllowCrossSiteFallback' $true)
            HealthCheckPath = [string](Get-UpdateProxyObjectProperty $lbSrc 'HealthCheckPath' '/health')
            ProxyStatusPath = [string](Get-UpdateProxyObjectProperty $lbSrc 'ProxyStatusPath' '/api/proxy/status')
            SelectionPath = [string](Get-UpdateProxyObjectProperty $lbSrc 'SelectionPath' '/api/proxy/select')
            SelectionStrategy = [string](Get-UpdateProxyObjectProperty $lbSrc 'SelectionStrategy' 'SiteThenLoadThenLatency')
            MaxProxyLoadPercent = [int](Get-UpdateProxyObjectProperty $lbSrc 'MaxProxyLoadPercent' 85)
            FailoverAfterSeconds = [int](Get-UpdateProxyObjectProperty $lbSrc 'FailoverAfterSeconds' 15)
            RerouteWhenNearestProxyOverloaded = [bool](Get-UpdateProxyObjectProperty $lbSrc 'RerouteWhenNearestProxyOverloaded' $true)
        }
        Security = [pscustomobject]@{
            ValidateTlsCertificates = [bool](Get-UpdateProxyObjectProperty $secSrc 'ValidateTlsCertificates' $true)
            AllowInsecureProxyTls = [bool](Get-UpdateProxyObjectProperty $secSrc 'AllowInsecureProxyTls' $false)
            PinnedCertificateThumbprints = @(Get-UpdateProxyObjectProperty $secSrc 'PinnedCertificateThumbprints' @())
            RequireSignedProxyMetadata = [bool](Get-UpdateProxyObjectProperty $secSrc 'RequireSignedProxyMetadata' $true)
            AuthToken = [string](Get-UpdateProxyObjectProperty $secSrc 'AuthToken' '')
            TrustedProxyMetadataSigningCertificates = @(Get-UpdateProxyObjectProperty $secSrc 'TrustedProxyMetadataSigningCertificates' @())
            TrustedProxyMetadataSigningKeyIds = @(Get-UpdateProxyObjectProperty $secSrc 'TrustedProxyMetadataSigningKeyIds' @())
        }
        Cache = [pscustomobject]@{
            Enabled = [bool](Get-UpdateProxyObjectProperty $cacheSrc 'Enabled' $true)
            MaxSizeGB = [int](Get-UpdateProxyObjectProperty $cacheSrc 'MaxSizeGB' 100)
            RetentionDays = [int](Get-UpdateProxyObjectProperty $cacheSrc 'RetentionDays' 30)
        }
        Telemetry = [pscustomobject]@{
            ReportProxyUsed = [bool](Get-UpdateProxyObjectProperty $telSrc 'ReportProxyUsed' $true)
            ReportFallbackUsed = [bool](Get-UpdateProxyObjectProperty $telSrc 'ReportFallbackUsed' $true)
            ReportCacheHitMiss = [bool](Get-UpdateProxyObjectProperty $telSrc 'ReportCacheHitMiss' $true)
        }
    }
    if ($src -and $src.PSObject.Properties.Name -contains 'ProxyServers' -and $src.ProxyServers) { $settings.ProxyServers = @($src.ProxyServers) }
    return $settings
}

function Test-ProxyDestinationIpDisallowed {
    <#
    Rejects destinations that are never a legitimate cache node: link-local (cloud metadata), loopback, multicast, and IANA-reserved or documentation ranges.
    RFC1918 private-LAN ranges are allowed because a site cache node normally sits on the local private network.
    #>
    param([System.Net.IPAddress]$IPAddress)
    if ($null -eq $IPAddress) { return $true }
    if ([System.Net.IPAddress]::IsLoopback($IPAddress)) { return $true }
    $bytes = $IPAddress.GetAddressBytes()
    if ($IPAddress.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        if ($bytes[0] -eq 0) { return $true }                                                # 0.0.0.0/8 unspecified/"this network"
        if ($bytes[0] -eq 169 -and $bytes[1] -eq 254) { return $true }                       # 169.254.0.0/16 link-local (cloud metadata lives here)
        if ($bytes[0] -ge 224 -and $bytes[0] -le 239) { return $true }                       # 224.0.0.0/4 multicast
        if ($bytes[0] -ge 240) { return $true }                                              # 240.0.0.0/4 reserved + broadcast
        if ($bytes[0] -eq 192 -and $bytes[1] -eq 0 -and $bytes[2] -eq 0) { return $true }    # 192.0.0.0/24 IETF protocol assignments
        if ($bytes[0] -eq 192 -and $bytes[1] -eq 0 -and $bytes[2] -eq 2) { return $true }    # 192.0.2.0/24 TEST-NET-1 (documentation-only, never real)
        if ($bytes[0] -eq 198 -and ($bytes[1] -eq 18 -or $bytes[1] -eq 19)) { return $true } # 198.18.0.0/15 benchmarking
        if ($bytes[0] -eq 198 -and $bytes[1] -eq 51 -and $bytes[2] -eq 100) { return $true } # 198.51.100.0/24 TEST-NET-2
        if ($bytes[0] -eq 203 -and $bytes[1] -eq 0 -and $bytes[2] -eq 113) { return $true }  # 203.0.113.0/24 TEST-NET-3
        return $false
    }
    if ($IPAddress.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        if ($IPAddress.IsIPv6LinkLocal -or $IPAddress.IsIPv6Multicast) { return $true }
        if ($IPAddress.Equals([System.Net.IPAddress]::IPv6Any)) { return $true }
        if ($IPAddress.IsIPv4MappedToIPv6) {
            return (Test-ProxyDestinationIpDisallowed -IPAddress ([System.Net.IPAddress]::new($bytes[12..15])))
        }
        # 6to4 (2002::/16) and Teredo (2001::/32) carry an IPv4 address inside an IPv6 one, and a tunnel relay can
        # deliver the connection to that embedded address, which none of the checks above see. Refused outright.
        if ($bytes[0] -eq 0x20 -and ($bytes[1] -eq 0x02 -or ($bytes[1] -eq 0x01 -and $bytes[2] -eq 0 -and $bytes[3] -eq 0))) { return $true }
        return $false
    }
    return $true  # unknown address family -> fail closed
}

function Test-UpdateProxyUrlAllowedResolved {
    <#
    Same validation as Test-UpdateProxyUrlAllowed, but also returns the specific resolved IP that was checked.

    Callers that go on to make a real connection must connect to the returned IP directly (see Invoke-IpPinnedProxyRequest) rather than let the hostname be resolved a second time, which would allow DNS rebinding between the check and the connection.
    #>
    param([string]$Url, [bool]$AllowInsecureLabMode)
    $result = [pscustomobject]@{ Allowed = $false; ResolvedIp = $null }
    if ([string]::IsNullOrWhiteSpace($Url)) { return $result }
    $uri = $null
    if (-not [System.Uri]::TryCreate($Url.Trim(), [System.UriKind]::Absolute, [ref]$uri)) { return $result }
    $schemeOk = $false
    if ($uri.Scheme -eq 'https') { $schemeOk = $true }
    if ($AllowInsecureLabMode -and $uri.Scheme -eq 'http') { $schemeOk = $true }
    if (-not $schemeOk) { return $result }
    $addresses = $null
    try { $addresses = [System.Net.Dns]::GetHostAddresses($uri.DnsSafeHost) } catch { return $result }  # fail closed: can't resolve -> reject
    if ($null -eq $addresses -or $addresses.Count -eq 0) { return $result }
    foreach ($addr in $addresses) {
        if (Test-ProxyDestinationIpDisallowed -IPAddress $addr) { return $result }
    }
    $result.Allowed = $true
    $result.ResolvedIp = $addresses[0].ToString()
    return $result
}

function Test-UpdateProxyUrlAllowed {
    param([string]$Url, [bool]$AllowInsecureLabMode)
    return (Test-UpdateProxyUrlAllowedResolved -Url $Url -AllowInsecureLabMode:$AllowInsecureLabMode).Allowed
}

function Join-ProxyUrlPath {
    param([string]$BaseUrl, [string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $BaseUrl }
    return ($BaseUrl.TrimEnd('/') + '/' + $Path.TrimStart('/'))
}

function Copy-HttpBodyToStream {
    <#
    Streams an HTTP response body off the live socket straight into $Target, so peak memory is one 80KB buffer no matter how big the body is.

    Chunked bodies are decoded as they stream.

    $Prefetched carries the bytes already pulled off the socket while reading the headers (the first read nearly always overshoots the header terminator); they are consumed before the socket is touched again. That buffer is only ever read from here, never written to.
    #>
    param(
        [Parameter(Mandatory)][System.IO.Stream]$Source,
        [Parameter(Mandatory)][System.IO.Stream]$Target,
        [byte[]]$Prefetched = $null,
        [int]$PrefetchedOffset = 0,
        [int]$PrefetchedCount = 0,
        [bool]$Chunked = $false,
        [long]$MaxBytes = 0
    )
    $buffer = New-Object byte[] 81920
    $total = [long]0
    # Chunked decoder state. 'Size' walks the hex length line one byte at a
    # time -- those lines are a handful of bytes -- while 'Data' block-copies,
    # so the per-byte path never touches payload.
    $state = 'Size'
    $sizeLine = New-Object System.Text.StringBuilder
    $remaining = [long]0
    $crlfSkip = 0
    $pending = $null
    $pendingOffset = 0
    $pendingCount = 0
    if ($null -ne $Prefetched -and $PrefetchedCount -gt 0) {
        $pending = $Prefetched
        $pendingOffset = $PrefetchedOffset
        $pendingCount = $PrefetchedCount
    }
    while ($true) {
        if ($pendingCount -le 0) {
            if ($Chunked -and $state -eq 'Done') { break }
            $read = $Source.Read($buffer, 0, $buffer.Length)
            if ($read -le 0) { break }
            $pending = $buffer
            $pendingOffset = 0
            $pendingCount = $read
        }
        if (-not $Chunked) {
            $total += $pendingCount
            if ($MaxBytes -gt 0 -and $total -gt $MaxBytes) { throw "HTTP response body exceeded its $MaxBytes byte limit." }
            $Target.Write($pending, $pendingOffset, $pendingCount)
            $pendingCount = 0
            continue
        }
        while ($pendingCount -gt 0 -and $state -ne 'Done') {
            if ($state -eq 'Size') {
                $b = $pending[$pendingOffset]
                $pendingOffset++
                $pendingCount--
                if ($b -eq 10) {
                    $line = $sizeLine.ToString()
                    [void]$sizeLine.Clear()
                    $semi = $line.IndexOf(';')
                    if ($semi -ge 0) { $line = $line.Substring(0, $semi) }
                    $size = 0
                    if (-not [int]::TryParse($line.Trim(), [System.Globalization.NumberStyles]::HexNumber, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$size)) {
                        throw 'Malformed chunked HTTP response: unparseable chunk size.'
                    }
                    if ($size -le 0) { $state = 'Done' }
                    else { $remaining = [long]$size; $state = 'Data' }
                } elseif ($b -ne 13) {
                    [void]$sizeLine.Append([char]$b)
                    # A well-formed size line is a few hex digits plus optional
                    # extensions; anything longer is a peer feeding us an
                    # unbounded line purely to grow this buffer.
                    if ($sizeLine.Length -gt 256) { throw 'Malformed chunked HTTP response: chunk size line too long.' }
                }
            } elseif ($state -eq 'Data') {
                $take = [int][Math]::Min([long]$pendingCount, $remaining)
                $total += $take
                if ($MaxBytes -gt 0 -and $total -gt $MaxBytes) { throw "HTTP response body exceeded its $MaxBytes byte limit." }
                $Target.Write($pending, $pendingOffset, $take)
                $pendingOffset += $take
                $pendingCount -= $take
                $remaining -= $take
                if ($remaining -le 0) { $state = 'DataCrlf'; $crlfSkip = 2 }
            } else {
                $skip = [Math]::Min($crlfSkip, $pendingCount)
                $pendingOffset += $skip
                $pendingCount -= $skip
                $crlfSkip -= $skip
                if ($crlfSkip -le 0) { $state = 'Size' }
            }
        }
        if ($state -eq 'Done') { break }
    }
    if ($Chunked -and $state -ne 'Done') {
        # Fail closed: a chunked body that never reached its terminating
        # zero-length chunk was truncated, and the caller is about to treat
        # whatever landed as a complete download.
        throw 'Chunked HTTP response ended before its terminating chunk.'
    }
    $Target.Flush()
    return $total
}

function Invoke-IpPinnedProxyRequest {
    <#
    Makes an HTTP(S) GET connecting directly to $ResolvedIp instead of letting the URL's hostname be resolved again at connect time (see Test-UpdateProxyUrlAllowedResolved).
    Windows PowerShell's HttpWebRequest has no supported hook to pin the remote connection IP while still controlling SNI/Host, so this uses a raw TcpClient connected to the literal IP, wrapped in SslStream.AuthenticateAsClient($uri.Host) for TLS. SNI and certificate-name validation are driven by that hostname parameter, independent of the IP the socket connected to, so HTTPS behaves like a normal connection.
    No custom certificate-validation callback is used; the default system trust store applies.
    #>
    param(
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][string]$ResolvedIp,
        [hashtable]$Headers = @{},
        [int]$TimeoutSec = 15,
        [string]$OutFile = ''
    )
    $uri = [System.Uri]$Url
    $port = if ($uri.Port -gt 0) { $uri.Port } elseif ($uri.Scheme -eq 'https') { 443 } else { 80 }
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $connectTask = $tcp.ConnectAsync($ResolvedIp, $port)
        if (-not $connectTask.Wait([TimeSpan]::FromSeconds($TimeoutSec))) {
            throw "Connection to ${ResolvedIp}:${port} timed out after $TimeoutSec seconds"
        }
        $networkStream = $tcp.GetStream()
        $networkStream.ReadTimeout = $TimeoutSec * 1000
        $networkStream.WriteTimeout = $TimeoutSec * 1000
        $ioStream = $networkStream
        if ($uri.Scheme -eq 'https') {
            $ssl = New-Object System.Net.Security.SslStream($networkStream, $false)
            $ssl.AuthenticateAsClient($uri.Host)
            $ioStream = $ssl
        }
        $hostHeader = $uri.Host
        if (($uri.Scheme -eq 'https' -and $uri.Port -ne 443) -or ($uri.Scheme -eq 'http' -and $uri.Port -ne 80)) { $hostHeader = "$($uri.Host):$($uri.Port)" }
        $requestLines = [System.Collections.Generic.List[string]]::new()
        $requestLines.Add("GET $($uri.PathAndQuery) HTTP/1.1")
        $requestLines.Add("Host: $hostHeader")
        $requestLines.Add('Connection: close')
        foreach ($key in $Headers.Keys) { $requestLines.Add("${key}: $($Headers[$key])") }
        $requestText = ($requestLines -join "`r`n") + "`r`n`r`n"
        $requestBytes = [System.Text.Encoding]::ASCII.GetBytes($requestText)
        $ioStream.Write($requestBytes, 0, $requestBytes.Length)
        $ioStream.Flush()

        # Headers come into a bounded buffer and are parsed as bytes; the
        # body is then streamed (Copy-HttpBodyToStream) rather than
        # materialised. The first read nearly always overshoots the header
        # terminator, so whatever body bytes arrived with it are handed to
        # the pump as $Prefetched instead of being read twice.
        $maxHeaderBytes = 65536
        $headerBytes = New-Object byte[] $maxHeaderBytes
        $headerFilled = 0
        $headerEnd = -1
        while ($headerEnd -lt 0) {
            $free = $maxHeaderBytes - $headerFilled
            if ($free -le 0) { throw "HTTP response headers from $ResolvedIp exceed $maxHeaderBytes bytes" }
            $read = $ioStream.Read($headerBytes, $headerFilled, [Math]::Min($free, 8192))
            if ($read -le 0) { break }
            # Rescan from three bytes back so a CRLFCRLF straddling two reads
            # is still found.
            $scanFrom = [Math]::Max(0, $headerFilled - 3)
            $headerFilled += $read
            for ($i = $scanFrom; $i -le ($headerFilled - 4); $i++) {
                if ($headerBytes[$i] -eq 13 -and $headerBytes[$i + 1] -eq 10 -and $headerBytes[$i + 2] -eq 13 -and $headerBytes[$i + 3] -eq 10) { $headerEnd = $i; break }
            }
        }
        if ($headerEnd -lt 0) { throw "Malformed HTTP response (no header terminator) from $ResolvedIp" }
        $headerText = [System.Text.Encoding]::ASCII.GetString($headerBytes, 0, $headerEnd)
        $bodyOffset = $headerEnd + 4
        $bodyPrefetched = $headerFilled - $bodyOffset
        $statusLine = ($headerText -split "`r`n")[0]
        $statusMatch = [regex]::Match($statusLine, '^HTTP/\d\.\d\s+(\d+)')
        if (-not $statusMatch.Success) { throw "Malformed HTTP status line: $statusLine" }
        $statusCode = [int]$statusMatch.Groups[1].Value
        $chunked = [bool]($headerText -match '(?im)^Transfer-Encoding:\s*chunked\s*$')
        if ($OutFile) {
            $fileStream = New-Object System.IO.FileStream($OutFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None, 81920)
            try {
                Copy-HttpBodyToStream -Source $ioStream -Target $fileStream -Prefetched $headerBytes -PrefetchedOffset $bodyOffset -PrefetchedCount $bodyPrefetched -Chunked $chunked | Out-Null
            } finally { $fileStream.Dispose() }
            return [pscustomobject]@{ StatusCode = $statusCode; OutFile = $OutFile }
        }
        # In-memory path for the node's own small JSON health/selection answers. Capped so a malfunctioning node cannot balloon the agent's memory.
        $bodyStream = New-Object System.IO.MemoryStream
        try {
            Copy-HttpBodyToStream -Source $ioStream -Target $bodyStream -Prefetched $headerBytes -PrefetchedOffset $bodyOffset -PrefetchedCount $bodyPrefetched -Chunked $chunked -MaxBytes 16777216 | Out-Null
            # ISO-8859-1 (Latin-1) maps all 256 byte values 1:1 to code
            # points, so bytes->string is lossless for any byte sequence;
            # 7-bit ASCII -- every JSON response this path sees -- decodes
            # identically to UTF-8.
            $body = [System.Text.Encoding]::GetEncoding('ISO-8859-1').GetString($bodyStream.ToArray())
        } finally { $bodyStream.Dispose() }
        return [pscustomobject]@{ StatusCode = $statusCode; Content = $body }
    } finally {
        $tcp.Dispose()
    }
}

function Test-UpdateProxyHealth {
    param($Proxy, $Settings)
    $name = [string](Get-UpdateProxyObjectProperty $Proxy 'Name' 'unnamed-proxy')
    $url = [string](Get-UpdateProxyObjectProperty $Proxy 'Url' '')
    $healthUrl = [string](Get-UpdateProxyObjectProperty $Proxy 'HealthCheckUrl' '')
    if ([string]::IsNullOrWhiteSpace($healthUrl) -and -not [string]::IsNullOrWhiteSpace($url)) { $healthUrl = Join-ProxyUrlPath -BaseUrl $url -Path $Settings.LoadBalancer.HealthCheckPath }
    if (-not (Test-UpdateProxyUrlAllowed -Url $url -AllowInsecureLabMode:$Settings.Security.AllowInsecureProxyTls)) {
        return [pscustomobject]@{ Healthy = $false; Status = 'InvalidUrl'; LoadPercent = 0; Error = 'Proxy URL is blank, invalid, or not HTTPS.' }
    }
    $healthCheck = Test-UpdateProxyUrlAllowedResolved -Url $healthUrl -AllowInsecureLabMode:$Settings.Security.AllowInsecureProxyTls
    if (-not $healthCheck.Allowed) {
        return [pscustomobject]@{ Healthy = $false; Status = 'InvalidHealthUrl'; LoadPercent = 0; Error = 'Health check URL is blank, invalid, or not HTTPS.' }
    }
    try {
        $timeout = [Math]::Max(3, [int]$Settings.LoadBalancer.FailoverAfterSeconds)
        $response = Invoke-IpPinnedProxyRequest -Url $healthUrl -ResolvedIp $healthCheck.ResolvedIp -TimeoutSec $timeout
        $load = 0
        $status = 'Healthy'
        try {
            $body = $response.Content | ConvertFrom-Json
            if ($body.PSObject.Properties.Name -contains 'loadPercent') { $load = [int]$body.loadPercent }
            elseif ($body.PSObject.Properties.Name -contains 'LoadPercent') { $load = [int]$body.LoadPercent }
            if ($body.PSObject.Properties.Name -contains 'status') { $status = [string]$body.status }
            elseif ($body.PSObject.Properties.Name -contains 'Status') { $status = [string]$body.Status }
        } catch {
            # -1 marks the load as unknown rather than asserting 0, and the status says so, so the selection log and telemetry do not claim a self-report that never happened.
            # The node is still treated as usable on its HTTP status rather than forced Unhealthy: a node whose /health is not this product's JSON (an admin-fronted reverse proxy, say) would otherwise drop out of routing entirely. Package hashes are verified independently of the node.
            $status = 'UnknownHealthBody'
            $load = -1
            Write-AgentLog "Proxy/cache node '$name' returned HTTP $($response.StatusCode) with a body that is not parseable health JSON; its load is unknown and unverified: $($_.Exception.Message)" 'WARN'
        }
        $maxLoad = [int](Get-UpdateProxyObjectProperty $Proxy 'MaxLoadPercent' $Settings.LoadBalancer.MaxProxyLoadPercent)
        $loadKnown = ($load -ge 0)
        # An unknown load cannot be compared against the threshold, so it is allowed through explicitly.
        $underLoad = (-not $loadKnown) -or ($load -le 0) -or ($load -le $maxLoad)
        $healthError = if (-not $loadKnown) { 'Node did not report a parseable load; threshold not applied.' } elseif ($underLoad) { '' } else { "Proxy load $load exceeds threshold $maxLoad" }
        return [pscustomobject]@{ Healthy = (($response.StatusCode -ge 200 -and $response.StatusCode -lt 300) -and $underLoad); Status = $status; LoadPercent = $load; Error = $healthError }
    } catch {
        return [pscustomobject]@{ Healthy = $false; Status = 'Unreachable'; LoadPercent = 0; Error = $_.Exception.Message }
    }
}

function Select-StaticUpdateProxy {
    param($Settings, [string]$EndpointSite)
    $allowCrossSite = [bool]$Settings.LoadBalancer.AllowCrossSiteFallback
    $candidates = @($Settings.ProxyServers | Where-Object { $_ -and ([bool](Get-UpdateProxyObjectProperty $_ 'Enabled' $true)) })
    if ($candidates.Count -eq 0 -and -not [string]::IsNullOrWhiteSpace($Settings.PreferredProxyUrl)) {
        $candidates = @([pscustomobject]@{ Name = 'PreferredProxyUrl'; Url = $Settings.PreferredProxyUrl; Site = ''; Priority = 50; Enabled = $true; Role = 'ProxyCache'; HealthCheckUrl = ''; MaxLoadPercent = $Settings.LoadBalancer.MaxProxyLoadPercent })
    }
    $ordered = $candidates | Sort-Object @{Expression={ if ($EndpointSite -and ([string](Get-UpdateProxyObjectProperty $_ 'Site' '')).Trim().ToLowerInvariant() -eq $EndpointSite.Trim().ToLowerInvariant()) { 0 } else { 1 } }}, @{Expression={ [int](Get-UpdateProxyObjectProperty $_ 'Priority' 100) }}, @{Expression={ [string](Get-UpdateProxyObjectProperty $_ 'Name' '') }}
    foreach ($proxy in $ordered) {
        $proxySite = [string](Get-UpdateProxyObjectProperty $proxy 'Site' '')
        $sameSite = ($EndpointSite -and $proxySite -and $proxySite.Trim().ToLowerInvariant() -eq $EndpointSite.Trim().ToLowerInvariant())
        if ($EndpointSite -and -not $sameSite -and -not $allowCrossSite) {
            Write-AgentLog "Skipping proxy '$([string](Get-UpdateProxyObjectProperty $proxy 'Name' 'unnamed-proxy'))' because it is cross-site and cross-site fallback is disabled. EndpointSite=$EndpointSite ProxySite=$proxySite" 'WARN'
            continue
        }
        $health = Test-UpdateProxyHealth -Proxy $proxy -Settings $Settings
        Write-AgentLog "Proxy/cache health check: Name=$([string](Get-UpdateProxyObjectProperty $proxy 'Name' 'unnamed-proxy')) Url=$([string](Get-UpdateProxyObjectProperty $proxy 'Url' '')) Status=$($health.Status) Healthy=$($health.Healthy) LoadPercent=$($health.LoadPercent) Error=$($health.Error)"
        if ($health.Healthy) {
            $reason = if ($sameSite) { 'SameSiteHealthyPriority' } else { 'CrossSiteHealthyPriority' }
            return [pscustomobject]@{ RouteType='Proxy'; Name=[string](Get-UpdateProxyObjectProperty $proxy 'Name' 'unnamed-proxy'); Url=[string](Get-UpdateProxyObjectProperty $proxy 'Url' ''); Site=$proxySite; Reason=$reason; SameSite=$sameSite; CrossSiteFallback=($EndpointSite -and -not $sameSite); Health=$health }
        }
    }
    return $null
}

function Test-UpdateProxyOriginRegistered {
    # The selected destination must be one of the nodes the server registered: the signature proves who chose the URL, not that it is one of this site's nodes. With no nodes registered there is nothing to compare against.
    param([object]$Settings,[string]$Url)
    $nodes = @($Settings.ProxyServers | Where-Object { $_ -and -not [string]::IsNullOrWhiteSpace([string](Get-UpdateProxyObjectProperty $_ 'Url' '')) })
    if ($nodes.Count -eq 0) { return $true }
    try {
        $want = [System.Uri]$Url
        foreach ($node in $nodes) {
            $have = [System.Uri]([string](Get-UpdateProxyObjectProperty $node 'Url' ''))
            if ($have.Scheme -eq $want.Scheme -and $have.Host -eq $want.Host -and $have.Port -eq $want.Port) { return $true }
        }
    } catch { return $false }
    return $false
}

function Select-LoadBalancerUpdateProxy {
    param($Settings, [string]$EndpointSite)
    $lb = $Settings.LoadBalancer
    if (-not $lb.Enabled -or [string]::IsNullOrWhiteSpace($lb.Url)) { return $null }
    $lbCheck = Test-UpdateProxyUrlAllowedResolved -Url $lb.Url -AllowInsecureLabMode:$Settings.Security.AllowInsecureProxyTls
    if (-not $lbCheck.Allowed) {
        Write-AgentLog 'Update Proxy / Cache load-balancer URL is blank, invalid, or not HTTPS; skipping load-balancer selection.' 'WARN'
        return $null
    }
    $selectUrl = Join-ProxyUrlPath -BaseUrl $lb.Url -Path $lb.SelectionPath
    try {
        $builder = [System.UriBuilder]$selectUrl
        $queryParts = @("endpoint=$([uri]::EscapeDataString($Script:ComputerName))")
        if (-not [string]::IsNullOrWhiteSpace($EndpointSite)) { $queryParts += "site=$([uri]::EscapeDataString($EndpointSite))" }
        $queryParts += "directFallbackAllowed=$([uri]::EscapeDataString([string]$Settings.DirectInternetFallback))"
        $builder.Query = ($queryParts -join '&')
        $timeout = [Math]::Max(3, [int]$lb.FailoverAfterSeconds)
        Write-AgentLog "Requesting best update proxy from load-balancer: $($builder.Uri.AbsoluteUri)"
        $headers = @{}
        if (-not [string]::IsNullOrWhiteSpace([string]$Settings.Security.AuthToken)) { $headers['Authorization'] = "Bearer $($Settings.Security.AuthToken)" }
        # url shares lb.Url's host:port (it's lb.Url + a path + query string),
        # so the IP already validated+resolved for lb.Url is the correct pin
        # here too. Invoke-RestMethod has no IP-pinning hook either, so this
        # uses the same raw request helper and parses the JSON body itself.
        $rawResponse = Invoke-IpPinnedProxyRequest -Url $builder.Uri.AbsoluteUri -ResolvedIp $lbCheck.ResolvedIp -Headers $headers -TimeoutSec $timeout
        if ($rawResponse.StatusCode -lt 200 -or $rawResponse.StatusCode -ge 300) {
            throw "Load-balancer selection request returned HTTP $($rawResponse.StatusCode)"
        }
        $response = $rawResponse.Content | ConvertFrom-Json
        if (Test-ProxyResponseHasCaseAlias -Response $response) {
            Write-AgentLog 'Load-balancer response carries keys that differ only by case from signed ones; refusing it.' 'WARN'
            return $null
        }
        $selected = $response.selectedProxy
        if ($Settings.Security.RequireSignedProxyMetadata) {
            $sigOk = Test-ProxySelectionSignature -Response $response -TrustedCertificates $Settings.Security.TrustedProxyMetadataSigningCertificates -TrustedKeyIds $Settings.Security.TrustedProxyMetadataSigningKeyIds
            if (-not $sigOk) {
                Write-AgentLog 'Load-balancer response failed signature verification (missing, invalid, expired, or from an untrusted key) while RequireSignedProxyMetadata=true. Treating as no valid selection.' 'WARN'
                return $null
            }
        } else {
            Write-AgentLog 'UpdateProxyCache.Security.RequireSignedProxyMetadata=false -- trusting the load-balancer response without verifying its signature. Not recommended for production.' 'WARN'
        }
        if ($selected -and -not [string]::IsNullOrWhiteSpace([string]$selected.url) -and (Test-UpdateProxyUrlAllowed -Url ([string]$selected.url) -AllowInsecureLabMode:$Settings.Security.AllowInsecureProxyTls) -and (Test-UpdateProxyOriginRegistered -Settings $Settings -Url ([string]$selected.url))) {
            $site = [string]$selected.site
            $sameSite = ($EndpointSite -and $site -and $site.Trim().ToLowerInvariant() -eq $EndpointSite.Trim().ToLowerInvariant())
            return [pscustomobject]@{ RouteType='Proxy'; Name=[string]$selected.name; Url=[string]$selected.url; Site=$site; Reason=[string](Get-UpdateProxyObjectProperty $response 'reason' 'LoadBalancerSelected'); SameSite=$sameSite; CrossSiteFallback=($EndpointSite -and -not $sameSite); Health=[pscustomobject]@{ Healthy=$true; Status='SelectedByLoadBalancer'; LoadPercent=0; Error='' } }
        }
        Write-AgentLog 'Load-balancer response did not contain a valid selectedProxy.url. Falling back to static/direct policy.' 'WARN'
    } catch {
        Write-AgentLog "Load-balancer selection failed: $($_.Exception.Message)" 'WARN'
        $Script:UpdateProxyTelemetry.LastProxyError = $_.Exception.Message
    }
    return $null
}

function Select-UpdateProxyRoute {
    param([Parameter(Mandatory)]$Config)
    $settings = Get-UpdateProxyCacheSettings -Config $Config
    $Script:UpdateProxyTelemetry.Enabled = [bool]$settings.Enabled
    $Script:UpdateProxyTelemetry.Mode = [string]$settings.Mode
    $Script:UpdateProxyTelemetry.DirectFallbackAllowed = [bool]$settings.DirectInternetFallback
    if (-not $settings.Enabled) {
        Write-AgentLog 'Update Proxy / Cache is disabled; existing direct update behaviour is unchanged.'
        $Script:UpdateProxyTelemetry.SelectionReason = 'FeatureDisabled'
        return [pscustomobject]@{ RouteType='Direct'; Reason='FeatureDisabled' }
    }
    if ($settings.Security.AllowInsecureProxyTls) { Write-AgentLog 'Update Proxy / Cache AllowInsecureProxyTls=true. Use only in isolated lab mode; production proxy URLs must use valid HTTPS certificates.' 'WARN' }
    if (-not $settings.Security.ValidateTlsCertificates) { Write-AgentLog 'Update Proxy / Cache ValidateTlsCertificates=false is configured. The Windows PowerShell 5.1 endpoint does not disable TLS validation here; certificate validation remains enforced.' 'WARN' }
    $mode = ([string]$settings.Mode).Trim().ToLowerInvariant()
    $endpointSite = Get-EndpointProxySite -Config $Config
    Write-AgentLog "Update Proxy / Cache enabled. Mode=$($settings.Mode); EndpointSite=$(if($endpointSite){$endpointSite}else{'not set'}); DirectFallback=$($settings.DirectInternetFallback); RequireProxy=$($settings.RequireProxyWhenEnabled)"
    $route = $null
    if ($mode -in @('direct','directonly','direct only')) {
        $Script:UpdateProxyTelemetry.SelectionReason = 'ModeDirect'
        return [pscustomobject]@{ RouteType='Direct'; Reason='ModeDirect' }
    }
    if ($settings.LoadBalancer.Enabled -or $mode -match 'load|traffic') {
        $route = Select-LoadBalancerUpdateProxy -Settings $settings -EndpointSite $endpointSite
    }
    if (-not $route -and ($mode -match 'static|proxy|fallback|required' -or @($settings.ProxyServers).Count -gt 0 -or -not [string]::IsNullOrWhiteSpace($settings.PreferredProxyUrl))) {
        $route = Select-StaticUpdateProxy -Settings $settings -EndpointSite $endpointSite
    }
    if ($route) {
        Write-AgentLog "Selected update proxy/cache route. Name=$($route.Name) Url=$($route.Url) Site=$($route.Site) Reason=$($route.Reason) SameSite=$($route.SameSite) CrossSiteFallback=$($route.CrossSiteFallback)"
        $Script:UpdateProxyTelemetry.SelectionMode = if ($settings.LoadBalancer.Enabled -or $mode -match 'load|traffic') { 'LoadBalancer' } else { 'Static' }
        $Script:UpdateProxyTelemetry.SelectedProxyName = [string]$route.Name
        $Script:UpdateProxyTelemetry.SelectedProxyUrl = [string]$route.Url
        $Script:UpdateProxyTelemetry.SelectedProxySite = [string]$route.Site
        $Script:UpdateProxyTelemetry.SelectionReason = [string]$route.Reason
        $Script:UpdateProxyTelemetry.ProxyHealthStatus = [string]$route.Health.Status
        $Script:UpdateProxyTelemetry.SameSiteMatch = [bool]$route.SameSite
        $Script:UpdateProxyTelemetry.CrossSiteFallback = [bool]$route.CrossSiteFallback
        return $route
    }
    if ($settings.DirectInternetFallback -and -not $settings.RequireProxyWhenEnabled -and $mode -notmatch 'required') {
        Write-AgentLog 'No healthy update proxy/cache route was available. Direct internet fallback is enabled, so the endpoint will use the direct path.' 'WARN'
        $Script:UpdateProxyTelemetry.DirectFallbackUsed = $true
        $Script:UpdateProxyTelemetry.FallbackReason = 'NoHealthyProxy'
        $Script:UpdateProxyTelemetry.SelectionReason = 'DirectFallbackNoHealthyProxy'
        return [pscustomobject]@{ RouteType='Direct'; Reason='DirectFallbackNoHealthyProxy' }
    }
    $Script:UpdateProxyTelemetry.FallbackReason = 'NoHealthyProxyAndDirectFallbackBlocked'
    $Script:UpdateProxyTelemetry.SelectionReason = 'NoAllowedRoute'
    return [pscustomobject]@{ RouteType='Blocked'; Reason='NoAllowedRoute' }
}

function Test-UpdateProxyRouteRevalidated {
    <#
    Re-checks the selected proxy's IP-safety immediately before it is used to fetch packages.

    HTTP_PROXY hands a HOSTNAME to a separate child process (winget), which resolves it independently, so this cannot be pinned to a literal IP the way Invoke-IpPinnedProxyRequest does. The check narrows the DNS-rebinding window to just before the WinGet update phase begins; it cannot eliminate it.
    #>
    param($Route, [Parameter(Mandatory)]$Config)
    if (-not $Route -or $Route.RouteType -ne 'Proxy' -or [string]::IsNullOrWhiteSpace([string]$Route.Url)) { return $true }
    $settings = Get-UpdateProxyCacheSettings -Config $Config
    if (-not (Test-UpdateProxyUrlAllowed -Url ([string]$Route.Url) -AllowInsecureLabMode:$settings.Security.AllowInsecureProxyTls)) {
        Write-AgentLog "Update proxy/cache destination failed re-validation immediately before use ($($Route.Url)) -- refusing to proceed with a possibly-rebound destination." 'ERROR'
        return $false
    }
    return $true
}

function Set-UpdateProxyEnvironment {
    param($Route)
    if (-not $Route -or $Route.RouteType -ne 'Proxy' -or [string]::IsNullOrWhiteSpace([string]$Route.Url)) { return }
    if (-not $Script:OriginalProxyEnvironment) {
        $Script:OriginalProxyEnvironment = @{
            HTTP_PROXY_UPPER = $env:HTTP_PROXY
            HTTPS_PROXY_UPPER = $env:HTTPS_PROXY
            HTTP_PROXY_LOWER = $env:http_proxy
            HTTPS_PROXY_LOWER = $env:https_proxy
        }
    }
    $env:HTTP_PROXY = [string]$Route.Url
    $env:HTTPS_PROXY = [string]$Route.Url
    $env:http_proxy = [string]$Route.Url
    $env:https_proxy = [string]$Route.Url
    $Script:UpdateProxyTelemetry.AppliedEnvironmentProxy = $true
    Write-AgentLog "Applied process-scoped proxy environment for child package-manager commands. Proxy=$($Route.Url). Vendor TLS/package validation remains owned by each vendor tool. Windows Update COM may ignore process proxy variables."
}

function Restore-UpdateProxyEnvironment {
    if (-not $Script:OriginalProxyEnvironment) { return }
    $env:HTTP_PROXY = $Script:OriginalProxyEnvironment.HTTP_PROXY_UPPER
    $env:HTTPS_PROXY = $Script:OriginalProxyEnvironment.HTTPS_PROXY_UPPER
    $env:http_proxy = $Script:OriginalProxyEnvironment.HTTP_PROXY_LOWER
    $env:https_proxy = $Script:OriginalProxyEnvironment.HTTPS_PROXY_LOWER
    $Script:OriginalProxyEnvironment = $null
    Write-AgentLog 'Restored original process proxy environment.'
}


function Test-WingetPackageIsMicrosoft {
    param(
        [string]$PackageId,
        [string]$Name
    )

    # N-1 must never apply to Microsoft/OS software. The WinGet upgrade table
    # does not reliably expose publisher metadata, so use conservative package-ID
    # matching for Microsoft-owned WinGet packages.
    $id = ([string]$PackageId).Trim().ToLowerInvariant()
    if ([string]::IsNullOrWhiteSpace($id)) { return $false }

    return ($id -eq 'microsoft' -or
        $id.StartsWith('microsoft.') -or
        $id.StartsWith('microsoftcorporation.') -or
        $id.StartsWith('msedge.'))
}

function ConvertFrom-WingetUpgradeOutput {
    param([Parameter(Mandatory)] [string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    $rows = @()
    $inTable = $false
    foreach ($rawLine in (Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        $line = ([string]$rawLine) -replace '\x1B\[[0-?]*[ -/]*[@-~]', ''
        $line = $line.TrimEnd()
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^\s*-{3,}\s*$') { $inTable = $true; continue }
        if (-not $inTable) { continue }
        if ($line -match '^(?:Name\s+Id\s+Version|No installed package|The following packages|[-\s]+$)') { continue }

        $parts = @($line -split '\s{2,}' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($parts.Count -lt 4) { continue }

        $source = ''
        if ($parts.Count -ge 5) { $source = ([string]$parts[4]).Trim() }
        $rows += [pscustomobject]@{
            Name = ([string]$parts[0]).Trim()
            Id = ([string]$parts[1]).Trim()
            InstalledVersion = ([string]$parts[2]).Trim()
            AvailableVersion = ([string]$parts[3]).Trim()
            Source = $source
        }
    }
    return $rows
}

function ConvertFrom-WingetShowOutput {
    <#
    Parses `winget show --id <id> --version <v> --exact` text output into the fields needed to mirror + locally reinstall that exact installer:
    PackageId, Version, InstallerType, InstallerUrl, InstallerSha256.

    `winget show` only fetches a small manifest, resolved through WinGet's own infrastructure, so every endpoint calls it directly rather than through the mirror. The InstallerSha256 it returns is what the endpoint verifies the MIRRORED bytes against later.

    Output is a flat list of "Label: Value" lines with an "Installer:" header line introducing a block of two-space-indented "  Sub Label: Value" lines. Only the FIRST Installer block is used.
    #>
    param([Parameter(Mandatory)] [string]$Path)

    $result = [pscustomobject]@{
        PackageId = ''
        Version = ''
        InstallerType = ''
        InstallerUrl = ''
        InstallerSha256 = ''
    }
    if (-not (Test-Path -LiteralPath $Path)) { return $result }

    $inInstaller = $false
    $haveInstaller = $false
    foreach ($rawLine in (Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        if ($haveInstaller) { break }
        $line = ([string]$rawLine) -replace '\x1B\[[0-?]*[ -/]*[@-~]', ''
        $line = $line.TrimEnd()
        if ([string]::IsNullOrWhiteSpace($line)) { continue }

        if (-not $inInstaller) {
            if ($line -match '^Found .+\[(?<id>[^\]]+)\]\s*$') { $result.PackageId = $Matches['id']; continue }
            if ($line -match '^Version:\s*(?<v>.+)$') { $result.Version = $Matches['v'].Trim(); continue }
            if ($line -match '^Installer:\s*$') { $inInstaller = $true; continue }
            continue
        }

        if ($line -notmatch '^\s{2}\S') { $inInstaller = $false; continue }  # dedented out of the Installer: block
        if ($line -match '^\s{2}Installer Type:\s*(?<v>.+)$') { $result.InstallerType = $Matches['v'].Trim() }
        elseif ($line -match '^\s{2}Installer Url:\s*(?<v>.+)$') { $result.InstallerUrl = $Matches['v'].Trim() }
        elseif ($line -match '^\s{2}Installer SHA256:\s*(?<v>.+)$') { $result.InstallerSha256 = $Matches['v'].Trim().ToLowerInvariant() }

        if ($result.InstallerUrl -and $result.InstallerSha256) { $haveInstaller = $true }
    }
    return $result
}

function Get-WingetVersionTokens {
    param([string]$Version)

    $tokens = @()
    foreach ($match in [regex]::Matches(([string]$Version), '\d+|[A-Za-z]+')) {
        $tokens += $match.Value
    }
    return ,$tokens
}

function Compare-WingetVersionString {
    param(
        [string]$Left,
        [string]$Right
    )

    $l = ([string]$Left).Trim()
    $r = ([string]$Right).Trim()
    if ($l -eq $r) { return 0 }

    $leftTokens = @(Get-WingetVersionTokens -Version $l)
    $rightTokens = @(Get-WingetVersionTokens -Version $r)
    $max = [Math]::Max($leftTokens.Count, $rightTokens.Count)
    for ($i = 0; $i -lt $max; $i++) {
        if ($i -ge $leftTokens.Count) { return -1 }
        if ($i -ge $rightTokens.Count) { return 1 }

        $lt = [string]$leftTokens[$i]
        $rt = [string]$rightTokens[$i]
        $li = 0
        $ri = 0
        $ln = [int]::TryParse($lt, [ref]$li)
        $rn = [int]::TryParse($rt, [ref]$ri)
        if ($ln -and $rn) {
            if ($li -lt $ri) { return -1 }
            if ($li -gt $ri) { return 1 }
        } elseif ($ln -ne $rn) {
            if ($ln) { return 1 } else { return -1 }
        } else {
            $cmp = [string]::Compare($lt, $rt, $true, [Globalization.CultureInfo]::InvariantCulture)
            if ($cmp -lt 0) { return -1 }
            if ($cmp -gt 0) { return 1 }
        }
    }
    return 0
}

function ConvertFrom-WingetVersionListOutput {
    param([Parameter(Mandatory)] [string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    $versions = New-Object 'System.Collections.Generic.List[string]'
    $inTable = $false
    foreach ($rawLine in (Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        $line = ([string]$rawLine) -replace '\x1B\[[0-?]*[ -/]*[@-~]', ''
        $line = $line.TrimEnd()
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^\s*-{3,}\s*$') { $inTable = $true; continue }
        if (-not $inTable) { continue }
        if ($line -match '^(?:Name\s+Id\s+Version|No package found|[-\s]+$)') { continue }

        $parts = @($line -split '\s{2,}' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        $candidate = ''
        if ($parts.Count -ge 2) {
            # Last column is normally Source, so the version is immediately before it.
            $candidate = ([string]$parts[$parts.Count - 2]).Trim()
        } elseif ($parts.Count -eq 1) {
            $candidate = ([string]$parts[0]).Trim()
        }
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and $candidate -match '\d') {
            if (-not $versions.Contains($candidate)) { [void]$versions.Add($candidate) }
        }
    }
    return [string[]]$versions.ToArray()
}

function Select-WingetNMinusOneVersion {
    param(
        [Parameter(Mandatory)] [string[]]$Versions,
        [Parameter(Mandatory)] [string]$InstalledVersion,
        [Parameter(Mandatory)] [string]$AvailableVersion
    )

    foreach ($version in $Versions) {
        if ([string]::IsNullOrWhiteSpace($version)) { continue }
        if ($version.Trim() -eq $AvailableVersion.Trim()) { continue }
        if ((Compare-WingetVersionString -Left $version -Right $InstalledVersion) -gt 0) {
            return $version.Trim()
        }
    }
    return ''
}

function Add-WingetSourceIfNeeded {
    param(
        # Untyped on purpose: the parameter binder rejects an explicitly typed collection parameter when the caller's list is still empty. List[string] is a reference type, so .Add() still propagates to the caller.
        [Parameter(Mandatory)] $Args,
        $Settings,
        [string]$Source
    )

    if ($Args.Contains('--source')) { return }

    $configuredSource = ''
    if ($Settings -and $Settings.PSObject.Properties.Name -contains 'Source') { $configuredSource = [string]$Settings.Source }
    if (-not [string]::IsNullOrWhiteSpace($configuredSource)) {
        [void]$Args.Add('--source')
        [void]$Args.Add($configuredSource.Trim())
    } elseif (-not [string]::IsNullOrWhiteSpace($Source)) {
        [void]$Args.Add('--source')
        [void]$Args.Add($Source.Trim())
    }
}

function Test-WingetPackageCacheOnLanEligible {
    <#
    Curation gate for the WinGet pull-through mirror: a package is only eligible if (a) the master switch UpdateProxyCache.Cache.CacheWinGetDownloadsWherePossible is on, and (b) it has a Compliance.RequiredApps row (matched by WinGetPackageId/PackageId) with CacheOnLan not explicitly false.
    Packages with no matching row are not eligible.
    #>
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][string]$PackageId)

    $cacheSrc = $null
    if ($Config.UpdateProxyCache -and $Config.UpdateProxyCache.PSObject.Properties.Name -contains 'Cache') { $cacheSrc = $Config.UpdateProxyCache.Cache }
    if (-not [bool](Get-ObjectPropertyValue -Object $cacheSrc -Names @('CacheWinGetDownloadsWherePossible') -Default $true)) { return $false }

    if (-not ($Config.Compliance -and $Config.Compliance.PSObject.Properties.Name -contains 'RequiredApps' -and $Config.Compliance.RequiredApps)) { return $false }
    foreach ($row in @($Config.Compliance.RequiredApps)) {
        $rowPackageId = [string](Get-ObjectPropertyValue -Object $row -Names @('WinGetPackageId', 'PackageId') -Default '')
        if ($rowPackageId -and $rowPackageId.Trim().ToLowerInvariant() -eq $PackageId.Trim().ToLowerInvariant()) {
            $cacheOnLan = [string](Get-ObjectPropertyValue -Object $row -Names @('CacheOnLan') -Default 'true')
            return $cacheOnLan.Trim().ToLowerInvariant() -in @('true', '1', 'yes', 'y', 'enabled')
        }
    }
    return $false
}

function Get-CachedWinGetInstaller {
    <#
    Orchestrates the WinGet pull-through mirror's trust flow for one package:
      1. winget show --id <id> --version <v> --exact (direct to real WinGet infra, small manifest only, NOT mirrored) to independently resolve the real InstallerUrl/InstallerSha256/InstallerType.
      2. Ask the selected cache node to mirror that exact URL, passing the hash just resolved so the NODE also verifies before caching.
      3. Independently re-verify the downloaded bytes' SHA-256 against the hash from step 1; the mirror is never trusted blindly.

    Returns a pscustomobject with LocalPath/InstallerSha256/InstallerType on success, or $null on ANY failure at ANY step. Never throws: the caller depends on a clean $null to fall through to the normal uncached path.
    #>
    param(
        [Parameter(Mandatory)] [string]$WingetExe,
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] [string]$PackageId,
        [Parameter(Mandatory)] [string]$TargetVersion,
        [Parameter(Mandatory)] [string]$ProxyUrl,
        $Settings,
        [string]$Source
    )

    try {
        $safePackage = Get-SafeFileName $PackageId
        $showArgs = [System.Collections.Generic.List[string]]::new()
        foreach ($item in @('show', '--id', $PackageId, '--version', $TargetVersion, '--exact')) { [void]$showArgs.Add($item) }
        Add-WingetSourceIfNeeded -Args $showArgs -Settings $Settings -Source $Source
        if ($Settings -and $Settings.PSObject.Properties.Name -contains 'AcceptSourceAgreements' -and [bool]$Settings.AcceptSourceAgreements) { [void]$showArgs.Add('--accept-source-agreements') }

        $show = Invoke-ExternalCommand -FilePath $WingetExe -Arguments ([string[]]$showArgs.ToArray()) -LogName "winget-show-$safePackage.log"
        if ($show.ExitCode -ne 0) {
            Write-AgentLog "WinGet cache: 'winget show' failed for '$PackageId' version $TargetVersion (exit $($show.ExitCode)); falling back to direct upgrade." 'WARN'
            return $null
        }

        $manifest = ConvertFrom-WingetShowOutput -Path $show.StdOutPath
        if ([string]::IsNullOrWhiteSpace($manifest.InstallerUrl) -or [string]::IsNullOrWhiteSpace($manifest.InstallerSha256)) {
            Write-AgentLog "WinGet cache: could not resolve InstallerUrl/InstallerSha256 for '$PackageId' version $TargetVersion from 'winget show' output; falling back to direct upgrade." 'WARN'
            return $null
        }

        $authToken = [string](Get-ObjectPropertyValue -Object $Config.UpdateProxyCache.Security -Names @('AuthToken') -Default '')
        if ([string]::IsNullOrWhiteSpace($authToken)) {
            Write-AgentLog 'WinGet cache: no UpdateProxyCache.Security.AuthToken configured; falling back to direct upgrade.' 'WARN'
            return $null
        }

        $mirrorUri = $ProxyUrl.TrimEnd('/') + '/mirror/winget?url=' + [uri]::EscapeDataString($manifest.InstallerUrl) + '&sha256=' + $manifest.InstallerSha256
        $extension = [System.IO.Path]::GetExtension($manifest.InstallerUrl)
        if ([string]::IsNullOrWhiteSpace($extension)) { $extension = '.bin' }
        $localPath = Join-Path $Script:RunLogFolder ("wingetcache-$safePackage-$TargetVersion$extension")

        Write-AgentLog "WinGet cache: requesting mirrored installer for '$PackageId' $TargetVersion from $ProxyUrl"
        # Re-resolve and re-validate the mirror URI immediately before connecting, then pin the connection to the validated IP.
        $mirrorCheck = Test-UpdateProxyUrlAllowedResolved -Url $mirrorUri -AllowInsecureLabMode:$Settings.Security.AllowInsecureProxyTls
        if (-not $mirrorCheck.Allowed) {
            Write-AgentLog "WinGet cache: mirror request for '$PackageId' $TargetVersion refused: destination fails the IP-safety check. Falling back to direct upgrade." 'WARN'
            return $null
        }
        try {
            # Invoke-IpPinnedProxyRequest does not throw on a non-2xx status, so check explicitly rather than writing a node-side error body to disk and discovering the problem at the SHA-256 check below.
            $mirrorResponse = Invoke-IpPinnedProxyRequest -Url $mirrorUri -ResolvedIp $mirrorCheck.ResolvedIp -Headers @{ Authorization = "Bearer $authToken" } -TimeoutSec 600 -OutFile $localPath
            if ($mirrorResponse.StatusCode -lt 200 -or $mirrorResponse.StatusCode -ge 300) {
                throw (Get-MirrorRefusalDetail -StatusCode $mirrorResponse.StatusCode -BodyPath $localPath -InstallerUrl $manifest.InstallerUrl)
            }
        } catch {
            # Mirror unreachable, node-side 403/409/502, untrusted TLS cert and timeout are all treated the same way: the mirror is a fast path, never a hard dependency, so any failure falls through to the direct-download upgrade path.
            Write-AgentLog "WinGet cache: mirror request failed for '$PackageId' ${TargetVersion}: $($_.Exception.Message). Falling back to direct upgrade." 'WARN'
            Remove-Item -LiteralPath $localPath -Force -ErrorAction SilentlyContinue
            return $null
        }

        # Independent re-verification: the mirror is never trusted, even though the node already checked the same hash before caching.
        $actualHash = (Get-FileHash -LiteralPath $localPath -Algorithm SHA256).Hash
        if (-not ([string]$actualHash).Equals($manifest.InstallerSha256, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-AgentLog "WinGet cache: downloaded installer for '$PackageId' $TargetVersion failed independent SHA-256 verification (expected $($manifest.InstallerSha256), got $actualHash). Discarding and falling back to direct upgrade." 'ERROR'
            Remove-Item -LiteralPath $localPath -Force -ErrorAction SilentlyContinue
            return $null
        }

        Write-AgentLog "WinGet cache: mirrored installer for '$PackageId' $TargetVersion verified (SHA-256 match) and ready at $localPath"
        return [pscustomobject]@{
            LocalPath = $localPath
            InstallerSha256 = $manifest.InstallerSha256
            InstallerType = $manifest.InstallerType
        }
    } catch {
        Write-AgentLog "WinGet cache: unexpected error resolving cached installer for '$PackageId' version $TargetVersion`: $($_.Exception.Message). Falling back to direct upgrade." 'WARN'
        return $null
    }
}

# WinGet's own InstallerType vocabulary, mapped to the arguments that make that kind of installer run with no UI.
#
# 'exe' is missing from this table on purpose. A bare exe has no silent switch that holds across vendors and WinGet has no default for it, so it is refused until the operator supplies one. See Resolve-PinnedInstallerCommand.
$Script:PinnedInstallerSilentArguments = @{
    'msi'      = @('/qn', '/norestart')
    'wix'      = @('/qn', '/norestart')
    'burn'     = @('/quiet', '/norestart')
    'inno'     = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-')
    'nullsoft' = @('/S')
}

# Types that are understood and still refused, so the refusal can say which
# problem it is: these need a mechanism this path does not have (an appx
# deployment call, an archive extraction step), rather than an argument
# nobody has supplied yet.
$Script:PinnedInstallerUnsupportedTypes = @('msix', 'appx', 'msstore', 'portable', 'zip', 'pwa')

# Exit codes 3010 (installed, a reboot finishes it) and 1641 (installed and a reboot was started) are successes for every MSI-based installer and every vendor manifest that lists them.
$Script:PinnedInstallerRebootSuccessCodes = @(1641, 3010)

# Each built-in type's own switch for writing an installer log, so a failure leaves something to read; these installers print nothing to stdout.
# Only added to the built-in arguments: an operator override is the vendor's own syntax, and appending a switch to it could change what it means. nullsoft has no standard log switch.
$Script:PinnedInstallerLogArguments = @{
    'msi'  = @('/l*v', '{LOG}')
    'wix'  = @('/l*v', '{LOG}')
    'inno' = @('/LOG={LOG}')
    'burn' = @('/log', '{LOG}')
}

# Above the generic 600 s external-command timeout, because a large MSI legitimately runs longer than that, and inside the 3600 s pass budget.
$Script:PinnedInstallerTimeoutSeconds = 1800

function Get-PackageInstallSettings {
    <#
    Reads the per-package silent-argument overrides out of local agent config (PackageInstall.SilentArguments: an object keyed by package id whose values are argument arrays).

    Not part of UpdateProxyCache: that section governs where an installer's bytes come from, this one governs how the resulting file is executed.

    Uses raw PSObject properties rather than either agent's own config helpers, because both agents carry a copy of this function and the helper sets differ between them.
    #>
    param($Config)

    $map = @{}
    try {
        if ($null -eq $Config) { return [pscustomobject]@{ SilentArguments = $map } }
        $section = $null
        if ($null -ne $Config.PSObject.Properties['PackageInstall']) { $section = $Config.PSObject.Properties['PackageInstall'].Value }
        if ($null -eq $section) { return [pscustomobject]@{ SilentArguments = $map } }
        $overrides = $null
        if ($null -ne $section.PSObject.Properties['SilentArguments']) { $overrides = $section.PSObject.Properties['SilentArguments'].Value }
        if ($null -eq $overrides) { return [pscustomobject]@{ SilentArguments = $map } }
        foreach ($prop in $overrides.PSObject.Properties) {
            $values = [System.Collections.Generic.List[string]]::new()
            foreach ($value in @($prop.Value)) {
                $text = [string]$value
                # An empty or whitespace argument is dropped rather than
                # passed on: it reaches the installer as an empty positional
                # token, which several installers treat as a malformed
                # command line and none treat as "install silently".
                if (-not [string]::IsNullOrWhiteSpace($text)) { [void]$values.Add($text) }
            }
            if ($values.Count -gt 0) { $map[([string]$prop.Name).ToLowerInvariant()] = [string[]]$values.ToArray() }
        }
    } catch {
        return [pscustomobject]@{ SilentArguments = @{} }
    }
    return [pscustomobject]@{ SilentArguments = $map }
}

function Get-PinnedInstallerArgumentOverride {
    <#
    The override for one package id, or an empty array when there is none.
    Matching is case-insensitive because package ids are quoted inconsistently
    between WinGet output, the compliance catalogue and hand-written config.
    #>
    param($Settings, [string]$PackageId)

    if ($null -eq $Settings -or [string]::IsNullOrWhiteSpace($PackageId)) { return @() }
    try {
        $key = ([string]$PackageId).ToLowerInvariant()
        if ($Settings.SilentArguments.ContainsKey($key)) { return [string[]]$Settings.SilentArguments[$key] }
    } catch { }
    return @()
}

function Get-MirrorRefusalDetail {
    <#
    The message for a non-2xx answer from the cache node, built from what the node actually said. A 403 is almost always the node's mirror allowlist refusing the vendor's host.
    The node's own JSON error text is read from the response body the request already wrote to disk, capped and stripped of control characters because it ends up in a log line.
    #>
    param([int]$StatusCode, [string]$BodyPath = '', [string]$InstallerUrl = '')
    $nodeError = ''
    try {
        if ($BodyPath -and (Test-Path -LiteralPath $BodyPath) -and (Get-Item -LiteralPath $BodyPath).Length -le 8192) {
            $body = Get-Content -LiteralPath $BodyPath -Raw -ErrorAction Stop
            try { $nodeError = [string]($body | ConvertFrom-Json -ErrorAction Stop).error } catch { $nodeError = '' }
        }
    } catch { $nodeError = '' }
    $nodeError = ($nodeError -replace '[\x00-\x1F\x7F]', ' ').Trim()
    if ($nodeError.Length -gt 300) { $nodeError = $nodeError.Substring(0, 300) }
    $mirrorHost = ''
    try { $mirrorHost = ([uri]$InstallerUrl).Host } catch { $mirrorHost = '' }
    $message = "mirror returned HTTP $StatusCode"
    if ($nodeError) { $message += " ($nodeError)" }
    if ($StatusCode -eq 403 -and $mirrorHost) {
        $message += ". The cache node refused '$mirrorHost', usually because it is not on the node's mirror allowlist -- approve it in Core under Software & Patches > Update Proxy / Cache > Rejected mirror requests"
    }
    return $message
}

function Resolve-PinnedInstallerCommand {
    <#
    Decides how to execute an installer whose bytes are already pinned and independently verified, and REFUSES when it cannot decide. Returns an object carrying FilePath/Arguments/ArgumentSource, or $null having logged the reason.

    Refusing is the point of the function. An installer launched with no silent argument runs as SYSTEM on session 0's invisible desktop: it cannot be seen, answered or proven to have finished, and it holds the pass open until the budget expires. The absence of an instruction is not permission to improvise one.
    #>
    param(
        [Parameter(Mandatory)] [string]$LocalInstallerPath,
        [string]$InstallerType = '',
        [string]$PackageId = '',
        [string[]]$SilentArgumentOverride = @(),
        [string]$OverrideSource = ''
    )

    $describe = if ([string]::IsNullOrWhiteSpace($PackageId)) { "the staged installer" } else { "'$PackageId'" }
    $typeKey = ([string]$InstallerType).Trim().ToLowerInvariant()
    $extension = ''
    try { $extension = ([string][System.IO.Path]::GetExtension($LocalInstallerPath)).ToLowerInvariant() } catch { $extension = '' }

    if ([string]::IsNullOrWhiteSpace($typeKey) -and $extension -eq '.msi') {
        # The only inference made anywhere in this function, and only when
        # nothing declared a type at all. msiexec /i refuses any file that is
        # not a Windows Installer package, so a wrong guess here cannot
        # execute arbitrary bytes. No other extension carries that guarantee,
        # so no other extension is inferred.
        $typeKey = 'msi'
    }

    $arguments = @()
    $argumentSource = ''
    if ($null -ne $SilentArgumentOverride -and @($SilentArgumentOverride).Count -gt 0) {
        $arguments = [string[]]@($SilentArgumentOverride)
        $argumentSource = if ([string]::IsNullOrWhiteSpace($OverrideSource)) { 'operator-supplied silent arguments' } else { $OverrideSource }
    } elseif ($Script:PinnedInstallerSilentArguments.ContainsKey($typeKey)) {
        $arguments = [string[]]@($Script:PinnedInstallerSilentArguments[$typeKey])
        $argumentSource = "the built-in silent arguments for InstallerType '$typeKey'"
    } elseif ([string]::IsNullOrWhiteSpace($typeKey)) {
        Write-AgentLog ("Refusing to install {0}: no installer type was resolved and no silent arguments were supplied, so there is no way to run it unattended." -f $describe) 'ERROR'
        return $null
    } elseif ($Script:PinnedInstallerUnsupportedTypes -contains $typeKey) {
        Write-AgentLog ("Refusing to install {0}: InstallerType '{1}' is not installable by running a file, and this path has no mechanism for it." -f $describe, $typeKey) 'ERROR'
        return $null
    } else {
        Write-AgentLog ("Refusing to install {0}: InstallerType '{1}' has no silent arguments that hold across vendors. Supply them for this package before it can be installed unattended." -f $describe, $typeKey) 'ERROR'
        return $null
    }

    if ($typeKey -eq 'msi' -or $typeKey -eq 'wix') {
        # An MSI is data handed to the Windows Installer service, not a
        # program: the staged file is never executed, which is also why the
        # extension inference above is safe.
        $msiArgs = [System.Collections.Generic.List[string]]::new()
        [void]$msiArgs.Add('/i')
        [void]$msiArgs.Add($LocalInstallerPath)
        foreach ($argument in $arguments) { [void]$msiArgs.Add([string]$argument) }
        return [pscustomobject]@{
            FilePath       = (Join-Path ([string]$env:SystemRoot) 'System32\msiexec.exe')
            Arguments      = [string[]]$msiArgs.ToArray()
            ArgumentSource = $argumentSource
        }
    }

    return [pscustomobject]@{
        FilePath       = $LocalInstallerPath
        Arguments      = [string[]]$arguments
        ArgumentSource = $argumentSource
    }
}

function Invoke-PinnedInstaller {
    <#
    Runs an installer whose bytes have already been verified against a hash the operator controls, with arguments resolved by Resolve-PinnedInstallerCommand.

    Returns the runner's result object, or $null when no command could be resolved. $null is a REFUSAL, not a retryable failure: a caller must not fall through to an unpinned install on it, because installing whatever the default source offers under that id defeats pinning the bytes.
    #>
    param(
        [Parameter(Mandatory)] [string]$PackageId,
        [Parameter(Mandatory)] [string]$LocalInstallerPath,
        [string]$InstallerType = '',
        [string[]]$SilentArgumentOverride = @(),
        [string]$OverrideSource = ''
    )

    # Explicitly $false only: an agent that has no install-root check leaves
    # this unset, and that must not read as "insecure".
    if ($Script:InstallRootSecure -eq $false) {
        Write-AgentLog ("Refusing to install '{0}': the install root could not be secured this run, and the installer's arguments come from config in it." -f $PackageId) 'ERROR'
        return $null
    }
    $command = Resolve-PinnedInstallerCommand -LocalInstallerPath $LocalInstallerPath -InstallerType $InstallerType -PackageId $PackageId -SilentArgumentOverride $SilentArgumentOverride -OverrideSource $OverrideSource
    if ($null -eq $command) { return $null }
    $safePackage = Get-SafeFileName $PackageId
    $arguments = [System.Collections.Generic.List[string]]::new()
    foreach ($argument in @($command.Arguments)) { [void]$arguments.Add([string]$argument) }
    $installerLogPath = ''
    $typeKey = ([string]$InstallerType).Trim().ToLowerInvariant()
    if ([string]::IsNullOrWhiteSpace($typeKey) -and ([string][System.IO.Path]::GetExtension($LocalInstallerPath)).ToLowerInvariant() -eq '.msi') { $typeKey = 'msi' }
    $usedBuiltIn = -not ($null -ne $SilentArgumentOverride -and @($SilentArgumentOverride).Count -gt 0)
    if ($usedBuiltIn -and $Script:PinnedInstallerLogArguments.ContainsKey($typeKey) -and -not [string]::IsNullOrWhiteSpace([string]$Script:RunLogFolder)) {
        $installerLogPath = Join-Path $Script:RunLogFolder ("installer-$safePackage.log")
        foreach ($template in $Script:PinnedInstallerLogArguments[$typeKey]) { [void]$arguments.Add(([string]$template).Replace('{LOG}', $installerLogPath)) }
    }
    Write-AgentLog ("Installing '{0}' from the verified local installer using {1}." -f $PackageId, $command.ArgumentSource)
    $result = Invoke-ExternalCommand -FilePath $command.FilePath -Arguments ([string[]]$arguments.ToArray()) -LogName "install-pinned-$safePackage.log" -TimeoutSeconds $Script:PinnedInstallerTimeoutSeconds
    $result | Add-Member -NotePropertyName InstallerLogPath -NotePropertyValue $installerLogPath -Force
    $result | Add-Member -NotePropertyName RebootRequired -NotePropertyValue $false -Force
    if ($Script:PinnedInstallerRebootSuccessCodes -contains [int]$result.ExitCode) {
        # Reported to the caller as the success it is; the original code is
        # kept so nothing about the run is hidden.
        $result | Add-Member -NotePropertyName OriginalExitCode -NotePropertyValue ([int]$result.ExitCode) -Force
        $result.RebootRequired = $true
        $result.ExitCode = 0
        Write-AgentLog ("'{0}' installed; it reported exit {1}, which means a reboot is needed to finish." -f $PackageId, $result.OriginalExitCode) 'WARN'
    }
    return $result
}

function Add-WingetUpgradeFlags {
    param(
        # Untyped on purpose: the parameter binder rejects an explicitly typed collection parameter when the caller's list is still empty. List[string] is a reference type, so .Add() still propagates to the caller.
        [Parameter(Mandatory)] $Args,
        $Settings
    )

    Add-FlagIfEnabled -Args $Args -Object $Settings -PropertyName 'IncludeUnknown' -Flag '--include-unknown'
    Add-FlagIfEnabled -Args $Args -Object $Settings -PropertyName 'IncludePinned' -Flag '--include-pinned'
    Add-FlagIfEnabled -Args $Args -Object $Settings -PropertyName 'UninstallPrevious' -Flag '--uninstall-previous'
    Add-FlagIfEnabled -Args $Args -Object $Settings -PropertyName 'AllowReboot' -Flag '--allow-reboot'
}

function Get-WingetNMinusOneTargetVersion {
    param(
        [Parameter(Mandatory)] [string]$WingetExe,
        [Parameter(Mandatory)] [string]$PackageId,
        [Parameter(Mandatory)] [string]$InstalledVersion,
        [Parameter(Mandatory)] [string]$AvailableVersion,
        $Settings,
        [string]$Source
    )

    $args = [System.Collections.Generic.List[string]]::new()
    foreach ($item in @('search','--id',$PackageId,'-e','--versions')) { [void]$args.Add($item) }
    Add-WingetSourceIfNeeded -Args $args -Settings $Settings -Source $Source
    if ($Settings -and $Settings.PSObject.Properties.Name -contains 'AcceptSourceAgreements' -and [bool]$Settings.AcceptSourceAgreements) { [void]$args.Add('--accept-source-agreements') }
    if ($Settings -and $Settings.PSObject.Properties.Name -contains 'DisableInteractivity' -and [bool]$Settings.DisableInteractivity) { [void]$args.Add('--disable-interactivity') }

    $safePackage = Get-SafeFileName $PackageId
    $result = Invoke-ExternalCommand -FilePath $WingetExe -Arguments ([string[]]$args.ToArray()) -LogName "winget-versions-$safePackage.log"
    Register-CommandResult -Result $result -Context "winget search --versions $PackageId" -TreatAsFailure $false
    if ($result.ExitCode -ne 0) { return '' }

    $versions = @(ConvertFrom-WingetVersionListOutput -Path $result.StdOutPath)
    if ($versions.Count -lt 2) {
        Write-AgentLog "WinGet N-1: package '$PackageId' does not expose at least two available versions; skipping third-party N-1 update instead of installing latest." 'WARN'
        return ''
    }

    return (Select-WingetNMinusOneVersion -Versions $versions -InstalledVersion $InstalledVersion -AvailableVersion $AvailableVersion)
}

function Get-WingetPendingUpgrades {
    param(
        [Parameter(Mandatory)] [string]$WingetExe,
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] [string]$LogName
    )

    $wingetSettings = $Config.Winget
    $args = [System.Collections.Generic.List[string]]::new()
    [void]$args.Add('upgrade')
    Add-WingetSourceIfNeeded -Args $args -Settings $wingetSettings -Source ''
    if ($wingetSettings -and $wingetSettings.PSObject.Properties.Name -contains 'AcceptSourceAgreements' -and [bool]$wingetSettings.AcceptSourceAgreements) { [void]$args.Add('--accept-source-agreements') }
    if ($wingetSettings -and $wingetSettings.PSObject.Properties.Name -contains 'DisableInteractivity' -and [bool]$wingetSettings.DisableInteractivity) { [void]$args.Add('--disable-interactivity') }
    Add-FlagIfEnabled -Args $args -Object $wingetSettings -PropertyName 'IncludeUnknown' -Flag '--include-unknown'
    Add-FlagIfEnabled -Args $args -Object $wingetSettings -PropertyName 'IncludePinned' -Flag '--include-pinned'

    $result = Invoke-ExternalCommand -FilePath $WingetExe -Arguments ([string[]]$args.ToArray()) -LogName $LogName
    if ($result.ExitCode -ne 0) {
        Write-AgentLog "WinGet upgrade snapshot ($LogName) returned exit code $($result.ExitCode)." 'WARN'
    }
    return @(ConvertFrom-WingetUpgradeOutput -Path $result.StdOutPath)
}

function Get-StandardAgentServerCredentials {
    # Reuses the Standard agent's already-enrolled server identity instead of requiring a second credential set, so a manual "silent update all apps" run reports its results to the same dashboard that shows this endpoint.
    param([Parameter(Mandatory)] $Config)

    $path = ''
    if ($Config.PSObject.Properties.Name -contains 'StandardAgentConfigPath' -and -not [string]::IsNullOrWhiteSpace([string]$Config.StandardAgentConfigPath)) {
        $path = [Environment]::ExpandEnvironmentVariables([string]$Config.StandardAgentConfigPath)
    } else {
        $path = Join-Path $env:ProgramData 'EndpointOpsStandard\agent-config.json'
    }
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try {
        $agentConfig = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Write-AgentLog "Could not read Standard agent config for update reporting: $($_.Exception.Message)" 'WARN'
        return $null
    }
    if (-not $agentConfig.ServerUrl -or -not $agentConfig.AgentId -or -not $agentConfig.AgentSecret) { return $null }
    $pin = ''
    if ($agentConfig.PSObject.Properties.Name -contains 'PinnedServerCertSha256') { $pin = [string]$agentConfig.PinnedServerCertSha256 }
    return [pscustomobject]@{
        ServerUrl = [string]$agentConfig.ServerUrl
        AgentId = [string]$agentConfig.AgentId
        AgentSecret = [string]$agentConfig.AgentSecret
        AllowSelfSignedCertificate = [bool]$agentConfig.AllowSelfSignedCertificate
        PinnedServerCertSha256 = $pin
    }
}

if (-not ([System.Management.Automation.PSTypeName]'EndpointOpsUpdaterCertValidator').Type) {
    # Compiled-delegate approach, as EndpointOpsCertValidator in the Standard agent: ServicePointManager.ServerCertificateValidationCallback is invoked by .NET from a thread with no PowerShell runspace attached, so a plain scriptblock callback never runs.
    # Named distinctly (Updater, not Agent) because this is a separate type table from the Standard agent script.
    Add-Type -TypeDefinition @"
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Net.Security;
public static class EndpointOpsUpdaterCertValidator {
    public static string PinSha256 = "";
    public static bool Validate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors sslPolicyErrors) {
        if (!string.IsNullOrEmpty(PinSha256)) {
            try {
                using (var sha = SHA256.Create()) {
                    var hash = sha.ComputeHash(certificate.GetRawCertData());
                    var hex = BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
                    return hex == PinSha256.ToLowerInvariant();
                }
            } catch { return false; }
        }
        return sslPolicyErrors == SslPolicyErrors.None;
    }
}
"@
}

function Set-EndpointOpsUpdaterCertValidation {
    # Pin-or-refuse certificate validation, as in the Standard agent (Set-AgentServerCertValidation). $Creds.PinnedServerCertSha256 comes from the same agent-config.json the Standard agent maintains; the enrolment package computes and includes it by default, so a configured AllowSelfSignedCertificate with no pin usually means the pin was cleared from local config after enrolment.
    param([Parameter(Mandatory)] $Creds)
    $pin = ([string]$Creds.PinnedServerCertSha256).Trim().ToLowerInvariant()
    if ($pin) {
        [EndpointOpsUpdaterCertValidator]::PinSha256 = $pin
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = [Delegate]::CreateDelegate([System.Net.Security.RemoteCertificateValidationCallback], [EndpointOpsUpdaterCertValidator], 'Validate')
        return
    }
    if ($Creds.AllowSelfSignedCertificate) {
        throw 'EndpointOps: AllowSelfSignedCertificate is set but no PinnedServerCertSha256 is configured -- refusing to trust an unverified certificate with no pin. Re-fetch the enrollment package (it includes the correct pin) or set PinnedServerCertSha256 manually in agent-config.json.'
    }
}

function Send-EndpointOpsUpdateReportToServer {
    param(
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] [System.Collections.IDictionary]$WingetUpdateResult
    )
    if ($DryRun) { Write-AgentLog 'DRY RUN: would report WinGet update results to the Standard server.'; return }
    $creds = Get-StandardAgentServerCredentials -Config $Config
    if (-not $creds) {
        Write-AgentLog 'No Standard agent configuration found; skipping WinGet update report to server.' 'WARN'
        return
    }
    try {
        Set-EndpointOpsUpdaterCertValidation -Creds $creds
        $uri = $creds.ServerUrl.TrimEnd('/') + '/api/agent/report'
        $headers = @{ 'X-Endpoint-Agent-Id' = $creds.AgentId; 'X-Endpoint-Agent-Secret' = $creds.AgentSecret }
        $body = @{
            RunId = $Script:RunId
            ComputerName = $Script:ComputerName
            Hostname = $Script:ComputerName
            Platform = 'Windows'
            UpdateMode = 'EndpointOpsWingetUpdate'
            StartedAt = $Script:RunStart.ToString('o')
            EndedAt = (Get-Date).ToString('o')
            ExitCode = [int]$Script:ExitCode
            WingetUpdate = $WingetUpdateResult
        }
        $json = $body | ConvertTo-Json -Depth 12
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
        Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -ContentType 'application/json; charset=utf-8' -Body $bytes | Out-Null
        Write-AgentLog "WinGet update report sent to server: $uri"
    } catch {
        Write-AgentLog "Could not send WinGet update report to server: $($_.Exception.Message)" 'WARN'
    }
}

function Get-RemoteUpdateOptions {
    # Lets Update Options be scoped per tag/group on the server (the same scope_type: agent/tag/group/* model Conform policies use) by asking the server to resolve this endpoint's effective block instead of only reading the flat config.json copy.
    # Reuses the Standard-agent credentials and cert-pinning of Send-EndpointOpsUpdateReportToServer.
    # Returns $null on ANY failure (no credentials, no network, a server with no /api/agent/update-options route, a malformed response) so the caller (Get-UpdateOptions) falls back to config.json.
    param([Parameter(Mandatory)] $Config)

    $creds = Get-StandardAgentServerCredentials -Config $Config
    if (-not $creds) { return $null }
    try {
        Set-EndpointOpsUpdaterCertValidation -Creds $creds
        $uri = $creds.ServerUrl.TrimEnd('/') + '/api/agent/update-options'
        $headers = @{ 'X-Endpoint-Agent-Id' = $creds.AgentId; 'X-Endpoint-Agent-Secret' = $creds.AgentSecret }
        $response = Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -ContentType 'application/json; charset=utf-8' -Body '{}'
        if (-not $response -or -not $response.ok -or -not $response.UpdateOptions) {
            Write-AgentLog 'Server returned no UpdateOptions; falling back to local config.json.' 'WARN'
            return $null
        }
        return $response.UpdateOptions
    } catch {
        Write-AgentLog "Could not fetch scoped Update Options from server; falling back to local config.json: $($_.Exception.Message)" 'WARN'
        return $null
    }
}

function Invoke-WingetApplicationUpdates {
    param(
        [Parameter(Mandatory)] [string]$WingetExe,
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] $Options
    )

    $Script:WingetUpdateSummary = [ordered]@{
        Attempted = $false
        Mode = ''
        StartedAt = (Get-Date).ToString('o')
        EndedAt = ''
        PendingBeforeCount = 0
        UpdatedCount = 0
        RemainingCount = 0
        UpdatedApps = @()
        RemainingApps = @()
        Message = ''
    }

    if (-not [bool]$Options.Enabled) {
        $Script:WingetUpdateSummary.Message = 'UpdateOptions.Enabled is false; WinGet application patching skipped.'
        Write-AgentLog 'UpdateOptions.Enabled is false; skipping WinGet application patching.' 'WARN'
        return
    }
    if (-not [bool]$Options.PatchWinGetApplications) {
        $Script:WingetUpdateSummary.Message = 'WinGet application patching is disabled by UpdateOptions.PatchWinGetApplications.'
        Write-AgentLog 'WinGet application patching is disabled by UpdateOptions.PatchWinGetApplications. Pins, compliance checks, and uninstall processing were still evaluated according to their own settings.' 'WARN'
        return
    }

    $Script:WingetUpdateSummary.Attempted = $true
    $Script:WingetUpdateSummary.Mode = if ([bool]$Options.OnlyApplyNMinusOne) { 'ThirdPartyNMinusOne' } else { 'UpgradeAll' }

    $before = @(Get-WingetPendingUpgrades -WingetExe $WingetExe -Config $Config -LogName 'winget-upgrade-before.log')
    $Script:WingetUpdateSummary.PendingBeforeCount = $before.Count
    Write-AgentLog "WinGet pre-update snapshot: $($before.Count) package(s) with available upgrades."

    Invoke-WingetApplicationUpdatesCore -WingetExe $WingetExe -Config $Config -Options $Options

    $after = @(Get-WingetPendingUpgrades -WingetExe $WingetExe -Config $Config -LogName 'winget-upgrade-after.log')
    $afterIds = @{}
    foreach ($pkg in $after) { if ($pkg.Id) { $afterIds[([string]$pkg.Id).Trim()] = $true } }

    $updatedApps = @()
    foreach ($pkg in $before) {
        $id = ([string]$pkg.Id).Trim()
        if ($id -and -not $afterIds.ContainsKey($id)) {
            $updatedApps += [ordered]@{ Id = $id; Name = [string]$pkg.Name; FromVersion = [string]$pkg.InstalledVersion; ToVersion = [string]$pkg.AvailableVersion }
        }
    }
    $remainingApps = @()
    foreach ($pkg in $after) {
        $remainingApps += [ordered]@{ Id = ([string]$pkg.Id).Trim(); Name = [string]$pkg.Name; InstalledVersion = [string]$pkg.InstalledVersion; AvailableVersion = [string]$pkg.AvailableVersion }
    }

    $Script:WingetUpdateSummary.UpdatedApps = $updatedApps
    $Script:WingetUpdateSummary.RemainingApps = $remainingApps
    $Script:WingetUpdateSummary.UpdatedCount = $updatedApps.Count
    $Script:WingetUpdateSummary.RemainingCount = $remainingApps.Count
    $Script:WingetUpdateSummary.EndedAt = (Get-Date).ToString('o')
    $Script:WingetUpdateSummary.Message = "WinGet run finished. Updated=$($updatedApps.Count); StillPending=$($remainingApps.Count)."
    Write-AgentLog ("WinGet update summary: PendingBefore={0}; Updated={1}; StillPending={2}; UpdatedApps={3}" -f $before.Count, $updatedApps.Count, $remainingApps.Count, (@($updatedApps | ForEach-Object { $_.Id }) -join ', '))
}

function Invoke-WingetApplicationUpdatesCore {
    param(
        [Parameter(Mandatory)] [string]$WingetExe,
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] $Options
    )

    $wingetSettings = $Config.Winget

    if (-not [bool]$Options.OnlyApplyNMinusOne) {
        $upgradeArgs = [System.Collections.Generic.List[string]]::new()
        foreach ($item in @('upgrade','--all')) { [void]$upgradeArgs.Add($item) }
        foreach ($base in (Build-WingetBaseArgs -Settings $wingetSettings)) { [void]$upgradeArgs.Add($base) }
        Add-WingetUpgradeFlags -Args $upgradeArgs -Settings $wingetSettings

        $result = Invoke-ExternalCommand -FilePath $WingetExe -Arguments ([string[]]$upgradeArgs.ToArray()) -LogName 'winget-upgrade-all.log'
        Register-CommandResult -Result $result -Context 'winget upgrade --all' -TreatAsFailure $true
        return
    }

    Write-AgentLog 'WinGet third-party N-1 policy is enabled. Microsoft package IDs are upgraded to latest immediately; Windows Update and Microsoft Update are never delayed by N-1.' 'WARN'

    $discoveryArgs = [System.Collections.Generic.List[string]]::new()
    [void]$discoveryArgs.Add('upgrade')
    Add-WingetSourceIfNeeded -Args $discoveryArgs -Settings $wingetSettings -Source ''
    if ($wingetSettings -and $wingetSettings.PSObject.Properties.Name -contains 'AcceptSourceAgreements' -and [bool]$wingetSettings.AcceptSourceAgreements) { [void]$discoveryArgs.Add('--accept-source-agreements') }
    if ($wingetSettings -and $wingetSettings.PSObject.Properties.Name -contains 'DisableInteractivity' -and [bool]$wingetSettings.DisableInteractivity) { [void]$discoveryArgs.Add('--disable-interactivity') }
    Add-FlagIfEnabled -Args $discoveryArgs -Object $wingetSettings -PropertyName 'IncludeUnknown' -Flag '--include-unknown'
    Add-FlagIfEnabled -Args $discoveryArgs -Object $wingetSettings -PropertyName 'IncludePinned' -Flag '--include-pinned'

    $discover = Invoke-ExternalCommand -FilePath $WingetExe -Arguments ([string[]]$discoveryArgs.ToArray()) -LogName 'winget-upgrade-discovery.log'
    Register-CommandResult -Result $discover -Context 'winget upgrade discovery' -TreatAsFailure $true
    if ($discover.ExitCode -ne 0) { return }

    $packages = @(ConvertFrom-WingetUpgradeOutput -Path $discover.StdOutPath)
    if ($packages.Count -eq 0) {
        Write-AgentLog 'WinGet discovery found no application updates to process.'
        return
    }

    Write-AgentLog "WinGet discovery found $($packages.Count) application update candidate(s)."
    foreach ($pkg in $packages) {
        if ([string]::IsNullOrWhiteSpace([string]$pkg.Id)) { continue }
        $packageId = ([string]$pkg.Id).Trim()
        $safePackage = Get-SafeFileName $packageId
        $isMicrosoft = Test-WingetPackageIsMicrosoft -PackageId $packageId -Name ([string]$pkg.Name)

        $args = [System.Collections.Generic.List[string]]::new()
        foreach ($item in @('upgrade','--id',$packageId,'-e')) { [void]$args.Add($item) }
        foreach ($base in (Build-WingetBaseArgs -Settings $wingetSettings)) { [void]$args.Add($base) }
        Add-WingetSourceIfNeeded -Args $args -Settings $wingetSettings -Source ([string]$pkg.Source)
        Add-WingetUpgradeFlags -Args $args -Settings $wingetSettings

        if ($isMicrosoft) {
            Write-AgentLog "WinGet Microsoft package '$packageId' is exempt from third-party N-1 and will be upgraded to latest available version $($pkg.AvailableVersion)."
            $result = Invoke-ExternalCommand -FilePath $WingetExe -Arguments ([string[]]$args.ToArray()) -LogName "winget-upgrade-latest-$safePackage.log"
            Register-CommandResult -Result $result -Context "winget upgrade latest $packageId" -TreatAsFailure $true
            continue
        }

        $targetVersion = Get-WingetNMinusOneTargetVersion -WingetExe $WingetExe -PackageId $packageId -InstalledVersion ([string]$pkg.InstalledVersion) -AvailableVersion ([string]$pkg.AvailableVersion) -Settings $wingetSettings -Source ([string]$pkg.Source)
        if ([string]::IsNullOrWhiteSpace($targetVersion)) {
            Write-AgentLog "WinGet N-1: no eligible previous version found for third-party package '$packageId'. Installed=$($pkg.InstalledVersion); Latest=$($pkg.AvailableVersion). Package skipped." 'WARN'
            continue
        }

        if ((Compare-WingetVersionString -Left $targetVersion -Right ([string]$pkg.InstalledVersion)) -le 0) {
            Write-AgentLog "WinGet N-1: third-party package '$packageId' is already at or newer than target N-1 version $targetVersion. Installed=$($pkg.InstalledVersion); Latest=$($pkg.AvailableVersion)."
            continue
        }

        # WinGet pull-through cache mirror: try a LAN-cached install first for packages the admin has curated (Compliance.RequiredApps + CacheOnLan) when a proxy/cache node is selected this run.
        # ANY failure in this block falls through to the uncached upgrade below; the cache is a fast path, never a hard dependency.
        $cachedInstall = $null
        $selectedProxyUrl = [string]$Script:UpdateProxyTelemetry.SelectedProxyUrl
        if (-not [string]::IsNullOrWhiteSpace($selectedProxyUrl) -and (Test-WingetPackageCacheOnLanEligible -Config $Config -PackageId $packageId)) {
            $cachedInstall = Get-CachedWinGetInstaller -WingetExe $WingetExe -Config $Config -PackageId $packageId -TargetVersion $targetVersion -ProxyUrl $selectedProxyUrl -Settings $wingetSettings -Source ([string]$pkg.Source)
        }
        if ($cachedInstall) {
            Write-AgentLog "WinGet N-1: installing third-party package '$packageId' $targetVersion from the LAN cache mirror instead of a direct download."
            try {
                $installOverride = Get-PinnedInstallerArgumentOverride -Settings (Get-PackageInstallSettings -Config $Config) -PackageId $packageId
                $result = Invoke-PinnedInstaller -PackageId $packageId -LocalInstallerPath $cachedInstall.LocalPath -InstallerType $cachedInstall.InstallerType -SilentArgumentOverride $installOverride -OverrideSource 'the PackageInstall.SilentArguments override in local config'
                if ($null -eq $result) {
                    # A refusal, with its reason already logged. It does not fall through to the direct upgrade below (the `continue` after this block is unconditional): the bytes were pinned and verified, and installing whatever the default source offers under this id would substitute a different package.
                    Write-AgentLog "WinGet N-1: '$packageId' was mirrored and verified but could not be installed unattended; left at its current version." 'WARN'
                } else {
                    Register-CommandResult -Result $result -Context "pinned install (cached) N-1 $packageId" -TreatAsFailure $true
                }
            } finally {
                # Drop the mirrored installer the moment its install attempt is over, pass or fail.
                Remove-Item -LiteralPath $cachedInstall.LocalPath -Force -ErrorAction SilentlyContinue
            }
            continue
        }

        [void]$args.Add('--version')
        [void]$args.Add($targetVersion)
        Write-AgentLog "WinGet N-1: upgrading third-party package '$packageId' from $($pkg.InstalledVersion) to N-1 version $targetVersion. Latest available is $($pkg.AvailableVersion)."
        $result = Invoke-ExternalCommand -FilePath $WingetExe -Arguments ([string[]]$args.ToArray()) -LogName "winget-upgrade-nminusone-$safePackage.log"
        Register-CommandResult -Result $result -Context "winget upgrade N-1 $packageId" -TreatAsFailure $true
    }
}

function Get-WindowsUpdateTimeoutSeconds {
    param([Parameter(Mandatory)] $Options)

    return ConvertTo-BoundedInt -Value $Options.WindowsUpdateTimeoutSeconds -Default 7200 -Minimum 300 -Maximum 86400
}

function Wait-WindowsUpdateJob {
    param(
        [Parameter(Mandatory)] $Job,
        [Parameter(Mandatory)] [int]$TimeoutSeconds,
        [Parameter(Mandatory)] [string]$Label
    )

    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    while (-not [bool]$Job.IsCompleted) {
        if ($stopwatch.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
            try { $Job.RequestAbort() } catch { }
            throw "$Label timed out after $TimeoutSeconds seconds."
        }
        Start-Sleep -Milliseconds 500
    }
}

function Test-WindowsUpdateIsFirmware {
    # UEFI/BIOS firmware reaches Windows Update as a *driver package* -- an INF
    # plus a firmware image handed to the UEFI UpdateCapsule function -- so it
    # carries the same WUA Type='Driver' as an ordinary device driver and is
    # admitted by exactly the same filter. That is not a categorisation nicety:
    # a firmware flash is the only endpoint operation that can leave hardware
    # unbootable, and it wants BitLocker suspended and AC power confirmed
    # first, neither of which a patch phase arranges.
    #
    # Three independent signals, because none of them is documented to hold
    # across every OEM: the driver package's INF class (firmware packages
    # declare Class=Firmware), the update's own categories, and the title. Any
    # match counts. The bias is deliberately toward classifying as firmware and
    # skipping -- wrongly skipping costs a deferred driver, which is logged and
    # recoverable, while wrongly flashing can cost the machine.
    param([Parameter(Mandatory)]$Update)
    $driverClass = ''
    try { $driverClass = [string]$Update.DriverClass } catch { $driverClass = '' }
    if ($driverClass -and $driverClass.Trim().ToLowerInvariant() -eq 'firmware') { return $true }
    try {
        foreach ($category in @($Update.Categories)) {
            $categoryName = ''
            try { $categoryName = [string]$category.Name } catch { $categoryName = '' }
            if ($categoryName -and $categoryName -match '(?i)firmware') { return $true }
        }
    } catch { }
    $title = ''
    try { $title = [string]$Update.Title } catch { $title = '' }
    if ($title -match '(?i)\b(firmware|bios|uefi)\b') { return $true }
    return $false
}

function Invoke-WindowsUpdatePhase {
    param(
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] [bool]$UseMicrosoftUpdate,
        [Parameter(Mandatory)] [string]$Mode,
        [Parameter(Mandatory)] [string]$Label,
        [Parameter(Mandatory)] $Options
    )

    if ([string]::IsNullOrWhiteSpace($Mode)) { $Mode = 'Disabled' }
    $normalizedMode = ([string]$Mode).Trim().ToLowerInvariant()
    if ($normalizedMode -in @('disabled','off','false','none')) {
        Write-AgentLog "$Label update phase is disabled by UpdateOptions."
        return
    }
    if ($normalizedMode -notin @('scanonly','scan','install')) {
        Write-AgentLog "$Label update phase has unsupported mode '$Mode'; skipping." 'WARN'
        return
    }

    $criteria = "IsInstalled=0 and IsHidden=0"
    # Dropping the Type filter admits driver updates and, because OEM firmware ships as a driver package, firmware/BIOS updates with it. Those are filtered separately below by IncludeFirmware.
    if (-not [bool]$Options.IncludeDrivers) { $criteria += " and Type='Software'" }
    $wuTimeout = Get-WindowsUpdateTimeoutSeconds -Options $Options

    try {
        $session = New-Object -ComObject 'Microsoft.Update.Session'
        $searcher = $session.CreateUpdateSearcher()
        if ($UseMicrosoftUpdate) {
            try {
                # Microsoft Update service GUID. This includes Microsoft products such as Office when Microsoft Update is registered/enabled on the endpoint.
                $searcher.ServerSelection = 3
                $searcher.ServiceID = '7971f918-a847-4430-9279-4a52d1efe18d'
            } catch {
                Write-AgentLog "${Label}: could not select Microsoft Update service. The endpoint may not have Microsoft Update registered. $($_.Exception.Message)" 'WARN'
            }
        }

        Write-AgentLog "${Label}: scanning with criteria: $criteria"
        $searchJob = $searcher.BeginSearch($criteria, $null, $null)
        Wait-WindowsUpdateJob -Job $searchJob -TimeoutSeconds $wuTimeout -Label "${Label} search"
        $searchResult = $searcher.EndSearch($searchJob)
        $updates = New-Object -ComObject 'Microsoft.Update.UpdateColl'
        $available = @($searchResult.Updates)
        foreach ($update in $available) {
            $title = ''
            try { $title = [string]$update.Title } catch { $title = '<unknown update>' }
            $identityKey = ''
            try { $identityKey = '{0}:{1}' -f $update.Identity.UpdateID, $update.Identity.RevisionNumber } catch { $identityKey = $title }
            if (-not $Script:WindowsUpdateSeenIds) { $Script:WindowsUpdateSeenIds = @{} }
            if ($Script:WindowsUpdateSeenIds.ContainsKey($identityKey)) {
                Write-AgentLog "${Label}: skipping duplicate update already seen in another update phase. Title=$title"
                continue
            }
            # MaxUpdatesPerRun is a whole-run change-control cap ("Max Updates Per Run"), not a per-phase one: WindowsUpdateSeenIds and this counter are script-scoped and shared across the Windows Update and Microsoft Update phases (reset once per run in Invoke-ConfiguredWindowsUpdates).
            if ([int]$Options.MaxUpdatesPerRun -gt 0 -and [int]$Script:WindowsUpdateTotalSelected -ge [int]$Options.MaxUpdatesPerRun) {
                Write-AgentLog "${Label}: MaxUpdatesPerRun reached for this run. Remaining updates will be left for a future run." 'WARN'
                break
            }
            if ((-not [bool]$Options.IncludeFirmware) -and (Test-WindowsUpdateIsFirmware -Update $update)) {
                Write-AgentLog "${Label}: skipping a firmware/BIOS update because UpdateOptions.IncludeFirmware is disabled. A firmware flash needs BitLocker suspended and AC power confirmed first, which this patch phase does not arrange. Title=$title" 'WARN'
                $Script:WindowsUpdateSeenIds[$identityKey] = $true
                continue
            }
            $eulaRequired = $false
            try { $eulaRequired = (-not [bool]$update.EulaAccepted) } catch { $eulaRequired = $false }
            [void]$updates.Add($update)
            $Script:WindowsUpdateSeenIds[$identityKey] = $true
            $Script:WindowsUpdateTotalSelected = [int]$Script:WindowsUpdateTotalSelected + 1
            if ($eulaRequired) {
                Write-AgentLog "${Label}: selected update requires EULA acceptance before install: $title"
            } else {
                Write-AgentLog "${Label}: selected update: $title"
            }
        }

        if ($updates.Count -eq 0) {
            Write-AgentLog "${Label}: no applicable updates selected."
            return
        }

        if ($normalizedMode -in @('scanonly','scan')) {
            Write-AgentLog "${Label}: ScanOnly mode selected $($updates.Count) update(s); no download/install or EULA acceptance was attempted."
            return
        }

        if ($DryRun) {
            Write-AgentLog "DRY RUN: would download/install $($updates.Count) $Label update(s). No EULA acceptance was attempted."
            return
        }

        for ($updateIndex = 0; $updateIndex -lt $updates.Count; $updateIndex++) {
            $update = $updates.Item($updateIndex)
            $title = ''
            try { $title = [string]$update.Title } catch { $title = '<unknown update>' }
            try {
                if (-not [bool]$update.EulaAccepted) {
                    Write-AgentLog "${Label}: accepting EULA before install: $title"
                    $update.AcceptEula()
                }
            } catch {
                Write-AgentLog "${Label}: could not accept EULA for update '$title': $($_.Exception.Message)" 'WARN'
            }
        }

        $downloader = $session.CreateUpdateDownloader()
        $downloader.Updates = $updates
        $downloadJob = $downloader.BeginDownload($null, $null, $null)
        Wait-WindowsUpdateJob -Job $downloadJob -TimeoutSeconds $wuTimeout -Label "${Label} download"
        $downloadResult = $downloader.EndDownload($downloadJob)
        Write-AgentLog "${Label}: download completed. ResultCode=$($downloadResult.ResultCode)"

        $installer = $session.CreateUpdateInstaller()
        $installer.Updates = $updates
        $installer.ForceQuiet = $true
        if ($installer.PSObject.Properties.Name -contains 'AllowSourcePrompts') { $installer.AllowSourcePrompts = $false }
        $installJob = $installer.BeginInstall($null, $null, $null)
        Wait-WindowsUpdateJob -Job $installJob -TimeoutSeconds $wuTimeout -Label "${Label} install"
        $installResult = $installer.EndInstall($installJob)
        Write-AgentLog "${Label}: install completed. ResultCode=$($installResult.ResultCode); RebootRequired=$($installResult.RebootRequired)"
        if ($installResult.RebootRequired) {
            $Script:RebootRequired = $true
            if (-not [bool]$Options.AutoReboot) { Write-AgentLog "${Label}: reboot required, but UpdateOptions.AutoReboot is disabled. Report-only." 'WARN' }
        }
    } catch {
        $msg = "$Label update phase failed: $($_.Exception.Message)"
        if ([bool]$Options.TreatWindowsUpdateFailuresAsFatal) { throw $msg }
        Write-AgentLog $msg 'ERROR'
    }
}

function Invoke-ConfiguredWindowsUpdates {
    param([Parameter(Mandatory)] $Config)

    $options = Get-UpdateOptions -Config $Config
    $Script:WindowsUpdateSeenIds = @{}
    $Script:WindowsUpdateTotalSelected = 0

    if (-not [bool]$options.Enabled) {
        Write-AgentLog 'UpdateOptions.Enabled is false; skipping Windows Update and Microsoft Update phases.' 'WARN'
        return
    }

    if ([bool]$options.PatchWindowsUpdate) {
        Invoke-WindowsUpdatePhase -Config $Config -UseMicrosoftUpdate:$false -Mode ([string]$options.WindowsUpdateMode) -Label 'Windows Update' -Options $options
    } else {
        Write-AgentLog 'Windows Update patching is disabled by UpdateOptions.PatchWindowsUpdate.'
    }

    if ([bool]$options.PatchOtherMicrosoftSoftware) {
        Invoke-WindowsUpdatePhase -Config $Config -UseMicrosoftUpdate:$true -Mode ([string]$options.OtherMicrosoftSoftwareMode) -Label 'Microsoft Update' -Options $options
    } else {
        Write-AgentLog 'Other Microsoft software patching is disabled by UpdateOptions.PatchOtherMicrosoftSoftware.'
    }

    if ([bool]$options.OnlyApplyNMinusOne -or [int]$options.MinimumPatchAgeDays -gt 0) {
        Write-AgentLog 'N-1/minimum-age settings are intentionally ignored by Windows Update and Microsoft Update. Microsoft/OS updates are selected as soon as they are available.' 'WARN'
    }
}

function Get-UserPromptStatePath {
    param(
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] [string]$LocalRoot
    )
    # User deferral/update state is stored under HKLM Policies so standard users cannot reset skip counters or bypass patching by editing files.
    return 'HKLM:\Software\Policies\EndpointOps'
}

function Read-UserPromptStateRegistry {
    param([string]$Path = 'HKLM:\Software\Policies\EndpointOps')
    if (-not (Test-Path -LiteralPath $Path)) { return [pscustomobject]@{} }
    try {
        return (Get-ItemProperty -LiteralPath $Path -ErrorAction Stop)
    } catch {
        Write-AgentLog "Could not read user prompt policy state at $Path`: $($_.Exception.Message)" 'WARN'
        return [pscustomobject]@{}
    }
}

function Test-PSObjectHasProperty {
    # Read-UserPromptStateRegistry returns an empty [pscustomobject]@{} when the policy key has not been written yet. Under Set-StrictMode -Version Latest, dotting .PSObject.Properties.Name/.Count on a zero-property object throws, so a plain foreach is used to avoid the member-enumeration path.
    param($InputObject, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $InputObject) { return $false }
    foreach ($prop in $InputObject.PSObject.Properties) { if ($prop.Name -eq $Name) { return $true } }
    return $false
}

function Write-UserPromptStateRegistry {
    param(
        [System.Collections.IDictionary]$State,
        [string]$Path = 'HKLM:\Software\Policies\EndpointOps'
    )
    if ($DryRun) { return }
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    foreach ($key in $State.Keys) {
        $value = $State[$key]
        if ($null -eq $value) { $value = '' }
        if ($value -is [int] -or $value -is [bool]) {
            New-ItemProperty -LiteralPath $Path -Name $key -Value ([int]$value) -PropertyType DWord -Force | Out-Null
        } else {
            New-ItemProperty -LiteralPath $Path -Name $key -Value ([string]$value) -PropertyType String -Force | Out-Null
        }
    }
}


function Assert-ManualUpdateThrottle {
    <#
    Throws when an UpdateNow request must be refused by TrayCompanion.MinimumMinutesBetweenManualRuns, and returns quietly when it may proceed.
    #>
    param(
        $Tray,
        $Existing,
        [Parameter(Mandatory)][string]$StatePath
    )

    $minManualMinutes = Get-UserPromptInt -Prompt $Tray -Name 'MinimumMinutesBetweenManualRuns' -Default 60
    if ($minManualMinutes -lt 0) { $minManualMinutes = 0 }
    if (-not ((Test-PSObjectHasProperty -InputObject $Existing -Name 'LastManualUpdateRequestProcessedAt') -and -not [string]::IsNullOrWhiteSpace([string]$Existing.LastManualUpdateRequestProcessedAt))) {
        # No prior request recorded: the genuine first-run case, nothing to throttle.
        return
    }

    $lastManual = $null
    try {
        $lastManual = ConvertTo-InvariantDateTime -Value ([string]$Existing.LastManualUpdateRequestProcessedAt)
    } catch {
        # An unparseable LastManualUpdateRequestProcessedAt is read as "one just happened", the only interpretation that cannot be used to bypass the limit.
        # The stored value is repaired before denying, because the state registry is only written on the caller's success path and a permanently unparseable value would lock UpdateNow out of this endpoint for good. Repairing bounds the denial to one throttle window. Write-UserPromptStateRegistry writes only the keys it is given, so the rest of the state is untouched.
        if ($minManualMinutes -gt 0) {
            Write-AgentLog "MinimumMinutesBetweenManualRuns throttle could not evaluate the prior manual-request timestamp; denying this request and resetting the stored timestamp: $($_.Exception.Message)" 'WARN'
            Write-UserPromptStateRegistry -State ([ordered]@{ LastManualUpdateRequestProcessedAt = (Get-Date).ToString('o') }) -Path $StatePath
            throw "Manual update request rejected because the prior manual-request timestamp could not be evaluated, so TrayCompanion.MinimumMinutesBetweenManualRuns=$minManualMinutes cannot be verified. The stored timestamp has been reset; a new request will be accepted after that interval."
        }
        # With the throttle disabled there is nothing to verify, so an
        # unparseable timestamp is not a reason to refuse.
        Write-AgentLog "Prior manual-request timestamp is unparseable, but MinimumMinutesBetweenManualRuns=0 so no throttle applies: $($_.Exception.Message)" 'WARN'
        return
    }

    if ($minManualMinutes -gt 0 -and $lastManual.ToUniversalTime() -gt (Get-Date).ToUniversalTime().AddMinutes(-1 * $minManualMinutes)) {
        throw "Manual update request rejected because TrayCompanion.MinimumMinutesBetweenManualRuns=$minManualMinutes."
    }
}

function Get-UserPromptRequestQueuePath {
    param(
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][string]$LocalRoot
    )
    if ($Config.PSObject.Properties.Name -contains 'UserPrompt' -and $Config.UserPrompt -and $Config.UserPrompt.PSObject.Properties.Name -contains 'RequestQueuePath' -and -not [string]::IsNullOrWhiteSpace([string]$Config.UserPrompt.RequestQueuePath)) {
        return [Environment]::ExpandEnvironmentVariables([string]$Config.UserPrompt.RequestQueuePath)
    }
    return (Join-Path $LocalRoot 'UserPromptRequests')
}


function Get-EndpointCurrentStatusPath {
    param(
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][string]$LocalRoot
    )
    $stateRoot = Join-Path $LocalRoot 'State'
    return (Join-Path $stateRoot 'current-status.json')
}

function Write-EndpointCurrentStatus {
    param(
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][string]$LocalRoot,
        [Parameter(Mandatory)][string]$LastResult,
        [bool]$CurrentlyRunning = $false
    )
    if ($DryRun) { return }
    try {
        $statusPath = Get-EndpointCurrentStatusPath -Config $Config -LocalRoot $LocalRoot
        $statusDir = Split-Path -Parent $statusPath
        if (-not (Test-Path -LiteralPath $statusDir)) { New-Item -Path $statusDir -ItemType Directory -Force | Out-Null }
        $previous = $null
        if (Test-Path -LiteralPath $statusPath) {
            try { $previous = Get-Content -LiteralPath $statusPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $previous = $null }
        }
        $lastSuccess = ''
        if ($previous -and $previous.PSObject.Properties.Name -contains 'LastSuccessfulUpdateAt') { $lastSuccess = [string]$previous.LastSuccessfulUpdateAt }
        $now = (Get-Date).ToString('o')
        if ($LastResult -eq 'Success' -and -not $ProcessUserPromptRequestsOnly) { $lastSuccess = $now }
        $promptState = Read-UserPromptStateRegistry -Path (Get-UserPromptStatePath -Config $Config -LocalRoot $LocalRoot)
        $deferredUntil = ''
        if ($promptState -and (Test-PSObjectHasProperty -InputObject $promptState -Name 'DeferredUntil')) { $deferredUntil = [string]$promptState.DeferredUntil }
        $status = [ordered]@{
            ComputerName = $Script:ComputerName
            MachineGuid = (Get-EnterpriseMachineGuid)
            ToolkitVersion = $Script:ToolkitVersion
            LastRunStart = $Script:RunStart.ToString('o')
            LastRunEnd = if ($CurrentlyRunning) { '' } else { $now }
            LastExitCode = if ($CurrentlyRunning) { '' } else { $Script:ExitCode }
            LastResult = $LastResult
            LastSuccessfulUpdateAt = $lastSuccess
            RebootRequired = [bool]$Script:RebootRequired
            CurrentlyRunning = [bool]$CurrentlyRunning
            DeferredUntil = $deferredUntil
            NextScheduledRun = ''
            RunLogFolder = $Script:RunLogFolder
            UpdateProxyCache = $Script:UpdateProxyTelemetry
            InstalledArtifactIntegrity = $Script:InstalledArtifactIntegrity
            UpdatedAt = $now
        }
        $status | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $statusPath -Encoding UTF8
        Write-AgentLog "Endpoint current status updated: $statusPath"
    } catch {
        Write-AgentLog "Could not write endpoint current status file: $($_.Exception.Message)" 'WARN'
    }
}


function Get-UserPromptInt {
    param($Prompt, [string]$Name, [int]$Default)
    if ($Prompt -and $Prompt.PSObject.Properties.Name -contains $Name -and $null -ne $Prompt.$Name -and -not [string]::IsNullOrWhiteSpace([string]$Prompt.$Name)) {
        try { return [int]$Prompt.$Name } catch { return $Default }
    }
    return $Default
}

function Get-UserPromptBool {
    param($Prompt, [string]$Name, [bool]$Default)
    if ($Prompt -and $Prompt.PSObject.Properties.Name -contains $Name -and $null -ne $Prompt.$Name) {
        try { return [bool]$Prompt.$Name } catch { return $Default }
    }
    return $Default
}

function New-ClampedUserDeferral {
    param(
        [Parameter(Mandatory)]$Prompt,
        [Parameter(Mandatory)][string]$Choice,
        [datetime]$RequestedUntil
    )
    $now = Get-Date
    $postponeMinutes = Get-UserPromptInt -Prompt $Prompt -Name 'PostponeMinutes' -Default 240
    if ($postponeMinutes -lt 5) { $postponeMinutes = 5 }
    $maxDeferralMinutes = Get-UserPromptInt -Prompt $Prompt -Name 'MaxDeferralMinutes' -Default 10080
    if ($postponeMinutes -gt $maxDeferralMinutes) {
        # The ceiling is the ceiling: a PostponeMinutes larger than the configured MaxDeferralMinutes yields to it.
        Write-AgentLog "UserPrompt.PostponeMinutes=$postponeMinutes exceeds UserPrompt.MaxDeferralMinutes=$maxDeferralMinutes; clamping each Postpone to the configured ceiling. Raise MaxDeferralMinutes if the longer deferral was intended." 'WARN'
        $postponeMinutes = $maxDeferralMinutes
    }
    $minUntil = $now.AddMinutes(5)
    $maxUntil = $now.AddMinutes($maxDeferralMinutes)
    if ($Choice -eq 'Postpone') {
        $target = $now.AddMinutes($postponeMinutes)
        # The ceiling applies to every deferral path, not only the
        # operator-picked time the else-branch clamps.
        if ($target -gt $maxUntil) { $target = $maxUntil }
    } else {
        $target = $RequestedUntil
        if ($target -lt $minUntil) { $target = $minUntil }
        if ($target -gt $maxUntil) { $target = $maxUntil }
    }
    return $target
}

function Add-UpdaterOneShotTriggerElevated {
    param($Config, [datetime]$RunAt)
    if ($DryRun) { Write-AgentLog "DRY RUN: would create a separate updater one-shot task at $($RunAt.ToString('o'))."; return }
    $prompt = $Config.UserPrompt
    $enabled = Get-UserPromptBool -Prompt $prompt -Name 'BestEffortRescheduleTask' -Default $false
    if (-not $enabled) { return }

    $taskName = [string](Get-ObjectPropertyValue -Object $prompt -Names @('UpdaterTaskName') -Default $Config.ScheduledTask.TaskName)
    $taskPath = [string](Get-ObjectPropertyValue -Object $prompt -Names @('UpdaterTaskPath') -Default $Config.ScheduledTask.TaskPath)
    if ([string]::IsNullOrWhiteSpace($taskName)) { throw 'UserPrompt.UpdaterTaskName is blank.' }
    if ([string]::IsNullOrWhiteSpace($taskPath)) { $taskPath = '\' }

    Import-Module ScheduledTasks -ErrorAction Stop
    $sourceTask = Get-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction Stop

    # Do not mutate the recurring updater task. Create a separate, bounded one-shot task
    # that reuses the main updater action/principal. This prevents accidental loss of
    # recurring triggers and makes cleanup deterministic.
    $prefix = ($taskName + '-OneShot-')
    $now = Get-Date
    $cleanupBefore = $now.AddDays(-7)
    Get-ScheduledTask -TaskPath $taskPath -ErrorAction SilentlyContinue |
        Where-Object { $_.TaskName -like ($prefix + '*') } |
        ForEach-Object {
            $remove = $false
            foreach ($tr in @($_.Triggers)) {
                try { if ($tr.StartBoundary -and ([datetime]$tr.StartBoundary) -lt $cleanupBefore) { $remove = $true } }
                catch { }
            }
            if ($remove) {
                try {
                    Unregister-ScheduledTask -TaskPath $taskPath -TaskName $_.TaskName -Confirm:$false -ErrorAction Stop
                    Write-AgentLog "Removed expired EndpointOps one-shot task: $taskPath$($_.TaskName)"
                } catch {
                    Write-AgentLog "Could not remove expired one-shot task $($_.TaskName): $($_.Exception.Message)" 'WARN'
                }
            }
        }

    $safeStamp = $RunAt.ToString('yyyyMMddHHmmss')
    $oneShotName = ($prefix + $safeStamp)
    if ($oneShotName.Length -gt 238) { $oneShotName = $oneShotName.Substring(0,238) }
    $oneTime = New-ScheduledTaskTrigger -Once -At $RunAt
    $settings = New-ScheduledTaskSettingsSet -Compatibility Win8 -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

    $params = @{
        TaskPath = $taskPath
        TaskName = $oneShotName
        Action = $sourceTask.Actions
        Trigger = $oneTime
        Principal = $sourceTask.Principal
        Settings = $settings
        Description = "EndpointOps temporary one-shot run requested by validated user prompt policy. Main recurring updater task is not modified."
        Force = $true
    }
    Register-ScheduledTask @params | Out-Null
    Write-AgentLog "Created separate elevated one-shot updater task $taskPath$oneShotName for $($RunAt.ToString('o')). Main recurring task was not modified."
}

function Get-SafeLogValue {
    # Everything in a request file is attacker-controlled: the queue is writable by any local standard user by design. A value interpolated raw into this audit log could inject convincing extra lines (a forged timestamp and level), so fields that reach a log or exception message pass through here. Choice is already checked against an allowlist.
    # Control characters are replaced rather than stripped, so a tampered value still shows that something was removed.
    param($Value, [int]$MaxLength = 128)
    if ($null -eq $Value) { return '' }
    $text = [string]$Value
    $text = [regex]::Replace($text, '[\p{Cc}\p{Cf}]', '?')
    if ($text.Length -gt $MaxLength) { $text = $text.Substring(0, $MaxLength) + '...(truncated)' }
    return $text
}

function Update-InteractiveUserSidCache {
    # Populates $Script:InteractiveUserSids rather than returning it: a function that RETURNS a collection is unrolled by PowerShell, so an empty HashSet comes back as $null and a one-element one as a bare string, whose .Contains() is a SUBSTRING test.
    # Enumerated once per run and cached, since it costs a WMI round trip that cannot change meaningfully within one run.
    # LogonType 2 (Interactive), 10 (RemoteInteractive) and 11 (CachedInteractive) are the console, RDP and cached-credential logons a prompt can actually have been shown in. Service (5), network (3) and batch (4) logons are excluded. HKEY_USERS is not used: a loaded hive does not mean an interactive logon, and service SIDs show up there.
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
        Write-AgentLog "Could not enumerate interactive logon sessions: $($_.Exception.Message)" 'ERROR'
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
        Write-AgentLog "Could not read the owner of ${Path}: $($_.Exception.Message)" 'WARN'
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
    # Binds a queued request to the account that actually wrote it. The queue is writable by any local standard user, and ComputerName, Source and Choice are all user-writable, so without an owner check any local account could consume the postpone budget or force an update run without the prompted user being involved.
    # An HMAC would not help: the tray and the prompt run unelevated in the user's own session, so any key they can read to sign a request, that user can read to forge one. The file owner is enforced by the kernel and cannot be set to another principal.
    # This is a separate implementation from the Standard processor's because both ship as standalone signed scripts with no module between them.
    param($Request, [System.IO.FileInfo]$RequestFile, [string]$Choice)

    $ownerSid = Get-FileOwnerSid -Path $RequestFile.FullName
    if ([string]::IsNullOrWhiteSpace($ownerSid)) { throw 'Could not determine the request file owner.' }
    if ($ownerSid -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')) {
        throw "Request file is owned by a service account ($ownerSid), not an interactive user."
    }

    # A request may not claim to be somebody else's. UserName is recorded as the audit trail of who chose what, and an unchecked claim makes that trail worthless.
    $claimed = ''
    if ((Test-PSObjectHasProperty -InputObject $Request -Name 'UserName') -and $null -ne $Request.UserName) { $claimed = [string]$Request.UserName }
    if (-not [string]::IsNullOrWhiteSpace($claimed)) {
        $claimedSid = Resolve-AccountSid -Account $claimed
        if ([string]::IsNullOrWhiteSpace($claimedSid)) {
            Write-AgentLog "Request claims UserName '$(Get-SafeLogValue -Value $claimed)', which does not resolve to an account on this machine. Proceeding on the file owner ($ownerSid), which is authoritative." 'WARN'
        } elseif ($claimedSid -ne $ownerSid) {
            throw "Request claims UserName '$(Get-SafeLogValue -Value $claimed)' ($claimedSid) but was written by $ownerSid."
        }
    }

    $ownerIsInteractive = Test-InteractiveUserSid -Sid $ownerSid
    if ($Script:InteractiveSessionLookupFailed) {
        # Asymmetric on purpose. Refusing everything would drop a real user's
        # approval and leave the endpoint unpatched, which is the same harm the
        # check exists to prevent. So a choice that LEADS to patching is allowed
        # with a warning, and only a choice that SUPPRESSES patching is refused
        # when its authorship cannot be established.
        if ($Choice -in @('Postpone', 'PickDateTime')) {
            throw "Cannot verify interactive logon sessions, so a '$Choice' request that would suppress updates is refused."
        }
        Write-AgentLog "Cannot verify interactive logon sessions; allowing '$Choice' from $ownerSid because it leads to patching rather than suppressing it." 'WARN'
        return $ownerSid
    }

    if (-not $ownerIsInteractive) {
        if ($Choice -in @('Postpone', 'PickDateTime')) {
            throw "Request was written by $ownerSid, which has no interactive logon session, so a '$Choice' request that would suppress updates is refused."
        }
        Write-AgentLog "Request was written by $ownerSid, which has no interactive logon session; allowing '$Choice' because it leads to patching rather than suppressing it." 'WARN'
    }
    return $ownerSid
}

function Process-UserPromptRequests {
    param(
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][string]$LocalRoot
    )
    if (-not ($Config.PSObject.Properties.Name -contains 'UserPrompt') -or -not $Config.UserPrompt) { return }
    $prompt = $Config.UserPrompt
    $enabled = Get-UserPromptBool -Prompt $prompt -Name 'Enabled' -Default $false
    $trayEnabled = $false
    if ($Config.PSObject.Properties.Name -contains 'TrayCompanion' -and $Config.TrayCompanion) { $trayEnabled = Get-UserPromptBool -Prompt $Config.TrayCompanion -Name 'Enabled' -Default $false }
    if (-not $enabled -and -not $trayEnabled) { return }

    $queue = Get-UserPromptRequestQueuePath -Config $Config -LocalRoot $LocalRoot
    if (-not (Test-Path -LiteralPath $queue)) {
        if ($ProcessUserPromptRequestsOnly) { $Script:SuppressCentralLogPublish = $true }
        return
    }

    $statePath = Get-UserPromptStatePath -Config $Config -LocalRoot $LocalRoot
    $maxSkips = Get-UserPromptInt -Prompt $prompt -Name 'MaxSkips' -Default 2
    $countPick = Get-UserPromptBool -Prompt $prompt -Name 'CountPickDateTimeAsSkip' -Default $true
    $allowPick = Get-UserPromptBool -Prompt $prompt -Name 'AllowPickDateTime' -Default $true
    $maxRequestAgeMinutes = Get-UserPromptInt -Prompt $prompt -Name 'MaxRequestAgeMinutes' -Default 1440
    if ($maxRequestAgeMinutes -lt 5) { $maxRequestAgeMinutes = 5 }
    $maxRequestsPerRun = Get-UserPromptInt -Prompt $prompt -Name 'MaxRequestsPerRun' -Default 20
    if ($maxRequestsPerRun -lt 1) { $maxRequestsPerRun = 1 }
    if ($maxRequestsPerRun -gt 100) { $maxRequestsPerRun = 100 }

    $cutoffUtc = (Get-Date).ToUniversalTime().AddMinutes(-1 * $maxRequestAgeMinutes)
    $badRequests = @(Get-ChildItem -LiteralPath $queue -Filter '*.json.bad' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -lt $cutoffUtc })
    foreach ($bad in $badRequests) {
        Write-AgentLog "Removing stale bad user prompt request older than $maxRequestAgeMinutes minute(s): $($bad.Name)" 'WARN'
        Remove-Item -LiteralPath $bad.FullName -Force -ErrorAction SilentlyContinue
        if ($Script:UserPromptRequestSummary.Contains('BadRemoved')) { $Script:UserPromptRequestSummary.BadRemoved++ }
    }
    $allRequests = @(Get-ChildItem -LiteralPath $queue -Filter '*.json' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc)
    $Script:UserPromptRequestSummary.Found += $allRequests.Count
    foreach ($stale in @($allRequests | Where-Object { $_.LastWriteTimeUtc -lt $cutoffUtc })) {
        Write-AgentLog "Removing stale user prompt request older than $maxRequestAgeMinutes minute(s): $($stale.Name)" 'WARN'
        Remove-Item -LiteralPath $stale.FullName -Force -ErrorAction SilentlyContinue
        $Script:UserPromptRequestSummary.StaleRemoved++
    }
    $requests = @($allRequests | Where-Object { $_.LastWriteTimeUtc -ge $cutoffUtc } | Select-Object -First $maxRequestsPerRun)
    $excess = @($allRequests | Where-Object { $_.LastWriteTimeUtc -ge $cutoffUtc } | Select-Object -Skip $maxRequestsPerRun)
    foreach ($extra in $excess) {
        Write-AgentLog "Dropping excess user prompt request due to MaxRequestsPerRun=${maxRequestsPerRun}: $($extra.Name)" 'WARN'
        Remove-Item -LiteralPath $extra.FullName -Force -ErrorAction SilentlyContinue
        $Script:UserPromptRequestSummary.ExcessDropped++
    }
    if ($requests.Count -eq 0) {
        if ($ProcessUserPromptRequestsOnly -and $Script:UserPromptRequestSummary.Found -eq 0 -and $Script:UserPromptRequestSummary.StaleRemoved -eq 0 -and $Script:UserPromptRequestSummary.ExcessDropped -eq 0) {
            $Script:SuppressCentralLogPublish = $true
            Write-AgentLog 'No queued user prompt requests found. Suppressing central log publication for this no-op request-processor run.'
        }
        return
    }
    Write-AgentLog "Processing $($requests.Count) queued user prompt request(s) from $queue. Requests are treated as untrusted input."

    foreach ($requestFile in $requests) {
        try {
            if ($requestFile.Length -gt 8192) { throw 'Request file is too large.' }
            $raw = Get-Content -LiteralPath $requestFile.FullName -Raw -Encoding UTF8
            $request = $raw | ConvertFrom-Json
            if (-not ($request.PSObject.Properties.Name -contains 'SchemaVersion') -or [string]::IsNullOrWhiteSpace([string]$request.SchemaVersion)) { throw 'Request missing SchemaVersion.' }
            if ([string]$request.SchemaVersion -notmatch $Script:PromptRequestSchemaVersionPattern) { throw "Unsupported request SchemaVersion '$(Get-SafeLogValue -Value $request.SchemaVersion)'." }
            if (-not ($request.PSObject.Properties.Name -contains 'Source')) { throw 'Unsupported or missing request source.' }
            $requestSource = ([string]$request.Source).Trim()
            if ($requestSource -notin @('EndpointOpsUserPrompt','EndpointOpsTray')) { throw "Unsupported request source '$(Get-SafeLogValue -Value $requestSource)'." }
            if ($requestSource -eq 'EndpointOpsTray') {
                $tray = $null
                if ($Config.PSObject.Properties.Name -contains 'TrayCompanion') { $tray = $Config.TrayCompanion }
                if (-not $tray -or -not (Get-UserPromptBool -Prompt $tray -Name 'Enabled' -Default $false)) { throw 'Tray request rejected because TrayCompanion.Enabled=false.' }
                if (-not (Get-UserPromptBool -Prompt $tray -Name 'AllowManualUpdate' -Default $false)) { throw 'Tray request rejected because TrayCompanion.AllowManualUpdate=false.' }
                if (-not (Get-UserPromptBool -Prompt $tray -Name 'AllowStandardUsersToRequestUpdate' -Default $true)) { throw 'Tray request rejected because TrayCompanion.AllowStandardUsersToRequestUpdate=false.' }
            }
            if (-not ($request.PSObject.Properties.Name -contains 'ComputerName') -or [string]::IsNullOrWhiteSpace([string]$request.ComputerName)) { throw 'Request missing ComputerName.' }
            if (([string]$request.ComputerName) -ne $env:COMPUTERNAME) {
                Write-AgentLog "Ignoring prompt request for another computer: $($requestFile.Name)" 'WARN'
                $Script:UserPromptRequestSummary.Rejected++
                Remove-Item -LiteralPath $requestFile.FullName -Force -ErrorAction SilentlyContinue
                continue
            }
            if ($request.PSObject.Properties.Name -contains 'SelectedAt' -and -not [string]::IsNullOrWhiteSpace([string]$request.SelectedAt)) {
                $selectedAt = ConvertTo-InvariantDateTime -Value ([string]$request.SelectedAt)
                if ($selectedAt.ToUniversalTime() -lt $cutoffUtc) { throw 'Request SelectedAt is stale.' }
                if ($selectedAt.ToUniversalTime() -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { throw 'Request SelectedAt is in the future.' }
            }

            $choice = ([string]$request.Choice).Trim()
            if ($choice -eq 'PickDateTime' -and -not $allowPick) { throw 'PickDateTime request rejected because UserPrompt.AllowPickDateTime=false.' }
            if ($requestSource -eq 'EndpointOpsTray' -and $choice -ne 'UpdateNow') { throw "Tray request choice '$(Get-SafeLogValue -Value $choice)' is not allowed. Use UpdateNow." }
            if ($requestSource -eq 'EndpointOpsUserPrompt' -and $choice -eq 'UpdateNow') { throw 'UpdateNow is reserved for EndpointOpsTray requests.' }
            if ($choice -notin @('Update','UpdateNow','Postpone','PickDateTime','MaxSkipsReached')) { throw "Unsupported request Choice '$(Get-SafeLogValue -Value $choice)'." }

            # Checked after Choice is known, because the refusal is asymmetric by choice (see Assert-RequestAuthorship), and before any state is read or written.
            $requestOwnerSid = Assert-RequestAuthorship -Request $request -RequestFile $requestFile -Choice $choice
            Write-AgentLog "Request $($requestFile.Name) authorship bound to $requestOwnerSid."

            $existing = Read-UserPromptStateRegistry -Path $statePath
            $skipCount = 0
            if ((Test-PSObjectHasProperty -InputObject $existing -Name 'SkipCount') -and -not [string]::IsNullOrWhiteSpace([string]$existing.SkipCount)) { try { $skipCount = [int]$existing.SkipCount } catch { $skipCount = 0 } }
            $deferredUntil = ''
            $skipLimitReached = $false
            # Tracks whether this request DECIDED a deferral, as opposed to leaving the stored one alone, so an ignored Postpone/PickDateTime does not wipe a deferral the user legitimately holds.
            $deferralDecided = $false
            $ignoredByPolicy = $false

            if ($choice -eq 'Update' -or $choice -eq 'UpdateNow') {
                $skipCount = 0
                $deferredUntil = ''
                $deferralDecided = $true
                if ($choice -eq 'UpdateNow') {
                    Assert-ManualUpdateThrottle -Tray $Config.TrayCompanion -Existing $existing -StatePath $statePath
                }
                $startOnUpdate = if ($choice -eq 'UpdateNow') { $true } else { Get-UserPromptBool -Prompt $prompt -Name 'StartUpdaterTaskOnUpdate' -Default $true }
                if ($startOnUpdate) {
                    try { Add-UpdaterOneShotTriggerElevated -Config $Config -RunAt (Get-Date).AddMinutes(1) }
                    catch { Write-AgentLog "Could not create elevated one-shot updater task for $choice request: $($_.Exception.Message)" 'WARN' }
                }
            } elseif ($choice -eq 'Postpone') {
                if ($maxSkips -ge 0 -and $skipCount -ge $maxSkips) {
                    $skipLimitReached = $true
                    $ignoredByPolicy = $true
                    Write-AgentLog "Postpone request ignored because maximum skips already reached: $skipCount/$maxSkips. Stored DeferredUntil left untouched." 'WARN'
                } else {
                    $skipCount++
                    if ($maxSkips -ge 0 -and $skipCount -ge $maxSkips) { $skipLimitReached = $true }
                    $dt = New-ClampedUserDeferral -Prompt $prompt -Choice 'Postpone'
                    $deferredUntil = $dt.ToString('o')
                    $deferralDecided = $true
                }
            } elseif ($choice -eq 'PickDateTime') {
                if ($maxSkips -ge 0 -and $skipCount -ge $maxSkips) {
                    $skipLimitReached = $true
                    $ignoredByPolicy = $true
                    Write-AgentLog "PickDateTime request ignored because maximum skips already reached: $skipCount/$maxSkips. Stored DeferredUntil left untouched." 'WARN'
                } else {
                    $requested = $null
                    if ($request.PSObject.Properties.Name -contains 'DeferredUntil' -and -not [string]::IsNullOrWhiteSpace([string]$request.DeferredUntil)) {
                        $requested = ConvertTo-InvariantDateTime -Value ([string]$request.DeferredUntil)
                    } else { throw 'PickDateTime request missing DeferredUntil.' }
                    if ($countPick) { $skipCount++ }
                    if ($maxSkips -ge 0 -and $skipCount -ge $maxSkips) { $skipLimitReached = $true }
                    $dt = New-ClampedUserDeferral -Prompt $prompt -Choice 'PickDateTime' -RequestedUntil $requested
                    $deferredUntil = $dt.ToString('o')
                    $deferralDecided = $true
                    try { Add-UpdaterOneShotTriggerElevated -Config $Config -RunAt $dt } catch { Write-AgentLog "Could not add elevated one-shot updater trigger: $($_.Exception.Message)" 'WARN' }
                }
            } elseif ($choice -eq 'MaxSkipsReached') {
                $skipLimitReached = $true
                $deferredUntil = ''
                $deferralDecided = $true
                $runAtLimit = Get-UserPromptBool -Prompt $prompt -Name 'RunUpdaterWhenMaxSkipsReached' -Default $true
                if ($runAtLimit) {
                    try { Add-UpdaterOneShotTriggerElevated -Config $Config -RunAt (Get-Date).AddMinutes(1) }
                    catch { Write-AgentLog "Could not create elevated one-shot updater task after max skips reached: $($_.Exception.Message)" 'WARN' }
                }
            }

            $state = [ordered]@{
                ComputerName = $env:COMPUTERNAME
                LastChoice = $choice
                SelectedAt = (Get-Date).ToString('o')
                SkipCount = $skipCount
                MaxSkips = $maxSkips
                SkipLimitReached = $skipLimitReached
                LastPromptRequestProcessedAt = (Get-Date).ToString('o')
                LastPromptRequestUser = if ($request.PSObject.Properties.Name -contains 'UserName') { ([string]$request.UserName -replace '[\r\n\t]', ' ') } else { '' }
                LastPromptRequestFile = $requestFile.Name
                LastPromptRequestSource = $requestSource
                LastManualUpdateRequestProcessedAt = if ($choice -eq 'UpdateNow') { (Get-Date).ToString('o') } elseif ((Test-PSObjectHasProperty -InputObject $existing -Name 'LastManualUpdateRequestProcessedAt')) { [string]$existing.LastManualUpdateRequestProcessedAt } else { '' }
            }
            # DeferredUntil is written only when this request decided one.
            # Write-UserPromptStateRegistry writes every key it is handed and
            # leaves the rest alone, so omitting it preserves the stored value --
            # which is the whole point: an ignored request must not clear a
            # deferral it was refused permission to extend.
            if ($deferralDecided) { $state['DeferredUntil'] = $deferredUntil }
            Write-UserPromptStateRegistry -State $state -Path $statePath
            $recordedDeferral = if ($deferralDecided) { $deferredUntil } else { '(unchanged)' }
            if ($ignoredByPolicy) {
                # Refused by policy, not processed. Counting it as Processed would make a run that honoured nothing look like one that honoured everything, and ProcessUserPromptRequestsOnly keys its exit code off that count.
                Write-AgentLog "Refused user prompt request '$choice' at the skip limit. SkipCount=$skipCount/$maxSkips DeferredUntil=$recordedDeferral StateStore=$statePath"
                $Script:UserPromptRequestSummary.Rejected++
            } else {
                Write-AgentLog "Processed user prompt request '$choice'. SkipCount=$skipCount/$maxSkips DeferredUntil=$recordedDeferral StateStore=$statePath"
                $Script:UserPromptRequestSummary.Processed++
            }
            Remove-Item -LiteralPath $requestFile.FullName -Force -ErrorAction SilentlyContinue
        } catch {
            Write-AgentLog "Failed to process user prompt request $($requestFile.FullName): $($_.Exception.Message)" 'WARN'
            $Script:UserPromptRequestSummary.Failed++
            $Script:UserPromptRequestSummary.LastError = [string]$_.Exception.Message
            $badPath = Join-Path $queue ($requestFile.Name + '.bad')
            Move-Item -LiteralPath $requestFile.FullName -Destination $badPath -Force -ErrorAction SilentlyContinue
        }
    }

    Write-AgentLog ("User prompt request summary: Found={0}; Processed={1}; Rejected={2}; Failed={3}; StaleRemoved={4}; ExcessDropped={5}; BadRemoved={6}" -f $Script:UserPromptRequestSummary.Found, $Script:UserPromptRequestSummary.Processed, $Script:UserPromptRequestSummary.Rejected, $Script:UserPromptRequestSummary.Failed, $Script:UserPromptRequestSummary.StaleRemoved, $Script:UserPromptRequestSummary.ExcessDropped, $Script:UserPromptRequestSummary.BadRemoved)
    if ($ProcessUserPromptRequestsOnly -and $requests.Count -gt 0 -and $Script:UserPromptRequestSummary.Processed -eq 0 -and $Script:UserPromptRequestSummary.Failed -gt 0) {
        Write-AgentLog "No user prompt requests were processed successfully. LastError=$($Script:UserPromptRequestSummary.LastError)" 'ERROR'
        $Script:ExitCode = 2
    }
}

function Test-UserPromptDeferral {
    param(
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] [string]$LocalRoot
    )

    if (-not ($Config.PSObject.Properties.Name -contains 'UserPrompt') -or -not $Config.UserPrompt) { return $false }

    $prompt = $Config.UserPrompt
    $enabled = $false
    $respectState = $true
    if ($prompt.PSObject.Properties.Name -contains 'Enabled') { $enabled = [bool]$prompt.Enabled }
    if ($prompt.PSObject.Properties.Name -contains 'RespectDeferralState') { $respectState = [bool]$prompt.RespectDeferralState }
    if (-not $enabled -or -not $respectState) { return $false }

    $statePath = Get-UserPromptStatePath -Config $Config -LocalRoot $LocalRoot

    try {
        $state = Read-UserPromptStateRegistry -Path $statePath
        if ((Test-PSObjectHasProperty -InputObject $state -Name 'DeferredUntil') -and -not [string]::IsNullOrWhiteSpace([string]$state.DeferredUntil)) {
            $deferredUntil = ConvertTo-InvariantDateTime -Value ([string]$state.DeferredUntil)
            if ($deferredUntil -gt (Get-Date)) {
                Write-AgentLog "User prompt deferral is active until $($deferredUntil.ToString('o')). StateStore=$statePath" 'WARN'
                return $true
            }
        }
    } catch {
        Write-AgentLog "Could not evaluate user prompt deferral policy state at $statePath`: $($_.Exception.Message)" 'WARN'
    }

    return $false
}


function Reset-UserPromptSkipState {
    param(
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] [string]$LocalRoot
    )

    if (-not ($Config.PSObject.Properties.Name -contains 'UserPrompt') -or -not $Config.UserPrompt) { return }
    $prompt = $Config.UserPrompt
    $enabled = $false
    $reset = $true
    if ($prompt.PSObject.Properties.Name -contains 'Enabled') { $enabled = [bool]$prompt.Enabled }
    if ($prompt.PSObject.Properties.Name -contains 'ResetSkipCountAfterUpdaterRun') { $reset = [bool]$prompt.ResetSkipCountAfterUpdaterRun }
    if (-not $enabled) { return }

    $statePath = Get-UserPromptStatePath -Config $Config -LocalRoot $LocalRoot
    try {
        $existing = Read-UserPromptStateRegistry -Path $statePath

        $previousLastSuccess = $null
        if ((Test-PSObjectHasProperty -InputObject $existing -Name 'LastSuccessfulUpdateAt') -and -not [string]::IsNullOrWhiteSpace([string]$existing.LastSuccessfulUpdateAt)) {
            $previousLastSuccess = [string]$existing.LastSuccessfulUpdateAt
        } elseif ((Test-PSObjectHasProperty -InputObject $existing -Name 'LastSuccessfulUpdaterRunAt') -and -not [string]::IsNullOrWhiteSpace([string]$existing.LastSuccessfulUpdaterRunAt)) {
            $previousLastSuccess = [string]$existing.LastSuccessfulUpdaterRunAt
        }

        $now = (Get-Date).ToString('o')
        $successful = ($Script:ExitCode -eq 0)
        $skipCount = 0
        $skipLimitReached = $false
        if (-not $reset) {
            if ((Test-PSObjectHasProperty -InputObject $existing -Name 'SkipCount') -and -not [string]::IsNullOrWhiteSpace([string]$existing.SkipCount)) {
                try { $skipCount = [int]$existing.SkipCount } catch { $skipCount = 0 }
            }
            if ((Test-PSObjectHasProperty -InputObject $existing -Name 'SkipLimitReached') -and $null -ne $existing.SkipLimitReached) {
                try { $skipLimitReached = [bool]$existing.SkipLimitReached } catch { $skipLimitReached = $false }
            }
        }

        $state = [ordered]@{
            ComputerName            = $env:COMPUTERNAME
            LastChoice              = 'UpdaterRan'
            SelectedAt              = $now
            DeferredUntil           = ''
            SkipCount               = $skipCount
            MaxSkips                = if ($prompt.PSObject.Properties.Name -contains 'MaxSkips') { [int]$prompt.MaxSkips } else { 2 }
            SkipLimitReached        = $skipLimitReached
            LastUpdaterRunAt        = $now
            LastUpdaterExitCode     = $Script:ExitCode
            LastSuccessfulUpdateAt  = if ($successful) { $now } else { $previousLastSuccess }
            ResetBy                 = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        }
        Write-UserPromptStateRegistry -State $state -Path $statePath
        if ($successful) {
            Write-AgentLog "User prompt policy state updated after successful updater run. LastSuccessfulUpdateAt=$now. StateStore=$statePath"
        } else {
            Write-AgentLog "User prompt policy state updated after updater run with ExitCode=$Script:ExitCode. Previous successful run was preserved. StateStore=$statePath" 'WARN'
        }
    } catch {
        Write-AgentLog "Could not update user prompt policy state at $statePath`: $($_.Exception.Message)" 'WARN'
    }
}


function Get-UpdaterMutexName {
    param([string]$ConfigPath)
    $seed = "EndpointOps|$env:COMPUTERNAME|$ConfigPath"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($seed)
        $hash = ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) -join ''
        return "Global\EndpointOps-$hash"
    } finally {
        $sha.Dispose()
    }
}

function Set-AgentBackgroundPriority {
    <#
    This is unattended maintenance competing with whoever is at the keyboard, so it should lose that race.

    BelowNormal rather than Idle or PROCESS_MODE_BACKGROUND_BEGIN: background mode also throttles I/O priority, which on a busy endpoint can stretch a mirrored installer download past the 600s read timeout its socket is already holding.
    #>
    try {
        [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal
    } catch {
        try { Write-AgentLog ("Could not lower the agent process priority ({0}); continuing at normal priority." -f $_.Exception.Message) 'WARN' } catch { }
    }
}

function Acquire-UpdaterMutex {
    param([Parameter(Mandatory)][string]$ConfigPath)
    $name = Get-UpdaterMutexName -ConfigPath $ConfigPath
    $createdNew = $false
    $mutex = New-Object System.Threading.Mutex($false, $name, [ref]$createdNew)
    try {
        $acquired = $false
        try {
            $acquired = $mutex.WaitOne(0, $false)
        } catch [System.Threading.AbandonedMutexException] {
            # The previous holder died without releasing the mutex (killed, crashed, or the machine powered off mid-run) while this process already had a handle open on it. WaitOne throws here but the lock IS ours, and what it guarded is just a half-finished run, so take it.
            # A named mutex is destroyed once its last handle closes, so this needs an overlapping handle, which is what two runs racing each other produce.
            $acquired = $true
        }
        if (-not $acquired) {
            $mutex.Dispose()
            throw "Another EndpointOps instance is already running. Mutex=$name"
        }
        Write-AgentLog "Acquired updater mutex: $name"
        return $mutex
    } catch {
        try { $mutex.Dispose() } catch { }
        throw
    }
}

function Release-UpdaterMutex {
    param($Mutex)
    if ($null -eq $Mutex) { return }
    try { $Mutex.ReleaseMutex() | Out-Null } catch { }
    try { $Mutex.Dispose() } catch { }
}

function Test-SafeRelativePath {
    param([Parameter(Mandatory)][string]$Path, [switch]$AllowFileNameOnly)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $p = [System.Environment]::ExpandEnvironmentVariables($Path.Trim())
    if ([System.IO.Path]::IsPathRooted($p)) { return $false }
    if ($p -match '(^|[\\/])\.\.([\\/]|$)') { return $false }
    if ($p -match '[\x00-\x1F]') { return $false }
    if ($p -match '["'';|&<>`]') { return $false }
    # A bare filename (no directory component) is only "safe" here when the caller opted in via -AllowFileNameOnly.
    $isFileNameOnly = [string]::IsNullOrWhiteSpace((Split-Path -Parent $p)) -and $p -match '^[^\\/]+$'
    if ($isFileNameOnly -and -not $AllowFileNameOnly) { return $false }
    return $true
}

function Resolve-StrictChildPath {
    param(
        [Parameter(Mandatory)][string]$BasePath,
        [Parameter(Mandatory)][string]$ChildPath,
        [Parameter(Mandatory)][string]$FieldName
    )
    $clean = [System.Environment]::ExpandEnvironmentVariables($ChildPath.Trim())
    if (-not (Test-SafeRelativePath -Path $clean -AllowFileNameOnly)) {
        throw "$FieldName must be a safe relative path. Absolute paths, traversal, command separators, quotes, and redirection characters are not allowed. Value=$ChildPath"
    }
    return (Join-Path $BasePath $clean)
}

function Get-RequiredFilesSyncSettings {
    param([Parameter(Mandatory)]$Config)
    $settings = [ordered]@{
        Enabled = $true
        StrictPathValidation = $true
        VerifySourceHash = $true
        VerifyDestinationHash = $true
        AtomicCopy = $true
        RequireSha256 = $true
    }
    if ($Config.PSObject.Properties.Name -contains 'RequiredFilesSync' -and $Config.RequiredFilesSync) {
        foreach ($key in @($settings.Keys)) {
            if ($Config.RequiredFilesSync.PSObject.Properties.Name -contains $key -and $null -ne $Config.RequiredFilesSync.$key) {
                $settings[$key] = [bool]$Config.RequiredFilesSync.$key
            }
        }
    }
    return [pscustomobject]$settings
}

function Sync-RequiredFiles {
    param(
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] [string]$LocalRoot
    )

    $syncSettings = Get-RequiredFilesSyncSettings -Config $Config
    if (-not $syncSettings.Enabled) {
        Write-AgentLog 'Required file sync is disabled by RequiredFilesSync.Enabled=false.' 'WARN'
        return
    }

    $requiredFiles = @()

    $requiredManifestName = $null
    if ($Config.PSObject.Properties.Name -contains 'FileNames' -and $Config.FileNames -and $Config.FileNames.PSObject.Properties.Name -contains 'RequiredFilesManifest') {
        $requiredManifestName = [string]$Config.FileNames.RequiredFilesManifest
    }
    if ([string]::IsNullOrWhiteSpace($requiredManifestName) -and $Config.PSObject.Properties.Name -contains 'RequiredFilesManifest') {
        $requiredManifestName = [string]$Config.RequiredFilesManifest
    }

    if (-not [string]::IsNullOrWhiteSpace($requiredManifestName)) {
        $manifestBase = if ($Config.PSObject.Properties.Name -contains 'ConfigShare' -and -not [string]::IsNullOrWhiteSpace([string]$Config.ConfigShare)) { [string]$Config.ConfigShare } else { [string]$Config.NetworkRoot }
        try {
            $manifestPath = if ($syncSettings.StrictPathValidation) { Resolve-StrictChildPath -BasePath $manifestBase -ChildPath $requiredManifestName -FieldName 'RequiredFilesManifest' } else { Resolve-AgentPath -BasePath $manifestBase -ChildPath $requiredManifestName }
            if (Test-Path -LiteralPath $manifestPath) {
                $localPolicy = if ($Script:LocalSecurityPolicy) { $Script:LocalSecurityPolicy } else { Get-LocalSecurityPolicy }
                Test-SignedConfigFile -Path $manifestPath -Required $localPolicy.RequireSignedRequiredFilesManifest -Label 'Required files manifest'
                $manifest = Load-JsonFile -Path $manifestPath
                if ($manifest.PSObject.Properties.Name -contains 'Files') {
                    $requiredFiles += @($manifest.Files)
                }
            } else {
                Write-AgentLog "Required files manifest not found: $manifestPath" 'WARN'
            }
        } catch {
            Write-AgentLog "Required files manifest path rejected or unreadable: $($_.Exception.Message)" 'WARN'
            if ($Script:ExitCode -eq 0) { $Script:ExitCode = 2 }
        }
    }

    if ($Config.PSObject.Properties.Name -contains 'RequiredFiles') {
        $requiredFiles += @($Config.RequiredFiles)
    }

    if ($requiredFiles.Count -eq 0) {
        Write-AgentLog 'No required support files defined.'
        return
    }

    $supportBase = if ($Config.PSObject.Properties.Name -contains 'SupportShare' -and -not [string]::IsNullOrWhiteSpace([string]$Config.SupportShare)) { [string]$Config.SupportShare } else { [string]$Config.NetworkRoot }

    foreach ($file in $requiredFiles) {
        try {
            if ($file.PSObject.Properties.Name -contains 'Enabled' -and -not (ConvertTo-AgentBool -Value $file.Enabled -Default $true)) {
                Write-AgentLog 'Skipping disabled required file entry.'
                continue
            }
            if (-not ($file.PSObject.Properties.Name -contains 'SourceRelativePath') -or -not ($file.PSObject.Properties.Name -contains 'DestinationRelativePath')) {
                Write-AgentLog 'Skipping required file row because SourceRelativePath or DestinationRelativePath is missing.' 'WARN'
                continue
            }

            $sourceRelative = ([string]$file.SourceRelativePath).Trim()
            $destRelative = ([string]$file.DestinationRelativePath).Trim()
            if ($syncSettings.StrictPathValidation) {
                $source = Resolve-StrictChildPath -BasePath $supportBase -ChildPath $sourceRelative -FieldName 'RequiredFiles.SourceRelativePath'
                $destination = Resolve-StrictChildPath -BasePath $LocalRoot -ChildPath $destRelative -FieldName 'RequiredFiles.DestinationRelativePath'
            } else {
                $source = Resolve-AgentPath -BasePath $supportBase -ChildPath $sourceRelative
                $destination = Resolve-AgentPath -BasePath $LocalRoot -ChildPath $destRelative
            }

            $expectedHash = $null
            if ($file.PSObject.Properties.Name -contains 'Sha256' -and -not [string]::IsNullOrWhiteSpace([string]$file.Sha256)) {
                $candidateHash = ([string]$file.Sha256).Trim().ToUpperInvariant()
                if ($candidateHash -match '^[A-F0-9]{64}$') { $expectedHash = $candidateHash }
                elseif ($candidateHash -notin @('REPLACE_WITH_SHA256_OR_LEAVE_BLANK','')) { throw "Invalid SHA256 value for required file '$sourceRelative'." }
            }
            if ($syncSettings.RequireSha256 -and [string]::IsNullOrWhiteSpace($expectedHash)) {
                throw "Required file '$sourceRelative' has no valid Sha256 while RequiredFilesSync.RequireSha256=true."
            }

            if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
                Write-AgentLog "Required source file is missing: $source" 'WARN'
                $Script:ExitCode = 2
                continue
            }

            if ($expectedHash -and $syncSettings.VerifySourceHash) {
                $sourceHash = Get-Sha256OrNull -Path $source
                if ($sourceHash -ne $expectedHash) {
                    throw "Source hash mismatch for required file '$sourceRelative'. Expected=$expectedHash Actual=$sourceHash Source=$source"
                }
            }

            $destinationParent = Split-Path -Parent $destination
            Ensure-Directory -Path $destinationParent | Out-Null

            $needsCopy = -not (Test-Path -LiteralPath $destination -PathType Leaf)
            if ($expectedHash -and (Test-Path -LiteralPath $destination -PathType Leaf)) {
                $currentHash = Get-Sha256OrNull -Path $destination
                if ($currentHash -ne $expectedHash) { $needsCopy = $true }
            }

            if (-not $needsCopy) {
                Write-AgentLog "Support file is current: $destination"
                continue
            }

            Write-AgentLog "Syncing support file with integrity validation: $source -> $destination"
            if ($DryRun) { continue }

            if ($syncSettings.AtomicCopy) {
                $tempName = '{0}.{1}.tmp' -f ([System.IO.Path]::GetFileName($destination)), ([guid]::NewGuid().ToString('N'))
                $tempPath = Join-Path $destinationParent $tempName
                try {
                    Copy-Item -LiteralPath $source -Destination $tempPath -Force
                    if ($expectedHash -and $syncSettings.VerifyDestinationHash) {
                        $tempHash = Get-Sha256OrNull -Path $tempPath
                        if ($tempHash -ne $expectedHash) { throw "Temporary copy hash mismatch. Expected=$expectedHash Actual=$tempHash Temp=$tempPath" }
                    }
                    Move-Item -LiteralPath $tempPath -Destination $destination -Force
                    if ($expectedHash -and $syncSettings.VerifyDestinationHash) {
                        $destHash = Get-Sha256OrNull -Path $destination
                        if ($destHash -ne $expectedHash) { throw "Destination hash mismatch after replace. Expected=$expectedHash Actual=$destHash Destination=$destination" }
                    }
                } finally {
                    if (Test-Path -LiteralPath $tempPath) { Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue }
                }
            } else {
                Copy-Item -LiteralPath $source -Destination $destination -Force
                if ($expectedHash -and $syncSettings.VerifyDestinationHash) {
                    $destHash = Get-Sha256OrNull -Path $destination
                    if ($destHash -ne $expectedHash) { throw "Destination hash mismatch after copy. Expected=$expectedHash Actual=$destHash Destination=$destination" }
                }
            }
        } catch {
            Write-AgentLog "Required file sync failed: $($_.Exception.Message)" 'ERROR'
            if ($Script:ExitCode -eq 0) { $Script:ExitCode = 2 }
        }
    }
}


function Split-CommandLineArguments {
    param([string]$ArgumentString)
    if ([string]::IsNullOrWhiteSpace($ArgumentString)) { return @() }

    $matches = [regex]::Matches($ArgumentString, '([^\s"'']+|"([^"]*)"|''([^'']*)'')')
    $args = @()
    foreach ($m in $matches) {
        if ($m.Groups[2].Success) { $args += $m.Groups[2].Value }
        elseif ($m.Groups[3].Success) { $args += $m.Groups[3].Value }
        else { $args += $m.Groups[1].Value }
    }
    return $args
}

function Get-ExpectedExitCodes {
    param([object]$Row)
    $raw = ''
    if ($Row -and $Row.PSObject.Properties.Name -contains 'ExpectedExitCodes') { $raw = [string]$Row.ExpectedExitCodes }
    if ([string]::IsNullOrWhiteSpace($raw)) { return @(0,3010) }
    $codes = @()
    foreach ($part in ($raw -split '[,; ]+')) {
        if ([string]::IsNullOrWhiteSpace($part)) { continue }
        $value = 0
        if ([int]::TryParse($part.Trim(), [ref]$value)) { $codes += $value }
    }
    if ($codes.Count -eq 0) { return @(0,3010) }
    return $codes
}


function ConvertTo-AgentBool {
    param([object]$Value, [bool]$Default = $false)
    if ($null -eq $Value) { return $Default }
    if ($Value -is [bool]) { return [bool]$Value }
    $s = ([string]$Value).Trim().ToLowerInvariant()
    if ($s -in @('true','1','yes','y','enabled','on')) { return $true }
    if ($s -in @('false','0','no','n','disabled','off')) { return $false }
    return $Default
}

function Get-ObjectPropertyValue {
    param(
        [Parameter(Mandatory)]$Object,
        [Parameter(Mandatory)][string[]]$Names,
        [object]$Default = ''
    )
    foreach ($name in $Names) {
        # Properties[$name] rather than .Properties.Name: under strict mode the
        # latter throws on an object with no properties, such as a block written as {}.
        if ($Object -and $null -ne $Object.PSObject.Properties[$name]) {
            $value = $Object.$name
            if ($null -ne $value -and -not [string]::IsNullOrWhiteSpace([string]$value)) { return $value }
        }
    }
    return $Default
}

function Convert-ArgumentValueToArray {
    param([object]$Value)
    if ($null -eq $Value) { return @() }
    if ($Value -is [System.Array]) { return @($Value | ForEach-Object { [string]$_ }) }
    return @(Split-CommandLineArguments -ArgumentString ([string]$Value))
}

function Add-ComplianceResult {
    param(
        [Parameter(Mandatory)][string]$Check,
        [Parameter(Mandatory)][string]$Status,
        [string]$Details = '',
        [string]$Action = '',
        [string]$Category = 'General'
    )
    $Script:ComplianceResults += [pscustomobject]@{
        Check    = $Check
        Category = $Category
        Status   = $Status
        Details  = $Details
        Action   = $Action
        Time     = (Get-Date).ToString('o')
    }
    $message = "COMPLIANCE: [$Status] [$Category] $Check"
    if (-not [string]::IsNullOrWhiteSpace($Details)) { $message += " - $Details" }
    if (-not [string]::IsNullOrWhiteSpace($Action)) { $message += " Action=$Action" }
    $level = if ($Status -in @('PASS','INSTALLED','COMPLIANT')) { 'SUCCESS' } elseif ($Status -in @('FAIL','MISSING','ERROR','UNKNOWN','NONCOMPLIANT')) { 'WARN' } else { 'INFO' }
    Write-AgentLog $message $level
}

function Update-ComplianceSummary {
    $results = @($Script:ComplianceResults)
    $software = @($results | Where-Object { $_.Category -eq 'Software' })
    $security = @($results | Where-Object { $_.Category -eq 'HardwareSecurity' })
    $failing = @($results | Where-Object { $_.Status -in @('FAIL','MISSING','ERROR','UNKNOWN','NONCOMPLIANT') })
    $remediated = @($results | Where-Object { $_.Status -eq 'INSTALLED' -or $_.Action -eq 'InstallFinished' })
    $Script:ComplianceSummary = [pscustomobject]@{
        OverallCompliant             = ($failing.Count -eq 0)
        HardwareSecurityChecks       = $security.Count
        SoftwareChecks               = $software.Count
        MissingAppsRemediatedCount   = $remediated.Count
        NonCompliantResultCount      = $failing.Count
        LastEvaluatedAt              = (Get-Date).ToString('o')
    }
}

function ConvertTo-SafeRegistryString {
    param(
        [object]$Value,
        [int]$MaxLength = 512,
        [switch]$PathLike
    )
    if ($null -eq $Value) { return '' }
    $s = [string]$Value
    $s = $s -replace '[\x00-\x1F]', ' '
    # Registry values can be attacker-controlled on poorly permissioned software keys.
    # Keep these values as comparison/display data only and strip characters that could
    # alter command construction if a future change accidentally reuses them in an invocation.
    $s = $s.Trim()
    $s = $s -replace '["'';|&<>`]', ''
    $s = $s -replace '\$\([^)]*\)', ''
    $s = $s -replace '%[^%]+%', ''
    if ($PathLike) {
        $s = $s -replace '(^|[\\/])\.\.([\\/]|$)', '$1$2'
        $s = $s -replace '[*?]', ''
    }
    $s = $s -replace '\s{2,}', ' '
    if ($s.Length -gt $MaxLength) { $s = $s.Substring(0, $MaxLength) }
    return $s.Trim()
}


$Script:InstalledSoftwareRegistryCache = $null

function Clear-InstalledSoftwareRegistryCache {
    # Must be called after anything that installs or removes software, because the post-install recheck reads this cache and a stale snapshot would report a successful install as failed.
    $Script:InstalledSoftwareRegistryCache = $null
}

function Get-InstalledSoftwareRegistryEntries {
    # Both Uninstall hives are read once per run and cached, rather than once per registry-detected compliance row, post-install recheck and software inventory pass. Clear-InstalledSoftwareRegistryCache invalidates the cache after any remediation.
    if ($null -ne $Script:InstalledSoftwareRegistryCache) { return $Script:InstalledSoftwareRegistryCache }
    $paths = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $entries = @()
    foreach ($path in $paths) {
        try {
            foreach ($item in @(Get-ItemProperty -Path $path -ErrorAction SilentlyContinue)) {
                $displayName = ConvertTo-SafeRegistryString -Value $item.DisplayName -MaxLength 256
                if ([string]::IsNullOrWhiteSpace($displayName)) { continue }
                $entries += [pscustomobject]@{
                    DisplayName     = $displayName
                    DisplayVersion  = ConvertTo-SafeRegistryString -Value $item.DisplayVersion -MaxLength 128
                    Publisher       = ConvertTo-SafeRegistryString -Value $item.Publisher -MaxLength 256
                    InstallLocation = ConvertTo-SafeRegistryString -Value $item.InstallLocation -MaxLength 512 -PathLike
                    RegistryKey     = ConvertTo-SafeRegistryString -Value $item.PSChildName -MaxLength 128
                }
            }
        } catch {
            Write-AgentLog "Could not read installed software registry path $path`: $($_.Exception.Message)" 'WARN'
        }
    }
    # Only a non-empty result is cached. An empty one means both hives failed to
    # read, and caching that would turn one transient registry error into every
    # registry-detected row reporting missing for the rest of the run -- with
    # remediation on, that reinstalls the lot.
    if ($entries.Count -gt 0) { $Script:InstalledSoftwareRegistryCache = $entries }
    return $entries
}

function Get-SoftwareInventorySettings {
    param([object]$Config)
    $settings = $null
    if ($Config -and $Config.PSObject.Properties.Name -contains 'SoftwareInventory') { $settings = $Config.SoftwareInventory }
    $enabled = $false
    $includePublisher = $true
    $maxItems = 2000
    if ($settings) {
        $enabled = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $settings -Names @('Enabled','CollectInstalledSoftware') -Default $false) -Default $false
        $includePublisher = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $settings -Names @('IncludePublisher') -Default $true) -Default $true
        $maxItems = [int](Get-ObjectPropertyValue -Object $settings -Names @('MaxItems') -Default 2000)
    }
    if ($maxItems -lt 1) { $maxItems = 1 }
    if ($maxItems -gt 10000) { $maxItems = 10000 }
    return [pscustomobject]@{ Enabled=$enabled; MaxItems=$maxItems; IncludePublisher=$includePublisher }
}

function Get-InstalledSoftwareInventory {
    param([object]$Settings)
    if (-not $Settings -or -not [bool]$Settings.Enabled) { return @() }
    $includePublisher = [bool]$Settings.IncludePublisher
    $maxItems = [int]$Settings.MaxItems
    $items = @()
    foreach ($entry in @(Get-InstalledSoftwareRegistryEntries | Sort-Object DisplayName -Unique | Select-Object -First $maxItems)) {
        $row = [ordered]@{
            Name = [string]$entry.DisplayName
            Version = [string]$entry.DisplayVersion
        }
        if ($includePublisher) { $row.Publisher = [string]$entry.Publisher }
        $items += [pscustomobject]$row
    }
    return @($items)
}


function Get-ServiceCheckSettings {
    param([object]$Config)
    $settings = $null
    if ($Config -and $Config.PSObject.Properties.Name -contains 'ServiceChecks') { $settings = $Config.ServiceChecks }
    $enabled = $false; $failMissing = $true; $failStopped = $true; $checks = @()
    if ($settings) {
        $enabled = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $settings -Names @('Enabled') -Default $false) -Default $false
        $failMissing = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $settings -Names @('FailWhenMissing') -Default $true) -Default $true
        $failStopped = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $settings -Names @('FailWhenNotRunning') -Default $true) -Default $true
        if ($settings.PSObject.Properties.Name -contains 'Checks') { $checks = @($settings.Checks) }
    }
    return [pscustomobject]@{ Enabled=$enabled; FailWhenMissing=$failMissing; FailWhenNotRunning=$failStopped; Checks=$checks }
}

function Invoke-ServiceChecks {
    param([object]$Config)
    $settings = Get-ServiceCheckSettings -Config $Config
    $Script:ServiceCheckRows = @()
    if (-not $settings.Enabled) { return }
    foreach ($check in @($settings.Checks)) {
        if ($null -eq $check) { continue }
        if ($check.PSObject.Properties.Name -contains 'Enabled' -and -not (ConvertTo-AgentBool -Value $check.Enabled -Default $true)) { continue }
        $svcName = [string](Get-ObjectPropertyValue -Object $check -Names @('WindowsServiceName','ServiceName','Name') -Default '')
        $label = [string](Get-ObjectPropertyValue -Object $check -Names @('Name','WindowsServiceName','ServiceName') -Default 'Unnamed service check')
        $expected = [string](Get-ObjectPropertyValue -Object $check -Names @('ExpectedStatus') -Default 'Running')
        if ([string]::IsNullOrWhiteSpace($expected)) { $expected = 'Running' }
        $expectedKey = $expected.Trim().ToLowerInvariant()
        $svc = $null
        try { if (-not [string]::IsNullOrWhiteSpace($svcName)) { $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue } } catch { }
        $actual = if ($svc) { [string]$svc.Status } else { 'not-found' }
        $details = "Windows service=$svcName expected=$expected state=$actual"
        $running = [bool]($svc -and $svc.Status -eq 'Running')
        $serviceStatus = 'PASS'
        if ($expectedKey -in @('any','report','reportonly','ignore')) { $serviceStatus = 'PASS' }
        elseif (-not $svc -and $settings.FailWhenMissing) { $serviceStatus = 'MISSING' }
        elseif ($expectedKey -in @('present','installed','exists')) { $serviceStatus = 'PASS' }
        elseif ($svc -and -not $running -and $settings.FailWhenNotRunning) { $serviceStatus = 'FAIL' }
        Add-ComplianceResult -Check $label -Status $serviceStatus -Details $details -Category 'Service'
        $Script:ServiceCheckRows += [pscustomobject]@{ Check = $label; Category = 'Service'; ServiceName = $svcName; PlatformServiceName = $svcName; ExpectedStatus = $expected; ActualStatus = $actual; Running = $running; Status = $serviceStatus; Details = $details; Time = (Get-Date).ToString('o') }
    }
    Update-ComplianceSummary
}

function Get-DeliveryOptimizationSettings {
    param([object]$Config)
    $settings = $null
    if ($Config -and $Config.PSObject.Properties.Name -contains 'DeliveryOptimization') { $settings = $Config.DeliveryOptimization }
    $enabled = $false; $mode = 'ScanOnly'; $downloadMode = 1; $ensureServiceRunning = $true
    if ($settings) {
        $enabled = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $settings -Names @('Enabled') -Default $false) -Default $false
        $mode = [string](Get-ObjectPropertyValue -Object $settings -Names @('Mode') -Default 'ScanOnly')
        $downloadMode = [int](Get-ObjectPropertyValue -Object $settings -Names @('DownloadMode') -Default 1)
        $ensureServiceRunning = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $settings -Names @('EnsureServiceRunning') -Default $true) -Default $true
    }
    if ([string]::IsNullOrWhiteSpace($mode)) { $mode = 'ScanOnly' }
    return [pscustomobject]@{ Enabled=$enabled; Mode=$mode.Trim(); DownloadMode=$downloadMode; EnsureServiceRunning=$ensureServiceRunning }
}

function Invoke-DeliveryOptimizationCheck {
    <#
    Reports (and, in Enforce mode, remediates) whether Windows Delivery
    Optimization is configured fleet-wide. This only sets Microsoft's own
    DODownloadMode policy and DoSvc state -- it does not touch, proxy or
    intercept any Windows Update network traffic.
    #>
    param(
        [object]$Config,
        # As for Invoke-ComplianceChecks: report the state, change nothing.
        [switch]$ReportOnly
    )
    $settings = Get-DeliveryOptimizationSettings -Config $Config
    if (-not $settings.Enabled) { return }

    $regPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'
    $current = $null
    try { $current = (Get-ItemProperty -Path $regPath -Name 'DODownloadMode' -ErrorAction SilentlyContinue).DODownloadMode } catch { }
    $currentDisplay = if ($null -eq $current) { 'NotSet' } else { [string]$current }
    $desired = [int]$settings.DownloadMode

    $svc = $null
    try { $svc = Get-Service -Name 'DoSvc' -ErrorAction SilentlyContinue } catch { }
    $svcStatus = if ($svc) { [string]$svc.Status } else { 'not-found' }

    $modeCompliant = ($null -ne $current -and [int]$current -eq $desired)
    $serviceCompliant = (-not $settings.EnsureServiceRunning) -or ($svcStatus -eq 'Running')
    $details = "DODownloadMode current=$currentDisplay desired=$desired; DoSvc=$svcStatus"

    if ($modeCompliant -and $serviceCompliant) {
        Add-ComplianceResult -Check 'Delivery Optimization' -Status 'PASS' -Details $details -Category 'DeliveryOptimization'
        Update-ComplianceSummary
        return
    }

    $enforce = ($settings.Mode.ToLowerInvariant() -eq 'enforce') -and -not $ReportOnly
    if ($ReportOnly -and ($settings.Mode.ToLowerInvariant() -eq 'enforce')) {
        Write-AgentLog 'Delivery Optimization is in Enforce mode but this run is report-only; the non-compliant state is reported and left unchanged.' 'WARN'
    }
    if (-not $enforce) {
        Add-ComplianceResult -Check 'Delivery Optimization' -Status 'FAIL' -Details $details -Category 'DeliveryOptimization' -Action 'ReportOnly'
        Update-ComplianceSummary
        return
    }

    try {
        if (-not $modeCompliant) {
            if (-not (Test-Path -LiteralPath $regPath)) { New-Item -Path $regPath -Force | Out-Null }
            New-ItemProperty -Path $regPath -Name 'DODownloadMode' -PropertyType DWord -Value $desired -Force | Out-Null
        }
        if ($settings.EnsureServiceRunning -and $svc) {
            try { Set-Service -Name 'DoSvc' -StartupType Automatic -ErrorAction SilentlyContinue } catch { }
            if ($svc.Status -ne 'Running') { try { Start-Service -Name 'DoSvc' -ErrorAction SilentlyContinue } catch { } }
        }
        Add-ComplianceResult -Check 'Delivery Optimization' -Status 'PASS' -Details $details -Category 'DeliveryOptimization' -Action 'Enforced'
        Write-AgentLog "Delivery Optimization enforced: DODownloadMode set to $desired (was $currentDisplay)." 'SUCCESS'
    } catch {
        Add-ComplianceResult -Check 'Delivery Optimization' -Status 'ERROR' -Details "$details; error=$($_.Exception.Message)" -Category 'DeliveryOptimization' -Action 'EnforceFailed'
        Write-AgentLog "Failed to enforce Delivery Optimization policy: $($_.Exception.Message)" 'WARN'
    }
    Update-ComplianceSummary
}

function Test-WinGetPackageInstalled {
    param(
        [Parameter(Mandatory)][string]$PackageId,
        [string]$WingetExe
    )
    if ([string]::IsNullOrWhiteSpace($PackageId)) {
        return [pscustomobject]@{ Installed = $false; Detail = 'No WinGetPackageId provided.' }
    }
    if ([string]::IsNullOrWhiteSpace($WingetExe) -or -not (Test-Path -LiteralPath $WingetExe -PathType Leaf)) {
        return [pscustomobject]@{ Installed = $false; Detail = 'WinGet executable was not available for WinGetId validation.' }
    }

    $safe = Get-SafeFileName $PackageId
    $args = @('list','--id',$PackageId.Trim(),'-e','--accept-source-agreements','--disable-interactivity')
    $result = Invoke-ExternalCommand -FilePath $WingetExe -Arguments $args -LogName "compliance-winget-check-$safe.log"
    $stdout = ''
    try { if (Test-Path -LiteralPath $result.StdOutPath) { $stdout = Get-Content -LiteralPath $result.StdOutPath -Raw -ErrorAction SilentlyContinue } } catch { }
    $stderr = ''
    try { if (Test-Path -LiteralPath $result.StdErrPath) { $stderr = Get-Content -LiteralPath $result.StdErrPath -Raw -ErrorAction SilentlyContinue } } catch { }

    $installed = ($result.ExitCode -eq 0 -and $stdout -match [regex]::Escape($PackageId.Trim()))
    $detail = if ($installed) { "WinGetId=$PackageId found" } else { "WinGetId=$PackageId not found. ExitCode=$($result.ExitCode)" }
    if (-not [string]::IsNullOrWhiteSpace($stderr)) { $detail += "; stderr=$($stderr.Trim())" }
    return [pscustomobject]@{ Installed = $installed; Detail = $detail }
}

function Test-ComplianceSoftwareInstalled {
    param(
        [Parameter(Mandatory)]$Row,
        [string]$WingetExe
    )

    $validationType = [string](Get-ObjectPropertyValue -Object $Row -Names @('ValidationType','DetectionType') -Default 'RegistryDisplayNameContains')
    $validationType = $validationType.Trim()

    $packageId = [string](Get-ObjectPropertyValue -Object $Row -Names @('WinGetPackageId','PackageId') -Default '')
    if ($validationType -eq 'WinGetId' -or (-not [string]::IsNullOrWhiteSpace($packageId) -and [string]::IsNullOrWhiteSpace([string](Get-ObjectPropertyValue -Object $Row -Names @('DetectionValue') -Default '')))) {
        return Test-WinGetPackageInstalled -PackageId $packageId -WingetExe $WingetExe
    }

    $detectionType = $validationType
    $detectionValue = [string](Get-ObjectPropertyValue -Object $Row -Names @('DetectionValue','AppName','Name') -Default '')
    $detectionValue = $detectionValue.Trim()

    if ([string]::IsNullOrWhiteSpace($detectionValue)) {
        return [pscustomobject]@{ Installed = $false; Detail = 'No DetectionValue provided.' }
    }

    switch ($detectionType.Trim().ToLowerInvariant()) {
        'filepath' {
            $path = [System.Environment]::ExpandEnvironmentVariables($detectionValue)
            return [pscustomobject]@{ Installed = (Test-Path -LiteralPath $path); Detail = "FilePath=$path" }
        }
        'registrydisplaynameexact' {
            $match = @(Get-InstalledSoftwareRegistryEntries | Where-Object { ([string]$_.DisplayName) -eq $detectionValue }) | Select-Object -First 1
            $detail = if ($match) { "DisplayName=$($match.DisplayName); Version=$($match.DisplayVersion)" } else { "DisplayName exact match not found: $detectionValue" }
            return [pscustomobject]@{ Installed = [bool]$match; Detail = $detail }
        }
        'registrydisplaynamecontains' {
            $match = @(Get-InstalledSoftwareRegistryEntries | Where-Object { ([string]$_.DisplayName).IndexOf($detectionValue, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }) | Select-Object -First 1
            $detail = if ($match) { "DisplayName=$($match.DisplayName); Version=$($match.DisplayVersion)" } else { "DisplayName containing '$detectionValue' not found" }
            return [pscustomobject]@{ Installed = [bool]$match; Detail = $detail }
        }
        default {
            return [pscustomobject]@{ Installed = $false; Detail = "Unsupported ValidationType/DetectionType '$detectionType'. Supported: WinGetId, RegistryDisplayNameContains, RegistryDisplayNameExact, FilePath." }
        }
    }
}

function Resolve-ComplianceInstallerPath {
    param(
        [Parameter(Mandatory)]$Row,
        [Parameter(Mandatory)][string]$InstallShare,
        [Parameter(Mandatory)][string]$LocalRoot
    )

    $networkPath = [string](Get-ObjectPropertyValue -Object $Row -Names @('NetworkPath') -Default '')
    if (-not [string]::IsNullOrWhiteSpace($networkPath)) { return [System.Environment]::ExpandEnvironmentVariables($networkPath) }

    $scriptPath = [string](Get-ObjectPropertyValue -Object $Row -Names @('ScriptPath') -Default '')
    if (-not [string]::IsNullOrWhiteSpace($scriptPath)) {
        if ([System.IO.Path]::IsPathRooted($scriptPath)) { return [System.Environment]::ExpandEnvironmentVariables($scriptPath) }
        $localCandidate = Resolve-AgentPath -BasePath $LocalRoot -ChildPath $scriptPath
        if (Test-Path -LiteralPath $localCandidate -PathType Leaf) { return $localCandidate }
        return (Resolve-AgentPath -BasePath $InstallShare -ChildPath $scriptPath)
    }

    $relativePath = [string](Get-ObjectPropertyValue -Object $Row -Names @('InstallerRelativePath') -Default '')
    if (-not [string]::IsNullOrWhiteSpace($relativePath)) { return (Resolve-AgentPath -BasePath $InstallShare -ChildPath $relativePath) }

    return ''
}

function Invoke-ComplianceInstaller {
    param(
        [Parameter(Mandatory)]$Row,
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][string]$InstallShare,
        [Parameter(Mandatory)][string]$LocalRoot
    )

    $name = [string](Get-ObjectPropertyValue -Object $Row -Names @('AppName','Name') -Default 'UnnamedComplianceSoftware')
    $installerType = [string](Get-ObjectPropertyValue -Object $Row -Names @('InstallerType') -Default 'Executable')
    $argumentsValue = Get-ObjectPropertyValue -Object $Row -Names @('Arguments','InstallerArguments') -Default ''

    $installerPath = Resolve-ComplianceInstallerPath -Row $Row -InstallShare $InstallShare -LocalRoot $LocalRoot
    $installerPath = [System.Environment]::ExpandEnvironmentVariables($installerPath)
    if ([string]::IsNullOrWhiteSpace($installerPath)) {
        Add-ComplianceResult -Check $name -Status 'ERROR' -Details 'Missing NetworkPath, InstallerRelativePath, or ScriptPath; cannot remediate missing software.' -Action 'InstallSkipped' -Category 'Software'
        return $false
    }
    if (-not (Test-Path -LiteralPath $installerPath -PathType Leaf)) {
        Add-ComplianceResult -Check $name -Status 'ERROR' -Details "Installer not found: $installerPath" -Action 'InstallSkipped' -Category 'Software'
        return $false
    }

    $argList = [System.Collections.Generic.List[string]]::new()
    $filePath = $installerPath
    $logPrefix = "compliance-install-$(Get-SafeFileName $name)"

    switch ($installerType.Trim().ToLowerInvariant()) {
        'executable' {
            foreach ($a in (Convert-ArgumentValueToArray -Value $argumentsValue)) { [void]$argList.Add($a) }
        }
        'msi' {
            $filePath = 'msiexec.exe'
            foreach ($a in @('/i', $installerPath)) { [void]$argList.Add($a) }
            foreach ($a in (Convert-ArgumentValueToArray -Value $argumentsValue)) { [void]$argList.Add($a) }
        }
        'powershell' { }
        'powershellscript' {
            $psExe = 'powershell.exe'
            if ($Config.PSObject.Properties.Name -contains 'PowerShell' -and $Config.PowerShell) {
                if ($Config.PowerShell.PSObject.Properties.Name -contains 'Executable' -and -not [string]::IsNullOrWhiteSpace([string]$Config.PowerShell.Executable)) { $psExe = [string]$Config.PowerShell.Executable }
                if ($Config.PowerShell.PSObject.Properties.Name -contains 'NoProfile' -and [bool]$Config.PowerShell.NoProfile) { [void]$argList.Add('-NoProfile') }
                if ($Config.PowerShell.PSObject.Properties.Name -contains 'ExecutionPolicyBypass' -and [bool]$Config.PowerShell.ExecutionPolicyBypass) { foreach ($a in @('-ExecutionPolicy','Bypass')) { [void]$argList.Add($a) } }
            }
            foreach ($a in @('-File', $installerPath)) { [void]$argList.Add($a) }
            foreach ($a in (Convert-ArgumentValueToArray -Value $argumentsValue)) { [void]$argList.Add($a) }
            $filePath = $psExe
        }
        'commandscript' {
            foreach ($a in @('/c', $installerPath)) { [void]$argList.Add($a) }
            foreach ($a in (Convert-ArgumentValueToArray -Value $argumentsValue)) { [void]$argList.Add($a) }
            $filePath = 'cmd.exe'
        }
        default {
            Add-ComplianceResult -Check $name -Status 'ERROR' -Details "Unsupported InstallerType '$installerType'. Supported: Executable, MSI, PowerShell, PowerShellScript, CommandScript." -Action 'InstallSkipped' -Category 'Software'
            return $false
        }
    }

    if ($installerType.Trim().ToLowerInvariant() -eq 'powershell') {
        $psExe = 'powershell.exe'
        if ($Config.PSObject.Properties.Name -contains 'PowerShell' -and $Config.PowerShell) {
            if ($Config.PowerShell.PSObject.Properties.Name -contains 'Executable' -and -not [string]::IsNullOrWhiteSpace([string]$Config.PowerShell.Executable)) { $psExe = [string]$Config.PowerShell.Executable }
            if ($Config.PowerShell.PSObject.Properties.Name -contains 'NoProfile' -and [bool]$Config.PowerShell.NoProfile) { [void]$argList.Add('-NoProfile') }
            if ($Config.PowerShell.PSObject.Properties.Name -contains 'ExecutionPolicyBypass' -and [bool]$Config.PowerShell.ExecutionPolicyBypass) { foreach ($a in @('-ExecutionPolicy','Bypass')) { [void]$argList.Add($a) } }
        }
        foreach ($a in @('-File', $installerPath)) { [void]$argList.Add($a) }
        foreach ($a in (Convert-ArgumentValueToArray -Value $argumentsValue)) { [void]$argList.Add($a) }
        $filePath = $psExe
    }

    Add-ComplianceResult -Check $name -Status 'MISSING' -Details "Attempting remediation from $installerPath" -Action 'InstallStarted' -Category 'Software'
    $result = Invoke-ExternalCommand -FilePath $filePath -Arguments ([string[]]$argList.ToArray()) -LogName "$logPrefix.log"
    $expected = Get-ExpectedExitCodes -Row $Row
    if ($result.ExitCode -in $expected) {
        Add-ComplianceResult -Check $name -Status 'INSTALLED' -Details "Installer exit code $($result.ExitCode) matched expected codes: $($expected -join ',')" -Action 'InstallFinished' -Category 'Software'
        return $true
    }

    Add-ComplianceResult -Check $name -Status 'ERROR' -Details "Installer exit code $($result.ExitCode) did not match expected codes: $($expected -join ',')" -Action 'InstallFailed' -Category 'Software'
    return $false
}

function Test-SecureBootCompliance {
    param([bool]$Required = $true)
    try {
        if (Get-Command Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) {
            $enabled = [bool](Confirm-SecureBootUEFI)
            $status = if ($enabled -or -not $Required) { 'PASS' } else { 'FAIL' }
            Add-ComplianceResult -Check 'Secure Boot' -Status $status -Details "Required=$Required; Enabled=$enabled" -Category 'HardwareSecurity'
            return
        }
        Add-ComplianceResult -Check 'Secure Boot' -Status ($(if ($Required) { 'UNKNOWN' } else { 'PASS' })) -Details 'Confirm-SecureBootUEFI command was not available.' -Category 'HardwareSecurity'
    } catch {
        Add-ComplianceResult -Check 'Secure Boot' -Status ($(if ($Required) { 'UNKNOWN' } else { 'PASS' })) -Details $_.Exception.Message -Category 'HardwareSecurity'
    }
}

function Test-BitLockerCompliance {
    param([string]$MountPoint = 'C:', [bool]$Required = $true)
    if ([string]::IsNullOrWhiteSpace($MountPoint)) { $MountPoint = 'C:' }
    if ($MountPoint -notmatch '^[A-Za-z]:$') {
        # MountPoint is config-sourced; only a bare drive letter is ever a valid value.
        # Reject anything else outright rather than interpolate it into a WQL filter.
        Add-ComplianceResult -Check "BitLocker $MountPoint" -Status ($(if ($Required) { 'UNKNOWN' } else { 'PASS' })) -Details "MountPoint '$MountPoint' is not a valid drive letter; skipping check." -Category 'HardwareSecurity'
        return
    }
    try {
        $vol = Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume' -Filter "DriveLetter='$MountPoint'" -ErrorAction Stop | Select-Object -First 1
        if ($vol) {
            $protectionOn = ([int]$vol.ProtectionStatus -eq 1)
            $conversionOk = $true
            $conversionStatus = $null
            try { $conversionStatus = (Invoke-CimMethod -InputObject $vol -MethodName GetConversionStatus -ErrorAction SilentlyContinue).ConversionStatus } catch { }
            if ($null -ne $conversionStatus) { $conversionOk = ([int]$conversionStatus -in @(1,2)) }
            $enabled = ($protectionOn -and $conversionOk)
            $status = if ($enabled -or -not $Required) { 'PASS' } else { 'FAIL' }
            Add-ComplianceResult -Check "BitLocker $MountPoint" -Status $status -Details "Required=$Required; ProtectionStatus=$($vol.ProtectionStatus); ConversionStatus=$conversionStatus" -Category 'HardwareSecurity'
        } else {
            Add-ComplianceResult -Check "BitLocker $MountPoint" -Status ($(if ($Required) { 'UNKNOWN' } else { 'PASS' })) -Details 'No encryptable volume record was returned.' -Category 'HardwareSecurity'
        }
    } catch {
        Add-ComplianceResult -Check "BitLocker $MountPoint" -Status ($(if ($Required) { 'UNKNOWN' } else { 'PASS' })) -Details $_.Exception.Message -Category 'HardwareSecurity'
    }
}

function Get-ComplianceRowsFromConfig {
    param([Parameter(Mandatory)]$Compliance)
    if (-not ($Compliance.PSObject.Properties.Name -contains 'RequiredApps' -and $Compliance.RequiredApps)) { return @() }
    $sanitizedRows = @()
    $rowNumber = 1
    foreach ($row in @($Compliance.RequiredApps)) {
        $rowNumber++
        try {
            $sanitizedRows += (ConvertTo-SanitizedCsvRow -Row $row -ListName 'Compliance.RequiredApps' -RowNumber $rowNumber)
        } catch {
            Write-AgentLog "Skipping unsafe/invalid Compliance.RequiredApps row $rowNumber`: $($_.Exception.Message)" 'WARN'
        }
    }
    return $sanitizedRows
}

function Invoke-ComplianceChecks {
    param(
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][string]$ConfigShare,
        [string]$WingetExe = '',
        # Detection runs, remediation does not. Set when a fleet rollout is paused or the logged-in user has deferred updates.
        [switch]$ReportOnly
    )

    if (-not ($Config.PSObject.Properties.Name -contains 'Compliance') -or -not $Config.Compliance) {
        Write-AgentLog 'Compliance checks are not configured.'
        return
    }

    $compliance = $Config.Compliance
    $enabled = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $compliance -Names @('Enabled') -Default $false) -Default $false
    if (-not $enabled) {
        Write-AgentLog 'Compliance checks are disabled by config.'
        return
    }

    Write-AgentLog '=== Compliance Checks ==='
    Write-AgentLog 'Starting baseline compliance inspections.'

    $checkHardware = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $compliance -Names @('CheckHardwareSecurity') -Default $true) -Default $true
    if ($checkHardware) {
        $checkSecureBoot = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $compliance -Names @('CheckSecureBoot') -Default $true) -Default $true
        $secureBootRequired = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $compliance -Names @('SecureBootRequired') -Default $true) -Default $true
        if ($checkSecureBoot) { Test-SecureBootCompliance -Required $secureBootRequired }

        $checkBitLocker = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $compliance -Names @('CheckBitLocker') -Default $true) -Default $true
        $bitLockerRequired = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $compliance -Names @('BitLockerRequired') -Default $true) -Default $true
        if ($checkBitLocker) {
            $mountPoint = [string](Get-ObjectPropertyValue -Object $compliance -Names @('BitLockerMountPoint') -Default 'C:')
            Test-BitLockerCompliance -MountPoint $mountPoint -Required $bitLockerRequired
        }
    }

    $softwareChecksEnabled = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $compliance -Names @('SoftwareChecksEnabled') -Default $false) -Default $false
    if (-not $softwareChecksEnabled) {
        Write-AgentLog 'Compliance software checks are disabled by config.'
        Update-ComplianceSummary
        return
    }

    $softwareRows = @()
    $configRows = Get-ComplianceRowsFromConfig -Compliance $compliance
    if ($configRows.Count -gt 0) { $softwareRows += $configRows }

    $softwareListName = [string](Get-ObjectPropertyValue -Object $compliance -Names @('SoftwareList') -Default 'ComplianceSoftware.csv')
    if ($Config.PSObject.Properties.Name -contains 'FileNames' -and $Config.FileNames -and $Config.FileNames.PSObject.Properties.Name -contains 'ComplianceList' -and -not [string]::IsNullOrWhiteSpace([string]$Config.FileNames.ComplianceList)) { $softwareListName = [string]$Config.FileNames.ComplianceList }

    $softwareListPath = Resolve-AgentPath -BasePath $ConfigShare -ChildPath $softwareListName
    $csvRows = Import-EnabledCsv -Path $softwareListPath -ListName 'compliance software list'
    if ($csvRows.Count -gt 0) { $softwareRows += $csvRows }

    if ($softwareRows.Count -eq 0) {
        Write-AgentLog 'No enabled compliance software rows were loaded.'
        Update-ComplianceSummary
        return
    }

    $installMissing = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $compliance -Names @('InstallMissingSoftware') -Default $false) -Default $false
    if ($ReportOnly -and $installMissing) {
        Write-AgentLog 'Compliance detection is running in report-only mode; missing software will be reported but not installed this run.' 'WARN'
        $installMissing = $false
    }
    $installShare = [string](Get-ObjectPropertyValue -Object $compliance -Names @('InstallShare') -Default '')
    if ([string]::IsNullOrWhiteSpace($installShare)) { $installShare = if ($Config.PSObject.Properties.Name -contains 'SupportShare') { [string]$Config.SupportShare } else { [string]$Config.NetworkRoot } }

    foreach ($row in $softwareRows) {
        if ($row.PSObject.Properties.Name -contains 'Enabled' -and -not (ConvertTo-AgentBool -Value $row.Enabled -Default $true)) { continue }
        $name = [string](Get-ObjectPropertyValue -Object $row -Names @('AppName','Name','WinGetPackageId','DetectionValue') -Default 'UnnamedComplianceSoftware')
        $detected = Test-ComplianceSoftwareInstalled -Row $row -WingetExe $WingetExe
        if ($detected.Installed) {
            Add-ComplianceResult -Check $name -Status 'PASS' -Details $detected.Detail -Category 'Software'
            continue
        }

        Add-ComplianceResult -Check $name -Status 'MISSING' -Details $detected.Detail -Category 'Software'
        if ($installMissing) {
            $installed = Invoke-ComplianceInstaller -Row $row -Config $Config -InstallShare $installShare -LocalRoot ([string]$Config.LocalRoot)
            # The installer has just changed what is installed, so the cached
            # Uninstall-hive snapshot is stale for the recheck below and for
            # every row after this one.
            Clear-InstalledSoftwareRegistryCache
            $recheck = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $row -Names @('RecheckAfterInstall') -Default $true) -Default $true
            if ($installed -and $recheck) {
                $after = Test-ComplianceSoftwareInstalled -Row $row -WingetExe $WingetExe
                Add-ComplianceResult -Check $name -Status ($(if ($after.Installed) { 'PASS' } else { 'FAIL' })) -Details "Post-install detection: $($after.Detail)" -Category 'Software'
                $failRunOnComplianceInstallFailure = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $compliance -Names @('FailRunOnComplianceInstallFailure') -Default $false) -Default $false
                if ((-not $after.Installed) -and $failRunOnComplianceInstallFailure -and $Script:ExitCode -eq 0) { $Script:ExitCode = 4 }
            } elseif (-not $installed) {
                $failRunOnComplianceInstallFailure = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $compliance -Names @('FailRunOnComplianceInstallFailure') -Default $false) -Default $false
                if ($failRunOnComplianceInstallFailure -and $Script:ExitCode -eq 0) { $Script:ExitCode = 4 }
            }
        } else {
            Write-AgentLog "Compliance remediation is disabled. Missing software was reported only: $name" 'WARN'
        }
    }

    Update-ComplianceSummary
    Write-AgentLog "Endpoint Compliance State Evaluation: $(if ($Script:ComplianceSummary.OverallCompliant) { 'COMPLIANT' } else { 'NON-COMPLIANT' })"
    Write-AgentLog 'Compliance checks finished.'
}

# ===== BEGIN inventory collectors, shared with the Standard agent =====
# The two agents share no module, so a change to any function below has to be ported to the other copy.
# The Standard agent does not run under Set-StrictMode and this one does, so the Get-Enterprise* wrappers below disable strict mode around exactly these calls.
function Write-AgentLocalLog {
    param([string]$Message, [string]$Level = 'INFO')
    $mappedLevel = if ($Level -in @('INFO','WARN','ERROR','SUCCESS')) { $Level } else { 'INFO' }
    Write-AgentLog -Message $Message -Level $mappedLevel
}

function Test-AgentObjectProperty {
    param($Object, [string]$Name)
    if ($null -eq $Object -or [string]::IsNullOrWhiteSpace($Name)) { return $false }
    try { return ($null -ne $Object.PSObject.Properties[$Name]) } catch { return $false }
}

function Get-MachineGuid {
    try { return (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid } catch { return '' }
}

function Get-InstalledPrograms {
    $items = @()
    foreach ($path in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        try {
            $items += Get-ItemProperty -Path $path -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
                [pscustomobject]@{ Name=[string]$_.DisplayName; Version=[string]$_.DisplayVersion; Publisher=[string]$_.Publisher; InstallLocation=[string]$_.InstallLocation; UninstallString=[string]$_.UninstallString }
            }
        } catch { }
    }
    return @($items | Sort-Object Name -Unique)
}

function Convert-AgentSoftwareInventoryString {
    param([object]$Value,[int]$MaxLength=256)
    if ($null -eq $Value) { return '' }
    $text = ([string]$Value).Trim() -replace '[\x00-\x1F]', ' '
    $text = $text -replace '(["'';|&<>`])', ''
    $text = $text -replace '\s{2,}', ' '
    if ($text.Length -gt $MaxLength) { $text = $text.Substring(0,$MaxLength) }
    return $text.Trim()
}

$Script:HardwareInventoryPlaceholderValues = @(
    'standard','default string','default','none','n/a','na','null','unknown',
    'invalid','not specified','not available','no asset tag','no asset information',
    'to be filled by o.e.m.','to be filled by oem','filled by oem','o.e.m.','oem',
    'system product name','system manufacturer','system serial number',
    'system version','chassis manufacture','chassis serial number','chassis version',
    'base board version','asset tag','0123456789','123456789','x.x.x','empty'
)

$Script:HardwareChassisTypeNames = @{
    1='Other'; 2='Unknown'; 3='Desktop'; 4='Low Profile Desktop'; 5='Pizza Box';
    6='Mini Tower'; 7='Tower'; 8='Portable'; 9='Laptop'; 10='Notebook';
    11='Hand Held'; 12='Docking Station'; 13='All in One'; 14='Sub Notebook';
    15='Space-saving'; 16='Lunch Box'; 17='Main System Chassis';
    18='Expansion Chassis'; 19='Sub Chassis'; 20='Bus Expansion Chassis';
    21='Peripheral Chassis'; 22='Storage Chassis'; 23='Rack Mount Chassis';
    24='Sealed-case PC'; 30='Tablet'; 31='Convertible'; 32='Detachable';
    35='Mini PC'; 36='Stick PC'
}

$Script:HardwarePCSystemTypeNames = @{
    0='Unspecified'; 1='Desktop'; 2='Mobile'; 3='Workstation';
    4='Enterprise Server'; 5='SOHO Server'; 6='Appliance PC';
    7='Performance Server'; 8='Maximum'
}

function Convert-AgentHardwareInventoryValue {
    # Normalizes one SMBIOS/CIM string: reuses the existing inventory sanitizer
    # for control-character and delimiter stripping, then drops known
    # placeholder text. -Identifier additionally rejects values that carry no
    # information as an identifier (all zeroes, or one repeated character),
    # which is how unprogrammed serials and UUIDs actually present.
    param([object]$Value,[int]$MaxLength=128,[switch]$Identifier)
    $text = Convert-AgentSoftwareInventoryString -Value $Value -MaxLength $MaxLength
    if (-not $text) { return '' }
    if ($Script:HardwareInventoryPlaceholderValues -contains $text.ToLowerInvariant()) { return '' }
    if ($Identifier) {
        $compact = ($text -replace '[\s\-{}]', '')
        if (-not $compact) { return '' }
        if ($compact -match '^0+$') { return '' }
        if ($compact.Length -gt 1 -and $compact -match '^(.)\1+$') { return '' }
    }
    return $text
}

function Get-AgentCimInstanceSafe {
    # Each hardware class is queried independently so one unavailable class
    # degrades that section to empty rather than losing the whole hardware
    # block: Win32_Tpm requires elevation, Win32_Battery is absent on desktops,
    # and the Storage namespace is missing on older builds. A hardware fact the
    # endpoint cannot report must read as "not reported", never as a guess.
    # -Failed lets a caller tell "the query failed" apart from "the query
    # succeeded and this machine has none of these". Reporting a failed TPM or
    # battery query as absent hardware would be a guess, and an absent TPM is a
    # very different posture fact from an unreadable one.
    param([Parameter(Mandatory)][string]$ClassName,[string]$Namespace='root\CIMV2',[ref]$Failed)
    if ($null -ne $Failed) { $Failed.Value = $false }
    try { return @(Get-CimInstance -Namespace $Namespace -ClassName $ClassName -ErrorAction Stop) }
    catch {
        if ($null -ne $Failed) { $Failed.Value = $true }
        Write-AgentLocalLog -Level 'INFO' -Message ("Hardware inventory: {0}:{1} is unavailable and was skipped. {2}" -f $Namespace,$ClassName,$_.Exception.Message)
        return @()
    }
}

function Get-AgentChassisTypeName {
    param([object]$ChassisTypes)
    foreach ($value in @($ChassisTypes)) {
        $key = 0
        try { $key = [int]$value } catch { continue }
        if ($Script:HardwareChassisTypeNames.ContainsKey($key)) { return [string]$Script:HardwareChassisTypeNames[$key] }
        return ('Type {0}' -f $key)
    }
    return ''
}

function Get-AgentFirmwareBootMode {
    # Secure Boot and BitLocker both depend on the machine having booted UEFI,
    # so an endpoint still booting legacy is a posture fact, not trivia. Three
    # sources in descending reliability, because no single one holds
    # everywhere: firmware_type is set in the system environment block;
    # PEFirmwareType is documented but genuinely absent on many real UEFI
    # installs; and the SecureBoot\State key exists only on UEFI firmware at
    # all, which makes its presence a usable last resort. Returns '' rather
    # than a guess when none of the three answers.
    $fromEnv = ''
    try { $fromEnv = [string]$env:firmware_type } catch { $fromEnv = '' }
    if ($fromEnv) {
        switch ($fromEnv.Trim().ToUpperInvariant()) {
            'UEFI' { return 'UEFI' }
            'LEGACY' { return 'BIOS' }
        }
    }
    try {
        $value = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name 'PEFirmwareType' -ErrorAction Stop).PEFirmwareType
        switch ([int]$value) {
            1 { return 'BIOS' }
            2 { return 'UEFI' }
        }
    } catch { }
    try {
        if (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State') { return 'UEFI' }
    } catch { }
    return ''
}

function Get-HardwareInventory {
    # Returns an ordered hashtable of hardware facts, or $null when disabled.
    # Every section is independently guarded: a partial hardware block is
    # useful, a thrown one is not.
    param([object]$Settings)
    if (-not $Settings -or -not [bool]$Settings.Enabled) { return $null }
    $includeIdentifiers = [bool]$Settings.IncludeIdentifiers
    $maxItems = [int]$Settings.MaxItems
    $inv = [ordered]@{}

    $system = @(Get-AgentCimInstanceSafe -ClassName 'Win32_ComputerSystem') | Select-Object -First 1
    if ($system) {
        $inv['Manufacturer'] = Convert-AgentHardwareInventoryValue -Value $system.Manufacturer -MaxLength 128
        $inv['Model'] = Convert-AgentHardwareInventoryValue -Value $system.Model -MaxLength 128
        $inv['SystemFamily'] = Convert-AgentHardwareInventoryValue -Value $system.SystemFamily -MaxLength 128
        $inv['SystemSku'] = Convert-AgentHardwareInventoryValue -Value $system.SystemSKUNumber -MaxLength 128
        try { $inv['LogicalProcessors'] = [int]$system.NumberOfLogicalProcessors } catch { }
        # TotalPhysicalMemory is what the OS can see, which is short of installed
        # capacity by whatever firmware and integrated graphics reserve. The
        # per-module sum below is the installed figure. Both are reported because
        # a capacity question and an upgrade question need different numbers.
        try { $inv['VisibleMemoryBytes'] = [int64]$system.TotalPhysicalMemory } catch { }
        $pcType = 0
        try { $pcType = [int]$system.PCSystemType } catch { $pcType = 0 }
        if ($Script:HardwarePCSystemTypeNames.ContainsKey($pcType)) { $inv['SystemType'] = [string]$Script:HardwarePCSystemTypeNames[$pcType] }
    }

    $product = @(Get-AgentCimInstanceSafe -ClassName 'Win32_ComputerSystemProduct') | Select-Object -First 1
    if ($product -and $includeIdentifiers) {
        $inv['SmbiosUuid'] = Convert-AgentHardwareInventoryValue -Value $product.UUID -MaxLength 64 -Identifier
    }

    $bios = @(Get-AgentCimInstanceSafe -ClassName 'Win32_BIOS') | Select-Object -First 1
    if ($bios) {
        $inv['BiosVendor'] = Convert-AgentHardwareInventoryValue -Value $bios.Manufacturer -MaxLength 128
        # SMBIOSBIOSVersion is the vendor-facing BIOS/UEFI version string --
        # the value a vendor update tool and a firmware baseline both compare
        # against. Win32_BIOS.Version is the SMBIOS vendor/build identifier and
        # is not interchangeable with it, so both are kept.
        $inv['BiosVersion'] = Convert-AgentHardwareInventoryValue -Value $bios.SMBIOSBIOSVersion -MaxLength 128
        $inv['BiosBuildIdentifier'] = Convert-AgentHardwareInventoryValue -Value $bios.Version -MaxLength 128
        try {
            if ($bios.ReleaseDate) { $inv['BiosReleaseDate'] = ([datetime]$bios.ReleaseDate).ToString('yyyy-MM-dd') }
        } catch { }
        if ($includeIdentifiers) {
            $inv['SerialNumber'] = Convert-AgentHardwareInventoryValue -Value $bios.SerialNumber -MaxLength 128 -Identifier
        }
    }

    $enclosure = @(Get-AgentCimInstanceSafe -ClassName 'Win32_SystemEnclosure') | Select-Object -First 1
    if ($enclosure) {
        $inv['ChassisType'] = Get-AgentChassisTypeName -ChassisTypes $enclosure.ChassisTypes
        if ($includeIdentifiers) {
            $inv['AssetTag'] = Convert-AgentHardwareInventoryValue -Value $enclosure.SMBIOSAssetTag -MaxLength 128 -Identifier
            if (-not $inv['SerialNumber']) {
                $inv['SerialNumber'] = Convert-AgentHardwareInventoryValue -Value $enclosure.SerialNumber -MaxLength 128 -Identifier
            }
        }
    }

    $inv['FirmwareBootMode'] = Get-AgentFirmwareBootMode

    $cpu = @(Get-AgentCimInstanceSafe -ClassName 'Win32_Processor') | Select-Object -First 1
    if ($cpu) {
        $inv['ProcessorName'] = Convert-AgentHardwareInventoryValue -Value $cpu.Name -MaxLength 192
        try { $inv['ProcessorCores'] = [int]$cpu.NumberOfCores } catch { }
        try { $inv['ProcessorMaxClockMhz'] = [int]$cpu.MaxClockSpeed } catch { }
        try { $inv['VirtualizationFirmwareEnabled'] = [bool]$cpu.VirtualizationFirmwareEnabled } catch { }
    }

    if ([bool]$Settings.IncludeMemoryModules) {
        $modules = @(Get-AgentCimInstanceSafe -ClassName 'Win32_PhysicalMemory')
        if ($modules.Count -gt 0) {
            $rows = @()
            $installedBytes = [int64]0
            foreach ($module in @($modules | Select-Object -First $maxItems)) {
                $capacity = [int64]0
                try { $capacity = [int64]$module.Capacity } catch { $capacity = 0 }
                $installedBytes += $capacity
                $row = [ordered]@{
                    Slot = Convert-AgentHardwareInventoryValue -Value $module.DeviceLocator -MaxLength 64
                    CapacityBytes = $capacity
                }
                try { $row.SpeedMhz = [int]$module.Speed } catch { }
                $row.Manufacturer = Convert-AgentHardwareInventoryValue -Value $module.Manufacturer -MaxLength 128
                $row.PartNumber = Convert-AgentHardwareInventoryValue -Value $module.PartNumber -MaxLength 128
                $rows += [pscustomobject]$row
            }
            $inv['MemoryModules'] = @($rows)
            $inv['MemoryModuleCount'] = @($modules).Count
            $inv['InstalledMemoryBytes'] = $installedBytes
        }
    }

    if ([bool]$Settings.IncludeDisks) {
        $drives = @(Get-AgentCimInstanceSafe -ClassName 'Win32_DiskDrive')
        if ($drives.Count -gt 0) {
            $rows = @()
            foreach ($drive in @($drives | Select-Object -First $maxItems)) {
                $row = [ordered]@{
                    Model = Convert-AgentHardwareInventoryValue -Value $drive.Model -MaxLength 128
                    InterfaceType = Convert-AgentHardwareInventoryValue -Value $drive.InterfaceType -MaxLength 32
                }
                try { $row.SizeBytes = [int64]$drive.Size } catch { }
                if ($includeIdentifiers) {
                    $row.SerialNumber = Convert-AgentHardwareInventoryValue -Value $drive.SerialNumber -MaxLength 128 -Identifier
                }
                $rows += [pscustomobject]$row
            }
            $inv['Disks'] = @($rows)
            $inv['DiskCount'] = @($drives).Count
        }
        # MSFT_PhysicalDisk carries media type and SMART-backed health, neither
        # of which Win32_DiskDrive exposes. HealthStatus 0 = Healthy; anything
        # else is a drive worth replacing before it takes an endpoint with it.
        $physical = @(Get-AgentCimInstanceSafe -ClassName 'MSFT_PhysicalDisk' -Namespace 'root\Microsoft\Windows\Storage')
        if ($physical.Count -gt 0) {
            $mediaNames = @{ 0='Unspecified'; 3='HDD'; 4='SSD'; 5='SCM' }
            # MSFT_PhysicalDisk.BusType. Win32_DiskDrive.InterfaceType says
            # "SCSI" for every NVMe drive, so this is the only true answer.
            $busNames = @{ 1='SCSI'; 2='ATAPI'; 3='ATA'; 4='IEEE 1394'; 5='SSA'; 6='Fibre Channel'; 7='USB'; 8='RAID'; 9='iSCSI'; 10='SAS'; 11='SATA'; 12='SD'; 13='MMC'; 14='Virtual'; 15='File-backed virtual'; 16='Storage Spaces'; 17='NVMe'; 18='SCM'; 19='UFS' }
            $healthNames = @{ 0='Healthy'; 1='Warning'; 2='Unhealthy' }
            $rows = @()
            foreach ($disk in @($physical | Select-Object -First $maxItems)) {
                $row = [ordered]@{ FriendlyName = Convert-AgentHardwareInventoryValue -Value $disk.FriendlyName -MaxLength 128 }
                $mediaKey = -1
                try { $mediaKey = [int]$disk.MediaType } catch { $mediaKey = -1 }
                if ($mediaNames.ContainsKey($mediaKey)) { $row.MediaType = [string]$mediaNames[$mediaKey] }
                $healthKey = -1
                try { $healthKey = [int]$disk.HealthStatus } catch { $healthKey = -1 }
                if ($healthNames.ContainsKey($healthKey)) { $row.HealthStatus = [string]$healthNames[$healthKey] }
                $busKey = -1
                try { $busKey = [int]$disk.BusType } catch { $busKey = -1 }
                if ($busNames.ContainsKey($busKey)) { $row.BusType = [string]$busNames[$busKey] }
                $rows += [pscustomobject]$row
            }
            $inv['PhysicalDisks'] = @($rows)
        }
    }

    # TPM presence and spec version are the actual prerequisites for BitLocker
    # and for Windows 11 eligibility, so a fleet-wide view of them is what makes
    # an encryption policy plannable rather than trial-and-error. Win32_Tpm
    # needs elevation; the agent runs as SYSTEM, so this normally succeeds.
    $tpmQueryFailed = $false
    $tpm = @(Get-AgentCimInstanceSafe -ClassName 'Win32_Tpm' -Namespace 'root\CIMV2\Security\MicrosoftTpm' -Failed ([ref]$tpmQueryFailed)) | Select-Object -First 1
    if ($tpm) {
        $inv['TpmPresent'] = $true
        try { $inv['TpmEnabled'] = [bool]$tpm.IsEnabled_InitialValue } catch { }
        try { $inv['TpmActivated'] = [bool]$tpm.IsActivated_InitialValue } catch { }
        # SpecVersion is a comma-separated list whose first element is the spec
        # revision ("2.0, 0, 1.38"); only that first element is comparable.
        $specVersion = Convert-AgentHardwareInventoryValue -Value $tpm.SpecVersion -MaxLength 64
        if ($specVersion) { $inv['TpmSpecVersion'] = (($specVersion -split ',')[0]).Trim() }
        $inv['TpmManufacturer'] = Convert-AgentHardwareInventoryValue -Value $tpm.ManufacturerIdTxt -MaxLength 64
        $inv['TpmFirmwareVersion'] = Convert-AgentHardwareInventoryValue -Value $tpm.ManufacturerVersion -MaxLength 64
    } elseif (-not $tpmQueryFailed) {
        # Left absent entirely when the query itself failed: "not reported",
        # never "no TPM fitted".
        $inv['TpmPresent'] = $false
    }

    $batteryQueryFailed = $false
    $battery = @(Get-AgentCimInstanceSafe -ClassName 'Win32_Battery' -Failed ([ref]$batteryQueryFailed)) | Select-Object -First 1
    if ($battery) {
        $inv['BatteryPresent'] = $true
        try { $inv['BatteryChargeRemainingPercent'] = [int]$battery.EstimatedChargeRemaining } catch { }
    } elseif (-not $batteryQueryFailed) {
        # A desktop legitimately has no Win32_Battery instance, so a successful
        # query returning none is a real answer, unlike a failed one.
        $inv['BatteryPresent'] = $false
    }

    $inv['CollectedAt'] = (Get-Date).ToString('o')
    return $inv
}

function Find-InstalledProgram {
    param([object[]]$Programs,[string[]]$Patterns)
    foreach ($pattern in $Patterns) {
        $hit = $Programs | Where-Object { $_.Name -like "*$pattern*" } | Select-Object -First 1
        if ($hit) { return $hit }
    }
    return $null
}

function Get-ServiceMatch {
    param([string[]]$Names,[string[]]$DisplayPatterns)
    try {
        $services = @(Get-CimInstance Win32_Service -ErrorAction Stop)
        foreach ($name in $Names) {
            $hit = $services | Where-Object { $_.Name -ieq $name } | Select-Object -First 1
            if ($hit) { return $hit }
        }
        foreach ($pattern in $DisplayPatterns) {
            $hit = $services | Where-Object { $_.DisplayName -like "*$pattern*" -or $_.Name -like "*$pattern*" } | Select-Object -First 1
            if ($hit) { return $hit }
        }
    } catch { }
    return $null
}

function Get-ExecutableFromPathName {
    param([string]$PathName)
    if (-not $PathName) { return '' }
    $text = $PathName.Trim()
    if ($text.StartsWith('"')) {
        $end = $text.IndexOf('"',1)
        if ($end -gt 1) { return $text.Substring(1,$end-1) }
    }
    return ($text -split '\s+')[0]
}

function Get-ServiceFileVersion {
    param($Service)
    try {
        $exe = Get-ExecutableFromPathName -PathName ([string]$Service.PathName)
        if ($exe -and (Test-Path -LiteralPath $exe)) { return (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion }
    } catch { }
    return ''
}

function Convert-ProductStateHex {
    param($State)
    try { return ('0x{0:X6}' -f ([int]$State)) } catch { return [string]$State }
}

function Test-MicrosoftDefenderEppName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $text = ([string]$Name).Trim()
    return ($text -match '(?i)\b(microsoft|windows)\s+defender\b' -or
        $text -match '(?i)\bmicrosoft\s+security\s+essentials\b' -or
        $text -match '(?i)\bwindows\s+security\b')
}

function Test-InstalledEppProgramName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $text = Convert-AgentSoftwareInventoryString -Value $Name -MaxLength 256
    if ([string]::IsNullOrWhiteSpace($text)) { return $false }
    if (Test-MicrosoftDefenderEppName -Name $text) { return $false }
    foreach ($exclude in @(
        '(?i)\bEndpointOps\b',
        '(?i)\bESET\s+(Management|Remote Administrator)\s+Agent\b',
        '(?i)\bSophos\s+(Health|Diagnostic|Management|Update)\b',
        '(?i)\bTrend Micro\b.*\b(Plugin|Diagnostic|Troubleshooting)\b',
        '(?i)\bCisco\b.*\bAnyConnect\b',
        '(?i)\bFortiClient\s+VPN\b',
        '(?i)\b(Wazuh|Tenable|Commvault)\b'
    )) {
        if ($text -match $exclude) { return $false }
    }
    foreach ($pattern in @(
        '(?i)\bESET\b.*\b(Endpoint|Internet Security|Security|Antivirus|Anti-Virus|NOD32|Protect)\b',
        '(?i)\bTrend Micro\b.*\b(Apex One|OfficeScan|Worry-Free|Deep Security|Endpoint|Security|Anti.?Virus)\b',
        '(?i)\bSophos\b.*\b(Endpoint|Intercept X|Anti.?Virus|Protection|Security)\b',
        '(?i)\bCrowdStrike\b.*\b(Falcon|Sensor)\b',
        '(?i)\bSentinelOne\b.*\b(Agent|Endpoint|Singularity|Sentinel Agent)\b',
        '(?i)\bBitdefender\b.*\b(Endpoint|GravityZone|Security|Antivirus|Anti.?Virus)\b',
        '(?i)\bKaspersky\b.*\b(Endpoint|Security|Anti.?Virus|Internet Security)\b',
        '(?i)\b(Symantec|Broadcom)\b.*\b(Endpoint|Protection|Security|Anti.?Virus)\b',
        '(?i)\b(McAfee|Trellix)\b.*\b(Endpoint|Security|Agent|Threat Prevention|Anti.?Virus|ENS)\b',
        '(?i)\bCisco\b.*\b(Secure Endpoint|AMP for Endpoints|Malware Defense)\b',
        '(?i)\bMalwarebytes\b.*\b(Endpoint|Anti-Malware|Anti.?Virus|Protection|Nebula)\b',
        '(?i)\b(Webroot|SecureAnywhere)\b.*\b(Endpoint|Security|Anti.?Virus|Protection|SecureAnywhere)\b',
        '(?i)\b(F-Secure|WithSecure)\b.*\b(Endpoint|Client Security|Computer Protection|Elements Agent|Anti.?Virus)\b',
        '(?i)\b(Avast|AVG|Avira)\b.*\b(Endpoint|Business|Security|Anti.?Virus|Antivirus)\b',
        '(?i)\b(Panda|WatchGuard)\b.*\b(Endpoint|Security|Protection|Anti.?Virus)\b',
        '(?i)\b(Check Point|Harmony Endpoint|ZoneAlarm)\b.*\b(Endpoint|Security|Anti.?Virus|Protection)\b',
        '(?i)\b(FortiClient|Fortinet)\b.*\b(Endpoint|Security|Anti.?Virus|EDR|FortiEDR)\b',
        '(?i)\b(Carbon Black|VMware Carbon Black|CB Defense)\b',
        '(?i)\b(Cylance|BlackBerry Protect)\b',
        '(?i)\b(Palo Alto|Cortex XDR|Traps)\b',
        '(?i)\b(FireEye|HX Agent)\b',
        '(?i)\b(Huntress|VIPRE|G DATA|Total Defense)\b.*\b(Agent|Endpoint|Security|Anti.?Virus|Protection)\b',
        '(?i)\bAcronis\s+Cyber\s+Protect\b',
        '(?i)\b[A-Za-z0-9 ._-]+\b.*\b(Endpoint Protection|Endpoint Security|Antivirus|Anti-Virus|EDR|XDR)\b'
    )) {
        if ($text -match $pattern) { return $true }
    }
    return $false
}

function New-EppProductObject {
    param(
        [string]$Name,
        $ProductState = $null,
        [string]$Path = '',
        [string]$Source = '',
        [string]$Version = '',
        [string]$Publisher = ''
    )
    $safeName = Convert-AgentSoftwareInventoryString -Value $Name -MaxLength 160
    if ([string]::IsNullOrWhiteSpace($safeName)) { return $null }
    $stateText = ''
    if ($null -ne $ProductState -and [string]$ProductState -ne '') { $stateText = Convert-ProductStateHex $ProductState }
    $isMicrosoft = Test-MicrosoftDefenderEppName -Name $safeName
    return [pscustomobject][ordered]@{
        Name = $safeName
        ProductState = $stateText
        Path = Convert-AgentSoftwareInventoryString -Value $Path -MaxLength 260
        Source = Convert-AgentSoftwareInventoryString -Value $Source -MaxLength 64
        Version = Convert-AgentSoftwareInventoryString -Value $Version -MaxLength 128
        Publisher = Convert-AgentSoftwareInventoryString -Value $Publisher -MaxLength 160
        IsMicrosoft = [bool]$isMicrosoft
        IsThirdParty = [bool](-not $isMicrosoft)
    }
}

function Normalize-EppProductName {
    param([string]$Name)
    return (([string]$Name).ToLowerInvariant() -replace '[^a-z0-9]+','').Trim()
}

function Get-EppVendorHints {
    param([string]$Name)
    $hints = @()
    foreach ($vendor in @(
        'ESET','Trend Micro','Sophos','CrowdStrike','SentinelOne','Bitdefender','Kaspersky',
        'Symantec','Broadcom','Norton','McAfee','Trellix','Cisco','Malwarebytes','Webroot',
        'F-Secure','WithSecure','Avast','AVG','Avira','Panda','WatchGuard','Check Point',
        'Harmony Endpoint','FortiClient','Fortinet','Carbon Black','VMware Carbon Black',
        'Cylance','BlackBerry','Palo Alto','Cortex XDR','FireEye','Huntress','VIPRE',
        'G DATA','Total Defense','Acronis'
    )) {
        if ([string]$Name -match [regex]::Escape($vendor)) { $hints += $vendor }
    }
    return @($hints | Select-Object -Unique)
}

function Get-RegisteredEppProducts {
    $items = @()
    try {
        $items = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object {
            New-EppProductObject -Name ([string]$_.displayName) -ProductState $_.productState -Path ([string]$_.pathToSignedProductExe) -Source 'SecurityCenter2'
        } | Where-Object { $null -ne $_ })
    } catch { }
    return @($items)
}

function Get-InstalledEppProgramCandidates {
    param([object[]]$Programs)
    $items = @()
    foreach ($program in @($Programs)) {
        $programName = [string]$program.Name
        if (Test-InstalledEppProgramName -Name $programName) {
            $candidate = New-EppProductObject -Name $programName -Source 'InstalledPrograms' -Version ([string]$program.Version) -Publisher ([string]$program.Publisher)
            if ($candidate) { $items += $candidate }
        }
    }
    return @($items | Sort-Object Name -Unique)
}

function Select-PrimaryEppProduct {
    param([object[]]$Products)
    foreach ($source in @('SecurityCenter2','InstalledPrograms','DefenderStatus')) {
        foreach ($product in @($Products)) {
            if ([bool]$product.IsThirdParty -and [string]$product.Source -eq $source) { return $product }
        }
    }
    foreach ($product in @($Products)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$product.Name)) { return $product }
    }
    return $null
}

function Get-EppProgramVersion {
    param([object[]]$Programs,[object]$Product)
    if ($null -eq $Product) { return '' }
    if (-not [string]::IsNullOrWhiteSpace([string]$Product.Version)) { return [string]$Product.Version }
    $name = [string]$Product.Name
    $patterns = @($name, ($name -replace '(?i)\s+Antivirus\b',''), ($name -replace '(?i)\s+Anti-Virus\b',''), ($name -replace '(?i)\s+Endpoint.*$',''), ($name -replace '(?i)\s+Security.*$',''))
    $patterns += Get-EppVendorHints -Name $name
    $patterns = @($patterns | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Select-Object -Unique)
    $prog = Find-InstalledProgram -Programs $Programs -Patterns $patterns
    if ($prog) { return (Convert-AgentSoftwareInventoryString -Value $prog.Version -MaxLength 128) }
    return ''
}

function Find-EppPatternVersionInRegistry {
    param(
        [string[]]$RootPaths,
        [int]$MaxDepth = 5,
        [int]$MaxKeysToVisit = 3000,
        [int]$TimeBudgetMs = 3000
    )
    $includeRegex = '(?i)(pattern|signature|virus.?def|vdf|dat.?ver|definition|sigver|malwaredef|threatdef|contentver|avdef|dbversion|sigdb|scanner)'
    $excludeRegex = '(?i)(^product.?version$|^version$|installdate|scanenginepath|updateurl|licens|id$|build$)'
    $results = @()
    $visited = 0
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $stack = New-Object System.Collections.Generic.Stack[object]
    foreach ($root in @($RootPaths | Select-Object -Unique)) {
        $stack.Push([pscustomobject]@{ Path = $root; Depth = 0 })
    }

    while ($stack.Count -gt 0 -and $visited -lt $MaxKeysToVisit -and $sw.ElapsedMilliseconds -lt $TimeBudgetMs) {
        $node = $stack.Pop()
        $visited++
        $key = $null
        try { $key = Get-Item -LiteralPath $node.Path -ErrorAction Stop } catch { continue }

        try {
            foreach ($valueName in @($key.GetValueNames())) {
                if ([string]::IsNullOrWhiteSpace($valueName)) { continue }
                if ($valueName -notmatch $includeRegex -or $valueName -match $excludeRegex) { continue }
                $val = $null
                try { $val = $key.GetValue($valueName) } catch { continue }
                $valText = [string]$val
                if ([string]::IsNullOrWhiteSpace($valText) -or $valText -notmatch '[0-9]') { continue }
                $results += [pscustomobject]@{ Path = $node.Path; Name = $valueName; Value = $valText }
            }
        } catch { }

        if ($node.Depth -lt $MaxDepth) {
            try {
                foreach ($childName in @($key.GetSubKeyNames())) {
                    $stack.Push([pscustomobject]@{ Path = "$($node.Path)\$childName"; Depth = ($node.Depth + 1) })
                }
            } catch { }
        }
    }
    return @($results)
}

function Get-EppVendorRegistryRoots {
    param([string]$Name,[string]$Publisher)
    $tokens = @()
    $tokens += @(Get-EppVendorHints -Name $Name)
    if ($Publisher) { $tokens += @(Get-EppVendorHints -Name $Publisher) }
    $cleanName = ([string]$Name -replace '(?i)\b(Antivirus|Anti-Virus|Endpoint|Security|Internet|Protection|Agent|Client|for Windows)\b', '').Trim()
    if ($cleanName) { $tokens += $cleanName }
    if ($Publisher) { $tokens += $Publisher }

    $normTokens = @($tokens | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
        ForEach-Object { ([string]$_ -replace '[^A-Za-z0-9]', '').ToLowerInvariant() } |
        Where-Object { $_.Length -ge 3 } | Select-Object -Unique)
    if ($normTokens.Count -eq 0) { return @() }

    $roots = @()
    foreach ($base in @('HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node')) {
        $subkeys = $null
        try { $subkeys = Get-ChildItem -Path $base -ErrorAction Stop } catch { continue }
        foreach ($sk in $subkeys) {
            $skNorm = ([string]$sk.PSChildName -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
            if ([string]::IsNullOrWhiteSpace($skNorm)) { continue }
            foreach ($tok in $normTokens) {
                if ($skNorm -like "*$tok*" -or $tok -like "*$skNorm*") {
                    $roots += "$base\$($sk.PSChildName)"
                    break
                }
            }
        }
    }
    return @($roots | Select-Object -Unique)
}

function Get-EppPatternVersionFromRegistry {
    param([string]$Name,[string]$Publisher)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    try {
        $roots = @(Get-EppVendorRegistryRoots -Name $Name -Publisher $Publisher)
        if ($roots.Count -eq 0) { return '' }
        $hits = @(Find-EppPatternVersionInRegistry -RootPaths $roots)
        if ($hits.Count -eq 0) { return '' }
        $best = $hits | Where-Object { $_.Name -match '(?i)pattern' } | Select-Object -First 1
        if (-not $best) { $best = $hits | Where-Object { $_.Name -match '(?i)signature' } | Select-Object -First 1 }
        if (-not $best) { $best = $hits | Where-Object { $_.Name -match '(?i)virus.?def|vdf' } | Select-Object -First 1 }
        if (-not $best) { $best = $hits | Select-Object -First 1 }
        if ($best) { return (Convert-AgentSoftwareInventoryString -Value $best.Value -MaxLength 128) }
    } catch { }
    return ''
}

function Get-EppInventory {
    param([object[]]$Programs)
    $registeredProducts = @(Get-RegisteredEppProducts)
    $installedCandidates = @(Get-InstalledEppProgramCandidates -Programs $Programs)
    $products = @($registeredProducts)
    foreach ($candidate in $installedCandidates) {
        $candidateKey = Normalize-EppProductName -Name ([string]$candidate.Name)
        $exists = $false
        foreach ($existing in $products) {
            if ((Normalize-EppProductName -Name ([string]$existing.Name)) -eq $candidateKey) { $exists = $true; break }
        }
        if (-not $exists) { $products += $candidate }
    }

    $defender = $null
    try { if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { $defender = Get-MpComputerStatus -ErrorAction Stop } } catch { }
    if ($defender -and @($products).Count -eq 0) {
        $defenderProduct = New-EppProductObject -Name 'Microsoft Defender Antivirus' -Source 'DefenderStatus' -Version ([string]$defender.AMProductVersion)
        if ($defenderProduct) { $products += $defenderProduct }
    }

    $primary = Select-PrimaryEppProduct -Products $products
    $name = ''
    $version = ''
    $pattern = ''
    $patternDate = ''
    $productState = ''
    $source = ''
    $defenderSignature = ''
    $defenderEngine = ''
    $defenderRtEnabled = $null
    if ($defender) {
        $defenderSignature = [string]$defender.AntivirusSignatureVersion
        $defenderEngine = [string]$defender.AMEngineVersion
        $defenderRtEnabled = [bool]$defender.RealTimeProtectionEnabled
    }
    if ($primary) {
        $name = [string]$primary.Name
        $productState = [string]$primary.ProductState
        $source = [string]$primary.Source
        $version = Get-EppProgramVersion -Programs $Programs -Product $primary
    }
    if ($defender) {
        if (-not $name) {
            $name = 'Microsoft Defender Antivirus'
            $source = 'DefenderStatus'
        }
        if (Test-MicrosoftDefenderEppName -Name $name) {
            if (-not $version) { $version = [string]$defender.AMProductVersion }
            $pattern = $defenderSignature
            $patternDate = [string]$defender.AntivirusSignatureLastUpdated
        }
    }
    if (-not $pattern -and $name -and -not (Test-MicrosoftDefenderEppName -Name $name)) {
        $publisherHint = if ($primary) { [string]$primary.Publisher } else { '' }
        $pattern = Get-EppPatternVersionFromRegistry -Name $name -Publisher $publisherHint
    }
    return [ordered]@{
        EPPInstalled = [bool](@($products).Count -gt 0 -or $defender)
        EPPName = $name
        EPPProduct = $name
        EPPProducts = $products
        EPPVersion = $version
        EPPPatternVersion = $pattern
        EPPPatternDate = $patternDate
        EPPProductState = $productState
        EPPSource = $source
        DefenderSignatureVersion = $defenderSignature
        DefenderEngineVersion = $defenderEngine
        DefenderRealTimeProtectionEnabled = $defenderRtEnabled
    }
}

function Get-SecurityProductInventory {
    param([object[]]$Programs)
    if ($null -eq $Programs) { $Programs = @(Get-InstalledPrograms) }
    $epp = Get-EppInventory -Programs $Programs
    $inventory = [ordered]@{
        EPPInstalled = [bool]$epp.EPPInstalled
        EPPName = [string]$epp.EPPName
        EPPProduct = [string]$epp.EPPProduct
        EPPProducts = $epp.EPPProducts
        EPPVersion = [string]$epp.EPPVersion
        EPPPatternVersion = [string]$epp.EPPPatternVersion
        EPPPatternDate = [string]$epp.EPPPatternDate
        EPPProductState = [string]$epp.EPPProductState
        EPPSource = [string]$epp.EPPSource
        DefenderSignatureVersion = [string]$epp.DefenderSignatureVersion
        DefenderEngineVersion = [string]$epp.DefenderEngineVersion
        DefenderRealTimeProtectionEnabled = $epp.DefenderRealTimeProtectionEnabled
    }
    return $inventory
}

function Get-ComplianceProductResults {
    <#
    Applies the already-generic Find-InstalledProgram/Get-ServiceMatch/
    Get-ServiceFileVersion primitives against each configured product's
    pattern lists, instead of hardcoding Wazuh/Tenable/Commvault patterns
    directly in this function the way the old Get-SecurityProductInventory
    did. Installed is true when either a program match or a service match is
    found (consistent across all three platforms by design).
    #>
    param([object[]]$Programs,[object]$Settings)
    if (-not $Settings -or -not [bool]$Settings.Enabled) { return @() }
    $results = @()
    foreach ($p in @($Settings.Products)) {
        if ($null -eq $p) { continue }
        if ((Test-AgentObjectProperty -Object $p -Name 'Enabled') -and -not [bool]$p.Enabled) { continue }
        $name = [string]$p.Name
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        $program = Find-InstalledProgram -Programs $Programs -Patterns @($p.WindowsProgramPatterns)
        $service = Get-ServiceMatch -Names @($p.WindowsServiceNames) -DisplayPatterns @($p.WindowsServiceDisplayPatterns)
        $version = if ($program) { [string]$program.Version } else { Get-ServiceFileVersion $service }
        $results += [pscustomobject]@{
            Name = $name
            Installed = [bool]($program -or $service)
            Version = [string]$version
            Status = $(if ($service) { [string]$service.State } else { '' })
            MatchedDisplayName = $(if ($program) { [string]$program.Name } elseif ($service) { [string]$service.DisplayName } else { '' })
        }
    }
    return @($results)
}

# ===== END inventory collectors copied from the Standard agent =====

function Get-EnterpriseMachineGuid {
    # HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid: an identity that survives
    # a rename, unlike COMPUTERNAME. Empty when it cannot be read, never invented.
    if ($null -eq $Script:MachineGuidCache) {
        $Script:MachineGuidCache = ''
        try { $Script:MachineGuidCache = ([string](& { Set-StrictMode -Off; Get-MachineGuid })).Trim() } catch {
            Write-AgentLog "MachineGuid could not be read; it is left out of the report: $($_.Exception.Message)" 'WARN'
        }
    }
    return [string]$Script:MachineGuidCache
}

function Get-EnterpriseHardwareInventorySettings {
    param([object]$Config)
    $settings = $null
    if ($Config -and $Config.PSObject.Properties.Name -contains 'HardwareInventory') { $settings = $Config.HardwareInventory }
    $enabled = $false
    $includeIdentifiers = $true
    $includeMemoryModules = $true
    $includeDisks = $true
    $maxItems = 64
    if ($settings) {
        $enabled = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $settings -Names @('Enabled','CollectHardwareInventory') -Default $false) -Default $false
        $includeIdentifiers = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $settings -Names @('IncludeIdentifiers') -Default $true) -Default $true
        $includeMemoryModules = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $settings -Names @('IncludeMemoryModules') -Default $true) -Default $true
        $includeDisks = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $settings -Names @('IncludeDisks') -Default $true) -Default $true
        try { $maxItems = [int](Get-ObjectPropertyValue -Object $settings -Names @('MaxItems') -Default 64) } catch { $maxItems = 64 }
    }
    if ($maxItems -lt 1) { $maxItems = 1 }
    if ($maxItems -gt 512) { $maxItems = 512 }
    return [pscustomobject]@{ Enabled = $enabled; IncludeIdentifiers = $includeIdentifiers; IncludeMemoryModules = $includeMemoryModules; IncludeDisks = $includeDisks; MaxItems = $maxItems }
}

function Get-EnterpriseEppInventorySettings {
    # On unless the block says otherwise.
    param([object]$Config)
    $enabled = $true
    $block = $null
    if ($Config) { $block = $Config.PSObject.Properties['EppInventory'] }
    if ($block -and $null -ne $block.Value) {
        $enabled = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $block.Value -Names @('Enabled') -Default $true) -Default $true
    }
    return [pscustomobject]@{ Enabled = $enabled }
}

function Get-EnterpriseComplianceProductSettings {
    param([object]$Config)
    $settings = $null
    if ($Config -and $Config.PSObject.Properties.Name -contains 'ComplianceProducts') { $settings = $Config.ComplianceProducts }
    $enabled = $true
    $products = @()
    if ($settings) {
        $enabled = ConvertTo-AgentBool -Value (Get-ObjectPropertyValue -Object $settings -Names @('Enabled') -Default $true) -Default $true
        if ($settings.PSObject.Properties.Name -contains 'Products' -and $null -ne $settings.Products) { $products = @($settings.Products) }
    }
    return [pscustomobject]@{ Enabled = $enabled; Products = $products }
}

function Get-EnterpriseEndpointInventory {
    # Facts the server's Enterprise-mode record builder reads from a run summary. Each section is collected on its own: one that fails is left out ("not reported"), never filled with a guess.
    # The ported collectors expect an agent that does not run under Set-StrictMode, so strict mode is turned off around exactly those calls.
    param([object]$Config)
    $fields = [ordered]@{}

    $guid = Get-EnterpriseMachineGuid
    if (-not [string]::IsNullOrWhiteSpace($guid)) { $fields['MachineGuid'] = $guid }

    $programs = @()
    try { $programs = @(& { Set-StrictMode -Off; Get-InstalledPrograms }) } catch {
        Write-AgentLog "Installed-program list could not be read for security-product and compliance-product detection: $($_.Exception.Message)" 'WARN'
    }

    try {
        if ((Get-EnterpriseEppInventorySettings -Config $Config).Enabled) {
            $security = & { Set-StrictMode -Off; Get-SecurityProductInventory -Programs $programs }
            foreach ($key in @($security.Keys)) { $fields[$key] = $security[$key] }
        }
    } catch {
        Write-AgentLog "Security-product (EPP) inventory failed and is left out of the report: $($_.Exception.Message)" 'WARN'
    }

    try {
        $productSettings = Get-EnterpriseComplianceProductSettings -Config $Config
        if ($productSettings.Enabled -and @($productSettings.Products).Count -gt 0) {
            $fields['ComplianceProducts'] = @(& { Set-StrictMode -Off; Get-ComplianceProductResults -Programs $programs -Settings $productSettings })
        }
    } catch {
        Write-AgentLog "Compliance-product detection failed and is left out of the report: $($_.Exception.Message)" 'WARN'
    }

    try {
        $hardwareSettings = Get-EnterpriseHardwareInventorySettings -Config $Config
        if ($hardwareSettings.Enabled) {
            $inventory = & { Set-StrictMode -Off; Get-HardwareInventory -Settings $hardwareSettings }
            if ($null -ne $inventory) {
                $fields['HardwareInventory'] = $inventory
                $fields['HardwareInventoryCollectedAt'] = [string]$inventory['CollectedAt']
            }
        }
    } catch {
        Write-AgentLog "Hardware inventory failed and is left out of the report: $($_.Exception.Message)" 'WARN'
    }

    $rows = @($Script:ServiceCheckRows)
    if ($rows.Count -gt 0) {
        $bad = @($rows | Where-Object { $_.Status -in @('FAIL','MISSING','ERROR','NONCOMPLIANT') })
        $collectedAt = (Get-Date).ToString('o')
        $fields['ServiceChecks'] = $rows
        $fields['ServiceCheckSummary'] = [pscustomobject]@{ Enabled = $true; Checked = $rows.Count; Passed = ($rows.Count - $bad.Count); Failed = $bad.Count; OverallCompliant = ($bad.Count -eq 0); CollectedAt = $collectedAt }
        $fields['ServiceChecksCollectedAt'] = $collectedAt
    }
    return $fields
}

$Script:Manifest = Load-ManifestOrDefault -Path $ManifestPath
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $configFileName = Get-ManifestFileName -Manifest $Script:Manifest -Name 'ConfigFile' -Default 'EndpointOps.config.json'
    $ConfigPath = Join-Path $Script:ToolkitRoot $configFileName
}

try {
    $Script:UpdaterMutex = Acquire-UpdaterMutex -ConfigPath $ConfigPath
    Set-AgentBackgroundPriority
    $Script:LocalSecurityPolicy = Get-LocalSecurityPolicy
    Test-SignedConfigFile -Path $ConfigPath -Required $Script:LocalSecurityPolicy.RequireSignedConfig -Label 'EndpointOps configuration'
    $Script:Config = Load-JsonFile -Path $ConfigPath
    $Config = $Script:Config

    # Global kill switch, read from the signed configuration (see Test-SignedConfigFile above) so a network-share attacker cannot forge it without a valid config signature. Mirrors the Standard HTTP channel's Deployment.FleetRolloutPaused for the enterprise network-share channel.
    $Script:FleetRolloutPaused = $false
    if ($Config.PSObject.Properties.Name -contains 'Deployment' -and $Config.Deployment -and $Config.Deployment.PSObject.Properties.Name -contains 'FleetRolloutPaused') {
        $Script:FleetRolloutPaused = ConvertTo-AgentBool -Value $Config.Deployment.FleetRolloutPaused -Default $false
    }

    if (-not ($Config.PSObject.Properties.Name -contains 'LocalRoot') -or [string]::IsNullOrWhiteSpace([string]$Config.LocalRoot)) {
        throw 'Config value LocalRoot is required.'
    }

    $LocalRoot = [string]$Config.LocalRoot
    Ensure-Directory -Path $LocalRoot | Out-Null

    if ($ProcessUserPromptRequestsOnly) {
        $hasPromptWork = $false
        $queueProcessorEnabled = $false
        if ($Config.PSObject.Properties.Name -contains 'UserPrompt' -and $Config.UserPrompt -and (Get-UserPromptBool -Prompt $Config.UserPrompt -Name 'Enabled' -Default $false)) { $queueProcessorEnabled = $true }
        if ($Config.PSObject.Properties.Name -contains 'TrayCompanion' -and $Config.TrayCompanion -and (Get-UserPromptBool -Prompt $Config.TrayCompanion -Name 'Enabled' -Default $false)) { $queueProcessorEnabled = $true }
        if ($queueProcessorEnabled) {
            $queuePreCheck = Get-UserPromptRequestQueuePath -Config $Config -LocalRoot $LocalRoot
            if (Test-Path -LiteralPath $queuePreCheck) {
                $queuedJson = @(Get-ChildItem -LiteralPath $queuePreCheck -Filter '*.json' -File -ErrorAction SilentlyContinue | Select-Object -First 1)
                $badJson = @(Get-ChildItem -LiteralPath $queuePreCheck -Filter '*.json.bad' -File -ErrorAction SilentlyContinue | Select-Object -First 1)
                if (($queuedJson.Count + $badJson.Count) -gt 0) { $hasPromptWork = $true }
            }
        }
        if (-not $hasPromptWork) {
            $Script:SuppressCentralLogPublish = $true
            Write-Host "No queued user prompt requests found. No local run folder/transcript was created for this no-op request-processor run."
            return
        }
    }

    $runId = $Script:RunId
    $Script:RunLogFolder = Ensure-Directory -Path (Join-Path $LocalRoot "Logs\$runId")
    $Script:LocalLogFile = Join-Path $Script:RunLogFolder "EndpointOps-$Script:ComputerName.log"

    Write-AgentLog "EndpointOps starting on $Script:ComputerName. DryRun=$DryRun. ConfigPath=$ConfigPath"
    Write-AgentLog "Running as: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
    if (-not $ProcessUserPromptRequestsOnly) { Write-EndpointCurrentStatus -Config $Config -LocalRoot $LocalRoot -LastResult 'Running' -CurrentlyRunning:$true }

    try {
        Start-Transcript -Path (Join-Path $Script:RunLogFolder "Transcript-$Script:ComputerName.txt") -Force | Out-Null
        $Script:TranscriptStarted = $true
    } catch {
        Write-AgentLog "PowerShell transcript could not be started: $($_.Exception.Message)" 'WARN'
    }

    Assert-InstalledAgentIntegrity -Policy $Script:LocalSecurityPolicy

    Process-UserPromptRequests -Config $Config -LocalRoot $LocalRoot

    if ($ProcessUserPromptRequestsOnly) {
        Write-AgentLog "ProcessUserPromptRequestsOnly was specified. Exiting after prompt request processing; update phases were not run. ExitCode=$Script:ExitCode"
        return
    }

    # Replace this script from the operator-managed share when one is configured.
    # Verification is entirely local (pinned key and certificate, Authenticode,
    # strictly newer version); any refusal is logged and the run carries on with
    # the version already loaded. A paused fleet does not self-update either.
    if (-not $Script:FleetRolloutPaused) {
        try {
            $selfUpdateSettings = Get-EnterpriseAgentUpdateSettings -Config $Config
            if ($selfUpdateSettings.Enabled) {
                $selfUpdate = Invoke-EnterpriseSelfUpdate -Settings $selfUpdateSettings -Policy $Script:LocalSecurityPolicy -TargetPath $PSCommandPath -LocalVersion $Script:ToolkitVersion -DryRun:$DryRun
                if ($selfUpdate.Updated) { Write-AgentLog ([string]$selfUpdate.Message) 'SUCCESS' }
                elseif ($selfUpdate.Refused) { Write-AgentLog "Agent self-update not applied: $($selfUpdate.Message)" 'WARN' }
                else { Write-AgentLog ([string]$selfUpdate.Message) }
            }
        } catch {
            Write-AgentLog "Agent self-update check failed and was skipped: $($_.Exception.Message)" 'WARN'
        }
    }

    # Both of the states below stop the update phases. Neither stops compliance detection or the summary publish, so a paused or deferring endpoint keeps reporting its compliance state to Core.
    $userDeferred = Test-UserPromptDeferral -Config $Config -LocalRoot $LocalRoot
    if ($userDeferred) {
        Write-AgentLog 'The logged-in user has deferred updates. Update installation and software remediation are deferred with them; compliance, service and Delivery Optimization detection still run and still report.' 'WARN'
        $Script:ExitCode = 0
    }
    if ($Script:FleetRolloutPaused) {
        Write-AgentLog 'Fleet rollout is paused by an administrator (Deployment.FleetRolloutPaused=true in the signed configuration). Skipping required-files sync, software remediation, and WinGet pin/uninstall/upgrade actions for this run. Compliance, service and Delivery Optimization detection still run in report-only mode, so visibility is retained.' 'WARN'
    }

    $configShare = Get-ConfigValueOrDefault -Object $Config -Name 'ConfigShare' -Default ([string]$Config.NetworkRoot)

    if ($userDeferred -or $Script:FleetRolloutPaused) {
        # Detection only. Invoke-ServiceChecks never remediates, so it needs no
        # flag; the other two take -ReportOnly.
        Invoke-ComplianceChecks -Config $Config -ConfigShare ([string]$configShare) -WingetExe ([string](Get-WingetExeOrNull -Config $Config)) -ReportOnly
        Invoke-ServiceChecks -Config $Config
        Invoke-DeliveryOptimizationCheck -Config $Config -ReportOnly
    } else {
    Sync-RequiredFiles -Config $Config -LocalRoot $LocalRoot
    Invoke-WinGetPrerequisiteCheck -Config $Config -LocalRoot $LocalRoot

    $updateProxyRoute = Select-UpdateProxyRoute -Config $Config
    if ($updateProxyRoute.RouteType -eq 'Blocked') {
        Write-AgentLog 'Update Proxy / Cache is enabled but no healthy proxy route is available and direct fallback is blocked by policy. Failing safely before package-manager update phases.' 'ERROR'
        $Script:ExitCode = 5
        return
    }
    if ($updateProxyRoute.RouteType -eq 'Proxy') { Set-UpdateProxyEnvironment -Route $updateProxyRoute }

    Invoke-ComplianceChecks -Config $Config -ConfigShare ([string]$configShare) -WingetExe ([string](Get-WingetExeOrNull -Config $Config))
    Invoke-ServiceChecks -Config $Config
    Invoke-DeliveryOptimizationCheck -Config $Config

    Invoke-ConfiguredWindowsUpdates -Config $Config

    $exclusionListName = Get-ConfigValueOrDefault -Object $Config -Name 'ExclusionList' -Default (Get-ManifestFileName -Manifest $Script:Manifest -Name 'ExclusionList' -Default 'Exclusions.csv')
    $uninstallListName = Get-ConfigValueOrDefault -Object $Config -Name 'UninstallList' -Default (Get-ManifestFileName -Manifest $Script:Manifest -Name 'UninstallList' -Default 'UninstallList.csv')

    if ($Config.PSObject.Properties.Name -contains 'FileNames' -and $Config.FileNames) {
        if ($Config.FileNames.PSObject.Properties.Name -contains 'ExclusionList' -and -not [string]::IsNullOrWhiteSpace([string]$Config.FileNames.ExclusionList)) { $exclusionListName = [string]$Config.FileNames.ExclusionList }
        if ($Config.FileNames.PSObject.Properties.Name -contains 'UninstallList' -and -not [string]::IsNullOrWhiteSpace([string]$Config.FileNames.UninstallList)) { $uninstallListName = [string]$Config.FileNames.UninstallList }
    }

    $exclusionPath = Resolve-AgentPath -BasePath ([string]$configShare) -ChildPath ([string]$exclusionListName)
    $uninstallPath = Resolve-AgentPath -BasePath ([string]$configShare) -ChildPath ([string]$uninstallListName)

    $exclusions = Import-EnabledCsv -Path $exclusionPath -ListName 'exclusion list'
    $uninstalls = Import-EnabledCsv -Path $uninstallPath -ListName 'uninstall list'

    $winget = Get-WingetExeOrNull -Config $Config
    if ([string]::IsNullOrWhiteSpace($winget)) {
    Write-AgentLog 'WinGet executable is not available. Skipping winget --info, source reset/list, pinning, uninstall processing, and WinGet application updates for this run.' 'WARN'
    if ($Script:ExitCode -eq 0) { $Script:ExitCode = 6 }
    } else {

    $result = Invoke-ExternalCommand -FilePath $winget -Arguments @('--info') -LogName 'winget-info.log'
    Register-CommandResult -Result $result -Context 'winget --info' -TreatAsFailure $false

    $resetSources = $false
    $resetSourcesForce = $true
    if ($Config.Winget -and $Config.Winget.PSObject.Properties.Name -contains 'ResetSourcesBeforeRun') { $resetSources = [bool]$Config.Winget.ResetSourcesBeforeRun }
    if ($Config.Winget -and $Config.Winget.PSObject.Properties.Name -contains 'ResetSourcesForce') { $resetSourcesForce = [bool]$Config.Winget.ResetSourcesForce }
    if ($resetSources) {
        $resetArgs = [System.Collections.Generic.List[string]]::new()
        foreach ($item in @('source','reset')) { [void]$resetArgs.Add($item) }
        if ($resetSourcesForce) { [void]$resetArgs.Add('--force') }
        if ($Config.Winget -and $Config.Winget.PSObject.Properties.Name -contains 'AcceptSourceAgreements' -and [bool]$Config.Winget.AcceptSourceAgreements) { [void]$resetArgs.Add('--accept-source-agreements') }
        if ($Config.Winget -and $Config.Winget.PSObject.Properties.Name -contains 'DisableInteractivity' -and [bool]$Config.Winget.DisableInteractivity) { [void]$resetArgs.Add('--disable-interactivity') }
        $result = Invoke-ExternalCommand -FilePath $winget -Arguments ([string[]]$resetArgs.ToArray()) -LogName 'winget-source-reset.log'
        Register-CommandResult -Result $result -Context 'winget source reset' -TreatAsFailure $false
    }

    $sourceArgs = [System.Collections.Generic.List[string]]::new()
    [void]$sourceArgs.Add('source')
    [void]$sourceArgs.Add('list')
    if ($Config.Winget -and $Config.Winget.PSObject.Properties.Name -contains 'AcceptSourceAgreements' -and [bool]$Config.Winget.AcceptSourceAgreements) { [void]$sourceArgs.Add('--accept-source-agreements') }
    if ($Config.Winget -and $Config.Winget.PSObject.Properties.Name -contains 'DisableInteractivity' -and [bool]$Config.Winget.DisableInteractivity) { [void]$sourceArgs.Add('--disable-interactivity') }
    $result = Invoke-ExternalCommand -FilePath $winget -Arguments ([string[]]$sourceArgs.ToArray()) -LogName 'winget-source-list.log'
    Register-CommandResult -Result $result -Context 'winget source list' -TreatAsFailure $false

    $pinningEnabled = $true
    $pinForce = $true
    if ($Config.PSObject.Properties.Name -contains 'Pinning') {
        if ($Config.Pinning.PSObject.Properties.Name -contains 'Enabled') { $pinningEnabled = [bool]$Config.Pinning.Enabled }
        if ($Config.Pinning.PSObject.Properties.Name -contains 'ForceRefreshPins') { $pinForce = [bool]$Config.Pinning.ForceRefreshPins }
    }

    if ($pinningEnabled) {
        foreach ($row in $exclusions) {
            $packageId = [string]$row.PackageId
            if ([string]::IsNullOrWhiteSpace($packageId)) {
                Write-AgentLog 'Skipping exclusion row with blank PackageId.' 'WARN'
                continue
            }

            $args = [System.Collections.Generic.List[string]]::new()
            foreach ($item in @('pin','add','--id',$packageId.Trim(),'-e')) { [void]$args.Add($item) }

            if ($Config.Winget -and $Config.Winget.PSObject.Properties.Name -contains 'AcceptSourceAgreements' -and [bool]$Config.Winget.AcceptSourceAgreements) { [void]$args.Add('--accept-source-agreements') }
            if ($Config.Winget -and $Config.Winget.PSObject.Properties.Name -contains 'DisableInteractivity' -and [bool]$Config.Winget.DisableInteractivity) { [void]$args.Add('--disable-interactivity') }
            if ($pinForce) { [void]$args.Add('--force') }

            if ($row.PSObject.Properties.Name -contains 'Version' -and -not [string]::IsNullOrWhiteSpace([string]$row.Version)) {
                [void]$args.Add('--version')
                [void]$args.Add(([string]$row.Version).Trim())
            }

            if ($row.PSObject.Properties.Name -contains 'PinMode' -and ([string]$row.PinMode).Trim().ToLowerInvariant() -eq 'blocking') {
                [void]$args.Add('--blocking')
            }

            $safePackage = Get-SafeFileName $packageId.Trim()
            $result = Invoke-ExternalCommand -FilePath $winget -Arguments ([string[]]$args.ToArray()) -LogName "winget-pin-$safePackage.log"
            Register-CommandResult -Result $result -Context "winget pin $packageId" -TreatAsFailure $false
        }
    } else {
        Write-AgentLog 'Pinning is disabled by config. Exclusion list was loaded but pins were not applied.' 'WARN'
    }

    $uninstallEnabled = $true
    if ($Config.PSObject.Properties.Name -contains 'Uninstall' -and $Config.Uninstall.PSObject.Properties.Name -contains 'Enabled') {
        $uninstallEnabled = [bool]$Config.Uninstall.Enabled
    }

    if ($uninstallEnabled) {
        foreach ($row in $uninstalls) {
            $packageId = [string]$row.PackageId
            if ([string]::IsNullOrWhiteSpace($packageId)) {
                Write-AgentLog 'Skipping uninstall row with blank PackageId.' 'WARN'
                continue
            }

            $uninstallSettings = if ($Config.PSObject.Properties.Name -contains 'Uninstall') { $Config.Uninstall } else { $Config.Winget }
            $args = [System.Collections.Generic.List[string]]::new()
            foreach ($item in @('uninstall','--id',$packageId.Trim(),'-e')) { [void]$args.Add($item) }
            foreach ($base in (Build-WingetBaseArgs -Settings $uninstallSettings)) { [void]$args.Add($base) }

            if ($row.PSObject.Properties.Name -contains 'Source' -and -not [string]::IsNullOrWhiteSpace([string]$row.Source)) {
                [void]$args.Add('--source')
                [void]$args.Add(([string]$row.Source).Trim())
            }

            if ($row.PSObject.Properties.Name -contains 'Scope' -and ([string]$row.Scope).Trim().ToLowerInvariant() -in @('machine','user')) {
                [void]$args.Add('--scope')
                [void]$args.Add(([string]$row.Scope).Trim().ToLowerInvariant())
            }

            $safePackage = Get-SafeFileName $packageId.Trim()
            $result = Invoke-ExternalCommand -FilePath $winget -Arguments ([string[]]$args.ToArray()) -LogName "winget-uninstall-$safePackage.log"
            Register-CommandResult -Result $result -Context "winget uninstall $packageId" -TreatAsFailure $true
        }
    } else {
        Write-AgentLog 'Uninstall processing is disabled by config. Uninstall list was loaded but no uninstall commands were run.' 'WARN'
    }

    $updateOptions = Get-UpdateOptions -Config $Config
    if (Test-UpdateProxyRouteRevalidated -Route $updateProxyRoute -Config $Config) {
        Invoke-WingetApplicationUpdates -WingetExe $winget -Config $Config -Options $updateOptions
        if ($null -ne $Script:WingetUpdateSummary) {
            Send-EndpointOpsUpdateReportToServer -Config $Config -WingetUpdateResult $Script:WingetUpdateSummary
        }
    } else {
        $Script:ExitCode = 5
    }

    }
    }

    Restore-UpdateProxyEnvironment

    Reset-UserPromptSkipState -Config $Config -LocalRoot $LocalRoot

    $duration = New-TimeSpan -Start $Script:RunStart -End (Get-Date)
    Write-AgentLog "EndpointOps finished. ExitCode=$Script:ExitCode. Duration=$($duration.ToString())." 'SUCCESS'
}
catch {
    $Script:ExitCode = 1
    Write-AgentLog "Fatal error: $($_.Exception.Message)" 'ERROR'
    Write-AgentLog $_.ScriptStackTrace 'ERROR'
}
finally {
    try { Restore-UpdateProxyEnvironment } catch { }
    if ($Script:TranscriptStarted) {
        try { Stop-Transcript | Out-Null } catch { }
    }

    try {
        $Config = $Script:Config
        if ($ProcessUserPromptRequestsOnly -and $Script:SuppressCentralLogPublish) {
            Write-AgentLog 'Central log publication skipped for no-op request-processor run.'
        } elseif ($Config -and $Config.PSObject.Properties.Name -contains 'LogShare' -and -not [string]::IsNullOrWhiteSpace([string]$Config.LogShare)) {
            $logShare = [string]$Config.LogShare
            if (-not (Test-Path -LiteralPath $logShare)) {
                Write-AgentLog "Log share not reachable: $logShare" 'WARN'
            } else {
                $centralLog = Join-Path $logShare "$Script:ComputerName.log"
                $centralZip = Join-Path $logShare "$Script:ComputerName.zip"
                $summaryJson = Join-Path $Script:RunLogFolder "Summary-$Script:ComputerName.json"

                $summary = [pscustomobject]@{
                    ComputerName = $Script:ComputerName
                    StartTime    = $Script:RunStart.ToString('o')
                    EndTime      = (Get-Date).ToString('o')
                    ExitCode     = $Script:ExitCode
                    DryRun       = [bool]$DryRun
                    ConfigPath   = $ConfigPath
                    RunLogFolder = $Script:RunLogFolder
                    RunAs        = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
                    Compliance   = $Script:ComplianceResults
                    ComplianceSummary = $Script:ComplianceSummary
                    UserPromptRequests = $Script:UserPromptRequestSummary
                    WingetUpdate = $Script:WingetUpdateSummary
                    UpdateProxyCache = $Script:UpdateProxyTelemetry
                    InstalledArtifactIntegrity = $Script:InstalledArtifactIntegrity
                    ToolkitVersion = $Script:ToolkitVersion
                }

                $softwareInventorySettings = Get-SoftwareInventorySettings -Config $Config
                if ($softwareInventorySettings.Enabled) {
                    # WinGet uninstalls and upgrades have run since compliance
                    # detection filled the Uninstall-hive cache, so the
                    # inventory the server receives must come from a fresh read
                    # rather than a pre-update snapshot.
                    Clear-InstalledSoftwareRegistryCache
                    $installedSoftware = @(Get-InstalledSoftwareInventory -Settings $softwareInventorySettings)
                    $summary | Add-Member -NotePropertyName InstalledSoftware -NotePropertyValue $installedSoftware -Force
                    $summary | Add-Member -NotePropertyName InstalledSoftwareCount -NotePropertyValue $installedSoftware.Count -Force
                    $summary | Add-Member -NotePropertyName SoftwareInventoryCollectedAt -NotePropertyValue ((Get-Date).ToString('o')) -Force
                }

                if (-not $ProcessUserPromptRequestsOnly) {
                    try {
                        $endpointInventory = Get-EnterpriseEndpointInventory -Config $Config
                        foreach ($entry in $endpointInventory.GetEnumerator()) {
                            $summary | Add-Member -NotePropertyName ([string]$entry.Key) -NotePropertyValue $entry.Value -Force
                        }
                    } catch {
                        Write-AgentLog "Endpoint inventory could not be added to the run summary: $($_.Exception.Message)" 'WARN'
                    }
                }

                $centralLogMode = 'Timestamped'
                if ($Config.PSObject.Properties.Name -contains 'Logging' -and $Config.Logging -and $Config.Logging.PSObject.Properties.Name -contains 'CentralLogMode' -and -not [string]::IsNullOrWhiteSpace([string]$Config.Logging.CentralLogMode)) {
                    $centralLogMode = [string]$Config.Logging.CentralLogMode
                }

                $writeSummaryJson = $true
                if ($Config.PSObject.Properties.Name -contains 'Logging' -and $Config.Logging -and $Config.Logging.PSObject.Properties.Name -contains 'WriteSummaryJson') {
                    $writeSummaryJson = [bool]$Config.Logging.WriteSummaryJson
                }

                if ($centralLogMode.Trim().ToLowerInvariant() -eq 'overwrite') {
                    $centralLog = Join-Path $logShare "$Script:ComputerName.log"
                    $centralZip = Join-Path $logShare "$Script:ComputerName.zip"
                    $centralSummary = Join-Path $logShare "$Script:ComputerName.summary.json"
                } else {
                    $centralLog = Join-Path $logShare "$Script:ComputerName-$Script:RunId.log"
                    $centralZip = Join-Path $logShare "$Script:ComputerName-$Script:RunId.zip"
                    $centralSummary = Join-Path $logShare "$Script:ComputerName-$Script:RunId.summary.json"
                }

                if (-not $DryRun) {
                    $summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $summaryJson -Encoding UTF8
                    if ($Script:LocalLogFile -and (Test-Path -LiteralPath $Script:LocalLogFile)) {
                        if ($centralLogMode.Trim().ToLowerInvariant() -eq 'overwrite') {
                            Copy-Item -LiteralPath $Script:LocalLogFile -Destination $centralLog -Force
                            if ($writeSummaryJson) { Copy-Item -LiteralPath $summaryJson -Destination $centralSummary -Force }
                            if (Test-Path -LiteralPath $centralZip) { Remove-Item -LiteralPath $centralZip -Force }
                            Start-Sleep -Milliseconds 200
                            Compress-Archive -Path (Join-Path $Script:RunLogFolder '*') -DestinationPath $centralZip -Force
                        } else {
                            Copy-Item -LiteralPath $Script:LocalLogFile -Destination $centralLog
                            if ($writeSummaryJson) { Copy-Item -LiteralPath $summaryJson -Destination $centralSummary }
                            Start-Sleep -Milliseconds 200
                            Compress-Archive -Path (Join-Path $Script:RunLogFolder '*') -DestinationPath $centralZip
                        }
                    }
                }
                Write-AgentLog "Central logs updated for $Script:ComputerName. Mode=$centralLogMode. RunId=$Script:RunId."
            }
        }
    } catch {
        Write-AgentLog "Failed to copy central logs: $($_.Exception.Message)" 'WARN'
        if ($Script:ExitCode -eq 0) { $Script:ExitCode = 3 }
    }

    if ($Config -and -not $ProcessUserPromptRequestsOnly) {
        $finalResult = if ($Script:ExitCode -eq 0) { 'Success' } else { 'Failed' }
        try { Write-EndpointCurrentStatus -Config $Config -LocalRoot ([string]$Config.LocalRoot) -LastResult $finalResult -CurrentlyRunning:$false } catch { }
    }

    Release-UpdaterMutex -Mutex $Script:UpdaterMutex
    exit $Script:ExitCode
}

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCA560Pdfaqg20OY
# Eh7zFiYHYaLJny33IhqVruNQgQ6JcaCCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIJdI
# tQBy0TlF5KL77XcbxLzTYH4GdGxIMjuV1mWsmWj3MA0GCSqGSIb3DQEBAQUABIIB
# AGJ5AGVvMOmekoedhigQk2Uhv3liGHbgw6x1efepykhdLn+vViGBxHQCEr1aPP7X
# 3jOHWuUAYioy/wixso7sjH1msyMG03eAVCeJl/8Vwqbe59nT6WiV6ffPVYXVG8N7
# EGloq/MfxYFW7nDr1nUUtDbfKQtzPnsb3qlWOv7p672XXhrZEDhOkR4sssFazOYB
# 8O9C1j4J922euT9G/L2H6esp4vx/M1mqNfOp64FjESABcsXCuuhBhNKusG4MNA5A
# o6nTVBLT8pRbtVyec25LtG8PMPZD8Mnu1byteHhvs6wh/tK7aGWYJOhUD/3a9BSE
# z/2aFNNiffkuGWbnFZ3qa+8=
# SIG # End signature block
