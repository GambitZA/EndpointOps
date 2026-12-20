# EndpointOps Standard Agent Installer
[CmdletBinding()]
param(
    [string]$ServerUrl = '',
    [string]$EnrollmentToken = '',
    [string]$InstallRoot = "$env:ProgramData\EndpointOpsStandard",
    [switch]$AllowSelfSignedCertificate,
    [switch]$DisableAutoUpdate,
    [switch]$ForceReEnroll
)

$ErrorActionPreference = 'Stop'

function Assert-Admin {
    # Fail before any file is written, with a clear message, instead of an access-denied error from Register-ScheduledTask.
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this installer from an elevated Administrator PowerShell window (or right-click Install_EndpointOps_CLI.cmd and choose "Run as administrator").'
    }
}
Assert-Admin

function Save-JsonAtomic {
    # Drop-in for `| Set-Content -LiteralPath X -Encoding UTF8`: writes a temp file in the same
    # directory and replaces the destination in one step, so a crash mid-write cannot leave truncated JSON.
    # Uses Set-Content -Encoding UTF8 (not WriteAllText) to keep the encoding existing readers expect.
    # Duplicated in EndpointOpsStandardAgent.ps1 because both ship as standalone scripts.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][AllowEmptyString()][string[]]$Json,
        [Parameter(Mandatory)][string]$Path
    )
    begin { $collected = New-Object System.Collections.Generic.List[string] }
    process { foreach ($chunk in $Json) { $collected.Add($chunk) } }
    end {
        $parent = Split-Path -Parent $Path
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -Path $parent -ItemType Directory -Force | Out-Null
        }
        $fullPath = [System.IO.Path]::GetFullPath($Path)
        # The temp file lives in the destination's directory so File.Replace is atomic.
        $tmp = '{0}.{1}.tmp' -f $fullPath, [guid]::NewGuid().ToString('N')
        try {
            Set-Content -LiteralPath $tmp -Value $collected.ToArray() -Encoding UTF8 -ErrorAction Stop
        } catch {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            throw "Could not write a replacement for '$fullPath': $($_.Exception.Message). The existing file was left untouched."
        }
        try {
            if (Test-Path -LiteralPath $fullPath) {
                # File.Replace keeps the destination's security descriptor, so its ACL survives a save.
                # [NullString]::Value, not $null: PowerShell coerces $null to '' and File.Replace rejects '' as a backup path.
                [System.IO.File]::Replace($tmp, $fullPath, [NullString]::Value)
            } else {
                [System.IO.File]::Move($tmp, $fullPath)
            }
        } catch {
            # No delete-then-rename fallback: a crash between the two would leave no file at all.
            throw "Could not replace '$fullPath' atomically. The fully written replacement is at '$tmp' and can be renamed into place. $($_.Exception.Message)"
        }
    }
}

function Protect-AgentSecretValue {
    # Same DPAPI LocalMachine scheme as EndpointOpsStandardAgent.ps1's Protect-AgentSecretValue; duplicated
    # because the installer reads and writes agent-config.json independently of the installed agent script.
    param([string]$PlainText)
    if ([string]::IsNullOrEmpty($PlainText)) { return '' }
    Add-Type -AssemblyName System.Security
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($PlainText)
    $protected = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    return [Convert]::ToBase64String($protected)
}

function Unprotect-AgentSecretValue {
    param([string]$ProtectedBase64)
    if ([string]::IsNullOrEmpty($ProtectedBase64)) { return '' }
    try {
        Add-Type -AssemblyName System.Security
        $bytes = [System.Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($ProtectedBase64), $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
        return [System.Text.Encoding]::UTF8.GetString($bytes)
    } catch {
        return ''
    }
}

function Get-AgentInstallRootAclProblems {
    <#
    Everything about an install root's security descriptor that would let
    someone other than SYSTEM or Administrators change what the SYSTEM agent
    reads from it. Empty means it is sound.

    This directory holds agent-config.json, the policy trust anchor the
    Conform broker verifies against, the broker itself and the agent script.
    Anyone who can create, delete or rename entries in it can replace any of
    them -- deleting a file needs only delete-child on its directory, not
    rights on the file -- so write access here is SYSTEM access.

    Checked: the owner (an owner can always rewrite the ACL, whatever it
    says), and every allow ACE granting a write-class right to any SID but
    SYSTEM (S-1-5-18), Administrators (S-1-5-32-544) or TrustedInstaller.
    #>
    param([Parameter(Mandatory)] [string]$Path)
    $problems = [System.Collections.Generic.List[string]]::new()
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $writeRights = [System.Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, DeleteSubdirectoriesAndFiles, Delete, ChangePermissions, TakeOwnership'
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $ownerSid = ''
        try { $ownerSid = ([System.Security.Principal.NTAccount]$acl.Owner).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $ownerSid = [string]$acl.Owner }
        if ($trusted -notcontains $ownerSid) { [void]$problems.Add("owned by $($acl.Owner)") }
        foreach ($rule in @($acl.Access)) {
            if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
            $sid = ''
            try { $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sid = [string]$rule.IdentityReference }
            if ($trusted -contains $sid) { continue }
            # CREATOR OWNER / CREATOR GROUP are placeholders that only take effect on objects created later, and an
            # inherit-only one does not apply to this folder at all. They are not a principal who can write it now.
            if (($sid -eq 'S-1-3-0' -or $sid -eq 'S-1-3-1') -and (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0)) { continue }
            if (($rule.FileSystemRights -band $writeRights) -ne 0) { [void]$problems.Add("$($rule.IdentityReference) has $($rule.FileSystemRights)") }
        }
    } catch {
        [void]$problems.Add("its ACL could not be read: $($_.Exception.Message)")
    }
    return ,$problems.ToArray()
}

function Protect-AgentInstallRoot {
    <#
    Makes the install root what Get-AgentInstallRootAclProblems calls sound:
    owned by Administrators, inheritance cut, SYSTEM and Administrators full
    control, Users read-and-execute -- applied to the folder and everything
    already in it. Files that carry their own protected ACL (agent-config.json,
    the private scratch directory) keep it; only inherited and stray explicit
    entries are replaced.

    Requires SYSTEM or an elevated administrator. Returns the problems that
    remain afterwards, so the caller can refuse to trust a root it could not
    secure.
    #>
    param([Parameter(Mandatory)] [string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return ,@("does not exist") }
    $admins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $users = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $none = [System.Security.AccessControl.PropagationFlags]'None'
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    try {
        # Ownership first and recursively: an owner keeps the implicit right
        # to rewrite a file's ACL, so a user-owned child stays the user's to
        # reopen whatever the parent ACL says.
        & icacls.exe $Path /setowner '*S-1-5-32-544' /T /C /Q 2>&1 | Out-Null
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetOwner($admins)
        $acl.SetAccessRuleProtection($true, $false)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($system, 'FullControl', $inherit, $none, $allow)))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admins, 'FullControl', $inherit, $none, $allow)))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($users, 'ReadAndExecute', $inherit, $none, $allow)))
        Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
        # Stray explicit entries on children that inherit (a file a user
        # created and granted themselves) would survive the parent change.
        # Children with a deliberately protected ACL are left alone.
        foreach ($item in @(Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue)) {
            try {
                $childAcl = Get-Acl -LiteralPath $item.FullName -ErrorAction Stop
                if ($childAcl.AreAccessRulesProtected) { continue }
                $explicit = @($childAcl.Access | Where-Object { -not $_.IsInherited })
                if ($explicit.Count -eq 0) { continue }
                foreach ($rule in $explicit) { [void]$childAcl.RemoveAccessRuleSpecific($rule) }
                Set-Acl -LiteralPath $item.FullName -AclObject $childAcl -ErrorAction Stop
            } catch { }
        }
    } catch {
        return ,@("could not be secured: $($_.Exception.Message)")
    }
    return (Get-AgentInstallRootAclProblems -Path $Path)
}

New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null
# Secured before anything is written into it, since an existing root keeps whatever owner and ACL it had.
$rootProblems = @(Protect-AgentInstallRoot -Path $InstallRoot)
if ($rootProblems.Count -gt 0) {
    throw "Refusing to install into $InstallRoot, which could not be secured: $($rootProblems -join '; '). Remove the folder or fix its ownership, then run the installer again."
}
$configPath = Join-Path $InstallRoot 'agent-config.json'
$existingConfig = $null
$packageConfig = $null
# Install root used before the Workgroup -> Standard rename. Its agent-config.json is a legacy identity
# source and its state is carried across, so the endpoint does not have to re-enrol.
$preRenameInstallRoot = "$env:ProgramData\EndpointOpsWorkgroup"
$legacyConfigPaths = @(
    $configPath,
    (Join-Path $preRenameInstallRoot 'agent-config.json'),
    (Join-Path "$env:ProgramData\EndpointUpdaterWorkgroup" 'agent-config.json'),
    (Join-Path "$env:ProgramData\EndpointUpdater" 'agent-config.json')
)
if ($InstallRoot -ne $preRenameInstallRoot -and (Test-Path -LiteralPath $preRenameInstallRoot)) {
    # Stop the pre-rename task first so the old agent cannot write into the
    # old root while its state is being copied out of it.
    try { Unregister-ScheduledTask -TaskName 'EndpointOpsWorkgroupAgent' -TaskPath '\EndpointOps\' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
    try { Unregister-ScheduledTask -TaskName 'EndpointOpsWorkgroupAgent' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
    # Everything except the config, which is rebuilt below from the identity
    # read out of it: state, logs, queues, and the broker's locally
    # provisioned conform-policy-trust.json. Files still carrying the old name
    # (the pre-rename agent script and its manifest) are obsolete and skipped;
    # the rest are overwritten by the package's own copies where it has them.
    foreach ($legacyItem in @(Get-ChildItem -LiteralPath $preRenameInstallRoot -Force -ErrorAction SilentlyContinue)) {
        if ($legacyItem.Name -eq 'agent-config.json' -or $legacyItem.Name -like '*Workgroup*') { continue }
        $destination = Join-Path $InstallRoot $legacyItem.Name
        if (-not (Test-Path -LiteralPath $destination)) {
            Copy-Item -LiteralPath $legacyItem.FullName -Destination $destination -Recurse -Force -ErrorAction Stop
        }
    }
}
if (Test-Path -LiteralPath "$PSScriptRoot\agent-config.json") {
    try { $packageConfig = Get-Content -LiteralPath "$PSScriptRoot\agent-config.json" -Raw | ConvertFrom-Json } catch { $packageConfig = $null }
}
if (-not $ForceReEnroll) {
    foreach ($candidateConfigPath in $legacyConfigPaths) {
        if ((Test-Path -LiteralPath $candidateConfigPath) -and -not $existingConfig) {
            try { $existingConfig = Get-Content -LiteralPath $candidateConfigPath -Raw | ConvertFrom-Json } catch { $existingConfig = $null }
        }
    }
}
function Get-AgentInstallConfigValue {
    param([string]$Name, $Default = $null)
    foreach ($source in @($existingConfig, $packageConfig)) {
        if ($source -and $source.PSObject.Properties.Name -contains $Name -and $null -ne $source.PSObject.Properties[$Name].Value) { return $source.PSObject.Properties[$Name].Value }
    }
    return $Default
}
if (-not $ServerUrl -and $existingConfig -and $existingConfig.ServerUrl) { $ServerUrl = [string]$existingConfig.ServerUrl }
if (-not $ServerUrl -and $packageConfig -and $packageConfig.ServerUrl) { $ServerUrl = [string]$packageConfig.ServerUrl }
if (-not $EnrollmentToken -and $packageConfig -and $packageConfig.EnrollmentToken) { $EnrollmentToken = [string]$packageConfig.EnrollmentToken }
# Warns when the package's own config weakens update-signing enforcement.
# RequireSignedAgentUpdates and RequireInstalledArtifactSignature are read from $PSScriptRoot\agent-config.json,
# which arrives in the enrollment package and cannot be signed. It warns rather than overrides because a
# legitimate server may have signing off (e.g. no signing key staged), and forcing it on would leave the
# endpoint unable to update.
function Get-PackageTrustWeakeningWarnings {
    # Returns the warnings rather than writing them.
    param($PackageConfig, $ExistingConfig)
    $warnings = New-Object System.Collections.Generic.List[string]
    foreach ($trustFlag in @('RequireSignedAgentUpdates', 'RequireInstalledArtifactSignature')) {
        # Only RequireSignedAgentUpdates defaults to true, so only it can be
        # weakened relative to the installer's own default.
        $defaultValue = ($trustFlag -eq 'RequireSignedAgentUpdates')
        if (-not $defaultValue) { continue }
        $fromExisting = ($ExistingConfig -and $ExistingConfig.PSObject.Properties.Name -contains $trustFlag)
        $fromPackage = ($PackageConfig -and $PackageConfig.PSObject.Properties.Name -contains $trustFlag)
        # An existing installed config wins over the package one in
        # Get-AgentInstallConfigValue, so the package is not what decided it.
        if ($fromExisting -or -not $fromPackage) { continue }
        if (-not [bool]$PackageConfig.PSObject.Properties[$trustFlag].Value) {
            $warnings.Add("The enrollment package's agent-config.json sets ${trustFlag}=false, which is weaker than this installer's own default. " +
                'That is legitimate if your server is configured that way, and it is also exactly what a tampered enrollment package would do -- ' +
                'nothing on this endpoint can tell the two apart. If you did not expect it, stop, verify the package SHA-256 against the value Core ' +
                'showed when it generated the package (see the README in the zip), and re-generate the package if it does not match.')
        }
    }
    return $warnings
}
foreach ($trustWarning in (Get-PackageTrustWeakeningWarnings -PackageConfig $packageConfig -ExistingConfig $existingConfig)) {
    Write-Warning $trustWarning
}
function Get-InstallAuthenticodePins {
    # The agent refuses every SYSTEM-executed download when
    # TrustedAuthenticodeThumbprints is empty, so the installer always writes
    # at least one pin. Sources, unioned: pins already on this endpoint or in
    # the enrolment package; the EndpointOps code-signing certificate shipped
    # inside this installer (the same file imported into TrustedPublisher
    # below, so it is already the publisher AllSigned accepts); and, if neither
    # yields one, the signer of the agent script just copied into place when
# Windows reports that signature Valid.
    param($ExistingConfig, $PackageConfig, [string]$CertificatePath, [string]$AgentScriptPath)
    $pins = New-Object System.Collections.Generic.List[string]
    foreach ($source in @($ExistingConfig, $PackageConfig)) {
        if ($source -and $source.PSObject.Properties.Name -contains 'TrustedAuthenticodeThumbprints') {
            foreach ($t in @($source.TrustedAuthenticodeThumbprints)) {
                $v = ([string]$t).Trim().ToUpperInvariant()
                if ($v -match '^[0-9A-F]{40}$' -and -not $pins.Contains($v)) { $pins.Add($v) }
            }
        }
    }
    if ($CertificatePath -and (Test-Path -LiteralPath $CertificatePath -PathType Leaf)) {
        try {
            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $CertificatePath
            $v = ([string]$cert.Thumbprint).ToUpperInvariant()
            if ($v -and -not $pins.Contains($v)) { $pins.Add($v) }
        } catch {
            Write-Warning "Could not read the bundled EndpointOps code-signing certificate to pin it: $($_.Exception.Message)"
        }
    }
    if ($pins.Count -eq 0 -and $AgentScriptPath -and (Test-Path -LiteralPath $AgentScriptPath -PathType Leaf)) {
        $sig = Get-AuthenticodeSignature -LiteralPath $AgentScriptPath
        if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate) { $pins.Add(([string]$sig.SignerCertificate.Thumbprint).ToUpperInvariant()) }
    }
    if ($pins.Count -eq 0) {
        Write-Warning 'No Authenticode signer pin could be determined (no bundled EndpointOpsCodeSigning.cer and the agent script is not validly signed). Agent self-update, Conform broker updates and the tray/request-processor downloads will be refused until this installer is re-run from a signed release package.'
    }
    return @($pins)
}
if (-not $ServerUrl) { throw 'ServerUrl is required. Example: https://endpointops:4431' }
$existingAgentId = if ($existingConfig -and $existingConfig.AgentId -and -not $ForceReEnroll) { [string]$existingConfig.AgentId } else { '' }
$existingAgentSecret = ''
if ($existingConfig -and -not $ForceReEnroll) {
    if ($existingConfig.PSObject.Properties.Name -contains 'AgentSecretEnc' -and $existingConfig.AgentSecretEnc) {
        $existingAgentSecret = Unprotect-AgentSecretValue $existingConfig.AgentSecretEnc
    } elseif ($existingConfig.AgentSecret) {
        # Legacy pre-upgrade config: plaintext AgentSecret, no AgentSecretEnc yet.
        $existingAgentSecret = [string]$existingConfig.AgentSecret
    }
}
if (-not $EnrollmentToken -and (-not $existingAgentId -or -not $existingAgentSecret)) { throw 'EnrollmentToken is required for a new enrollment. Existing AgentId/AgentSecret were not found.' }

# Upgrade in place: the v4/v5 Standard agent uses the same install root and scheduled task.
# Preserve the existing AgentId/AgentSecret by default so reinstalling a newer agent does not
# create a duplicate endpoint record. Use -ForceReEnroll when an intentional new identity is needed.
Copy-Item -LiteralPath "$PSScriptRoot\EndpointOpsStandardAgent.ps1" -Destination (Join-Path $InstallRoot 'EndpointOpsStandardAgent.ps1') -Force
if (Test-Path -LiteralPath "$PSScriptRoot\EndpointOpsTray.ps1") {
    Copy-Item -LiteralPath "$PSScriptRoot\EndpointOpsTray.ps1" -Destination (Join-Path $InstallRoot 'EndpointOpsTray.ps1') -Force
}
# The Conform capability broker, shipped in the enrollment package, is copied into the install root so
# Conform can run the first time it is enabled (BrokerPath defaults to $InstallRoot\endpointops-broker.exe).
# Authenticode is not checked here: Invoke-ConformCapabilityBroker verifies the binary against
# TrustedAuthenticodeThumbprints before every invocation.
$brokerSource = "$PSScriptRoot\endpointops-broker.exe"
if (Test-Path -LiteralPath $brokerSource) {
    Copy-Item -LiteralPath $brokerSource -Destination (Join-Path $InstallRoot 'endpointops-broker.exe') -Force
}
# The policy trust anchor, if this package carries one. Absent is normal: a
# deployment that has not adopted Conform has no anchor to ship, and the
# broker fails closed without one rather than acting on unverified policy.
$conformTrustSource = "$PSScriptRoot\conform-policy-trust.json"
if (Test-Path -LiteralPath $conformTrustSource) {
    Copy-Item -LiteralPath $conformTrustSource -Destination (Join-Path $InstallRoot 'conform-policy-trust.json') -Force
}
# Deploy the release's manifest+signature pair (if the package includes one)
# alongside the installed script, so the agent's own startup self-check has
# something to verify its installed file against from the very first run.
foreach ($manifestExt in @('.manifest.json','.manifest.sig')) {
    $manifestSource = "$PSScriptRoot\EndpointOpsStandardAgent.ps1$manifestExt"
    if (Test-Path -LiteralPath $manifestSource) {
        Copy-Item -LiteralPath $manifestSource -Destination (Join-Path $InstallRoot "EndpointOpsStandardAgent.ps1$manifestExt") -Force
    }
}
# Trust the release code-signing certificate (if bundled) so an AllSigned
# execution policy will recognize the Authenticode-signed agent script.
# Self-signed certs need explicit Root trust in addition to TrustedPublisher.
$codeSigningCertSource = "$PSScriptRoot\EndpointOpsCodeSigning.cer"
if (Test-Path -LiteralPath $codeSigningCertSource) {
    try {
        Import-Certificate -FilePath $codeSigningCertSource -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' | Out-Null
        Import-Certificate -FilePath $codeSigningCertSource -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
    } catch {
        Write-Warning "Could not import EndpointOps code-signing certificate into the local trust stores: $($_.Exception.Message)"
    }
}
$checkIn = 60
if ($existingConfig -and $existingConfig.CheckInIntervalMinutes) { try { $checkIn = [int]$existingConfig.CheckInIntervalMinutes } catch { $checkIn = 60 } }
# PolicyCheck: frequent, read-only "has anything changed?" probe -- its own
# scheduled task so a policy push doesn't wait behind the much slower
# Checkin cadence above. Telemetry: infrequent hardware/software inventory
# send, split out of Checkin for the same reason in the other direction.
$policyCheckMinutes = 10
if ($existingConfig -and $existingConfig.PolicyCheckIntervalMinutes) { try { $policyCheckMinutes = [int]$existingConfig.PolicyCheckIntervalMinutes } catch { $policyCheckMinutes = 10 } }
$telemetryMinutes = 1440
if ($existingConfig -and $existingConfig.TelemetryIntervalMinutes) { try { $telemetryMinutes = [int]$existingConfig.TelemetryIntervalMinutes } catch { $telemetryMinutes = 1440 } }
$autoUpdate = -not [bool]$DisableAutoUpdate
# Auto-update is enabled by default for all agents. Existing false values from older packages are corrected unless -DisableAutoUpdate is explicitly supplied.
$allowSelfSigned = [bool]$AllowSelfSignedCertificate
if (-not $PSBoundParameters.ContainsKey('AllowSelfSignedCertificate') -and $existingConfig -and $null -ne $existingConfig.AllowSelfSignedCertificate) { $allowSelfSigned = [bool]$existingConfig.AllowSelfSignedCertificate }
elseif (-not $PSBoundParameters.ContainsKey('AllowSelfSignedCertificate') -and $packageConfig -and $null -ne $packageConfig.AllowSelfSignedCertificate) { $allowSelfSigned = [bool]$packageConfig.AllowSelfSignedCertificate }
# PinnedServerCertSha256 is carried from the existing config, then the package config, as with AllowSelfSignedCertificate above.
$pinnedCertSha256 = ''
if ($existingConfig -and $existingConfig.PinnedServerCertSha256) { $pinnedCertSha256 = [string]$existingConfig.PinnedServerCertSha256 }
elseif ($packageConfig -and $packageConfig.PinnedServerCertSha256) { $pinnedCertSha256 = [string]$packageConfig.PinnedServerCertSha256 }
# The BitLocker escrow key this endpoint was enrolled with. The package is the trusted channel, so a pin in a fresh
# package replaces an older one (that is how a deliberate key rotation reaches an endpoint); with no package value the
# existing pin stays. The agent refuses to seal a recovery key to any other key.
$pinnedEscrowKeyFingerprint = ''
if ($packageConfig -and $packageConfig.PinnedEscrowKeyFingerprint) { $pinnedEscrowKeyFingerprint = [string]$packageConfig.PinnedEscrowKeyFingerprint }
elseif ($existingConfig -and $existingConfig.PinnedEscrowKeyFingerprint) { $pinnedEscrowKeyFingerprint = [string]$existingConfig.PinnedEscrowKeyFingerprint }
$config = [ordered]@{
    ServerUrl = $ServerUrl.TrimEnd('/')
    EnrollmentToken = $(if ($existingAgentId -and $existingAgentSecret -and -not $ForceReEnroll) { '' } else { $EnrollmentToken })
    AgentId = $existingAgentId
    AgentSecretEnc = $(if ($existingAgentSecret) { Protect-AgentSecretValue $existingAgentSecret } else { '' })
    AllowSelfSignedCertificate = $allowSelfSigned
    PinnedServerCertSha256 = $pinnedCertSha256
    PinnedEscrowKeyFingerprint = $pinnedEscrowKeyFingerprint
    CheckInIntervalMinutes = $checkIn
    PolicyCheckIntervalMinutes = $policyCheckMinutes
    TelemetryIntervalMinutes = $telemetryMinutes
    AutoUpdate = $autoUpdate
    SoftwareInventory = @{ Enabled=$false; MaxItems=2000; IncludePublisher=$true }
    AgentPackageVersion = '26.12.20'
    ServiceChecks = @{ Enabled = $false; FailWhenMissing = $true; FailWhenNotRunning = $true; Checks = @() }
    RequireSignedAgentUpdates = [bool](Get-AgentInstallConfigValue -Name 'RequireSignedAgentUpdates' -Default $true)
    RequireInstalledArtifactSignature = [bool](Get-AgentInstallConfigValue -Name 'RequireInstalledArtifactSignature' -Default $false)
    TrustedUpdateSigningKeyIds = @(Get-AgentInstallConfigValue -Name 'TrustedUpdateSigningKeyIds' -Default @())
    TrustedUpdateSigningCertificates = @(Get-AgentInstallConfigValue -Name 'TrustedUpdateSigningCertificates' -Default @())
    TrustedUpdateSigningCertificateFiles = @(Get-AgentInstallConfigValue -Name 'TrustedUpdateSigningCertificateFiles' -Default @())
    UpdateSignatureAlgorithm = [string](Get-AgentInstallConfigValue -Name 'UpdateSignatureAlgorithm' -Default 'rsa-pkcs1v15-sha256')
    UpdateSignatureCanonicalization = [string](Get-AgentInstallConfigValue -Name 'UpdateSignatureCanonicalization' -Default 'json-sort-keys-no-whitespace-v1')
    WinGetPrereqCheckEnabled = [bool](Get-AgentInstallConfigValue -Name 'WinGetPrereqCheckEnabled' -Default $false)
    RequireSignedWinGetCacheArtifacts = [bool](Get-AgentInstallConfigValue -Name 'RequireSignedWinGetCacheArtifacts' -Default $true)
    MaxManifestAgeDays = [int](Get-AgentInstallConfigValue -Name 'MaxManifestAgeDays' -Default 0)
    TrustedAuthenticodeThumbprints = @(Get-InstallAuthenticodePins -ExistingConfig $existingConfig -PackageConfig $packageConfig -CertificatePath "$PSScriptRoot\EndpointOpsCodeSigning.cer" -AgentScriptPath (Join-Path $InstallRoot 'EndpointOpsStandardAgent.ps1'))
}
# Sections an operator sets by hand on the endpoint (PackageInstall silent arguments, local Conform
# overrides such as BrokerPath / TrustFilePath). This installer does not own them and carries them across a reinstall.
foreach ($carriedSection in @('PackageInstall', 'Conform')) {
    if ($existingConfig -and $existingConfig.PSObject.Properties[$carriedSection] -and $null -ne $existingConfig.$carriedSection) {
        $config[$carriedSection] = $existingConfig.$carriedSection
    }
}
$config | ConvertTo-Json -Depth 10 | Save-JsonAtomic -Path $configPath
# agent-config.json holds the plaintext EnrollmentToken (AgentSecret is DPAPI-encrypted): restrict it to SYSTEM + Administrators only.
try {
    $configAcl = Get-Acl -LiteralPath $configPath
    $configAcl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($configAcl.Access)) { $configAcl.RemoveAccessRule($rule) | Out-Null }
    $configSystem = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'
    $configAdmins = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    $configRights = [System.Security.AccessControl.FileSystemRights]::FullControl
    $configAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($configSystem,$configRights,[System.Security.AccessControl.InheritanceFlags]'None',[System.Security.AccessControl.PropagationFlags]'None',[System.Security.AccessControl.AccessControlType]::Allow)))
    $configAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($configAdmins,$configRights,[System.Security.AccessControl.InheritanceFlags]'None',[System.Security.AccessControl.PropagationFlags]'None',[System.Security.AccessControl.AccessControlType]::Allow)))
    Set-Acl -LiteralPath $configPath -AclObject $configAcl
} catch {
    # AgentSecret is only DPAPI-protected at LocalMachine scope, so this ACL is the real protection for the file;
    # a failure is warned about rather than swallowed.
    Write-Warning "Could not restrict agent-config.json's ACL to SYSTEM/Administrators: $($_.Exception.Message)"
}
try { Unregister-ScheduledTask -TaskName 'EndpointOpsStandardAgent' -TaskPath '\EndpointOps\' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
try { Unregister-ScheduledTask -TaskName 'EndpointOpsStandardAgent' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
# Remove the PolicyCheck and Telemetry tasks before re-registering, as for the Checkin task.
try { Unregister-ScheduledTask -TaskName 'EndpointOpsStandardAgent-PolicyCheck' -TaskPath '\EndpointOps\' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
try { Unregister-ScheduledTask -TaskName 'EndpointOpsStandardAgent-Telemetry' -TaskPath '\EndpointOps\' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
try {
    Get-ScheduledTask -TaskPath '\EndpointUpdater\' -ErrorAction SilentlyContinue |
        Where-Object { $_.TaskName -match '^Endpoint(Updater|Ops)' } |
        Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
} catch { }
# AllSigned: the scheduled task refuses to run the agent script unless it carries a valid Authenticode
# signature from a trusted publisher, so an edited installed script will not execute. Scoped to this task's
# invocation only; the machine-wide policy is unchanged.
#
# Three independent tasks (Checkin/PolicyCheck/Telemetry), each a short-lived run of the same script with a
# different -Mode, so a slow Checkin run cannot delay PolicyCheck. PolicyCheck keeps the original task name
# 'EndpointOpsStandardAgent', which the Tray's status inference and the self-uninstall cleanup reference.
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
# Explicit task settings:
#  * No overlapping instances: concurrent runs would duplicate every download, hash and install attempt.
#    The agent also holds its own machine-wide mutex, which covers manual and tray-triggered runs.
#  * A bounded ExecutionTimeLimit so a wedged run does not block its scheduled successors.
#  * Battery restrictions are off so laptops keep checking in.
# StartWhenAvailable catches up a run missed while the machine was asleep.
#
# RunOnlyIfNetworkAvailable is not set: an unreachable server should produce a failed run recorded in the
# local status file, not a run that never happened.
$taskSettings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 4) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable

$checkinAction = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy AllSigned -File `"$InstallRoot\EndpointOpsStandardAgent.ps1`" -Mode Checkin"
# RandomDelay spreads a fleet's check-ins across the window instead of every
# endpoint hitting the server, and the mirror node, on the same minute. The
# three tiers' -At offsets are staggered for the same reason, so a fresh
# install doesn't fire all three into the same RandomDelay window at once.
$checkinTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes $checkIn) -RandomDelay (New-TimeSpan -Minutes 5)
Register-ScheduledTask -TaskName 'EndpointOpsStandardAgent' -TaskPath '\EndpointOps\' -Action $checkinAction -Trigger $checkinTrigger -Principal $principal -Settings $taskSettings -Force | Out-Null
Start-ScheduledTask -TaskName 'EndpointOpsStandardAgent' -TaskPath '\EndpointOps\'

$policyCheckAction = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy AllSigned -File `"$InstallRoot\EndpointOpsStandardAgent.ps1`" -Mode PolicyCheck"
$policyCheckTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $policyCheckMinutes) -RandomDelay (New-TimeSpan -Minutes 2)
Register-ScheduledTask -TaskName 'EndpointOpsStandardAgent-PolicyCheck' -TaskPath '\EndpointOps\' -Action $policyCheckAction -Trigger $policyCheckTrigger -Principal $principal -Settings $taskSettings -Force | Out-Null
Start-ScheduledTask -TaskName 'EndpointOpsStandardAgent-PolicyCheck' -TaskPath '\EndpointOps\'

$telemetryAction = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy AllSigned -File `"$InstallRoot\EndpointOpsStandardAgent.ps1`" -Mode Telemetry"
$telemetryTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(3) -RepetitionInterval (New-TimeSpan -Minutes $telemetryMinutes) -RandomDelay (New-TimeSpan -Minutes 5)
Register-ScheduledTask -TaskName 'EndpointOpsStandardAgent-Telemetry' -TaskPath '\EndpointOps\' -Action $telemetryAction -Trigger $telemetryTrigger -Principal $principal -Settings $taskSettings -Force | Out-Null
# The pre-rename root is only removed once the new config is known to carry
# the identity it held; until then it stays as the fallback identity source.
if ($InstallRoot -ne $preRenameInstallRoot -and (Test-Path -LiteralPath $preRenameInstallRoot)) {
    $migratedConfig = $null
    try { $migratedConfig = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json } catch { $migratedConfig = $null }
    if ($migratedConfig -and $migratedConfig.AgentId -and ($ForceReEnroll -or -not $existingAgentId -or [string]$migratedConfig.AgentId -eq $existingAgentId)) {
        try {
            Remove-Item -LiteralPath $preRenameInstallRoot -Recurse -Force -ErrorAction Stop
        } catch {
            Write-Warning "Migrated to $InstallRoot, but could not remove the pre-rename folder $preRenameInstallRoot`: $($_.Exception.Message)"
        }
    } elseif ($existingAgentId) {
        Write-Warning "Left $preRenameInstallRoot in place: the new config at $configPath does not yet carry AgentId $existingAgentId."
    }
}
if ($existingAgentId -and -not $ForceReEnroll) { Write-Host "Upgraded EndpointOps Standard Agent in place at $InstallRoot. Existing server identity was preserved." }
else { Write-Host "Installed EndpointOps Standard Agent to $InstallRoot" }

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDO6DE/qjJj4lok
# 0b2QMr8PxNTa2m4gDCIxDD0JYnWRXKCCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIAOg
# rLixnJNHXpy6d7FdP888dg/W0+SSeCjzQQYy6mkYMA0GCSqGSIb3DQEBAQUABIIB
# AI4KAzaAqtfQOHxgnKvXMj1psLYrWfiu/YvqisFdfX9klfVpYqNiwh1XcEmB2BU3
# pMnUtlzJzS9TBwZJZa0HW3zprk7bz7hNqRRsiIVX/HXn4xFhFlmxqMom5ttso3TP
# Y3Rl0V8y7JUzgHyYormtyV7DZFMymddr0tgXv0T4KIHd0H+RBJj8Acf0L/8hzbEK
# Ln8GKP8H82hzh7ghp7HO5CuLAzYUyCv6wOMuLyI0d0DeLA3NvtmWGnGwu7JTbPuI
# Y71G2wcgLB8jKl+W4OB3nwhzJTG+UbNSpCLm11MTugc+Akosbgs4GV9BcuM2qgPV
# DGeyn7P2uvj0LFQiqOuTa6U=
# SIG # End signature block
