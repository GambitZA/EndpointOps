# EndpointOps Standard Agent v19.26.08.1.1
[CmdletBinding()]
param(
    [string]$ConfigPath = "$env:ProgramData\EndpointOpsStandard\agent-config.json",
    # Checkin: the full cycle (policy + jobs + command execution); the default when no -Mode is given.
    # PolicyCheck: frequent, read-only "has anything changed?" probe.
    # Telemetry: infrequent hardware/software inventory send.
    [ValidateSet('Checkin', 'PolicyCheck', 'Telemetry')]
    [string]$Mode = 'Checkin'
)

$ErrorActionPreference = 'Stop'
$AgentVersion = '26.12.22'
$UpdateSignatureAlgorithm = 'rsa-pkcs1v15-sha256'
$UpdateSignatureCanonicalization = 'json-sort-keys-no-whitespace-v1'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Set-Utf8NoBomContent {
    # Windows PowerShell 5.1's Set-Content -Encoding UTF8 always prepends a BOM. Files read by
    # non-PowerShell parsers (for example the broker's JSON request file) must not carry one.
    param([string]$Path, [string]$Value)
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Value, $encoding)
}

function Save-JsonAtomic {
    # Replacement for `| Set-Content -LiteralPath X -Encoding UTF8` after ConvertTo-Json. Writes a
    # temp file in the same directory and replaces the destination in one step, so an interrupted
    # write cannot leave truncated JSON on a live path.
    # Uses Set-Content -Encoding UTF8 (BOM on 5.1) to keep the encoding existing readers expect; files
    # for non-PowerShell parsers go through Set-Utf8NoBomContent instead.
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
        # The temp file lives in the destination's own directory so File.Replace is atomic and the
        # ACL-protected directory covers it.
        $tmp = '{0}.{1}.tmp' -f $fullPath, [guid]::NewGuid().ToString('N')
        try {
            Set-Content -LiteralPath $tmp -Value $collected.ToArray() -Encoding UTF8 -ErrorAction Stop
        } catch {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            throw "Could not write a replacement for '$fullPath': $($_.Exception.Message). The existing file was left untouched."
        }
        try {
            if (Test-Path -LiteralPath $fullPath) {
                # File.Replace keeps the destination's security descriptor, so an ACL the installer
                # set on a live config survives a save.
                # [NullString]::Value, not $null: PowerShell coerces $null to '' and File.Replace
                # rejects '' as a backup path.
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
    # DPAPI LocalMachine scope: the agent runs as SYSTEM with no interactive desktop, so CurrentUser
    # scope is unusable. A copy of agent-config.json alone cannot be decrypted on another machine;
    # this does not protect against a compromised endpoint.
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

function Read-AgentConfig {
    if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "Agent config not found: $ConfigPath" }
    $config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
    if ($config.PSObject.Properties.Name -contains 'AgentSecretEnc' -and $config.AgentSecretEnc) {
        $decrypted = Unprotect-AgentSecretValue $config.AgentSecretEnc
        $config | Add-Member -NotePropertyName AgentSecret -NotePropertyValue $decrypted -Force
    }
    # No AgentSecretEnc: a fresh config, or one with a legacy plaintext AgentSecret, which is used
    # as-is and encrypted on the next Save-AgentConfig.
    if ($config.PSObject.Properties.Name -contains 'ClientCertificatePrivateKeyEnc' -and $config.ClientCertificatePrivateKeyEnc) {
        # Same DPAPI custody as AgentSecret: the private key is only decrypted into memory for this
        # run.
        $decryptedKey = Unprotect-AgentSecretValue $config.ClientCertificatePrivateKeyEnc
        $config | Add-Member -NotePropertyName ClientCertificatePrivateKeyPem -NotePropertyValue $decryptedKey -Force
    }
    return $config
}

function Protect-AgentConfigFile {
    # agent-config.json holds the plaintext EnrollmentToken until first enrollment. ProgramData's
    # default ACL is readable by BUILTIN\Users, so the file is restricted to SYSTEM + Administrators.
    # Best-effort: non-NTFS filesystems or unusual permission setups must not stop the agent.
    param([Parameter(Mandatory)][string]$Path)
    try {
        $acl = Get-Acl -LiteralPath $Path
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($acl.Access)) { $acl.RemoveAccessRule($rule) | Out-Null }
        $system = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'
        $admins = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'
        $rights = [System.Security.AccessControl.FileSystemRights]::FullControl
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($system,$rights,[System.Security.AccessControl.InheritanceFlags]'None',[System.Security.AccessControl.PropagationFlags]'None',[System.Security.AccessControl.AccessControlType]::Allow)))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admins,$rights,[System.Security.AccessControl.InheritanceFlags]'None',[System.Security.AccessControl.PropagationFlags]'None',[System.Security.AccessControl.AccessControlType]::Allow)))
        Set-Acl -LiteralPath $Path -AclObject $acl
    } catch {
        # Best-effort, but logged: if Set-Acl fails the file keeps ProgramData's default ACL, readable
        # by BUILTIN\Users.
        Write-AgentLocalLog -Level 'ERROR' -Message "Could not restrict the ACL on '$Path' to SYSTEM+Administrators: $($_.Exception.Message). The file may be readable by other local users -- check its permissions."
    }
}

function Protect-AgentPrivateDirectory {
    # Directory counterpart of Protect-AgentConfigFile, for a scratch directory that holds a plaintext
    # private key. The ACEs are inheritable so files created inside are also
    # SYSTEM+Administrators-only, and the rights include the directory-listing bits.
    param([Parameter(Mandatory)][string]$Path)
    try {
        $acl = Get-Acl -LiteralPath $Path
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($acl.Access)) { $acl.RemoveAccessRule($rule) | Out-Null }
        $system = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'
        $admins = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'
        $rights = [System.Security.AccessControl.FileSystemRights]::FullControl
        $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
        foreach ($sid in @($system, $admins)) {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid,$rights,$inherit,[System.Security.AccessControl.PropagationFlags]'None',[System.Security.AccessControl.AccessControlType]::Allow)))
        }
        Set-Acl -LiteralPath $Path -AclObject $acl
    } catch {
        Write-AgentLocalLog -Level 'ERROR' -Message "Could not restrict the ACL on the private scratch directory '$Path' to SYSTEM+Administrators: $($_.Exception.Message). A plaintext client private key is written there -- check its permissions."
    }
}

function Save-AgentConfig($Config) {
    $dir = Split-Path -Parent $ConfigPath
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    # Never persist plaintext AgentSecret: encrypt onto a shallow copy for
    # serialization only, so the live $Config object (used throughout this
    # run for the X-Endpoint-Agent-Secret header) keeps the plaintext value.
    $toSave = $Config | Select-Object *
    if ($toSave.PSObject.Properties.Name -contains 'AgentSecret' -and $toSave.AgentSecret) {
        $toSave | Add-Member -NotePropertyName AgentSecretEnc -NotePropertyValue (Protect-AgentSecretValue $toSave.AgentSecret) -Force
        $toSave.PSObject.Properties.Remove('AgentSecret')
    }
    if ($toSave.PSObject.Properties.Name -contains 'ClientCertificatePrivateKeyPem' -and $toSave.ClientCertificatePrivateKeyPem) {
        $toSave | Add-Member -NotePropertyName ClientCertificatePrivateKeyEnc -NotePropertyValue (Protect-AgentSecretValue $toSave.ClientCertificatePrivateKeyPem) -Force
        $toSave.PSObject.Properties.Remove('ClientCertificatePrivateKeyPem')
    }
    $toSave | ConvertTo-Json -Depth 20 | Save-JsonAtomic -Path $ConfigPath
    Protect-AgentConfigFile -Path $ConfigPath
}

function Update-AgentUpdateTrustIfChanged {
    # Compares the server's advertised AgentUpdateTrust bundle with this endpoint's own pins and
    # reports any difference; it never adopts it.
    # These fields decide which keys may authorise code that runs as SYSTEM, so they are set at
    # install/enrolment and changed only by an elevated local action on the endpoint.
    param($Config, $Response)
    $result = @{ Changed = $false; Mismatched = @() }
    if ($null -eq $Response) { return $result }
    $fields = @('RequireSignedAgentUpdates','TrustedUpdateSigningKeyIds','TrustedUpdateSigningCertificates','TrustedUpdateSigningCertificateFiles','RequireInstalledArtifactSignature','TrustedAuthenticodeThumbprints','MaxManifestAgeDays')
    $mismatched = New-Object System.Collections.Generic.List[string]
    foreach ($name in $fields) {
        if (-not (Test-AgentObjectProperty -Object $Response -Name $name)) { continue }
        $newJson = ($Response.$name | ConvertTo-Json -Depth 10 -Compress)
        $oldValue = if (Test-AgentObjectProperty -Object $Config -Name $name) { $Config.$name } else { $null }
        $oldJson = ($oldValue | ConvertTo-Json -Depth 10 -Compress)
        if ($newJson -ne $oldJson) { $mismatched.Add($name) }
    }
    $result.Mismatched = @($mismatched)
    if ($mismatched.Count -gt 0) {
        Write-AgentLocalLog ("The server advertises different agent-update trust settings ({0}) from this endpoint's local pins. They were NOT applied: pins only change locally. If the change is intended, re-run the EndpointOps Standard agent installer on this endpoint with the new enrolment package." -f ($mismatched -join ', ')) 'WARN'
    }
    return $result
}

function Initialize-AgentAuthenticodePin {
    <#
    Makes sure TrustedAuthenticodeThumbprints is never empty, without taking the value from the
    server.

    The pin is mandatory: an endpoint that has none (installed before the pin became mandatory, or
    whose installer could not compute it) pins the certificate that signed this very script. That
    signer is a local fact: the scheduled task runs this file under -ExecutionPolicy AllSigned, so
    Windows already accepted that signature from a publisher in the machine's TrustedPublisher
    store. Nothing the server sends influences the value.

    $Signature is injectable so the decision can be made without a signed file on disk.
    #>
    param([object]$Config, [string]$ScriptPath = $PSCommandPath, [object]$Signature = $null)
    $existing = @(Get-AgentListValue $Config.TrustedAuthenticodeThumbprints | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    if ($existing.Count -gt 0) { return @{ Changed = $false; Thumbprint = ''; Message = 'An Authenticode signer pin is already configured.' } }
    if ($null -eq $Signature) {
        if (-not $ScriptPath -or -not (Test-Path -LiteralPath $ScriptPath -PathType Leaf)) {
            return @{ Changed = $false; Thumbprint = ''; Message = 'No Authenticode signer pin is configured and the running script path is unknown, so none could be derived.' }
        }
        $Signature = Get-AuthenticodeSignature -LiteralPath $ScriptPath
    }
    $thumbprint = ''
    if ($Signature -and [string]$Signature.Status -eq 'Valid' -and $Signature.SignerCertificate) { $thumbprint = ([string]$Signature.SignerCertificate.Thumbprint).Trim().ToUpperInvariant() }
    if (-not $thumbprint) {
        return @{ Changed = $false; Thumbprint = ''; Message = ("No Authenticode signer pin is configured and this agent script is not validly signed (status: {0}), so none could be derived. Agent self-update, Conform broker updates and the tray/request-processor downloads stay refused until the signed agent is reinstalled with the EndpointOps Standard agent installer." -f $(if ($Signature) { $Signature.Status } else { 'unknown' })) }
    }
    $Config | Add-Member -NotePropertyName TrustedAuthenticodeThumbprints -NotePropertyValue @($thumbprint) -Force
    Save-AgentConfig $Config
    return @{ Changed = $true; Thumbprint = $thumbprint; Message = "Pinned this agent's own Authenticode signer ($thumbprint) as the trusted publisher for SYSTEM-executed downloads." }
}

function Test-AgentServerUrlTrusted {
    <#
    Can this endpoint establish a trusted TLS connection to $Url with the trust material it
    currently holds?

    Used to prove a server-directed ServerUrl before it is persisted: an endpoint moved to a host it
    cannot trust could never check in again.

    A TLS handshake rather than an API call: the property that can break is trust, agent-facing
    endpoints require credentials this probe should not replay onto an unverified host, and a
    handshake works against every server version. Uses the same EndpointOpsCertValidator as the real
    connection, so a pinned deployment is tested against its pin and a CA-trusted one against the
    machine store.

    Returns $true only on a clean handshake. Any failure is $false with the reason in
    $Script:LastServerUrlProbeError.
    #>
    param([Parameter(Mandatory)][string]$Url, [object]$Config, [int]$TimeoutSec = 15)
    $Script:LastServerUrlProbeError = ''
    $uri = $null
    if (-not [System.Uri]::TryCreate($Url.Trim(), [System.UriKind]::Absolute, [ref]$uri)) {
        $Script:LastServerUrlProbeError = 'not a valid absolute URL'
        return $false
    }
    if ($uri.Scheme -ne 'https' -and $uri.Scheme -ne 'http') {
        $Script:LastServerUrlProbeError = "unsupported scheme '$($uri.Scheme)'"
        return $false
    }
    $port = if ($uri.Port -gt 0) { $uri.Port } elseif ($uri.Scheme -eq 'https') { 443 } else { 80 }
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $connectTask = $tcp.ConnectAsync($uri.DnsSafeHost, $port)
        if (-not $connectTask.Wait([TimeSpan]::FromSeconds($TimeoutSec))) {
            $Script:LastServerUrlProbeError = "connection to $($uri.DnsSafeHost):$port timed out"
            return $false
        }
        if ($uri.Scheme -eq 'http') { return $true }
        $pin = ''
        if ($null -ne $Config -and $Config.PSObject.Properties['PinnedServerCertSha256']) { $pin = ([string]$Config.PinnedServerCertSha256).Trim().ToLowerInvariant() }
        [EndpointOpsCertValidator]::PinSha256 = $pin
        [EndpointOpsCertValidator]::TrustAll = $false
        $callback = [Delegate]::CreateDelegate([System.Net.Security.RemoteCertificateValidationCallback], [EndpointOpsCertValidator], 'Validate')
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $callback)
        try {
            $ssl.AuthenticateAsClient($uri.DnsSafeHost)
            return $true
        } finally { $ssl.Dispose() }
    } catch {
        $Script:LastServerUrlProbeError = $_.Exception.Message
        return $false
    } finally {
        try { $tcp.Dispose() } catch { }
    }
}

function Update-AgentServerUrlIfChanged {
    # Returns a hashtable describing whether the server-directed ServerUrl sync applied, so the caller
    # can report ServerUrlChanged to the server.
    param($Config, $Response)
    if ($null -eq $Response) { return @{ Changed = $false } }
    $newUrl = [string](Get-AgentObjectValue -Object $Response -Name 'ServerUrl' -Default '')
    if ([string]::IsNullOrWhiteSpace($newUrl)) { return @{ Changed = $false } }
    $newUrl = $newUrl.TrimEnd('/')
    $oldUrl = [string]$Config.ServerUrl
    if ($newUrl -ieq $oldUrl.TrimEnd('/')) { return @{ Changed = $false } }
    if ($oldUrl.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase) -and -not $newUrl.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)) {
        Write-AgentLocalLog ("Ignoring server-directed ServerUrl change from '{0}' to '{1}': refusing to downgrade from https to a non-https URL." -f $oldUrl, $newUrl) 'WARN'
        return @{ Changed = $false }
    }
    # Probe the new URL before committing to it; an unreachable URL is never adopted.
    if (-not (Test-AgentServerUrlTrusted -Url $newUrl -Config $Config)) {
        Write-AgentLocalLog ("Refusing the server-directed ServerUrl change from '{0}' to '{1}': this endpoint cannot establish a trusted connection to the new URL ({2}). Staying on the current URL so it remains reachable. Fix the new URL's certificate or the AgentApi.ServerUrl value in the console." -f $oldUrl, $newUrl, $Script:LastServerUrlProbeError) 'ERROR'
        return @{ Changed = $false; Refused = $true; Previous = $oldUrl; Current = $oldUrl; Reason = $Script:LastServerUrlProbeError }
    }
    Write-AgentLocalLog ("Server URL changed by console instruction: '{0}' -> '{1}' (reachability verified before applying)" -f $oldUrl, $newUrl) 'WARN'
    # Last known good URL, kept as a fallback.
    if (-not [string]::IsNullOrWhiteSpace($oldUrl)) { $Config | Add-Member -NotePropertyName PreviousServerUrl -NotePropertyValue $oldUrl -Force }
    $Config | Add-Member -NotePropertyName ServerUrl -NotePropertyValue $newUrl -Force
    Save-AgentConfig $Config
    return @{ Changed = $true; Previous = $oldUrl; Current = $newUrl }
}

# Consecutive failed runs before falling back to the previously used server URL. A server that is
# merely restarting or briefly down does not trigger it.
$Script:ServerUrlFallbackAfter = 3

function Get-AgentServerUrlFailureCount {
    param($Config)
    $n = 0
    if ($Config -and $Config.PSObject.Properties['ServerUrlConsecutiveFailures']) {
        [void][int]::TryParse([string]$Config.ServerUrlConsecutiveFailures, [ref]$n)
    }
    return $n
}

function Invoke-AgentServerUrlFallback {
    <#
    .SYNOPSIS
        Go back to the previous server, but only when it is clearly right to.
    .DESCRIPTION
        Update-AgentServerUrlIfChanged proves a new address works before switching, but cannot
        foresee the new server failing later. PreviousServerUrl is recorded for that case.

        Two conditions, both required: the current server has failed ServerUrlFallbackAfter runs in
        a row, so an ordinary outage or restart never moves the fleet; and the previous server
        passes the same Test-AgentServerUrlTrusted check a migration must pass. An https to http
        fallback is refused, as a migration refuses that downgrade.

        The abandoned address becomes PreviousServerUrl, so the decision is reversible by the same
        rule. Switching either way needs three straight failures and a clean handshake, so it cannot
        flap on a blip.
    #>
    param($Config)
    $failures = Get-AgentServerUrlFailureCount -Config $Config
    $previous = ''
    if ($Config.PSObject.Properties['PreviousServerUrl']) { $previous = ([string]$Config.PreviousServerUrl).Trim().TrimEnd('/') }
    $current = ([string]$Config.ServerUrl).Trim().TrimEnd('/')
    if ($failures -lt $Script:ServerUrlFallbackAfter -or [string]::IsNullOrWhiteSpace($previous) -or $previous -ieq $current) {
        return @{ Changed = $false }
    }
    if ($current.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase) -and -not $previous.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)) {
        Write-AgentLocalLog ("Not falling back from '{0}' to '{1}': refusing to downgrade from https." -f $current, $previous) 'WARN'
        return @{ Changed = $false }
    }
    if (-not (Test-AgentServerUrlTrusted -Url $previous -Config $Config)) {
        Write-AgentLocalLog ("'{0}' has failed {1} runs in a row, but the previous server '{2}' is not reachable either ({3}). Staying on '{0}'." -f $current, $failures, $previous, $Script:LastServerUrlProbeError) 'WARN'
        return @{ Changed = $false }
    }
    Write-AgentLocalLog ("'{0}' failed {1} runs in a row; the previous server '{2}' passed a trusted connection check, so this endpoint is switching back to it." -f $current, $failures, $previous) 'WARN'
    $Config | Add-Member -NotePropertyName ServerUrl -NotePropertyValue $previous -Force
    $Config | Add-Member -NotePropertyName PreviousServerUrl -NotePropertyValue $current -Force
    $Config | Add-Member -NotePropertyName ServerUrlConsecutiveFailures -NotePropertyValue 0 -Force
    Save-AgentConfig $Config
    return @{ Changed = $true; Previous = $current; Current = $previous }
}

function Sync-PolicySnapshot {
    # Change detection and report-back for the server-driven policy families
    # (SoftwareInventory/ServiceChecks/ComplianceProducts/TrayCompanion/UpdateProxyCache).
    # Their last-applied snapshot is cached on $Config (saved by the caller) so a change can be
    # reported once applied.
    param($Config, [string]$Family, $Value)
    if ($null -eq $Value) { return @{ Changed = $false; Previous = $null; Current = $null } }
    $currentJson = ($Value | ConvertTo-Json -Depth 10 -Compress)
    $cache = $Config.LastAppliedPolicy
    if ($null -eq $cache) { $cache = [pscustomobject]@{} }
    $previousJson = $null
    if ($cache.PSObject.Properties.Name -contains $Family) { $previousJson = [string]$cache.$Family }
    $changed = (-not [string]::IsNullOrEmpty($previousJson)) -and ($previousJson -ne $currentJson)
    $cache | Add-Member -NotePropertyName $Family -NotePropertyValue $currentJson -Force
    $Config | Add-Member -NotePropertyName LastAppliedPolicy -NotePropertyValue $cache -Force
    $previousObj = $null
    if ($changed) { try { $previousObj = $previousJson | ConvertFrom-Json } catch { $previousObj = $previousJson } }
    return @{ Changed = $changed; Previous = $previousObj; Current = $Value }
}

function Test-InstalledAgentArtifactSignature {
    <#
    Verifies the *currently running* script file against a manifest+signature
    pair installed alongside it -- distinct from Assert-AgentUpdateTrust,
    which only ever validates bytes just downloaded during self-update. This
    is the defense-in-depth layer behind AllSigned/Authenticode: it reuses
    the same trusted-certificate infrastructure but checks what's already on
    disk, so it also catches tampering on hosts where AllSigned itself was
    somehow bypassed or not yet rolled out.
    #>
    param([object]$Config)
    $scriptPath = $PSCommandPath
    if (-not $scriptPath) { return }
    $manifestPath = "$scriptPath.manifest.json"
    $signaturePath = "$scriptPath.manifest.sig"
    $requireStrict = $false
    if (Test-AgentObjectProperty -Object $Config -Name 'RequireInstalledArtifactSignature') { $requireStrict = [bool]$Config.RequireInstalledArtifactSignature }
    if (-not (Test-Path -LiteralPath $manifestPath) -or -not (Test-Path -LiteralPath $signaturePath)) {
        # When strict mode is on, an absent manifest/sig pair is treated as a failed verification
        # (fail closed).
        if ($requireStrict) {
            Write-AgentLocalLog 'CRITICAL: RequireInstalledArtifactSignature is enabled but the installed-artifact manifest/signature pair is missing. Refusing to run unverified.' 'ERROR'
            exit 1
        }
        Write-AgentLocalLog 'Installed-artifact manifest/signature not found; skipping self-check. Deploy via an updated installer/enrollment package to enable.' 'WARN'
        return
    }
    try {
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
        $signature = [Convert]::FromBase64String((Get-Content -LiteralPath $signaturePath -Raw).Trim())
        $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $scriptPath).Hash.ToLowerInvariant()
        $checks = [ordered]@{
            ArtifactType = 'standard-agent'
            Platform = 'windows'
            FileName = (Split-Path -Leaf $scriptPath)
            Sha256 = $actualHash
        }
        foreach ($key in $checks.Keys) {
            if ([string](Get-AgentObjectValue -Object $manifest -Name $key -Default '') -ne [string]$checks[$key]) { throw "installed-artifact manifest $key mismatch" }
        }
        $manifestBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-AgentCanonicalJson $manifest))
        $certs = @(Get-TrustedUpdateCertificates -Config $Config)
        $verified = $false
        foreach ($cert in $certs) {
            if (Test-AgentUpdateSignature -Certificate $cert -Data $manifestBytes -Signature $signature) { $verified = $true; break }
        }
        if (-not $verified) { throw 'installed-artifact manifest signature verification failed' }
    } catch {
        Write-AgentLocalLog ("CRITICAL: installed agent script failed its startup integrity self-check ({0}). The file on disk may have been tampered with." -f $_.Exception.Message) 'ERROR'
        if ($requireStrict) { exit 1 }
        return
    }
}

function Test-AgentObjectProperty {
    param($Object, [string]$Name)
    if ($null -eq $Object -or [string]::IsNullOrWhiteSpace($Name)) { return $false }
    try { return ($null -ne $Object.PSObject.Properties[$Name]) } catch { return $false }
}

function Get-AgentObjectValue {
    param($Object, [string]$Name, $Default = $null)
    if (Test-AgentObjectProperty -Object $Object -Name $Name) {
        $value = $Object.PSObject.Properties[$Name].Value
        if ($null -ne $value) { return $value }
    }
    return $Default
}

if (-not ([System.Management.Automation.PSTypeName]'EndpointOpsCertValidator').Type) {
    # ServicePointManager.ServerCertificateValidationCallback is invoked from the TLS handshake's
    # worker thread, which has no PowerShell runspace, so a scriptblock cannot be used.
    # A compiled .NET method works on any thread. Shared by both cert-validation functions; state
    # lives in static fields because Add-Type compiles the class once per process.
    Add-Type -TypeDefinition @"
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Net.Security;
public static class EndpointOpsCertValidator {
    public static string PinSha256 = "";
    public static bool TrustAll = false;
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
        if (TrustAll) { return true; }
        return sslPolicyErrors == SslPolicyErrors.None;
    }
}
"@
}

function Set-AgentServerCertValidation($Config) {
    # Server-cert pinning: with a PinnedServerCertSha256, trust exactly that cert (the SHA-256 of the
    # presented DER must match). Without a pin, validation stays at the platform default; trust-all
    # applies only when no pin is present and the operator explicitly allows self-signed.
    # Uses the compiled delegate from EndpointOpsCertValidator above.
    $pin = ''
    if ($Config.PSObject.Properties['PinnedServerCertSha256']) { $pin = ([string]$Config.PinnedServerCertSha256).Trim().ToLower() }
    if ($pin) {
        [EndpointOpsCertValidator]::PinSha256 = $pin
        [EndpointOpsCertValidator]::TrustAll = $false
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = [Delegate]::CreateDelegate([System.Net.Security.RemoteCertificateValidationCallback], [EndpointOpsCertValidator], 'Validate')
        return
    }
    if ($Config.AllowSelfSignedCertificate) {
        # AllowSelfSignedCertificate without a pin is refused: the enrolment package includes the pin
        # by default, so reaching this almost always means it was cleared from local config.
        throw 'EndpointOps: AllowSelfSignedCertificate is set but no PinnedServerCertSha256 is configured -- refusing to trust an unverified certificate with no pin. Re-fetch the enrollment package (it includes the correct pin) or set PinnedServerCertSha256 manually.'
    }
}

function Get-AgentMtlsCertificate {
    # Builds an in-memory X509Certificate2 from the server-issued CertificatePem/PrivateKeyPem, for
    # Invoke-RestMethod -Certificate.
    # Windows PowerShell 5.1 (.NET Framework) has no CreateFromPem or PKCS#1 key import, so this uses
    # openssl.exe to make a transient PFX, loaded with EphemeralKeySet so the private key is never
    # persisted to a key store.
    # Returns $null (never throws) if openssl.exe is missing or conversion fails; the caller falls
    # back to the plain endpoint.
    param([object]$Config)
    $opensslCmd = Get-Command openssl.exe -ErrorAction SilentlyContinue
    if (-not $opensslCmd) {
        Write-AgentLocalLog 'mTLS client certificate is configured but openssl.exe was not found on PATH; falling back to the plain (non-mTLS) endpoint.' 'WARN'
        return $null
    }
    $certPem = [string]$Config.ClientCertificatePem
    $keyPem = [string]$Config.ClientCertificatePrivateKeyPem
    if ([string]::IsNullOrWhiteSpace($certPem) -or [string]::IsNullOrWhiteSpace($keyPem)) { return $null }
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ('eops-mtls-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    # The client private key is written here as plaintext PEM. The directory is restricted to
    # SYSTEM+Administrators by Protect-AgentPrivateDirectory before the key is written, with
    # inheritable ACEs so the key file itself is covered.
    Protect-AgentPrivateDirectory -Path $tmpDir
    $certFile = Join-Path $tmpDir 'cert.pem'
    $keyFile = Join-Path $tmpDir 'key.pem'
    $pfxFile = Join-Path $tmpDir 'combined.pfx'
    $pfxPassword = [Guid]::NewGuid().ToString('N')
    try {
        Set-Content -LiteralPath $certFile -Value $certPem -Encoding ascii -NoNewline
        Set-Content -LiteralPath $keyFile -Value $keyPem -Encoding ascii -NoNewline
        # The PFX password goes to openssl through the environment, not argv, because process command
        # lines are readable by other local processes. Scoped to this one call and cleared afterwards.
        $env:EOPS_MTLS_PFX_PASSWORD = $pfxPassword
        try {
            & $opensslCmd.Source pkcs12 -export -out $pfxFile -inkey $keyFile -in $certFile -passout 'env:EOPS_MTLS_PFX_PASSWORD' 2>$null
        } finally {
            Remove-Item Env:\EOPS_MTLS_PFX_PASSWORD -ErrorAction SilentlyContinue
        }
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $pfxFile)) {
            Write-AgentLocalLog 'mTLS client certificate: openssl PEM->PFX conversion failed; falling back to the plain (non-mTLS) endpoint.' 'WARN'
            return $null
        }
        return New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($pfxFile, $pfxPassword, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
    } catch {
        Write-AgentLocalLog ("mTLS client certificate could not be loaded: {0}; falling back to the plain (non-mTLS) endpoint." -f $_.Exception.Message) 'WARN'
        return $null
    } finally {
        try { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    }
}

function Invoke-AgentApi {
    param([string]$Path,[hashtable]$Body,[object]$Config,[switch]$UseAgentAuth,[switch]$SkipMtls)
    $headers = @{}
    if ($UseAgentAuth) {
        $headers['X-Endpoint-Agent-Id'] = [string]$Config.AgentId
        $headers['X-Endpoint-Agent-Secret'] = [string]$Config.AgentSecret
    }
    Set-AgentServerCertValidation -Config $Config
    $json = $Body | ConvertTo-Json -Depth 50
    $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    # mTLS routing applies only to authenticated agent calls once the server has issued this agent a
    # client certificate; everything else (including enroll) uses the plain ServerUrl.
    # -SkipMtls is for the PolicyCheck tier, which runs far more often than Checkin and carries no
    # sensitive payload; it avoids the openssl.exe PEM->PFX conversion on every call.
    if (-not $SkipMtls -and $UseAgentAuth -and $Config.ClientCertificatePem -and $Config.ClientCertificatePrivateKeyPem -and $Config.AgentMtlsPort) {
        $mtlsCert = Get-AgentMtlsCertificate -Config $Config
        if ($mtlsCert) {
            try {
                $mtlsHost = ([Uri]$Config.ServerUrl).Host
                # The port comes from a server response and is spliced into the
                # URL; anything but a plain port number (for example
                # '443@other.host') would change the host these credentials go to.
                $mtlsPort = 0
                if (-not [int]::TryParse([string]$Config.AgentMtlsPort, [ref]$mtlsPort) -or $mtlsPort -lt 1 -or $mtlsPort -gt 65535) { throw "AgentMtlsPort '$($Config.AgentMtlsPort)' is not a valid TCP port." }
                $mtlsUri = "https://${mtlsHost}:$mtlsPort$Path"
                return Invoke-RestMethod -Method Post -Uri $mtlsUri -Headers $headers -UserAgent "EndpointOps-StandardAgent/$AgentVersion" -ContentType 'application/json; charset=utf-8' -Body $bodyBytes -Certificate $mtlsCert
            } catch {
                Write-AgentLocalLog ("mTLS check-in attempt failed ({0}); falling back to the plain endpoint." -f $_.Exception.Message) 'WARN'
            }
        }
    }
    $uri = ($Config.ServerUrl.TrimEnd('/') + $Path)
    try {
        return Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -UserAgent "EndpointOps-StandardAgent/$AgentVersion" -ContentType 'application/json; charset=utf-8' -Body $bodyBytes
    } catch [System.Net.WebException] {
        $detail = ''
        $statusCode = 0
        try {
            if ($_.Exception.Response) {
                try { $statusCode = [int]$_.Exception.Response.StatusCode } catch { $statusCode = 0 }
                $reader = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
                $detail = $reader.ReadToEnd()
                $reader.Dispose()
            }
        } catch { $detail = '' }
        # A revoked/retired endpoint is a terminal, expected state: surface it with a sentinel the
        # main flow catches to exit cleanly.
        # Only an EndpointOps JSON answer to an authenticated call says anything about this endpoint's
        # credentials. A non-JSON body (for example Cloudflare's "error code: 1010"), or a refused
        # enrolment, is not a decommission: report the HTTP status and body and name the likely cause.
        $detailIsJson = $false
        $serverReason = $detail
        try {
            $parsedDetail = $detail | ConvertFrom-Json -ErrorAction Stop
            if ($null -ne $parsedDetail -and $parsedDetail.PSObject.Properties['error']) { $detailIsJson = $true; $serverReason = [string]$parsedDetail.error }
        } catch { $detailIsJson = $false }
        if (-not $detailIsJson -and ($statusCode -eq 403 -or $statusCode -eq 401)) {
            $cause = 'a proxy, firewall or load balancer between this endpoint and the server may be answering instead of the server.'
            if ($detail -match '(?i)error code:\s*1010') { $cause = 'Cloudflare error 1010 (blocked browser signature): Cloudflare in front of the server blocked this request before it reached EndpointOps. Add a Cloudflare skip rule for /api/agent/*, then run the agent again.' }
            elseif ($detail -match '(?i)error code:\s*\d{4}|cloudflare') { $cause = 'this looks like a Cloudflare block page: check the Cloudflare security events for this endpoint''s address.' }
            throw ("HTTP {0} from the server, but the reply was not from EndpointOps (it was not JSON): '{1}' -- {2}" -f $statusCode, (($detail -replace '\s+', ' ').Trim()), $cause)
        }
        if ($detailIsJson -and $UseAgentAuth -and ($statusCode -eq 403 -or $statusCode -eq 401 -or $serverReason -match '(?i)revok|retire')) {
            throw ("AGENT_DECOMMISSIONED: {0}" -f $serverReason)
        }
        if ($detailIsJson -and -not $UseAgentAuth) { throw ("The server refused this endpoint's enrolment (HTTP {0}): {1}" -f $statusCode, $serverReason) }
        if (-not [string]::IsNullOrWhiteSpace($detail)) { throw "$($_.Exception.Message) Response: $detail" }
        throw
    }
}

# --- EndpointOps Conform: capability broker wiring ---
# This reconciler is not trusted by the broker: it relays the signed plans from /api/agent/reconcile
# to endpointops-broker.exe unmodified, and the broker independently re-verifies every policy's
# signature before acting.

function Get-ConformSettings {
    <#
    Enabled follows the same "server wins, local config is the fallback" shape as every other policy
    family (SoftwareInventory, ServiceChecks, ComplianceProducts, TrayCompanion, UpdateProxyCache).

    BrokerPath and TrustFilePath are not taken from the server. They name an executable this agent
    will run and the trust anchor it verifies policies against; a Core able to set either would
    defeat the point of the broker holding the authorization decision.
    #>
    param([object]$Config,[object]$ServerSettings)
    $conform = $Config.Conform
    $enabled = $false
    if (Test-AgentObjectProperty -Object $conform -Name 'Enabled') { $enabled = [bool]$conform.Enabled }
    if ($null -ne $ServerSettings -and (Test-AgentObjectProperty -Object $ServerSettings -Name 'Enabled')) { $enabled = [bool]$ServerSettings.Enabled }
    $brokerPath = Join-Path $PSScriptRoot 'endpointops-broker.exe'
    if (Test-AgentObjectProperty -Object $conform -Name 'BrokerPath') {
        $configuredBrokerPath = [string]$conform.BrokerPath
        if (-not [string]::IsNullOrWhiteSpace($configuredBrokerPath)) { $brokerPath = $configuredBrokerPath }
    }
    $trustFilePath = Join-Path $PSScriptRoot 'conform-policy-trust.json'
    if (Test-AgentObjectProperty -Object $conform -Name 'TrustFilePath') {
        $configuredTrustFilePath = [string]$conform.TrustFilePath
        if (-not [string]::IsNullOrWhiteSpace($configuredTrustFilePath)) { $trustFilePath = $configuredTrustFilePath }
    }
    return @{ Enabled = $enabled; BrokerPath = $brokerPath; TrustFilePath = $trustFilePath }
}

function Get-ConformBrokerFeatures {
    <#
    What the capability broker says it can do, so the server can decide what to send.
    The broker is verified exactly as Invoke-ConformCapabilityBroker verifies it, because this runs it too. A
    broker that fails verification, predates the report (it prints a usage line and no JSON) or errors reports
    nothing, which the server reads as "unknown" and serves as it always did. Never throws.
    #>
    param([object]$Config, [string]$BrokerPath)
    try {
        if (-not (Test-Path -LiteralPath $BrokerPath)) { return $null }
        $authenticode = Get-AuthenticodeSignature -LiteralPath $BrokerPath
        if ($authenticode.Status -ne 'Valid') { return $null }
        Assert-TrustedAuthenticodeSigner -Config $Config -Signature $authenticode -What 'Capability broker binary'
        $stdout = & $BrokerPath capabilities 2>$null
        $text = (@($stdout) | Out-String).Trim()
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }
        $report = (($text -split "`r?`n")[-1]) | ConvertFrom-Json
        if ($report.Ok -ne $true -or $null -eq $report.Features) { return $null }
        return @{ BrokerVersion = [string]$report.BrokerVersion; Features = @($report.Features | ForEach-Object { [string]$_ }) }
    } catch {
        return $null
    }
}

function Invoke-ConformCapabilityBroker {
    <#
    The broker holds the real Conform authorization decision (an execution ticket verified against a
    key compiled into the binary, not anything Core can edit), so the broker binary itself must be
    protected: a patched copy that always says "authorized" would defeat the mechanism. It is
    verified with Get-AuthenticodeSignature immediately before each invocation, not just at install
    time, using the same Assert-TrustedAuthenticodeSigner / TrustedAuthenticodeThumbprints trust
    list Invoke-AgentSelfUpdate uses; the broker ships signed by the same certificate as the
    installer, so this is the same trust anchor.
    #>
    param([object]$Config, [string]$BrokerPath, [string]$TrustFilePath, [object]$Plan)
    $runId = [string](Get-AgentObjectValue -Object $Plan -Name 'RemediationRunId' -Default '')
    if (-not (Test-Path -LiteralPath $BrokerPath)) {
        return @{ RemediationRunId = $runId; Ok = $false; Error = "Capability broker binary not found at $BrokerPath"; BeforeState = $null; AfterState = $null; VerificationResult = $null; DesiredArgsMismatch = $null }
    }
    $authenticode = Get-AuthenticodeSignature -LiteralPath $BrokerPath
    if ($authenticode.Status -ne 'Valid') {
        Write-AgentLocalLog -Message "Refusing to invoke capability broker at $BrokerPath -- not validly Authenticode-signed (status: $($authenticode.Status))." -Level 'ERROR'
        return @{ RemediationRunId = $runId; Ok = $false; Error = "Capability broker binary failed Authenticode signature verification (status: $($authenticode.Status)) -- refusing to invoke it."; BeforeState = $null; AfterState = $null; VerificationResult = $null; DesiredArgsMismatch = $null }
    }
    try {
        Assert-TrustedAuthenticodeSigner -Config $Config -Signature $authenticode -What 'Capability broker binary'
    } catch {
        Write-AgentLocalLog -Message "Refusing to invoke capability broker at ${BrokerPath}: $($_.Exception.Message)" -Level 'ERROR'
        return @{ RemediationRunId = $runId; Ok = $false; Error = "Capability broker binary failed Authenticode signature verification: $($_.Exception.Message)"; BeforeState = $null; AfterState = $null; VerificationResult = $null; DesiredArgsMismatch = $null }
    }
    if (-not (Test-Path -LiteralPath $TrustFilePath)) {
        return @{ RemediationRunId = $runId; Ok = $false; Error = "Conform policy-trust file not found at $TrustFilePath"; BeforeState = $null; AfterState = $null; VerificationResult = $null; DesiredArgsMismatch = $null }
    }
    # Holds one plan's signed content (policy + signature) on local disk for the broker to read;
    # deleted in the finally block regardless of outcome.
    $requestPath = Join-Path $env:TEMP ('EndpointOps-Conform-' + [guid]::NewGuid().ToString('N') + '.json')
    try {
        $requestJson = $Plan | ConvertTo-Json -Depth 20
        Set-Utf8NoBomContent -Path $requestPath -Value $requestJson
        # --endpoint-identity is this endpoint's own locally-known identity ($env:COMPUTERNAME, as
        # reported at every check-in), never a value read from the plan or response, so it comes from
        # state the server cannot control.
        $stdout = & $BrokerPath apply --request-file $requestPath --trust-file $TrustFilePath --endpoint-identity $env:COMPUTERNAME 2>&1
        $exitCode = $LASTEXITCODE
        $resultText = ($stdout | Out-String).Trim()
        $result = $null
        try { $result = $resultText | ConvertFrom-Json } catch { }
        if ($null -eq $result) {
            return @{ RemediationRunId = $runId; Ok = $false; Error = ("Broker produced no parseable result (exit code {0}): {1}" -f $exitCode, $resultText); BeforeState = $null; AfterState = $null; VerificationResult = $null; DesiredArgsMismatch = $null }
        }
        return @{
            RemediationRunId = [string](Get-AgentObjectValue -Object $result -Name 'RemediationRunId' -Default $runId)
            Ok = [bool](Get-AgentObjectValue -Object $result -Name 'Ok' -Default $false)
            Error = Get-AgentObjectValue -Object $result -Name 'Error' -Default $null
            BeforeState = Get-AgentObjectValue -Object $result -Name 'BeforeState' -Default $null
            AfterState = Get-AgentObjectValue -Object $result -Name 'AfterState' -Default $null
            VerificationResult = Get-AgentObjectValue -Object $result -Name 'VerificationResult' -Default $null
            # The broker's non-blocking DesiredArgsMismatch audit signal, relayed to /api/agent/report
            # unchanged; never acted on here.
            DesiredArgsMismatch = Get-AgentObjectValue -Object $result -Name 'DesiredArgsMismatch' -Default $null
        }
    } catch {
        return @{ RemediationRunId = $runId; Ok = $false; Error = ("Failed to invoke capability broker: {0}" -f $_.Exception.Message); BeforeState = $null; AfterState = $null; VerificationResult = $null; DesiredArgsMismatch = $null }
    } finally {
        Remove-Item -LiteralPath $requestPath -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-ConformBrokerSelfUpdate {
    <#
    Keeps an already-enrolled endpoint's broker binary current via the same delivery path agent
    updates use (POST /api/agent/conform-broker-update), not just at initial enrollment. Hash-driven
    (BrokerSha256), not version-string-driven. Verifies the downloaded content's SHA-256 and its
    Authenticode signature (the Assert-TrustedAuthenticodeSigner trust list
    Invoke-ConformCapabilityBroker re-checks on every invocation) before replacing the installed
    binary: backup, replace, roll back on failure, as Invoke-AgentSelfUpdate does for the script.
    #>
    param([object]$Config, [string]$BrokerPath)
    $result = @{ Attempted = $false; Updated = $false; Message = 'No update attempted.'; Sha256 = '' }
    try {
        $currentSha256 = ''
        if (Test-Path -LiteralPath $BrokerPath) { $currentSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $BrokerPath).Hash.ToLowerInvariant() }
        $body = @{ Platform = 'Windows'; BrokerSha256 = $currentSha256 }
        $resp = Invoke-AgentApi -Path '/api/agent/conform-broker-update' -Body $body -Config $Config -UseAgentAuth
        $result.Attempted = $true
        if (-not $resp.UpdateAvailable) { $msg = [string]$resp.Reason; if (-not $msg) { $msg = 'Capability broker is current.' }; $result.Message = $msg; return $result }
        $bytes = [Convert]::FromBase64String([string]$resp.ContentBase64)
        $tmp = Join-Path $env:TEMP ('endpointops-broker-' + [guid]::NewGuid().ToString() + '.exe')
        [IO.File]::WriteAllBytes($tmp, $bytes)
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $tmp).Hash.ToLowerInvariant()
        $expected = ([string]$resp.Sha256).ToLowerInvariant()
        if ($hash -ne $expected) { throw "Downloaded capability broker hash mismatch. Expected $expected but got $hash" }
        # Re-verify Authenticode here too, so an untrustworthy download is refused before it touches
        # the installed path.
        $authenticode = Get-AuthenticodeSignature -LiteralPath $tmp
        if ($authenticode.Status -ne 'Valid') { throw "Downloaded capability broker is not validly Authenticode-signed (status: $($authenticode.Status)). Update rejected." }
        Assert-TrustedAuthenticodeSigner -Config $Config -Signature $authenticode -What 'Downloaded capability broker'
        $backupPath = $BrokerPath + '.bak'
        $backupOk = $false
        if (Test-Path -LiteralPath $BrokerPath) { Copy-Item -LiteralPath $BrokerPath -Destination $backupPath -Force; $backupOk = $true }
        try {
            $brokerDir = Split-Path -Parent $BrokerPath
            if (-not (Test-Path -LiteralPath $brokerDir)) { New-Item -Path $brokerDir -ItemType Directory -Force | Out-Null }
            Copy-Item -LiteralPath $tmp -Destination $BrokerPath -Force
        } catch {
            $copyError = $_.Exception.Message
            if ($backupOk) {
                try {
                    Copy-Item -LiteralPath $backupPath -Destination $BrokerPath -Force
                    Write-AgentLocalLog ("Capability broker update failed partway through ({0}); rolled back to the previous broker binary from .bak." -f $copyError) 'WARN'
                } catch { Write-AgentLocalLog ("Capability broker update failed AND rollback failed: {0}" -f $_.Exception.Message) 'ERROR' }
            }
            throw
        }
        $result.Updated = $true
        $result.Sha256 = $hash
        $result.Message = 'Capability broker updated.'
        return $result
    } catch {
        $result.Message = "Capability broker update failed: $($_.Exception.Message)"
        Write-AgentLocalLog $result.Message 'ERROR'
        return $result
    } finally {
        if ($tmp -and (Test-Path -LiteralPath $tmp)) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

function Test-ConformPlanEncryptsAVolume {
    # True for a BitLocker.Ensure plan that would start encrypting, read from the plan's verified
    # desired args (the only copy the broker acts on).
    param([object]$Plan)
    if ($null -eq $Plan) { return $false }
    $capability = ''
    foreach ($name in @('Capability','capability')) {
        if ((Test-AgentObjectProperty -Object $Plan -Name $name) -and $Plan.$name) { $capability = [string]$Plan.$name; break }
    }
    if ($capability -ne 'BitLocker.Ensure') { return $false }
    foreach ($name in @('VerifiedDesiredArgs','verified_desired_args','DesiredArgs','desired_args')) {
        if (-not (Test-AgentObjectProperty -Object $Plan -Name $name)) { continue }
        $args = $Plan.$name
        if ($null -eq $args) { continue }
        foreach ($stateName in @('State','state')) {
            if ((Test-AgentObjectProperty -Object $args -Name $stateName) -and [string]$args.$stateName -eq 'Encrypted') { return $true }
        }
    }
    return $false
}

function Test-ConformPlanFlashesFirmware {
    param([object]$Plan)
    if ($null -eq $Plan) { return $false }
    foreach ($name in @('Capability','capability')) {
        if ((Test-AgentObjectProperty -Object $Plan -Name $name) -and [string]$Plan.$name -eq 'Firmware.Update') { return $true }
    }
    return $false
}

function Test-AgentFirmwareUpdatePreconditions {
    <#
        The preconditions the broker structurally cannot check, and why each one is here rather than
        there.

        The broker has no network and does not trust anything Core says, so it cannot know whether a
        recovery key reached the escrow store. It also avoids WMI/COM entirely (every capability
        shells out to a fixed-argument system executable), so AC power and battery charge are not
        available to it either. Those checks live on this side, and the broker enforces what it can
        observe at the instant of the flash: BitLocker suspended, the target version not already
        present, the vendor matching the firmware.

        Returns an empty string when the flash may proceed, or the reason it may not. A failed flash
        can leave hardware unbootable, so every one of these is a refusal rather than a warning.
    #>
    param([object]$EscrowSettings)

    # 1. Every encrypted volume's recovery key must be escrowed and confirmed: a firmware flash
    #   changes the measurements a TPM seals against and can leave a machine at a recovery prompt.
    $encryptedVolumes = 0
    try {
        foreach ($volume in @(Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume' -ErrorAction Stop)) {
            if ([int]$volume.ProtectionStatus -ne 0) { $encryptedVolumes++ }
        }
    } catch {
        return 'the endpoint''s BitLocker state could not be read, so it cannot be confirmed that recovery keys are escrowed'
    }
    if ($encryptedVolumes -gt 0) {
        if (-not ($EscrowSettings -and $EscrowSettings.Enabled)) {
            return 'this endpoint has encrypted volumes and BitLocker escrow is not usable, so a recovery prompt after the flash could not be answered'
        }
        $statePath = Get-BitLockerEscrowStatePath
        $accepted = @()
        if (Test-Path -LiteralPath $statePath) {
            try {
                $state = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($state -and (Test-AgentObjectProperty -Object $state -Name 'AcceptedProtectorGuids')) { $accepted = @($state.AcceptedProtectorGuids) }
            } catch { $accepted = @() }
        }
        if ($accepted.Count -lt 1) {
            return 'no recovery key has been confirmed as escrowed by the server for this endpoint yet'
        }
    }

    # 2. AC power, or enough battery to survive the flash if power is lost mid-way.
    try {
        $batteries = @(Get-CimInstance -ClassName 'Win32_Battery' -ErrorAction Stop)
        if ($batteries.Count -gt 0) {
            $onAc = $false
            foreach ($battery in $batteries) {
                # BatteryStatus 2 is "on AC"; anything else means running down
                # the battery. Checked per battery because a machine with two
                # reports them separately.
                if ([int]$battery.BatteryStatus -eq 2) { $onAc = $true }
            }
            if (-not $onAc) { return 'the endpoint is running on battery' }
            $charge = 100
            foreach ($battery in $batteries) {
                try { if ([int]$battery.EstimatedChargeRemaining -lt $charge) { $charge = [int]$battery.EstimatedChargeRemaining } } catch { }
            }
            if ($charge -lt 30) { return "the battery is at $charge%, below the 30% floor for a firmware flash" }
        }
    } catch {
        return 'the endpoint''s power state could not be read'
    }

    # 3. No pending reboot: the machine is already in a half-applied state, and a firmware flash needs
    #   its own reboot.
    foreach ($key in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )) {
        try { if (Test-Path -LiteralPath $key) { return 'a reboot is already pending on this endpoint' } } catch { }
    }
    return ''
}

function Get-ConformStagedInstaller {
    <#
    Stages the installer a Conform Package.Ensure plan pins, by fetching it through this endpoint's
    LAN pull-through cache. Returns LocalPath/TempDir on success and $null whenever there is nothing
    to stage or staging did not work. Never throws: a staging failure must leave the endpoint
    exactly as it was, and the broker then reports why it could not act.

    `winget install --id` needs a route to a package source, and an endpoint with no direct internet
    route has none; the LAN cache fetches the bytes and the broker verifies them.

    Reading Core's unsigned DesiredArgs here is safe: the InstallerUrl and InstallerSha256 used
    below come from the plan's top-level DesiredArgs, which Core populates and nothing signs. They
    only decide what to pre-fetch. The broker verifies the staged file against the hash in the
    signed policy and refuses anything else. So a Core that supplies a different pair causes a
    refusal on the endpoint, never a wrong install; it can only waste a download. The agent holds
    only the opaque signed bytes and does not parse them, so there is no second verifier beside the
    one that counts.
    #>
    param([object]$Config, [object]$Plan)
    try {
        if (-not (Test-AgentObjectProperty -Object $Plan -Name 'Capability')) { return $null }
        if ([string]$Plan.Capability -ne 'Package.Ensure') { return $null }
        if (-not (Test-AgentObjectProperty -Object $Plan -Name 'DesiredArgs')) { return $null }
        $args = $Plan.DesiredArgs
        if ($null -eq $args) { return $null }
        $installerUrl = [string](Get-AgentObjectValue -Object $args -Name 'InstallerUrl' -Default '')
        $installerSha = ([string](Get-AgentObjectValue -Object $args -Name 'InstallerSha256' -Default '')).Trim()
        # Both or neither: a plan carrying only one of them cannot be acted on.
        if ([string]::IsNullOrWhiteSpace($installerUrl) -or [string]::IsNullOrWhiteSpace($installerSha)) { return $null }
        $packageId = [string](Get-AgentObjectValue -Object $args -Name 'PackageId' -Default 'package')

        if ($installerSha -notmatch '^[0-9a-fA-F]{64}$') {
            Write-AgentLocalLog "Conform: not staging an installer for '$packageId' -- the plan's InstallerSha256 is not a 64-character hex string." 'WARN'
            return $null
        }
        # The mirror is asked to fetch this URL as an ordinary HTTPS client, so
        # anything but https is refused here rather than at the node.
        if ($installerUrl -notmatch '^(?i)https://') {
            Write-AgentLocalLog "Conform: not staging an installer for '$packageId' -- the plan's InstallerUrl is not an https:// URL." 'WARN'
            return $null
        }

        $route = Select-UpdateProxyRoute -Config $Config
        if (-not $route -or [string]$route.RouteType -ne 'Proxy' -or [string]::IsNullOrWhiteSpace([string]$route.Url)) {
            # Not escalated to an error here: the broker refuses the plan with a message naming the
            # pinned hash.
            Write-AgentLocalLog ("Conform: no healthy proxy/cache route for staging '$packageId' (route: " + [string]$route.RouteType + "). The broker will refuse the plan rather than install unpinned bytes.") 'WARN'
            return $null
        }
        $proxySettings = Get-UpdateProxyCacheSettings -Config $Config

        $stageDir = Join-Path $env:TEMP ('EndpointOps-Conform-Stage-' + [guid]::NewGuid().ToString('N'))
        New-Item -Path $stageDir -ItemType Directory -Force | Out-Null
        $extension = [System.IO.Path]::GetExtension(([uri]$installerUrl).AbsolutePath)
        if ([string]::IsNullOrWhiteSpace($extension)) { $extension = '.bin' }
        $destination = Join-Path $stageDir ((Get-SafeFileName $packageId) + $extension)

        $mirrored = Get-MirroredWinGetInstaller -InstallerUrl $installerUrl -InstallerSha256 $installerSha -DestinationPath $destination -ProxyUrl ([string]$route.Url) -TlsPinSha256 ([string](Get-AgentObjectValue -Object $route -Name 'TlsPinSha256' -Default '')) -Settings $proxySettings -Describe "Conform plan for '$packageId'" -FallbackNote 'The broker will refuse the plan rather than install unpinned bytes.'
        if (-not $mirrored) {
            Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
            return $null
        }
        return [pscustomobject]@{ LocalPath = $mirrored.LocalPath; TempDir = $stageDir }
    } catch {
        # Flattened to one line: a message can carry a path or URL from the plan, and a newline would
        # otherwise write forged log lines.
        $reason = ([string]$_.Exception.Message) -replace '[

]+', ' '
        Write-AgentLocalLog "Conform: unexpected error staging an installer: $reason. The broker will refuse the plan rather than install unpinned bytes." 'WARN'
        return $null
    }
}

function Write-ConformReconcileSummary {
    <#
    What Conform did this run, in the agent's own log, whatever the outcome.

    Covers Conform off on the server, Conform on with no trusted policy key, no policy in scope, and
    a policy held back as expired. The server reports why it is holding each in-scope policy back
    (NotServed) and why it is serving nothing at all (ServerNotServing); this writes those down,
    then one line per plan the broker ran.
    #>
    param([object]$ReconcileResponse, [object[]]$Results = @())
    if ($null -eq $ReconcileResponse) { return }
    $notServing = [string](Get-AgentObjectValue -Object $ReconcileResponse -Name 'ServerNotServing' -Default '')
    if (-not (Test-AgentObjectProperty -Object $ReconcileResponse -Name 'ConformEnabled') -or -not [bool]$ReconcileResponse.ConformEnabled) {
        # ConformEnabled=false is also returned for a quarantined endpoint, which is not "Conform is off".
        if ($notServing -match '(?i)switched off') {
            Write-AgentLocalLog ("Conform: the server reports Conform is off, so nothing was reconciled. " + $notServing)
        } elseif (-not [string]::IsNullOrWhiteSpace($notServing)) {
            Write-AgentLocalLog ("Conform: the server is not serving Conform to this endpoint, so nothing was reconciled: " + $notServing)
        } else {
            Write-AgentLocalLog 'Conform: the server did not enable Conform for this endpoint, so nothing was reconciled.'
        }
        return
    }
    if (-not [string]::IsNullOrWhiteSpace($notServing)) {
        Write-AgentLocalLog ("Conform: the server is serving no policies: " + $notServing) 'WARN'
    }
    $plans = @(@(Get-AgentObjectValue -Object $ReconcileResponse -Name 'ReconciliationPlans' -Default @()) | Where-Object { $null -ne $_ })
    $notServed = @(@(Get-AgentObjectValue -Object $ReconcileResponse -Name 'NotServed' -Default @()) | Where-Object { $null -ne $_ })
    Write-AgentLocalLog ("Conform: the server sent {0} plan(s); {1} in-scope polic{2} held back." -f $plans.Count, $notServed.Count, $(if ($notServed.Count -eq 1) { 'y' } else { 'ies' }))
    foreach ($item in $notServed) {
        Write-AgentLocalLog ("Conform: policy '{0}' ({1}) is not being sent to this endpoint: {2}" -f [string]$item.PolicyId, [string]$item.Capability, [string]$item.Reason) 'WARN'
    }
    foreach ($result in @($Results | Where-Object { $null -ne $_ })) {
        # Member access, not Test-AgentObjectProperty: results are a mix of
        # ordered hashtables (built here) and PSCustomObjects (the broker's
        # JSON), and only member access reads keys on both.
        $label = if ($result.Capability) { [string]$result.Capability } else { 'plan' }
        $run = if ($result.RemediationRunId) { " (run $([string]$result.RemediationRunId))" } else { '' }
        if ([bool]$result.Ok) {
            Write-AgentLocalLog ("Conform: {0}{1} converged." -f $label, $run)
        } else {
            Write-AgentLocalLog ("Conform: {0}{1} did not converge: {2}" -f $label, $run, [string]$result.Error) 'WARN'
        }
    }
}

function Invoke-ConformReconciliation {
    param([object]$Config, [object]$ReconcileResponse, [object]$BitLockerEscrowSettings)
    $results = @()
    if (-not (Test-AgentObjectProperty -Object $ReconcileResponse -Name 'ConformEnabled') -or -not [bool]$ReconcileResponse.ConformEnabled) { return $results }
    $settings = Get-ConformSettings -Config $Config
    # Escrow-before-encrypt, enforced here because this is the only side that can talk to the Core;
    # the broker has no network and cannot know whether the key reached the escrow store.
    # The condition is "configured but not working", not "off": a site without escrow still gets
    # BitLocker.Ensure, but a site with escrow does not get a volume encrypted during an escrow
    # outage.
    # Plain member access, not Test-AgentObjectProperty: the helper reads $Object.PSObject.Properties,
    # which does not resolve on the ordered hashtable Get-BitLockerEscrowSettings returns. Member
    # access reads keys on both shapes, and a missing key coerces to $false.
    $escrowConfigured = [bool]($BitLockerEscrowSettings -and $BitLockerEscrowSettings.Configured)
    $escrowUsable = [bool]($BitLockerEscrowSettings -and $BitLockerEscrowSettings.Enabled)
    foreach ($plan in @($ReconcileResponse.ReconciliationPlans)) {
        if (Test-ConformPlanFlashesFirmware -Plan $plan) {
            $blocked = Test-AgentFirmwareUpdatePreconditions -EscrowSettings $BitLockerEscrowSettings
            if ($blocked) {
                $reason = "Firmware update not attempted: $blocked. A failed firmware flash is the only endpoint operation that can leave hardware unbootable, so every precondition is a refusal rather than a warning."
                Write-AgentLocalLog -Level 'ERROR' -Message ("Conform: refused a Firmware.Update plan. " + $reason)
                $results += [ordered]@{
                    Capability = 'Firmware.Update'
                    Ok = $false
                    Error = $reason
                    Skipped = 'firmware-preconditions'
                }
                continue
            }
        }
        if ($escrowConfigured -and -not $escrowUsable -and (Test-ConformPlanEncryptsAVolume -Plan $plan)) {
            $reason = 'BitLocker escrow is configured on this endpoint but is not currently usable, so encryption was not started: a volume encrypted while its recovery key cannot be escrowed is worse than one left unencrypted.'
            Write-AgentLocalLog -Level 'ERROR' -Message ("Conform: refused a BitLocker.Ensure encrypt plan. " + $reason)
            $results += [ordered]@{
                Capability = 'BitLocker.Ensure'
                Ok = $false
                Error = $reason
                Skipped = 'escrow-unavailable'
            }
            continue
        }
        # Staged before the broker runs and removed afterwards. StagedInstallerPath is an unsigned
        # field; a path the server put in the plan is never passed on, only a file this agent staged
        # itself may reach the broker.
        if ($plan.PSObject.Properties['StagedInstallerPath']) { $plan.PSObject.Properties.Remove('StagedInstallerPath') }
        $staged = $null
        try {
            $staged = Get-ConformStagedInstaller -Config $Config -Plan $plan
            if ($staged) {
                $plan | Add-Member -NotePropertyName 'StagedInstallerPath' -NotePropertyValue ([string]$staged.LocalPath) -Force
            }
            $results += (Invoke-ConformCapabilityBroker -Config $Config -BrokerPath $settings.BrokerPath -TrustFilePath $settings.TrustFilePath -Plan $plan)
        } finally {
            if ($staged) { Remove-Item -LiteralPath $staged.TempDir -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
    return $results
}

function Get-MachineGuid {
    try { return (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid } catch { return '' }
}

function Get-WindowsOsMetadata {
    $meta = @{
        OS = ''; OSVersion = ''; OSBuild = ''; OSBuildNumber = ''; WindowsBuild = ''; WindowsBuildNumber = '';
        WindowsUBR = ''; WindowsDisplayVersion = ''; WindowsReleaseId = ''; WindowsRelease = ''; WindowsArchitecture = ''
    }
    try {
        $osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $meta.OS = [string]$osInfo.Caption
        $meta.OSVersion = [string]$osInfo.Version
        $meta.OSBuildNumber = [string]$osInfo.BuildNumber
        $meta.WindowsBuildNumber = [string]$osInfo.BuildNumber
    } catch { }
    # $env:PROCESSOR_ARCHITECTURE distinguishes ARM64 from x64, unlike
    # Win32_OperatingSystem.OSArchitecture, which reports "64-bit" for both. Needed to pick the right
    # MSRC CVRF product entry.
    if ($env:PROCESSOR_ARCHITECTURE) { $meta.WindowsArchitecture = [string]$env:PROCESSOR_ARCHITECTURE }
    try {
        $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        if ($cv.DisplayVersion) { $meta.WindowsDisplayVersion = [string]$cv.DisplayVersion; $meta.WindowsRelease = [string]$cv.DisplayVersion }
        if ($cv.ReleaseId) { $meta.WindowsReleaseId = [string]$cv.ReleaseId }
        if ($cv.CurrentBuild) { $meta.OSBuildNumber = [string]$cv.CurrentBuild; $meta.WindowsBuildNumber = [string]$cv.CurrentBuild }
        if ($null -ne $cv.UBR) { $meta.WindowsUBR = [string]$cv.UBR }
    } catch { }
    if ($meta.WindowsBuildNumber -and $meta.WindowsUBR) { $meta.OSBuild = "$($meta.WindowsBuildNumber).$($meta.WindowsUBR)"; $meta.WindowsBuild = $meta.OSBuild }
    elseif ($meta.WindowsBuildNumber) { $meta.OSBuild = $meta.WindowsBuildNumber; $meta.WindowsBuild = $meta.WindowsBuildNumber }
    return $meta
}

function Add-HashtableToBody {
    param([hashtable]$Body,[hashtable]$Values)
    foreach ($k in $Values.Keys) {
        if ($null -ne $Values[$k] -and [string]$Values[$k] -ne '') { $Body[$k] = $Values[$k] }
    }
    return $Body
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

function Get-SoftwareInventorySettings {
    param([object]$Config,[object]$ServerSettings)
    $enabled = $false
    $maxItems = 2000
    $includePublisher = $true
    foreach ($src in @($Config.SoftwareInventory,$ServerSettings)) {
        if ($null -eq $src) { continue }
        if ($null -ne $src.Enabled) { $enabled = [bool]$src.Enabled }
        if ($null -ne $src.CollectInstalledSoftware) { $enabled = [bool]$src.CollectInstalledSoftware }
        if ($null -ne $src.MaxItems) { try { $maxItems = [int]$src.MaxItems } catch { } }
        if ($null -ne $src.IncludePublisher) { $includePublisher = [bool]$src.IncludePublisher }
    }
    if ($maxItems -lt 1) { $maxItems = 1 }
    if ($maxItems -gt 10000) { $maxItems = 10000 }
    return [ordered]@{ Enabled=$enabled; MaxItems=$maxItems; IncludePublisher=$includePublisher }
}

function Get-InstalledSoftwareInventory {
    param([object]$Settings)
    if (-not $Settings -or -not [bool]$Settings.Enabled) { return @() }
    $max = [int]$Settings.MaxItems
    $includePublisher = [bool]$Settings.IncludePublisher
    $programs = @(Get-InstalledPrograms)
    $items = @()
    foreach ($program in $programs | Select-Object -First $max) {
        $row = [ordered]@{
            Name = Convert-AgentSoftwareInventoryString -Value $program.Name -MaxLength 256
            Version = Convert-AgentSoftwareInventoryString -Value $program.Version -MaxLength 128
        }
        if ($includePublisher) { $row.Publisher = Convert-AgentSoftwareInventoryString -Value $program.Publisher -MaxLength 256 }
        if ($row.Name) { $items += [pscustomobject]$row }
    }
    return @($items)
}

function Add-InstalledSoftwareInventoryToBody {
    param([hashtable]$Body,[object]$Settings)
    if (-not $Settings -or -not [bool]$Settings.Enabled) { return $Body }
    $items = @(Get-InstalledSoftwareInventory -Settings $Settings)
    $Body['InstalledSoftware'] = $items
    $Body['InstalledSoftwareCount'] = $items.Count
    $Body['SoftwareInventoryCollectedAt'] = (Get-Date).ToString('o')
    return $Body
}

# SMBIOS fields that OEMs and hypervisors leave as literal placeholder text
# when a value was never programmed. Stored verbatim these produce a fleet of
# identically-serialled endpoints and make any dynamic tag keyed on serial or
# asset tag collide, so they are normalized to empty instead. Compared
# lower-case -- every entry here must be lower-case.
$Script:HardwareInventoryPlaceholderValues = @(
    'standard','default string','default','none','n/a','na','null','unknown',
    'invalid','not specified','not available','no asset tag','no asset information',
    'to be filled by o.e.m.','to be filled by oem','filled by oem','o.e.m.','oem',
    'system product name','system manufacturer','system serial number',
    'system version','chassis manufacture','chassis serial number','chassis version',
    'base board version','asset tag','0123456789','123456789','x.x.x','empty'
)

# Win32_SystemEnclosure.ChassisTypes, SMBIOS 7.4.1. Only the values that
# actually appear on managed endpoints are named; anything else is reported as
# its raw numeric type rather than guessed at.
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

# Win32_ComputerSystem.PCSystemType. Distinguishes a laptop from a desktop
# independently of the chassis type, which some OEMs populate incorrectly.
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

# --- Passive neighbour discovery -------------------------------------------
# Reads the existing IPv4 neighbour (ARP) cache so Core can list devices that
# run no agent. It never sends a packet: the cache only holds hosts this
# machine has already talked to, which is the privacy boundary of the feature,
# so nothing below may ping, probe, resolve or scan. Everything except the two
# collectors is pure: rows in, normalised entries out.
function Get-NeighbourDiscoverySettings {
    # Server-controlled and off by default. Only a literal boolean $true turns
    # it on: a missing, non-object or oddly typed block must never enable a
    # collection the operator did not ask for.
    param([object]$ServerSettings)
    $enabled = $false
    $maxEntries = 128
    $policyVersion = ''
    if ($null -ne $ServerSettings -and $ServerSettings -isnot [string] -and $ServerSettings -isnot [System.ValueType] -and $ServerSettings -isnot [System.Array]) {
        $props = $ServerSettings.PSObject.Properties
        if ($null -ne $props['Enabled'] -and $props['Enabled'].Value -is [bool]) { $enabled = [bool]$props['Enabled'].Value }
        if ($null -ne $props['MaxEntries']) {
            $raw = $props['MaxEntries'].Value
            if (($raw -is [int] -or $raw -is [long] -or $raw -is [double] -or $raw -is [decimal]) -and ([math]::Abs([double]$raw) -lt 1e9)) { $maxEntries = [int][math]::Truncate([double]$raw) }
        }
        if ($null -ne $props['PolicyVersion'] -and $props['PolicyVersion'].Value -is [string]) {
            $policyVersion = ([regex]::Replace([string]$props['PolicyVersion'].Value, '[^\x20-\x7E]', ''))
            if ($policyVersion.Length -gt 64) { $policyVersion = $policyVersion.Substring(0, 64) }
        }
    }
    if ($maxEntries -lt 16) { $maxEntries = 16 }
    if ($maxEntries -gt 512) { $maxEntries = 512 }
    return [ordered]@{ Enabled = $enabled; MaxEntries = $maxEntries; PolicyVersion = $policyVersion }
}

function ConvertTo-NeighbourMac {
    # Lower-case colon-separated six-octet MAC, or '' when the text is not one.
    # \A..\z rather than ^..$ because $ also matches before a trailing newline.
    # Windows prints dashes and macOS-style short octets are tolerated too.
    param([object]$Text)
    if ($Text -isnot [string]) { return '' }
    if (-not [regex]::IsMatch($Text, '\A[0-9A-Fa-f]{1,2}([:-][0-9A-Fa-f]{1,2}){5}\z')) { return '' }
    $parts = $Text -split '[:-]'
    return (($parts | ForEach-Object { '{0:x2}' -f [Convert]::ToInt32($_, 16) }) -join ':')
}

function Test-NeighbourMacUsable {
    # False for the all-zero and broadcast placeholders and for any group
    # (multicast) address, whose first octet has the low bit set.
    param([string]$Mac)
    if ([string]::IsNullOrEmpty($Mac)) { return $false }
    if ($Mac -eq '00:00:00:00:00:00' -or $Mac -eq 'ff:ff:ff:ff:ff:ff') { return $false }
    return (([Convert]::ToInt32($Mac.Substring(0, 2), 16) -band 1) -eq 0)
}

function ConvertTo-NeighbourIp {
    # Normalised dotted IPv4 for a unicast address worth reporting, or '' for
    # anything malformed, loopback, 0.0.0.0/8, link-local, multicast or the
    # limited broadcast. Octets with leading zeros are refused because
    # different parsers read them as octal or decimal.
    param([object]$Text)
    if ($Text -isnot [string]) { return '' }
    if (-not [regex]::IsMatch($Text, '\A(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}\z')) { return '' }
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($Text, [ref]$addr)) { return '' }
    if ($addr.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return '' }
    $b = $addr.GetAddressBytes()
    if ($b[0] -eq 0 -or $b[0] -eq 127) { return '' }
    if ($b[0] -eq 169 -and $b[1] -eq 254) { return '' }
    if ($b[0] -ge 224 -and $b[0] -le 239) { return '' }
    if ($b[0] -eq 255 -and $b[1] -eq 255 -and $b[2] -eq 255 -and $b[3] -eq 255) { return '' }
    return $addr.ToString()
}

function Get-NeighbourIpSortKey {
    param([string]$Ip)
    $b = ([System.Net.IPAddress]::Parse($Ip)).GetAddressBytes()
    return ([uint64]$b[0] * 16777216 + [uint64]$b[1] * 65536 + [uint64]$b[2] * 256 + [uint64]$b[3])
}

function Convert-NeighbourRowsToPairs {
    # Get-NetNeighbor rows -> @{ Ip; Mac } pairs. Reachable, Stale, Delay,
    # Probe and Permanent describe a device that answered at some point;
    # Unreachable and Incomplete do not, and an unknown state is not trusted.
    # Permanent rows are static entries and only survive as unicast pairs.
    param([object[]]$Rows)
    $keep = @('Reachable', 'Stale', 'Delay', 'Probe', 'Permanent')
    $out = New-Object System.Collections.ArrayList
    foreach ($row in @($Rows)) {
        if ($null -eq $row) { continue }
        $state = ''
        try { $state = [string]$row.State } catch { continue }
        if ($keep -notcontains $state) { continue }
        $ip = ''
        $mac = ''
        try { $ip = ConvertTo-NeighbourIp -Text ([string]$row.IPAddress) } catch { continue }
        try { $mac = ConvertTo-NeighbourMac -Text ([string]$row.LinkLayerAddress) } catch { continue }
        if (-not $ip -or -not (Test-NeighbourMacUsable -Mac $mac)) { continue }
        [void]$out.Add(@{ Ip = $ip; Mac = $mac })
    }
    return ,$out.ToArray()
}

function Select-NeighbourEntries {
    # De-duplicate by (ip, mac), drop this host's own addresses, sort by IP
    # numerically (then MAC) and keep the first MaxEntries. Sorting before the
    # cut makes the truncation deterministic between check-ins.
    param([object[]]$Pairs, [string[]]$OwnIps, [int]$MaxEntries = 128)
    if ($MaxEntries -lt 16) { $MaxEntries = 16 }
    if ($MaxEntries -gt 512) { $MaxEntries = 512 }
    $own = @{}
    foreach ($o in @($OwnIps)) { if ($o) { $own[[string]$o] = $true } }
    $seen = @{}
    $rows = New-Object System.Collections.ArrayList
    foreach ($p in @($Pairs)) {
        if ($null -eq $p) { continue }
        $ip = ConvertTo-NeighbourIp -Text ([string]$p.Ip)
        $mac = ConvertTo-NeighbourMac -Text ([string]$p.Mac)
        if (-not $ip -or -not (Test-NeighbourMacUsable -Mac $mac)) { continue }
        if ($own.ContainsKey($ip)) { continue }
        $k = "$ip|$mac"
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        [void]$rows.Add([pscustomobject]@{ Ip = $ip; Mac = $mac; Key = (Get-NeighbourIpSortKey -Ip $ip) })
    }
    $sorted = @($rows | Sort-Object -Property @{ Expression = { $_.Key } }, @{ Expression = { $_.Mac } } | Select-Object -First $MaxEntries)
    $result = New-Object System.Collections.ArrayList
    foreach ($r in $sorted) { [void]$result.Add([ordered]@{ Ip = $r.Ip; Mac = $r.Mac }) }
    return ,$result.ToArray()
}

function Select-NeighbourSelf {
    # This host's own unicast IPv4 addresses and the MACs of the adapters that
    # carry them, capped at 16 each.
    param([object[]]$IpRows, [object[]]$AdapterRows)
    $ips = @{}
    $indexes = @{}
    foreach ($r in @($IpRows)) {
        if ($null -eq $r) { continue }
        $ip = ConvertTo-NeighbourIp -Text ([string]$r.IPAddress)
        if (-not $ip) { continue }
        $ips[$ip] = $true
        $indexes[[string]$r.InterfaceIndex] = $true
    }
    $macs = @{}
    foreach ($a in @($AdapterRows)) {
        if ($null -eq $a) { continue }
        if (-not $indexes.ContainsKey([string]$a.InterfaceIndex)) { continue }
        $mac = ConvertTo-NeighbourMac -Text ([string]$a.MacAddress)
        if (Test-NeighbourMacUsable -Mac $mac) { $macs[$mac] = $true }
    }
    $ipList = @($ips.Keys | Sort-Object -Property @{ Expression = { Get-NeighbourIpSortKey -Ip $_ } } | Select-Object -First 16)
    $macList = @($macs.Keys | Sort-Object | Select-Object -First 16)
    return [ordered]@{ Macs = $macList; Ips = $ipList }
}

function Get-NetworkNeighbours {
    # Returns the NetworkNeighbours block, or throws when the table could not
    # be read; Add-NetworkNeighboursToBody turns a throw into an omitted key.
    # Get-NetNeighbor and Get-NetIPAddress/Get-NetAdapter only read state.
    param([object]$Settings)
    $neighbours = @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop)
    $ipRows = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop)
    $adapters = @(Get-NetAdapter -ErrorAction Stop)
    $self = Select-NeighbourSelf -IpRows $ipRows -AdapterRows $adapters
    $pairs = Convert-NeighbourRowsToPairs -Rows $neighbours
    $entries = Select-NeighbourEntries -Pairs $pairs -OwnIps @($self.Ips) -MaxEntries ([int]$Settings.MaxEntries)
    return [ordered]@{
        CollectedAt = [DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
        Self = $self
        Entries = $entries
    }
}

function Add-NetworkNeighboursToBody {
    # Adds NetworkNeighbours only when the policy is on AND the table was
    # actually read. A failed read leaves the key out entirely: an empty
    # Entries list has to mean "saw nothing", never "could not look", or Core
    # would show every device as gone after one transient error. Never throws,
    # so discovery cannot fail or delay the check-in.
    param([hashtable]$Body, [object]$Settings)
    if (-not $Settings -or -not [bool]$Settings.Enabled) { return $Body }
    try {
        $block = Get-NetworkNeighbours -Settings $Settings
        if ($null -ne $block) { $Body['NetworkNeighbours'] = $block }
    } catch {
        try { Write-AgentLocalLog -Level 'WARN' -Message ("Neighbour discovery skipped this check-in: {0}" -f $_.Exception.Message) } catch { }
    }
    return $Body
}

function Get-HardwareInventorySettings {
    param([object]$Config,[object]$ServerSettings)
    $enabled = $false
    $includeIdentifiers = $true
    $includeMemoryModules = $true
    $includeDisks = $true
    $collectEveryNCheckIns = 24
    $maxItems = 64
    foreach ($src in @($Config.HardwareInventory,$ServerSettings)) {
        if ($null -eq $src) { continue }
        if ($null -ne $src.Enabled) { $enabled = [bool]$src.Enabled }
        if ($null -ne $src.CollectHardwareInventory) { $enabled = [bool]$src.CollectHardwareInventory }
        if ($null -ne $src.IncludeIdentifiers) { $includeIdentifiers = [bool]$src.IncludeIdentifiers }
        if ($null -ne $src.IncludeMemoryModules) { $includeMemoryModules = [bool]$src.IncludeMemoryModules }
        if ($null -ne $src.IncludeDisks) { $includeDisks = [bool]$src.IncludeDisks }
        if ($null -ne $src.CollectEveryNCheckIns) { try { $collectEveryNCheckIns = [int]$src.CollectEveryNCheckIns } catch { } }
        if ($null -ne $src.MaxItems) { try { $maxItems = [int]$src.MaxItems } catch { } }
    }
    if ($collectEveryNCheckIns -lt 1) { $collectEveryNCheckIns = 1 }
    if ($collectEveryNCheckIns -gt 1000) { $collectEveryNCheckIns = 1000 }
    if ($maxItems -lt 1) { $maxItems = 1 }
    if ($maxItems -gt 512) { $maxItems = 512 }
    return [ordered]@{
        Enabled=$enabled; IncludeIdentifiers=$includeIdentifiers;
        IncludeMemoryModules=$includeMemoryModules; IncludeDisks=$includeDisks;
        CollectEveryNCheckIns=$collectEveryNCheckIns; MaxItems=$maxItems
    }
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

function Get-HardwareInventoryStatePath {
    return (Join-Path (Get-AgentInstallRoot) 'hardware-inventory-state.json')
}

# Fields that change on their own between check-ins and so must not take part
# in the change fingerprint, or every check-in would look like a hardware
# change and the send-on-change optimization would never fire.
$Script:HardwareInventoryVolatileFields = @(
    'CollectedAt','BatteryChargeRemainingPercent','VisibleMemoryBytes'
)

function Get-HardwareInventoryFingerprint {
    # SHA-256 over the stable subset, in key order, so an actual hardware change
    # (a replaced disk, added memory, a flashed BIOS) is detected on the very
    # next check-in rather than waiting out the resend interval.
    param([object]$Inventory)
    if ($null -eq $Inventory) { return '' }
    try {
        $stable = [ordered]@{}
        foreach ($key in @($Inventory.Keys)) {
            if ($Script:HardwareInventoryVolatileFields -contains $key) { continue }
            $stable[$key] = $Inventory[$key]
        }
        $json = $stable | ConvertTo-Json -Depth 8 -Compress
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes([string]$json))
            return ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
        } finally { $sha.Dispose() }
    } catch { return '' }
}

function Add-HardwareInventoryToBody {
    # Hardware is collected on every run (a handful of CIM queries) but only
    # sent when it has actually changed or the resend interval has elapsed.
    # Collecting cheaply and sending rarely is what keeps a fact that changes
    # once a year out of every hourly report file -- and out of the retention
    # sweep -- without delaying detection of a real change.
    param([hashtable]$Body,[object]$Settings)
    if (-not $Settings -or -not [bool]$Settings.Enabled) { return $Body }
    $inventory = Get-HardwareInventory -Settings $Settings
    if ($null -eq $inventory) { return $Body }

    $fingerprint = Get-HardwareInventoryFingerprint -Inventory $inventory
    $statePath = Get-HardwareInventoryStatePath
    $previousFingerprint = ''
    $checkInsSinceSend = 0
    if (Test-Path -LiteralPath $statePath) {
        try {
            $state = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($state) {
                if (Test-AgentObjectProperty -Object $state -Name 'Fingerprint') { $previousFingerprint = [string]$state.Fingerprint }
                if (Test-AgentObjectProperty -Object $state -Name 'CheckInsSinceSend') { try { $checkInsSinceSend = [int]$state.CheckInsSinceSend } catch { $checkInsSinceSend = 0 } }
            }
        } catch {
            # An unreadable or corrupt cache must not suppress reporting, so this falls through to
            # sending. It is logged because a cache that can never be read means hardware is re-sent
            # on every check-in.
            Write-AgentLocalLog -Level 'WARN' -Message ("Could not read the hardware-inventory state file at '{0}'; hardware inventory will be re-sent this check-in. {1}" -f $statePath,$_.Exception.Message)
            $previousFingerprint = ''
            $checkInsSinceSend = 0
        }
    }

    $changed = ($fingerprint -ne $previousFingerprint)
    $intervalElapsed = ($checkInsSinceSend -ge [int]$Settings.CollectEveryNCheckIns)
    # An empty fingerprint means hashing itself failed; send rather than risk
    # never reporting hardware again because of one bad serialization.
    if (-not $fingerprint) { $changed = $true }

    if ($changed -or $intervalElapsed) {
        $Body['HardwareInventory'] = $inventory
        $Body['HardwareInventoryChanged'] = $changed
        $Body['HardwareInventoryCollectedAt'] = [string]$inventory['CollectedAt']
        $checkInsSinceSend = 0
    } else {
        $checkInsSinceSend = $checkInsSinceSend + 1
    }

    try {
        $newState = [ordered]@{
            Fingerprint = $fingerprint
            CheckInsSinceSend = $checkInsSinceSend
            LastEvaluatedAt = (Get-Date).ToString('o')
        }
        $newState | ConvertTo-Json -Depth 4 | Save-JsonAtomic -Path $statePath
        # The install root inherits ProgramData's ACL, which BUILTIN\Users can
        # read, and this file holds the serial number and SMBIOS UUID. Same
        # restriction the agent config gets, for the same reason.
        Protect-AgentConfigFile -Path $statePath
    } catch {
        Write-AgentLocalLog -Level 'WARN' -Message ("Could not persist the hardware-inventory state file; the next check-in will re-send hardware inventory. {0}" -f $_.Exception.Message)
    }
    return $Body
}



# --- BitLocker recovery-key escrow ---
# Reads each volume's recovery-password protectors, seals each password to the escrow public key, and
# submits only the ciphertext. The password never reaches a log or a report file.
# Reading a protector is read-only, so this does not go through the Conform broker. Adding a protector
# to a volume that has none is a state change and stays behind a signed policy.
$Script:BitLockerEscrowStatePath = $null

function Get-BitLockerEscrowStatePath {
    return (Join-Path (Get-AgentInstallRoot) 'bitlocker-escrow-state.json')
}

function ConvertTo-AgentDerElement {
    # One ASN.1 DER element: tag, definite length, content.
    param([byte]$Tag,[byte[]]$Content)
    $out = New-Object System.Collections.Generic.List[byte]
    $out.Add($Tag)
    $length = $Content.Length
    if ($length -lt 128) {
        $out.Add([byte]$length)
    } else {
        $lengthBytes = New-Object System.Collections.Generic.List[byte]
        while ($length -gt 0) { $lengthBytes.Insert(0, [byte]($length -band 0xFF)); $length = $length -shr 8 }
        $out.Add([byte](0x80 -bor $lengthBytes.Count))
        $out.AddRange($lengthBytes)
    }
    $out.AddRange($Content)
    return ,$out.ToArray()
}

function ConvertTo-AgentDerInteger {
    # An unsigned big-endian integer as a DER INTEGER: no redundant leading zeros, one added when the top bit is set.
    param([byte[]]$BigEndian)
    $start = 0
    while ($start -lt ($BigEndian.Length - 1) -and $BigEndian[$start] -eq 0) { $start++ }
    $body = New-Object System.Collections.Generic.List[byte]
    if ($BigEndian[$start] -ge 0x80) { $body.Add([byte]0) }
    for ($i = $start; $i -lt $BigEndian.Length; $i++) { $body.Add($BigEndian[$i]) }
    return ,(ConvertTo-AgentDerElement -Tag 0x02 -Content $body.ToArray())
}

function Get-AgentEscrowKeyFingerprint {
    # SHA-256 of the key's SubjectPublicKeyInfo DER, which is what the server reports as
    # EscrowKeyFingerprint. Computed here from the modulus and exponent the endpoint is about to seal
    # to, so a fingerprint the server merely claims cannot stand in for the key it sent.
    param([Parameter(Mandatory)][string]$ModulusB64,[Parameter(Mandatory)][string]$ExponentB64)
    $modulus = [System.Convert]::FromBase64String($ModulusB64)
    $exponent = [System.Convert]::FromBase64String($ExponentB64)
    $rsaKey = New-Object System.Collections.Generic.List[byte]
    $rsaKey.AddRange([byte[]](ConvertTo-AgentDerInteger -BigEndian $modulus))
    $rsaKey.AddRange([byte[]](ConvertTo-AgentDerInteger -BigEndian $exponent))
    $rsaKeySeq = ConvertTo-AgentDerElement -Tag 0x30 -Content $rsaKey.ToArray()
    $algorithm = [byte[]](0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01,0x05,0x00)
    $bitString = New-Object System.Collections.Generic.List[byte]
    $bitString.Add([byte]0)
    $bitString.AddRange([byte[]]$rsaKeySeq)
    $spki = New-Object System.Collections.Generic.List[byte]
    $spki.AddRange($algorithm)
    $spki.AddRange([byte[]](ConvertTo-AgentDerElement -Tag 0x03 -Content $bitString.ToArray()))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash((ConvertTo-AgentDerElement -Tag 0x30 -Content $spki.ToArray())) } finally { $sha.Dispose() }
    return (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Test-AgentEscrowKeyTrusted {
    # Returns '' when the key the server delivered may be sealed to, otherwise the plain-language reason it may not.
    # The key must hash to the fingerprint reported with it and, when this endpoint holds a pin from its enrolment
    # package (PinnedEscrowKeyFingerprint), to that pin. Without the pin a server that is later compromised could hand
    # out a key of its own and receive every recovery key the endpoint seals.
    param([object]$Config,[object]$Settings)
    try {
        $computed = Get-AgentEscrowKeyFingerprint -ModulusB64 $Settings.PublicKeyModulusB64 -ExponentB64 $Settings.PublicKeyExponentB64
    } catch {
        return 'the escrow public key the server sent could not be read. Check the server''s BitLockerEscrow.PublicKeyFile.'
    }
    if ($computed -ne ([string]$Settings.EscrowKeyFingerprint).Trim().ToLowerInvariant()) {
        return 'the escrow public key the server sent does not match the fingerprint it reported with it. Check the server''s BitLockerEscrow.PublicKeyFile.'
    }
    $pin = ''
    if ($Config -and (Test-AgentObjectProperty -Object $Config -Name 'PinnedEscrowKeyFingerprint')) {
        $pin = ([string]$Config.PinnedEscrowKeyFingerprint).ToLowerInvariant() -replace '[^0-9a-f]', ''
    }
    if ($pin -and $computed -ne $pin) {
        return "the escrow public key the server sent ($($computed.Substring(0,16))...) is not the one this endpoint was enrolled with ($($pin.Substring(0,[Math]::Min(16,$pin.Length)))...). If the key was rotated on purpose, enrol this endpoint again with a new enrolment package so it learns the new key; otherwise treat the server's escrow key as suspect."
    }
    return ''
}

function Get-BitLockerEscrowSettings {
    param([object]$Config,[object]$ServerSettings)
    # Configured and Enabled are separate. Enabled means "this endpoint can seal a key right now";
    # Configured means "the operator has adopted escrow". Only the pair distinguishes a site that
    # never turned escrow on (BitLocker.Ensure still works) from an escrow outage (encryption must not
    # start).
    $settings = [ordered]@{
        Enabled = $false; Configured = $false; Scheme = ''; EscrowKeyFingerprint = '';
        PublicKeyModulusB64 = ''; PublicKeyExponentB64 = ''; ResubmitEveryNCheckIns = 24
    }
    foreach ($src in @($Config.BitLockerEscrow,$ServerSettings)) {
        if ($null -eq $src) { continue }
        if ($null -ne $src.Enabled) { $settings.Enabled = [bool]$src.Enabled }
        # The server reports Enabled=false with a DisabledReason when escrow is
        # switched on but its key cannot be loaded. That is the "configured but
        # broken" case, and it is the one that must block an encryption.
        if ($null -ne $src.Enabled -and [bool]$src.Enabled) { $settings.Configured = $true }
        if ((Test-AgentObjectProperty -Object $src -Name 'DisabledReason') -and [string]$src.DisabledReason) {
            if ([string]$src.DisabledReason -notmatch 'Enabled is false') { $settings.Configured = $true }
        }
        foreach ($name in @('Scheme','EscrowKeyFingerprint','PublicKeyModulusB64','PublicKeyExponentB64')) {
            if ((Test-AgentObjectProperty -Object $src -Name $name) -and $src.$name) { $settings[$name] = [string]$src.$name }
        }
        if ($null -ne $src.ResubmitEveryNCheckIns) { try { $settings.ResubmitEveryNCheckIns = [int]$src.ResubmitEveryNCheckIns } catch { } }
    }
    if ($settings.ResubmitEveryNCheckIns -lt 1) { $settings.ResubmitEveryNCheckIns = 1 }
    if ($settings.ResubmitEveryNCheckIns -gt 1000) { $settings.ResubmitEveryNCheckIns = 1000 }
    # Every field is required to seal anything; a partially populated policy means the server could
    # not resolve its escrow key.
    if ($settings.Enabled -and -not ($settings.Scheme -and $settings.EscrowKeyFingerprint -and $settings.PublicKeyModulusB64 -and $settings.PublicKeyExponentB64)) {
        $settings.Enabled = $false
    }
    if ($settings.Enabled) {
        $untrusted = Test-AgentEscrowKeyTrusted -Config $Config -Settings $settings
        if ($untrusted) {
            # Configured stays true: a key that cannot be trusted is the same as an outage for the rule that blocks a
            # volume being encrypted while its recovery key cannot be escrowed.
            $settings.Enabled = $false
            $settings.Configured = $true
            Write-AgentLocalLog -Level 'WARN' -Message "BitLocker escrow is off on this endpoint: $untrusted"
        }
    }
    return $settings
}

function Test-AgentRecoveryPasswordFormat {
    # The PowerShell half of the server's validate_bitlocker_recovery_password.
    # 48 digits in eight groups of six; each group is a 16-bit value times 11, which gives two checks:
    # divisibility by 11 and a quotient that fits in 16 bits. Run before sealing so a garbled read is
    # caught early.
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $digits = ($Value -replace '[\s-]', '')
    if ($digits.Length -ne 48) { return $false }
    if ($digits -notmatch '^[0-9]+$') { return $false }
    for ($i = 0; $i -lt 48; $i += 6) {
        $group = [int]$digits.Substring($i, 6)
        if (($group % 11) -ne 0) { return $false }
        if (($group / 11) -gt 65535) { return $false }
    }
    return $true
}

function Import-AgentEscrowPublicKey {
    # Windows PowerShell runs on .NET Framework, whose RSA class has only ImportParameters (no
    # ImportSubjectPublicKeyInfo or ImportRSAPublicKey), so the server sends the modulus and exponent
    # directly. Both are public values.
    param([Parameter(Mandatory)][string]$ModulusB64,[Parameter(Mandatory)][string]$ExponentB64)
    # RSACng explicitly, not [RSA]::Create(): on .NET Framework that returns RSACryptoServiceProvider,
    # which supports only PKCS#1 v1.5 and OAEP-SHA1 and throws for OAEP-SHA256 at encrypt time. RSACng
    # supports OAEP-SHA256 on .NET Framework 4.6 and later.
    $rsa = New-Object System.Security.Cryptography.RSACng
    $parameters = New-Object System.Security.Cryptography.RSAParameters
    $parameters.Modulus = [System.Convert]::FromBase64String($ModulusB64)
    $parameters.Exponent = [System.Convert]::FromBase64String($ExponentB64)
    $rsa.ImportParameters($parameters)
    return $rsa
}

function Protect-AgentEscrowPayload {
    # RSA-OAEP-SHA256. The payload binds the protector GUID to the password
    # inside the sealed blob, so a swapped or relabelled server-side record
    # cannot cause one volume's key to be read out for another machine.
    param([Parameter(Mandatory)]$Rsa,[Parameter(Mandatory)][string]$Plaintext)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Plaintext)
    $padding = [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256
    return [System.Convert]::ToBase64String($Rsa.Encrypt($bytes, $padding))
}

function Get-AgentBitLockerRecoveryProtectors {
    <#
        One entry per (volume, recovery-password protector), carrying the
        protector GUID that appears on the recovery screen as the Key ID plus
        the volume metadata a help desk needs to identify the machine.

        KeyProtectorType 3 is the numerical recovery password. A volume with no
        protector of that type yields nothing here and is reported separately:
        adding one is a state change and belongs behind a signed policy, not in
        a read-only collection pass.
    #>
    $results = @()
    $volumes = @()
    try {
        $volumes = @(Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume' -ErrorAction Stop)
    } catch {
        Write-AgentLocalLog -Level 'WARN' -Message "BitLocker escrow: could not enumerate encryptable volumes. $($_.Exception.Message)"
        return @()
    }
    foreach ($volume in $volumes) {
        $driveLetter = ''
        try { $driveLetter = [string]$volume.DriveLetter } catch { $driveLetter = '' }
        $protectionStatus = -1
        try { $protectionStatus = [int]$volume.ProtectionStatus } catch { $protectionStatus = -1 }
        # ProtectionStatus 0 means protection is off; such a volume has no key
        # worth escrowing and reporting one would be misleading.
        if ($protectionStatus -eq 0) { continue }

        $conversionStatus = ''
        try {
            $conversion = Invoke-CimMethod -InputObject $volume -MethodName 'GetConversionStatus' -ErrorAction Stop
            if ($null -ne $conversion.ConversionStatus) { $conversionStatus = [string]$conversion.ConversionStatus }
        } catch { $conversionStatus = '' }
        $encryptionMethod = ''
        try {
            $method = Invoke-CimMethod -InputObject $volume -MethodName 'GetEncryptionMethod' -ErrorAction Stop
            if ($null -ne $method.EncryptionMethod) { $encryptionMethod = [string]$method.EncryptionMethod }
        } catch { $encryptionMethod = '' }

        $protectorIds = @()
        try {
            $query = Invoke-CimMethod -InputObject $volume -MethodName 'GetKeyProtectors' -Arguments @{ KeyProtectorType = [uint32]3 } -ErrorAction Stop
            if ($query.VolumeKeyProtectorID) { $protectorIds = @($query.VolumeKeyProtectorID) }
        } catch {
            Write-AgentLocalLog -Level 'WARN' -Message "BitLocker escrow: could not list recovery-password protectors for '$driveLetter'. $($_.Exception.Message)"
            continue
        }
        if ($protectorIds.Count -eq 0) {
            Write-AgentLocalLog -Level 'WARN' -Message "BitLocker escrow: volume '$driveLetter' is protected but has no recovery-password protector, so there is nothing to escrow. Adding one is a state change and needs a signed BitLocker.Ensure policy."
            continue
        }
        foreach ($protectorId in $protectorIds) {
            $password = ''
            try {
                $read = Invoke-CimMethod -InputObject $volume -MethodName 'GetKeyProtectorNumericalPassword' -Arguments @{ VolumeKeyProtectorID = [string]$protectorId } -ErrorAction Stop
                $password = [string]$read.NumericalPassword
            } catch {
                # Never include the exception's own text at a level that might
                # echo the value back; the message alone is enough to diagnose.
                Write-AgentLocalLog -Level 'WARN' -Message "BitLocker escrow: could not read the recovery password for protector $protectorId on '$driveLetter'."
                continue
            }
            if (-not (Test-AgentRecoveryPasswordFormat -Value $password)) {
                Write-AgentLocalLog -Level 'WARN' -Message "BitLocker escrow: the recovery password read for protector $protectorId on '$driveLetter' is not a structurally valid 48-digit key and was not submitted."
                continue
            }
            $results += [pscustomobject]@{
                ProtectorGuid    = ([string]$protectorId).Trim('{','}')
                RecoveryPassword = $password
                DriveLetter      = $driveLetter
                VolumeGuid       = [string]$volume.DeviceID
                EncryptionMethod = $encryptionMethod
                ConversionStatus = $conversionStatus
            }
        }
    }
    return @($results)
}

function Invoke-AgentBitLockerEscrow {
    <#
        Seals and submits. Returns a small result object for the check-in
        report that deliberately carries counts only -- no protector values and
        certainly no key material, because the report is persisted as plaintext
        JSON on the server.

        Re-sealing produces different ciphertext every time (OAEP is
        randomised), so submitting on every check-in would rewrite every row
        hourly for no gain. The state file records which protector GUIDs have
        been accepted, and a submission happens when that set changes or the
        resubmit interval elapses.
    #>
    param([object]$Config,[object]$Settings)
    if (-not $Settings -or -not [bool]$Settings.Enabled) { return $null }

    $protectors = @(Get-AgentBitLockerRecoveryProtectors)
    $statePath = Get-BitLockerEscrowStatePath
    $previousGuids = @()
    $checkInsSinceSend = 0
    if (Test-Path -LiteralPath $statePath) {
        try {
            $state = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($state) {
                if (Test-AgentObjectProperty -Object $state -Name 'AcceptedProtectorGuids') { $previousGuids = @($state.AcceptedProtectorGuids) }
                if (Test-AgentObjectProperty -Object $state -Name 'CheckInsSinceSend') { try { $checkInsSinceSend = [int]$state.CheckInsSinceSend } catch { $checkInsSinceSend = 0 } }
                if ((Test-AgentObjectProperty -Object $state -Name 'EscrowKeyFingerprint') -and [string]$state.EscrowKeyFingerprint -ne [string]$Settings.EscrowKeyFingerprint) {
                    # The escrow key changed, so everything previously escrowed
                    # was sealed to a key the server may no longer hold. Treat
                    # nothing as accepted and re-seal the lot.
                    Write-AgentLocalLog -Message 'BitLocker escrow: the escrow key fingerprint changed; re-sealing every protector to the new key.'
                    $previousGuids = @()
                    $checkInsSinceSend = 1000
                }
            }
        } catch {
            Write-AgentLocalLog -Level 'WARN' -Message "BitLocker escrow: could not read the escrow state file; this check-in will re-submit. $($_.Exception.Message)"
            $previousGuids = @()
            $checkInsSinceSend = 0
        }
    }

    $currentGuids = @($protectors | ForEach-Object { $_.ProtectorGuid })
    $added = @($currentGuids | Where-Object { $previousGuids -notcontains $_ })
    $removed = @($previousGuids | Where-Object { $currentGuids -notcontains $_ })
    $intervalElapsed = ($checkInsSinceSend -ge [int]$Settings.ResubmitEveryNCheckIns)
    if ($added.Count -eq 0 -and $removed.Count -eq 0 -and -not $intervalElapsed) {
        try {
            [ordered]@{
                AcceptedProtectorGuids = $previousGuids
                CheckInsSinceSend = $checkInsSinceSend + 1
                EscrowKeyFingerprint = [string]$Settings.EscrowKeyFingerprint
                LastEvaluatedAt = (Get-Date).ToString('o')
            } | ConvertTo-Json -Depth 4 | Save-JsonAtomic -Path $statePath
            Protect-AgentConfigFile -Path $statePath
        } catch { }
        return [ordered]@{ Submitted = 0; Protectors = $currentGuids.Count; Skipped = 'unchanged' }
    }

    $rsa = $null
    $entries = @()
    try {
        try {
            $rsa = Import-AgentEscrowPublicKey -ModulusB64 $Settings.PublicKeyModulusB64 -ExponentB64 $Settings.PublicKeyExponentB64
        } catch {
            Write-AgentLocalLog -Level 'ERROR' -Message "BitLocker escrow: the escrow public key could not be imported, so nothing was sealed or submitted. $($_.Exception.Message)"
            return [ordered]@{ Submitted = 0; Protectors = $currentGuids.Count; Error = 'escrow public key could not be imported' }
        }
        foreach ($protector in $protectors) {
            # Built and sealed one at a time so a plaintext payload for more
            # than one volume never exists at once.
            $payload = [ordered]@{
                Format           = 'endpointops-bitlocker-recovery-v1'
                ProtectorGuid    = $protector.ProtectorGuid
                RecoveryPassword = $protector.RecoveryPassword
                DriveLetter      = $protector.DriveLetter
            } | ConvertTo-Json -Compress
            try {
                $sealed = Protect-AgentEscrowPayload -Rsa $rsa -Plaintext $payload
            } catch {
                Write-AgentLocalLog -Level 'ERROR' -Message "BitLocker escrow: sealing the key for protector $($protector.ProtectorGuid) failed, so it was not submitted. $($_.Exception.Message)"
                continue
            } finally {
                $payload = $null
            }
            $entries += [ordered]@{
                ProtectorGuid        = $protector.ProtectorGuid
                CiphertextB64        = $sealed
                CiphertextScheme     = [string]$Settings.Scheme
                EscrowKeyFingerprint = [string]$Settings.EscrowKeyFingerprint
                DriveLetter          = $protector.DriveLetter
                VolumeGuid           = $protector.VolumeGuid
                EncryptionMethod     = $protector.EncryptionMethod
                ConversionStatus     = $protector.ConversionStatus
            }
        }
    } finally {
        if ($rsa) { try { $rsa.Dispose() } catch { } }
        # PowerShell strings are immutable and cannot be reliably zeroed, so dropping the references
        # is the most that can be done; the residual exposure is this process's heap until it exits.
        foreach ($protector in $protectors) { $protector.RecoveryPassword = $null }
        $protectors = $null
    }

    if ($entries.Count -eq 0 -and $removed.Count -eq 0) {
        return [ordered]@{ Submitted = 0; Protectors = $currentGuids.Count; Error = 'nothing could be sealed' }
    }

    $body = @{ AgentVersion = $AgentVersion; Platform = 'Windows'; Keys = $entries }
    if ($removed.Count -gt 0) { $body['RemovedProtectorGuids'] = $removed }
    $response = $null
    try {
        $response = Invoke-AgentApi -Path '/api/agent/bitlocker-escrow' -Body $body -Config $Config -UseAgentAuth
    } catch {
        Write-AgentLocalLog -Level 'ERROR' -Message "BitLocker escrow: the submission failed, so the keys are NOT escrowed server-side. $($_.Exception.Message)"
        return [ordered]@{ Submitted = 0; Protectors = $currentGuids.Count; Error = 'submission failed' }
    } finally {
        $body = $null
        $entries = $null
    }

    $accepted = 0
    try { $accepted = [int]$response.Accepted } catch { $accepted = 0 }
    $rejected = 0
    try { $rejected = @($response.Rejected).Count } catch { $rejected = 0 }
    if ($rejected -gt 0) {
        foreach ($rejection in @($response.Rejected)) {
            Write-AgentLocalLog -Level 'WARN' -Message "BitLocker escrow: the server rejected protector $($rejection.ProtectorGuid): $($rejection.Reason)"
        }
    }

    # Only protectors the server actually accepted count as escrowed. Recording
    # an optimistic set would mean a rejected key is never retried, and the
    # endpoint would look escrowed while holding a key nobody can recover.
    $acceptedGuids = $previousGuids
    if ($accepted -gt 0) {
        $rejectedGuids = @(@($response.Rejected) | ForEach-Object { [string]$_.ProtectorGuid })
        $acceptedGuids = @($currentGuids | Where-Object { $rejectedGuids -notcontains $_ })
    }
    try {
        [ordered]@{
            AcceptedProtectorGuids = @($acceptedGuids)
            CheckInsSinceSend = 0
            EscrowKeyFingerprint = [string]$Settings.EscrowKeyFingerprint
            LastEvaluatedAt = (Get-Date).ToString('o')
        } | ConvertTo-Json -Depth 4 | Save-JsonAtomic -Path $statePath
        Protect-AgentConfigFile -Path $statePath
    } catch {
        Write-AgentLocalLog -Level 'WARN' -Message "BitLocker escrow: could not persist the escrow state file; the next check-in will re-submit. $($_.Exception.Message)"
    }
    Write-AgentLocalLog -Message "BitLocker escrow: submitted $($currentGuids.Count) protector(s); server accepted $accepted, rejected $rejected, retired $($removed.Count)."
    return [ordered]@{ Submitted = $accepted; Protectors = $currentGuids.Count; Rejected = $rejected; Retired = $removed.Count }
}

function Get-ServiceCheckSettings {
    param([object]$Config,[object]$ServerSettings)
    $settings = [ordered]@{ Enabled=$false; FailWhenMissing=$true; FailWhenNotRunning=$true; Checks=@() }
    foreach ($src in @($Config.ServiceChecks,$ServerSettings)) {
        if ($null -eq $src) { continue }
        if ($null -ne $src.Enabled) { $settings.Enabled = [bool]$src.Enabled }
        if ($null -ne $src.FailWhenMissing) { $settings.FailWhenMissing = [bool]$src.FailWhenMissing }
        if ($null -ne $src.FailWhenNotRunning) { $settings.FailWhenNotRunning = [bool]$src.FailWhenNotRunning }
        if ($null -ne $src.Checks) { $settings.Checks = @($src.Checks) }
    }
    return [pscustomobject]$settings
}

function Get-AgentServiceCheckName {
    param([object]$Row)
    foreach ($n in @('WindowsServiceName','ServiceName','Name')) {
        if ((Test-AgentObjectProperty -Object $Row -Name $n) -and -not [string]::IsNullOrWhiteSpace([string]$Row.$n)) { return [string]$Row.$n }
    }
    return ''
}

function Get-AgentServiceCheckResults {
    param([object]$Settings)
    if (-not $Settings -or -not [bool]$Settings.Enabled) { return @() }
    $rows = @()
    foreach ($check in @($Settings.Checks)) {
        if ($null -eq $check) { continue }
        if ((Test-AgentObjectProperty -Object $check -Name 'Enabled') -and -not [bool]$check.Enabled) { continue }
        $svcName = Get-AgentServiceCheckName -Row $check
        $label = if ((Test-AgentObjectProperty -Object $check -Name 'Name') -and -not [string]::IsNullOrWhiteSpace([string]$check.Name)) { [string]$check.Name } else { $svcName }
        if ([string]::IsNullOrWhiteSpace($label)) { $label = 'Unnamed service check' }
        $expected = if ((Test-AgentObjectProperty -Object $check -Name 'ExpectedStatus') -and -not [string]::IsNullOrWhiteSpace([string]$check.ExpectedStatus)) { [string]$check.ExpectedStatus } else { 'Running' }
        $expectedKey = $expected.Trim().ToLowerInvariant()
        $svc = $null
        try { if (-not [string]::IsNullOrWhiteSpace($svcName)) { $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue } } catch { }
        $actual = if ($svc) { [string]$svc.Status } else { 'not-found' }
        $running = ($svc -and $svc.Status -eq 'Running')
        $status = 'PASS'
        if ($expectedKey -in @('any','report','reportonly','ignore')) { $status = 'PASS' }
        elseif (-not $svc -and [bool]$Settings.FailWhenMissing) { $status = 'MISSING' }
        elseif ($expectedKey -in @('present','installed','exists')) { $status = 'PASS' }
        elseif ($svc -and -not $running -and [bool]$Settings.FailWhenNotRunning) { $status = 'FAIL' }
        $rows += [pscustomobject]@{ Check=$label; Category='Service'; ServiceName=$svcName; PlatformServiceName=$svcName; ExpectedStatus=$expected; ActualStatus=$actual; Running=[bool]$running; Status=$status; Details="Windows service=$svcName expected=$expected state=$actual"; Time=(Get-Date).ToString('o') }
    }
    return @($rows)
}

function New-ServiceCheckSummary {
    param([object[]]$Rows,[bool]$Enabled)
    $bad = @($Rows | Where-Object { $_.Status -in @('FAIL','MISSING','ERROR','NONCOMPLIANT') })
    return [pscustomobject]@{ Enabled=[bool]$Enabled; Checked=@($Rows).Count; Passed=(@($Rows).Count - $bad.Count); Failed=$bad.Count; OverallCompliant=($bad.Count -eq 0); CollectedAt=(Get-Date).ToString('o') }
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

function Get-ComplianceProductSettings {
    <#
    Config-driven product detection (e.g. Wazuh/Tenable/Commvault); mirrors Get-ServiceCheckSettings
    (merges local config with whatever the server delivered via checkin/jobs).
    #>
    param([object]$Config,[object]$ServerSettings)
    $settings = [ordered]@{ Enabled=$true; Products=@() }
    foreach ($src in @($Config.ComplianceProducts,$ServerSettings)) {
        if ($null -eq $src) { continue }
        if ($null -ne $src.Enabled) { $settings.Enabled = [bool]$src.Enabled }
        if ($null -ne $src.Products) { $settings.Products = @($src.Products) }
    }
    return [pscustomobject]$settings
}

function Get-ComplianceProductResults {
    <#
    Applies the generic Find-InstalledProgram/Get-ServiceMatch/Get-ServiceFileVersion primitives
    against each configured product's pattern lists. Installed is true when either a program match
    or a service match is found (consistent across all three platforms).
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

function New-ComplianceResult {
    param([string]$Check,[string]$Status,[string]$Details='', [string]$Category='HardwareSecurity')
    return @{ Check = $Check; Status = $Status; Details = $Details; Category = $Category; Time = (Get-Date).ToString('o') }
}

function Test-AgentSecureBootCompliance {
    try {
        if (Get-Command Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) {
            $enabled = [bool](Confirm-SecureBootUEFI)
            return New-ComplianceResult -Check 'Secure Boot' -Status ($(if ($enabled) { 'PASS' } else { 'FAIL' })) -Details "Enabled=$enabled"
        }
        return New-ComplianceResult -Check 'Secure Boot' -Status 'UNKNOWN' -Details 'Confirm-SecureBootUEFI is unavailable on this endpoint.'
    } catch { return New-ComplianceResult -Check 'Secure Boot' -Status 'UNKNOWN' -Details $_.Exception.Message }
}

function Test-AgentBitLockerCompliance {
    param([string]$MountPoint='C:')
    try {
        $vol = Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume' -Filter "DriveLetter='$MountPoint'" -ErrorAction Stop | Select-Object -First 1
        if (-not $vol) { return New-ComplianceResult -Check "BitLocker $MountPoint" -Status 'UNKNOWN' -Details 'No encryptable volume record was returned.' }
        $protectionOn = ([int]$vol.ProtectionStatus -eq 1)
        $conversionStatus = $null
        try { $conversionStatus = (Invoke-CimMethod -InputObject $vol -MethodName GetConversionStatus -ErrorAction SilentlyContinue).ConversionStatus } catch { }
        $conversionOk = $true
        if ($null -ne $conversionStatus) { $conversionOk = ([int]$conversionStatus -in @(1,2)) }
        $enabled = ($protectionOn -and $conversionOk)
        return New-ComplianceResult -Check "BitLocker $MountPoint" -Status ($(if ($enabled) { 'PASS' } else { 'FAIL' })) -Details "ProtectionStatus=$($vol.ProtectionStatus); ConversionStatus=$conversionStatus"
    } catch { return New-ComplianceResult -Check "BitLocker $MountPoint" -Status 'UNKNOWN' -Details $_.Exception.Message }
}

function Convert-ComplianceStatus {
    param([string[]]$Statuses)
    if ($Statuses -contains 'FAIL' -or $Statuses -contains 'ERROR' -or $Statuses -contains 'MISSING' -or $Statuses -contains 'NONCOMPLIANT') { return 'Fail' }
    if ($Statuses -contains 'UNKNOWN') { return 'Unknown' }
    if ($Statuses -contains 'PASS' -or $Statuses -contains 'INSTALLED' -or $Statuses -contains 'COMPLIANT') { return 'Pass' }
    return 'Not reported'
}

function New-AgentCompliancePayload {
    $results = @()
    $results += Test-AgentSecureBootCompliance
    $results += Test-AgentBitLockerCompliance -MountPoint 'C:'
    $failing = @($results | Where-Object { $_.Status -in @('FAIL','ERROR','MISSING','NONCOMPLIANT') })
    $unknown = @($results | Where-Object { $_.Status -eq 'UNKNOWN' })
    return @{
        Results = $results
        SecureBoot = Convert-ComplianceStatus -Statuses @($results | Where-Object { $_.Check -like 'Secure Boot*' } | ForEach-Object { $_.Status })
        BitLocker = Convert-ComplianceStatus -Statuses @($results | Where-Object { $_.Check -like 'BitLocker*' } | ForEach-Object { $_.Status })
        RequiredSoftware = 'Not reported'
        Summary = @{ OverallCompliant = ($failing.Count -eq 0); HardwareSecurityChecks = $results.Count; SoftwareChecks = 0; MissingSoftwareCount = 0; NonCompliantResultCount = $failing.Count; UnknownResultCount = $unknown.Count; LastEvaluatedAt = (Get-Date).ToString('o') }
    }
}

function Add-AgentComplianceToBody {
    param([hashtable]$Body,[object]$Compliance)
    if ($null -eq $Compliance) { return $Body }
    $Body['Compliance'] = @($Compliance.Results)
    $Body['ComplianceSummary'] = $Compliance.Summary
    $Body['SecureBoot'] = $Compliance.SecureBoot
    $Body['BitLocker'] = $Compliance.BitLocker
    $Body['RequiredSoftware'] = $Compliance.RequiredSoftware
    return $Body
}

function Compare-AgentVersion {
    param([string]$Latest,[string]$Current)
    $a = @([regex]::Matches([string]$Latest,'\d+') | ForEach-Object { [int]$_.Value })
    $b = @([regex]::Matches([string]$Current,'\d+') | ForEach-Object { [int]$_.Value })
    $max = [Math]::Max($a.Count,$b.Count)
    for ($i=0; $i -lt $max; $i++) {
        $av = if ($i -lt $a.Count) { $a[$i] } else { 0 }
        $bv = if ($i -lt $b.Count) { $b[$i] } else { 0 }
        if ($av -gt $bv) { return 1 }
        if ($av -lt $bv) { return -1 }
    }
    return 0
}

function Get-AgentListValue {
    param($Value)
    if ($null -eq $Value) { return @() }
    if ($Value -is [string]) {
        if ([string]::IsNullOrWhiteSpace($Value)) { return @() }
        return @($Value)
    }
    if ($Value -is [System.Collections.IEnumerable]) { return @($Value) }
    return @($Value)
}

function ConvertTo-AgentCanonicalValue {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string] -or $Value -is [bool] -or $Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal]) { return $Value }
    if ($Value -is [System.Collections.IDictionary]) {
        $ordered = [ordered]@{}
        @($Value.Keys) | Sort-Object { [string]$_ } | ForEach-Object { $ordered[[string]$_] = ConvertTo-AgentCanonicalValue $Value[$_] }
        return $ordered
    }
    if ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [string])) {
        return @($Value | ForEach-Object { ConvertTo-AgentCanonicalValue $_ })
    }
    $orderedObj = [ordered]@{}
    $Value.PSObject.Properties.Name | Sort-Object | ForEach-Object { $orderedObj[$_] = ConvertTo-AgentCanonicalValue $Value.PSObject.Properties[$_].Value }
    return $orderedObj
}

function ConvertTo-AgentCanonicalJson {
    param($Value)
    return (ConvertTo-AgentCanonicalValue $Value | ConvertTo-Json -Depth 50 -Compress)
}

function New-AgentCertificateFromText {
    param([string]$CertificateText)
    $text = ([string]$CertificateText).Trim()
    if ([string]::IsNullOrWhiteSpace($text)) { throw 'Empty certificate text.' }
    if ($text -match '-----BEGIN CERTIFICATE-----') {
        $b64 = ($text -replace '-----BEGIN CERTIFICATE-----','' -replace '-----END CERTIFICATE-----','' -replace '\s','')
        $bytes = [Convert]::FromBase64String($b64)
    } else {
        $bytes = [Convert]::FromBase64String(($text -replace '\s',''))
    }
    return New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(,$bytes)
}

function Get-TrustedUpdateCertificates {
    param([object]$Config)
    $certs = @()
    foreach ($text in (Get-AgentListValue $Config.TrustedUpdateSigningCertificates)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$text)) {
            try { $certs += (New-AgentCertificateFromText -CertificateText ([string]$text)) } catch { }
        }
    }
    foreach ($path in (Get-AgentListValue $Config.TrustedUpdateSigningCertificateFiles)) {
        try {
            $certText = Get-Content -LiteralPath ([string]$path) -Raw -ErrorAction Stop
            $certs += (New-AgentCertificateFromText -CertificateText $certText)
        } catch { }
    }
    return $certs
}

function Test-AgentUpdateSignature {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,[byte[]]$Data,[byte[]]$Signature)
    $rsa = $null
    try { $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate) } catch { $rsa = $null }
    if ($null -eq $rsa) {
        try { $rsa = $Certificate.PublicKey.Key } catch { $rsa = $null }
    }
    if ($null -eq $rsa) { return $false }
    try {
        return $rsa.VerifyData($Data, $Signature, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } catch {
        try { return $rsa.VerifyData($Data, [System.Security.Cryptography.CryptoConfig]::MapNameToOID('SHA256'), $Signature) } catch { return $false }
    }
}

function Assert-AgentUpdateTrust {
    param([object]$Config,[object]$Response,[byte[]]$Bytes,[string]$ActualSha256,[string]$Platform)
    $requireSigned = $true
    if (Test-AgentObjectProperty -Object $Config -Name 'RequireSignedAgentUpdates') { $requireSigned = [bool]$Config.RequireSignedAgentUpdates }
    if (-not $requireSigned) { return 'Signed agent update verification is disabled by endpoint config; lab mode only.' }
    if (-not (Test-AgentObjectProperty -Object $Response -Name 'ArtifactTrust') -or $null -eq $Response.ArtifactTrust) { throw 'Signed agent update required, but ArtifactTrust is missing.' }
    $trust = $Response.ArtifactTrust
    if (-not (Test-AgentObjectProperty -Object $trust -Name 'Manifest') -or $null -eq $trust.Manifest) { throw 'Signed agent update required, but ArtifactTrust.Manifest is missing.' }
    if ([string]$trust.Mode -ne 'SignedManifest') { throw 'Unsupported agent update trust mode.' }
    if ([string]$trust.SignatureAlgorithm -ne $UpdateSignatureAlgorithm) { throw 'Unsupported agent update signature algorithm.' }
    if ([string]$trust.Canonicalization -ne $UpdateSignatureCanonicalization) { throw 'Unsupported agent update canonicalization.' }
    $manifest = $trust.Manifest
    $checks = [ordered]@{
        ArtifactType = 'standard-agent'
        Platform = $Platform
        FileName = [string]$Response.FileName
        Sha256 = $ActualSha256
        Version = [string]$Response.LatestVersion
        SignatureAlgorithm = $UpdateSignatureAlgorithm
        Canonicalization = $UpdateSignatureCanonicalization
    }
    foreach ($key in $checks.Keys) {
        if ([string](Get-AgentObjectValue -Object $manifest -Name $key -Default '') -ne [string]$checks[$key]) { throw "Agent update manifest $key mismatch." }
    }
    # Freshness floor: rejects a validly signed manifest for an older release (for example a replayed
    # old server response). Opt-in; 0 = not enforced.
    $maxManifestAgeDays = 0
    if (Test-AgentObjectProperty -Object $Config -Name 'MaxManifestAgeDays') { $maxManifestAgeDays = [int]$Config.MaxManifestAgeDays }
    if ($maxManifestAgeDays -gt 0) {
        $createdAtRaw = [string](Get-AgentObjectValue -Object $manifest -Name 'CreatedAt' -Default '')
        $createdAt = [datetime]::MinValue
        if ([string]::IsNullOrWhiteSpace($createdAtRaw) -or -not [datetime]::TryParse($createdAtRaw, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$createdAt)) {
            throw 'Agent update manifest CreatedAt is missing or unparsable; cannot verify freshness.'
        }
        $ageDays = ([datetime]::UtcNow - $createdAt).TotalDays
        if ($ageDays -gt $maxManifestAgeDays) { throw "Agent update manifest is too old (signed $([math]::Round($ageDays,1)) days ago; MaxManifestAgeDays=$maxManifestAgeDays). Update rejected." }
    }
    if ((Compare-AgentVersion -Latest ([string](Get-AgentObjectValue -Object $manifest -Name 'Version' -Default '')) -Current $AgentVersion) -le 0) { throw 'Agent update manifest does not advance the installed agent version; rollback refused.' }
    $floor = [string](Get-AgentObjectValue -Object $manifest -Name 'MinimumAcceptedPreviousVersion' -Default '')
    if ([string]::IsNullOrWhiteSpace($floor)) { $floor = [string](Get-AgentObjectValue -Object $manifest -Name 'RollbackFloorVersion' -Default '') }
    if (-not [string]::IsNullOrWhiteSpace($floor) -and (Compare-AgentVersion -Latest $floor -Current $AgentVersion) -gt 0) { throw "Installed agent version is below the signed update floor: $floor" }
    $keyId = [string](Get-AgentObjectValue -Object $manifest -Name 'KeyId' -Default '')
    $trustedKeyIds = @(Get-AgentListValue $Config.TrustedUpdateSigningKeyIds | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    if ([string]::IsNullOrWhiteSpace($keyId) -or $trustedKeyIds.Count -eq 0 -or ($trustedKeyIds -notcontains $keyId)) { throw "Agent update signing key is not pinned: $keyId" }
    if ([string]::IsNullOrWhiteSpace([string]$trust.SignatureBase64)) { throw 'Signed agent update required, but SignatureBase64 is missing.' }
    $signature = [Convert]::FromBase64String([string]$trust.SignatureBase64)
    $manifestBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-AgentCanonicalJson $manifest))
    $certs = @(Get-TrustedUpdateCertificates -Config $Config)
    if ($certs.Count -eq 0) { throw 'No trusted update signing certificates are pinned on this endpoint.' }
    foreach ($cert in $certs) {
        if (Test-AgentUpdateSignature -Certificate $cert -Data $manifestBytes -Signature $signature) {
            return "Agent update signature verified with pinned key $keyId."
        }
    }
    throw 'Agent update signature verification failed.'
}

function Assert-TrustedAuthenticodeSigner {
    <#
    Status=Valid alone (checked by the caller before this runs) only proves
    the signature chains to SOME Windows-trusted root -- not specifically
    EndpointOps's own signing certificate. The signer must be one of the
    locally pinned TrustedAuthenticodeThumbprints. An empty list fails
    closed: treating it as "not enforced" would accept any publicly-trusted
    publisher for code that then runs as SYSTEM. Initialize-AgentAuthenticodePin
    fills the list from this agent's own signer at the start of every run, so
    an empty list here means that derivation failed and the message says how
    to recover. Split out so the decision does not need a real Authenticode-signed file on disk.
    #>
    param([object]$Config, [object]$Signature, [string]$What = 'Downloaded agent update')
    $trustedThumbprints = @(Get-AgentListValue $Config.TrustedAuthenticodeThumbprints | ForEach-Object { ([string]$_).Trim().ToUpperInvariant() } | Where-Object { $_ })
    if ($trustedThumbprints.Count -eq 0) { throw "$What refused: no Authenticode signer is pinned on this endpoint (TrustedAuthenticodeThumbprints is empty). Re-run the EndpointOps Standard agent installer on this endpoint to pin the EndpointOps code-signing certificate." }
    $actualThumbprint = ''
    if ($Signature -and $Signature.SignerCertificate) { $actualThumbprint = ([string]$Signature.SignerCertificate.Thumbprint).Trim().ToUpperInvariant() }
    if (-not $actualThumbprint -or $trustedThumbprints -notcontains $actualThumbprint) { throw "$What is Authenticode-signed by an untrusted certificate (thumbprint: $actualThumbprint). Update rejected." }
}

function Invoke-AgentSelfUpdate {
    param([object]$Config,[switch]$Force)
    $result = @{ Attempted=$false; Updated=$false; Failed=$false; Message='No update attempted.'; LatestVersion=''; Sha256=''; SignatureVerified=$false }
    try {
        $body = @{ AgentVersion=$AgentVersion; Platform='Windows'; Force=[bool]$Force }
        $resp = Invoke-AgentApi -Path '/api/agent/update' -Body $body -Config $Config -UseAgentAuth
        $result.Attempted = $true
        $result.LatestVersion = [string]$resp.LatestVersion
        if (-not $resp.UpdateAvailable) { $msg = [string]$resp.Reason; if (-not $msg) { $msg = 'Agent is current.' }; $result.Message = $msg; return $result }
        $bytes = [Convert]::FromBase64String([string]$resp.ContentBase64)
        $tmp = Join-Path $env:TEMP ('EndpointOpsStandardAgent-' + [guid]::NewGuid().ToString() + '.ps1')
        [IO.File]::WriteAllBytes($tmp, $bytes)
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $tmp).Hash.ToLowerInvariant()
        $expected = ([string]$resp.Sha256).ToLowerInvariant()
        if ($hash -ne $expected) { throw "Downloaded agent hash mismatch. Expected $expected but got $hash" }
        $trustMessage = Assert-AgentUpdateTrust -Config $Config -Response $resp -Bytes $bytes -ActualSha256 $hash -Platform 'windows'
        # The scheduled task runs under -ExecutionPolicy AllSigned, so an unsigned or invalidly signed
        # download is refused here rather than breaking the agent on its next scheduled run.
        $authenticode = Get-AuthenticodeSignature -LiteralPath $tmp
        if ($authenticode.Status -ne 'Valid') { throw "Downloaded agent update is not validly Authenticode-signed (status: $($authenticode.Status)); AllSigned execution policy would refuse to run it. Update rejected." }
        Assert-TrustedAuthenticodeSigner -Config $Config -Signature $authenticode
        $target = if ($PSCommandPath) { $PSCommandPath } else { Join-Path (Split-Path -Parent $ConfigPath) 'EndpointOpsStandardAgent.ps1' }
        $backupPath = $target + '.bak'
        $backupOk = $false
        if (Test-Path -LiteralPath $target) { Copy-Item -LiteralPath $target -Destination $backupPath -Force; $backupOk = $true }
        # The manifest and signature are backed up alongside the script, because the rollback has to
        # move all three together.
        $manifestPath = $target + '.manifest.json'
        $sigPath = $target + '.manifest.sig'
        $manifestBackup = $manifestPath + '.bak'
        $sigBackup = $sigPath + '.bak'
        $manifestBackupOk = $false
        $sigBackupOk = $false
        if (Test-Path -LiteralPath $manifestPath) { Copy-Item -LiteralPath $manifestPath -Destination $manifestBackup -Force; $manifestBackupOk = $true }
        if (Test-Path -LiteralPath $sigPath) { Copy-Item -LiteralPath $sigPath -Destination $sigBackup -Force; $sigBackupOk = $true }
        # A partial copy/write below is rolled back automatically so a broken script is never left for
        # the next scheduled run.
        try {
            Copy-Item -LiteralPath $tmp -Destination $target -Force
            # Refresh the installed manifest+signature pair to match the newly installed script, so
            # the startup self-check does not compare against a stale manifest.
            if ($resp.ArtifactTrust -and $resp.ArtifactTrust.Manifest) { ($resp.ArtifactTrust.Manifest | ConvertTo-Json -Depth 10) | Save-JsonAtomic -Path ($target + '.manifest.json') }
            # Written as the Base64 text itself, matching the .manifest.sig format read by
            # Test-InstalledAgentArtifactSignature.
            if ($resp.ArtifactTrust -and $resp.ArtifactTrust.SignatureBase64) { Set-Content -LiteralPath ($target + '.manifest.sig') -Value ([string]$resp.ArtifactTrust.SignatureBase64) -Encoding ascii -NoNewline }
        } catch {
            $copyError = $_.Exception.Message
            if ($backupOk) {
                try {
                    Copy-Item -LiteralPath $backupPath -Destination $target -Force
                    # All three or none: a restored script beside a new manifest is
                    # worse than either version intact, because the startup
                    # self-check then condemns a script that is actually fine.
                    if ($manifestBackupOk) { Copy-Item -LiteralPath $manifestBackup -Destination $manifestPath -Force }
                    elseif (Test-Path -LiteralPath $manifestPath) { Remove-Item -LiteralPath $manifestPath -Force }
                    if ($sigBackupOk) { Copy-Item -LiteralPath $sigBackup -Destination $sigPath -Force }
                    elseif (Test-Path -LiteralPath $sigPath) { Remove-Item -LiteralPath $sigPath -Force }
                    Write-AgentLocalLog ("Self-update failed partway through ({0}); rolled back the script and its manifest/signature pair to the previous agent version from .bak." -f $copyError) 'WARN'
                } catch {
                    Write-AgentLocalLog ("Self-update failed partway through ({0}) AND rollback from .bak also failed: {1}. Agent script on disk may be corrupt/partial, or its manifest may not match it -- manual intervention required." -f $copyError, $_.Exception.Message) 'ERROR'
                }
            } else {
                Write-AgentLocalLog ("Self-update failed partway through ({0}) and no .bak was available to roll back to. Agent script on disk may be corrupt/partial -- manual intervention required." -f $copyError) 'ERROR'
            }
            throw
        } finally {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            # The manifest/sig backups are scratch for the rollback above; the script's own .bak is
            # kept so an admin can restore by hand.
            Remove-Item -LiteralPath $manifestBackup -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $sigBackup -Force -ErrorAction SilentlyContinue
        }
        $result.Updated = $true
        $result.Sha256 = $hash
        $result.SignatureVerified = $true
        $result.Message = "Updated agent script to $($resp.LatestVersion). $trustMessage The new version will run on the next scheduled check-in."
    } catch {
        $result.Message = $_.Exception.Message
        # Reported to the server so a refused update shows up on the endpoint and in the rollout's ring health.
        $result.Failed = $true
    }
    return $result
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

function Assert-AgentInstallRootSecure {
    <#
    Run once per check-in, before the agent trusts anything it reads from its
    install root. A weak root is repaired -- the agent runs as SYSTEM and can --
    and logged as one INFO when the repair held; CRITICAL is logged only when
    the exposure remains after the repair. Returns $true only when
    the root is sound afterwards; the caller withholds the steps that act on
    files from the root (Conform, pinned installs) when it is not.
    #>
    param([string]$Root)
    if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Get-AgentInstallRoot }
    $problems = @(Get-AgentInstallRootAclProblems -Path $Root)
    if ($problems.Count -eq 0) { return $true }

    # A development or test checkout run in place (user profile / OneDrive) cannot be locked down durably:
    # it inherits from the profile, OneDrive resets permissions, and a repair would re-own a user's tree.
    # Do not repair; explain once a day and withhold the steps that trust the folder.
    if (Test-AgentInstallRootIsUserProfilePath -Path $Root) {
        $noticePath = Join-Path $Root '.install-root-notice'
        $recent = $false
        try { $recent = (Test-Path -LiteralPath $noticePath) -and (((Get-Date) - (Get-Item -LiteralPath $noticePath).LastWriteTime).TotalHours -lt 24) } catch { }
        if (-not $recent) {
            Write-AgentLocalLog -Level 'WARN' -Message ("The agent is running from {0}, a user-profile or OneDrive folder, and that folder can be changed by someone other than SYSTEM and Administrators ({1}). Cause: a development or test install run in place; a user folder inherits its permissions from the profile and OneDrive can reset them, so they cannot be locked down here. Conform and pinned installs are withheld because they act on files from this folder. Next step: install the agent to C:\ProgramData\EndpointOpsStandard with Install-EndpointOpsStandardAgent.ps1, which sets that folder up so only SYSTEM and Administrators can change it." -f $Root, ($problems -join '; '))
            try { Set-Content -LiteralPath $noticePath -Value (Get-Date -Format 'o') -ErrorAction Stop } catch { }
        }
        return $false
    }

    $remaining = @(Protect-AgentInstallRoot -Path $Root)
    if ($remaining.Count -eq 0) {
        Write-AgentLocalLog -Level 'INFO' -Message ("Install root {0} was changeable by someone other than SYSTEM and Administrators ({1}); it has been repaired and is now owned by Administrators and writable only by SYSTEM and Administrators. If this endpoint may have been tampered with, review the files in that folder." -f $Root, ($problems -join '; '))
        return $true
    }
    Write-AgentLocalLog -Level 'ERROR' -Message ("CRITICAL: the install root {0} is writable by someone other than SYSTEM and Administrators ({1}) and could NOT be repaired ({2}). Anything in it -- the config, the Conform policy trust file, the broker -- could have been replaced. Conform and pinned installs are withheld this run. Next step: run the agent or installer as SYSTEM or an elevated administrator to fix the folder's owner and permissions, or remove the folder and re-run Install-EndpointOpsStandardAgent.ps1." -f $Root, ($problems -join '; '), ($remaining -join '; '))
    return $false
}

function Test-AgentInstallRootIsUserProfilePath {
    <#
    True when the install root sits under a user profile or a OneDrive folder
    (a development or test checkout run in place) rather than the machine-wide
    ProgramData location the installer creates.
    #>
    param([Parameter(Mandatory)] [string]$Path)
    if ($Path -match '(?i)^[A-Za-z]:\\Users\\[^\\]+(\\|$)') { return $true }
    if ($Path -match '(?i)\\OneDrive[^\\]*(\\|$)') { return $true }
    foreach ($base in @($env:USERPROFILE, $env:OneDrive, $env:OneDriveCommercial, $env:OneDriveConsumer)) {
        if (-not [string]::IsNullOrWhiteSpace($base) -and $Path.StartsWith($base.TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Get-AgentInstallRoot {
    $root = Split-Path -Parent $ConfigPath
    if ([string]::IsNullOrWhiteSpace($root)) { $root = "$env:ProgramData\EndpointOpsStandard" }
    return $root
}

$Script:AgentSingleInstanceMutex = $null

function Get-AgentSingleInstanceMutexName {
    <#
    The same scheme the enterprise agent's Get-UpdaterMutexName already uses, so
    the two modes do not carry two different answers to the same question.

    Global\ rather than Local\ because the runs that actually overlap come
    from different sessions: the scheduled task runs as SYSTEM in session 0
    while an operator- or tray-triggered run arrives from an interactive
    session, and a session-local mutex would let exactly that pair through.

    Keyed on a hash of the machine name, this agent's config path, and the
    tier (-Mode) so two installs pointed at different configs -- or the
    PolicyCheck/Checkin/Telemetry tiers of the same install -- are not
    forced to serialise against each other. The three tiers run as
    independent scheduled tasks specifically so a slow Checkin can't make
    an admin's policy push wait behind it; sharing one mutex across tiers
    would silently reintroduce that wait.
    #>
    param([string]$ConfigPath, [string]$Mode = 'Checkin')
    $seed = "EndpointOpsStandard|$env:COMPUTERNAME|$ConfigPath|$Mode"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($seed)) | ForEach-Object { $_.ToString('x2') }) -join ''
        return "Global\EndpointOpsStandard-$hash"
    } finally {
        $sha.Dispose()
    }
}

function Enter-AgentSingleInstanceLock {
    <#
    One agent run per machine at a time.

    Returns $true when the lock is held, $false when something else already
    holds it. A lock that cannot be created or acquired for any other reason
    returns $true and says so in the log: not being able to take a lock is
    not a reason to stop patching an endpoint, so this fails open.
    #>
    param([string]$ConfigPath, [string]$Mode = 'Checkin')
    $mutex = $null
    try {
        $mutex = New-Object System.Threading.Mutex($false, (Get-AgentSingleInstanceMutexName -ConfigPath $ConfigPath -Mode $Mode))
    } catch {
        try { Write-AgentLocalLog ("Could not create the single-instance lock ({0}); continuing without it." -f $_.Exception.Message) 'WARN' } catch { }
        return $true
    }
    $held = $false
    try {
        $held = $mutex.WaitOne(0, $false)
    } catch [System.Threading.AbandonedMutexException] {
        # The previous holder died without releasing it while this process already had a handle open
        # on the mutex. WaitOne throws here but the lock is ours, and what it guarded is only a
        # half-finished run, so take it.
        # A lone holder being killed leaves nothing behind, since a named mutex is destroyed when its
        # last handle closes; this case needs an overlapping handle.
        $held = $true
    } catch {
        try { Write-AgentLocalLog ("Could not acquire the single-instance lock ({0}); continuing without it." -f $_.Exception.Message) 'WARN' } catch { }
        try { $mutex.Dispose() } catch { }
        return $true
    }
    if (-not $held) {
        try { $mutex.Dispose() } catch { }
        return $false
    }
    # Kept in script scope so it is not collected mid-run. It is never
    # released explicitly: Windows releases a mutex when its owning process
    # exits, which covers every exit path this script has -- including the
    # trap's exit 1 and the self-uninstall path's exit 0.
    $Script:AgentSingleInstanceMutex = $mutex
    return $true
}

function Test-AgentRunInFlight {
    <#
    True when the local status file says a genuine agent run is in progress
    and started recently enough to still be plausible.

    This is what separates an ordinary overlap -- a manual run racing the
    scheduled one, where the work IS happening, just in the other process --
    from a single-instance lock held by something that is not an agent run
    at all. The second case has to be reported rather than skipped quietly:
    the mutex name is derivable from the machine name and the config path,
    so anything able to hold it could otherwise silence this endpoint
    indefinitely while it kept looking healthy.

    Default age bound matches the scheduled task's own ExecutionTimeLimit --
    past that, Task Scheduler would have killed the run anyway, so a status
    file still claiming it is in flight is stale rather than true.
    #>
    param([int]$MaxAgeMinutes = 240)
    try {
        $path = Join-Path (Join-Path (Get-AgentInstallRoot) 'State') 'current-status.json'
        if (-not (Test-Path -LiteralPath $path)) { return $false }
        $status = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not $status) { return $false }
        if (-not (Test-AgentObjectProperty -Object $status -Name 'CurrentlyRunning')) { return $false }
        if (-not [bool]$status.CurrentlyRunning) { return $false }
        $started = [datetime]::MinValue
        if (-not [datetime]::TryParse([string]$status.LastRunStart, [ref]$started)) { return $false }
        return (((Get-Date) - $started).TotalMinutes -le $MaxAgeMinutes)
    } catch {
        return $false
    }
}

# ---- tier-cadence-begin ----
# PolicyCheck acts on what it finds, and the server can set each tier's
# interval. Both are bounded here because both are driven by server-supplied
# values: a digest that is not 64 lowercase hex is "no information", and an
# interval that is not a whole number is ignored so the endpoint keeps the one
# it already has. Nothing from the server is ever interpolated as text into a
# scheduled task -- only a clamped integer.
$Script:TierIntervalFloorSeconds = 30
$Script:TierIntervalCeilingSeconds = 7 * 24 * 3600
# Task Scheduler cannot repeat a trigger more often than once a minute, so on
# Windows the effective floor is 60 s even though the contract floor is 30 s.
$Script:TierScheduleFloorSeconds = 60
$Script:PolicyEscalationMinGapSeconds = 120
$Script:PolicySnapshot = $null
$Script:PolicyCheckMutex = $null
$Script:TierScheduledTasks = [ordered]@{
    PolicyCheckIntervalSeconds = @{ Name = 'EndpointOpsStandardAgent-PolicyCheck'; RandomDelaySeconds = 120 }
    CheckInIntervalSeconds     = @{ Name = 'EndpointOpsStandardAgent'; RandomDelaySeconds = 300 }
    TelemetryIntervalSeconds   = @{ Name = 'EndpointOpsStandardAgent-Telemetry'; RandomDelaySeconds = 300 }
}

function Get-AgentField {
    # Test-AgentObjectProperty reads PSObject.Properties, which an ordered dictionary (the PolicyCheck
    # state) does not expose, so both shapes are handled here.
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $null
    }
    if (Test-AgentObjectProperty -Object $Object -Name $Name) { return $Object.PSObject.Properties[$Name].Value }
    return $null
}

function ConvertTo-AgentDigest {
    param($Value)
    if ($Value -is [string] -and $Value -cmatch '^[0-9a-f]{64}$') { return $Value }
    return ''
}

function ConvertTo-AgentTierInterval {
    param($Value)
    if ($null -eq $Value -or $Value -is [bool]) { return $null }
    if (-not ($Value -is [int] -or $Value -is [long])) { return $null }
    return [int][Math]::Max([long]$Script:TierIntervalFloorSeconds, [Math]::Min([long]$Script:TierIntervalCeilingSeconds, [long]$Value))
}

function Get-PolicyEscalationDecision {
    <#
    Escalation means "run the full Checkin now", never a lighter private path,
    so every check a Checkin makes still applies. Reasons: unchanged / seed
    (the caller records the digests as acted on), escalate-policy,
    escalate-jobs, throttled, invalid.
    #>
    param($Response, $State, [long]$NowEpoch)
    if ($null -eq $Response -or $null -eq $State) { return [pscustomobject]@{ Escalate = $false; Reason = 'invalid' } }
    $policy = ConvertTo-AgentDigest (Get-AgentField $Response 'PolicyDigest')
    $jobs = ConvertTo-AgentDigest (Get-AgentField $Response 'JobsDigest')
    if (-not $policy) { return [pscustomobject]@{ Escalate = $false; Reason = 'invalid' } }
    $actedPolicy = ConvertTo-AgentDigest (Get-AgentField $State 'ActedPolicyDigest')
    $actedJobs = ConvertTo-AgentDigest (Get-AgentField $State 'ActedJobsDigest')
    $last = Get-AgentField $State 'LastEscalationEpoch'
    if (-not $actedPolicy) { return [pscustomobject]@{ Escalate = $false; Reason = 'seed' } }
    if ($policy -ne $actedPolicy) { $reason = 'escalate-policy' }
    elseif ($jobs -and $jobs -ne $actedJobs) { $reason = 'escalate-jobs' }
    else { return [pscustomobject]@{ Escalate = $false; Reason = 'unchanged' } }
    if (($last -is [int] -or $last -is [long] -or $last -is [double]) -and ($NowEpoch - [long]$last) -ge 0 -and ($NowEpoch - [long]$last) -lt $Script:PolicyEscalationMinGapSeconds) {
        return [pscustomobject]@{ Escalate = $false; Reason = 'throttled' }
    }
    return [pscustomobject]@{ Escalate = $true; Reason = $reason }
}

function Get-PolicyCheckStatePath {
    return (Join-Path (Join-Path (Get-AgentInstallRoot) 'State') 'policy-check-state.json')
}

function Read-PolicyCheckState {
    $state = [ordered]@{}
    $path = Get-PolicyCheckStatePath
    if (-not (Test-Path -LiteralPath $path)) { return $state }
    try {
        $loaded = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($loaded) { foreach ($property in $loaded.PSObject.Properties) { $state[$property.Name] = $property.Value } }
    } catch { $state = [ordered]@{} }
    return $state
}

function Write-PolicyCheckState {
    param($State)
    $path = Get-PolicyCheckStatePath
    try {
        $State | ConvertTo-Json -Depth 4 | Save-JsonAtomic -Path $path
        try { Protect-AgentConfigFile -Path $path } catch { }
    } catch {
        try { Write-AgentLocalLog ("Could not save the PolicyCheck state: {0}" -f $_.Exception.Message) 'WARN' } catch { }
    }
}

function Set-AgentActedDigests {
    param($State, $Response)
    $policy = ConvertTo-AgentDigest (Get-AgentField $Response 'PolicyDigest')
    if (-not $policy) { return }
    $State['ActedPolicyDigest'] = $policy
    $State['ActedJobsDigest'] = ConvertTo-AgentDigest (Get-AgentField $Response 'JobsDigest')
    $State['PolicyDigest'] = $policy
    $State['JobsPending'] = [bool](Get-AgentField $Response 'JobsPending')
}

function Set-AgentTierSchedule {
    param([string]$TaskName, [int]$Seconds, [int]$RandomDelaySeconds)
    $interval = [Math]::Max($Script:TierScheduleFloorSeconds, $Seconds)
    $delay = [Math]::Min($RandomDelaySeconds, [int]($interval / 4))
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Seconds $interval) -RandomDelay (New-TimeSpan -Seconds $delay)
    Set-ScheduledTask -TaskName $TaskName -TaskPath '\EndpointOps\' -Trigger $trigger -ErrorAction Stop | Out-Null
}

function Set-AgentTierIntervals {
    <#
    Rewrites the trigger of each tier whose server-delivered interval differs
    from the one last applied. An interval that is malformed, or that could not
    be applied, leaves the tier on the schedule it already has and stays out of
    the applied map so it is retried.
    #>
    param($Response, $State)
    $applied = [ordered]@{}
    $previous = Get-AgentField $State 'AppliedIntervals'
    if ($null -ne $previous) {
        if ($previous -is [System.Collections.IDictionary]) { foreach ($name in $previous.Keys) { $applied[[string]$name] = $previous[$name] } }
        else { foreach ($property in $previous.PSObject.Properties) { $applied[$property.Name] = $property.Value } }
    }
    foreach ($key in @($Script:TierScheduledTasks.Keys)) {
        $seconds = ConvertTo-AgentTierInterval (Get-AgentField $Response $key)
        if ($null -eq $seconds) { continue }
        if ($applied.Contains($key) -and [int]$applied[$key] -eq $seconds) { continue }
        $task = $Script:TierScheduledTasks[$key]
        try {
            Set-AgentTierSchedule -TaskName $task.Name -Seconds $seconds -RandomDelaySeconds $task.RandomDelaySeconds
            $applied[$key] = $seconds
        } catch {
            try { Write-AgentLocalLog ("Could not apply {0}={1} to scheduled task {2}: {3}" -f $key, $seconds, $task.Name, $_.Exception.Message) 'WARN' } catch { }
        }
    }
    $State['AppliedIntervals'] = [pscustomobject]$applied
}

function Get-AgentPolicySnapshot {
    param($Config)
    if (-not $Config.AgentId -or -not $Config.AgentSecret) { return $null }
    try {
        return (Invoke-AgentApi -Path '/api/agent/policy-check' -Body @{ AgentVersion = $AgentVersion; Platform = 'Windows' } -Config $Config -UseAgentAuth -SkipMtls)
    } catch { return $null }
}

function Complete-PolicyCheckState {
    <#
    Called once a Checkin has run to completion. Only now are the digests the
    run started from recorded as acted on, so a run that failed halfway is
    retried by the next PolicyCheck instead of being forgotten.
    #>
    param($Snapshot)
    if ($null -eq $Snapshot) { return }
    try {
        $state = Read-PolicyCheckState
        Set-AgentActedDigests -State $state -Response $Snapshot
        Set-AgentTierIntervals -Response $Snapshot -State $state
        $state['LastCheckedAt'] = (Get-Date).ToString('o')
        Write-PolicyCheckState -State $state
    } catch {
        try { Write-AgentLocalLog ("Could not record the policy state after Checkin: {0}" -f $_.Exception.Message) 'WARN' } catch { }
    }
}
# ---- tier-cadence-end ----

function Set-AgentBackgroundPriority {
    <#
    This is unattended maintenance competing with whoever is at the keyboard,
    so it should lose that race.

    BelowNormal rather than Idle or PROCESS_MODE_BACKGROUND_BEGIN: background mode also throttles
    I/O priority, which on a busy endpoint can stretch a mirrored installer download past the 600s
    read timeout its socket is already holding.
    #>
    try {
        [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal
    } catch {
        try { Write-AgentLocalLog ("Could not lower the agent process priority ({0}); continuing at normal priority." -f $_.Exception.Message) 'WARN' } catch { }
    }
}

function Test-StandardRebootPending {
    # The two component-servicing signals that mean an installed update is
    # waiting on a restart. PendingFileRenameOperations is left out on purpose:
    # ordinary installers set it constantly. Any read failure resolves to $false,
    # because the tray warns the user from this value and an unknown state must
    # never produce a warning. Same two keys as the request processor's check,
    # so the tray and the restart-after-postpone-limit logic agree.
    try {
        foreach ($key in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) {
            if (Test-Path -LiteralPath $key) { return $true }
        }
    } catch { }
    return $false
}

function Get-AgentFailureCause {
    # Plain-language cause and next step for the tray card. The wording follows the Bridge cause vocabulary; {help} is
    # filled in by the tray, which knows whether a service desk is configured.
    param([string]$Message)
    $table = @(
        @{ Pattern = 'authenticode|not validly .*signed|signature .*(could not|was not|did not)|manifest signature'; Cause = 'A file EndpointOps downloaded did not pass its safety check, so it was not used.'; Next = 'Nothing unsigned was run. Your IT team needs to update the EndpointOps server; {help}.' },
        @{ Pattern = 'execution ticket has already been used|tickets? (is|are) single-use'; Cause = 'A change was refused because its permission had already been used.'; Next = 'Nothing was changed. This clears by itself at the next check-in. If it keeps happening, {help}.' },
        @{ Pattern = 'trust relationship|SSL/TLS|SecureChannelFailure|certificate'; Cause = "This computer does not trust the EndpointOps server's certificate."; Next = 'Your IT team needs to re-enrol this computer; {help}.' },
        @{ Pattern = 'could not be resolved|no such host|name or service not known|temporary failure in name resolution|nodename nor servname|name resolution'; Cause = "This computer could not look up the EndpointOps server's name."; Next = 'Check your network or VPN, then use Check in now. If it keeps failing, {help}.' },
        @{ Pattern = 'unable to connect|actively refused|timed out|timeout|unreachable|connection refused|no route to host'; Cause = 'This computer could not connect to the EndpointOps server.'; Next = 'Check your network, VPN or firewall, then use Check in now. If it keeps failing, {help}.' }
    )
    foreach ($row in $table) {
        if ($Message -match $row.Pattern) { return [pscustomobject]@{ Cause = $row.Cause; Next = $row.Next } }
    }
    return [pscustomobject]@{ Cause = 'The last run stopped before it finished.'; Next = 'EndpointOps will try again at the next scheduled check-in. If it keeps failing, {help}.' }
}

function Write-AgentLocalStatus {
    param([object]$Config,[string]$StartedAt,[string]$Result='Success',[int]$ExitCode=0,[string]$Message='',[switch]$CurrentlyRunning,[object]$Summary=$null)
    try {
        $installRoot = Get-AgentInstallRoot
        $stateDir = Join-Path $installRoot 'State'
        if (-not (Test-Path -LiteralPath $stateDir)) { New-Item -Path $stateDir -ItemType Directory -Force | Out-Null }
        $path = Join-Path $stateDir 'current-status.json'
        $lastSuccess = ''
        $compliance = $null
        if (Test-Path -LiteralPath $path) {
            try {
                $previous = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($previous -and (Test-AgentObjectProperty -Object $previous -Name 'LastSuccessfulUpdateAt')) { $lastSuccess = [string]$previous.LastSuccessfulUpdateAt }
                if ($previous -and (Test-AgentObjectProperty -Object $previous -Name 'Compliance')) { $compliance = $previous.Compliance }
            } catch { $lastSuccess = '' }
        }
        $now = (Get-Date).ToString('o')
        if ($Result -eq 'Success') { $lastSuccess = $now }
        if ($null -ne $Summary) {
            $compliance = [ordered]@{
                OverallCompliant = [bool]$Summary.OverallCompliant
                NonCompliantResultCount = [int]$Summary.NonCompliantResultCount
                MissingSoftwareCount = [int]$Summary.MissingSoftwareCount
            }
        }
        $failure = if ($Result -eq 'Failed') { Get-AgentFailureCause -Message $Message } else { $null }
        $status = [ordered]@{
            ComputerName = $env:COMPUTERNAME
            ToolkitVersion = $AgentVersion
            AgentVersion = $AgentVersion
            LastRunStart = $StartedAt
            # A run still in flight has no end time and no exit code yet.
            # Both the Core and the Tray read this file, and a row that
            # looks finished is worse than one that plainly says it isn't.
            LastRunEnd = if ($CurrentlyRunning) { '' } else { $now }
            LastExitCode = if ($CurrentlyRunning) { '' } else { $ExitCode }
            LastResult = $Result
            LastSuccessfulUpdateAt = $lastSuccess
            RebootRequired = [bool](Test-StandardRebootPending)
            CurrentlyRunning = [bool]$CurrentlyRunning
            DeferredUntil = ''
            NextScheduledRun = ''
            StatusSource = 'EndpointOpsStandardAgent'
            StandardAgent = $true
            ServerUrl = [string]$Config.ServerUrl
            Message = $Message
            FailureCause = $(if ($failure) { $failure.Cause } else { '' })
            FailureNext = $(if ($failure) { $failure.Next } else { '' })
            Compliance = $compliance
            UpdatedAt = $now
        }
        $status | ConvertTo-Json -Depth 8 | Save-JsonAtomic -Path $path
        try {
            $users = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-545'
            $acl = Get-Acl -LiteralPath $stateDir
            $rights = [System.Security.AccessControl.FileSystemRights]'ReadAndExecute,ListDirectory,Read'
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($users,$rights,[System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',[System.Security.AccessControl.PropagationFlags]'None',[System.Security.AccessControl.AccessControlType]::Allow)))
            Set-Acl -LiteralPath $stateDir -AclObject $acl
        } catch { }
    } catch { }
}

function Copy-ReadableFileForUsers {
    param([Parameter(Mandatory)][string]$Path)
    try {
        $users = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-545'
        $acl = Get-Acl -LiteralPath $Path
        $rights = [System.Security.AccessControl.FileSystemRights]'ReadAndExecute,Read'
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($users,$rights,[System.Security.AccessControl.InheritanceFlags]'None',[System.Security.AccessControl.PropagationFlags]'None',[System.Security.AccessControl.AccessControlType]::Allow)))
        Set-Acl -LiteralPath $Path -AclObject $acl
    } catch { }
}



function Write-AgentLocalLog {
    param([string]$Message,[string]$Level='INFO')
    try {
        $root = Get-AgentInstallRoot
        $logDir = Join-Path $root 'Logs'
        if (-not (Test-Path -LiteralPath $logDir)) { New-Item -Path $logDir -ItemType Directory -Force | Out-Null }
        Add-Content -LiteralPath (Join-Path $logDir 'EndpointOpsStandardAgent.log') -Encoding UTF8 -Value ('{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),$Level,$Message)
    } catch { }
}

function Set-ReadableDirectoryForUsers {
    param([Parameter(Mandatory)][string]$Path)
    try {
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
        $users = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-545'
        $acl = Get-Acl -LiteralPath $Path
        $rights = [System.Security.AccessControl.FileSystemRights]'ReadAndExecute,ListDirectory,Read'
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($users,$rights,[System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',[System.Security.AccessControl.PropagationFlags]'None',[System.Security.AccessControl.AccessControlType]::Allow)))
        Set-Acl -LiteralPath $Path -AclObject $acl
    } catch { }
}

function Normalize-TrayTaskPath {
    param([string]$TaskPath)
    if ([string]::IsNullOrWhiteSpace($TaskPath)) { $TaskPath = '\EndpointOps\' }
    if ($TaskPath -eq '\YourOrg\' -or $TaskPath -eq 'YourOrg' -or $TaskPath -eq '\YourOrg') { $TaskPath = '\EndpointOps\' }
    if (-not $TaskPath.StartsWith('\')) { $TaskPath = '\' + $TaskPath }
    if (-not $TaskPath.EndsWith('\')) { $TaskPath = $TaskPath + '\' }
    return $TaskPath
}

function Convert-CommandLineArgument {
    # CommandLineToArgvW merges a run of backslashes immediately preceding the closing quote with that
    # quote, so a value ending in '\' (a directory path, say) would escape the quote instead of
    # terminating it.
    # The Win32 rule: backslashes are literal except where a run of them precedes a double-quote,
    # where each must be doubled. So double the run in front of any embedded quote, and double a
    # trailing run before appending the closing quote.
    param([Parameter(Mandatory)][string]$Value)
    $escaped = [regex]::Replace($Value, '(\\*)"', { param($m) ($m.Groups[1].Value * 2) + '\"' })
    $escaped = [regex]::Replace($escaped, '(\\+)$', { param($m) $m.Groups[1].Value * 2 })
    return '"' + $escaped + '"'
}

function New-TrayLaunchArguments {
    # UseExecutionPolicyBypass defaults to $false: the tray/user-prompt scripts are
    # Authenticode-signed and launched under -ExecutionPolicy AllSigned, matching the main agent's
    # task. Bypass is an explicit opt-out for lab/debugging.
    param([Parameter(Mandatory)][string]$TrayScriptPath,[Parameter(Mandatory)][string]$TrayConfigPath,[bool]$UseExecutionPolicyBypass=$false)
    $argsList = New-Object System.Collections.Generic.List[string]
    [void]$argsList.Add('-NoProfile')
    [void]$argsList.Add('-Sta')
    [void]$argsList.Add('-ExecutionPolicy')
    [void]$argsList.Add($(if ($UseExecutionPolicyBypass) { 'Bypass' } else { 'AllSigned' }))
    [void]$argsList.Add('-WindowStyle'); [void]$argsList.Add('Hidden')
    [void]$argsList.Add('-File'); [void]$argsList.Add((Convert-CommandLineArgument -Value $TrayScriptPath))
    [void]$argsList.Add('-ConfigPath'); [void]$argsList.Add((Convert-CommandLineArgument -Value $TrayConfigPath))
    return ($argsList -join ' ')
}

function New-HiddenLaunchStub {
    # Scheduled tasks, Run keys, and Startup shortcuts that directly target
    # powershell.exe still get a visible console window on Windows 11, because
    # -WindowStyle Hidden is a hint to PowerShell's own host and is not honored
    # once the OS routes the new console through Windows Terminal (the default
    # terminal host). WScript.Shell.Run's window-style parameter is honored at
    # process-creation time regardless of console host, so route every
    # persistent launcher through a tiny generated .vbs stub instead of
    # targeting powershell.exe directly.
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
    Copy-ReadableFileForUsers -Path $StubPath
    return $StubPath
}

function Set-TrayRunKeyFallback {
    param([Parameter(Mandatory)][string]$PowerShellExe,[Parameter(Mandatory)][string]$Arguments)
    $result = @{ Installed=$false; Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'; Name='EndpointOpsTray'; Message='' }
    try {
        $key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
        if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
        $value = ('"{0}" {1}' -f $PowerShellExe,$Arguments)
        Set-ItemProperty -LiteralPath $key -Name 'EndpointOpsTray' -Value $value -Type String -Force
        $result.Installed = $true
        $result.Message = 'HKLM Run fallback installed for next user logon.'
    } catch {
        $result.Message = $_.Exception.Message
    }
    return $result
}

function Remove-TrayRunKeyFallback {
    $result = @{ Removed=$false; Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'; Name='EndpointOpsTray'; Message='' }
    try {
        $key = $result.Path
        if (-not (Test-Path -LiteralPath $key)) {
            $result.Removed = $true
            $result.Message = 'HKLM Run fallback key does not exist.'
            return $result
        }
        $existing = Get-ItemProperty -LiteralPath $key -Name $result.Name -ErrorAction SilentlyContinue
        if ($null -eq $existing) {
            $result.Removed = $true
            $result.Message = 'HKLM Run fallback was already absent.'
            return $result
        }
        Remove-ItemProperty -LiteralPath $key -Name $result.Name -ErrorAction Stop
        $result.Removed = $true
        $result.Message = 'HKLM Run fallback removed because the tray scheduled task is the active launcher.'
    } catch {
        $result.Message = $_.Exception.Message
    }
    return $result
}

function Register-TrayScheduledTaskRobust {
    param([Parameter(Mandatory)][string]$TaskPath,[Parameter(Mandatory)][string]$TaskName,[Parameter(Mandatory)][string]$PowerShellExe,[Parameter(Mandatory)][string]$Arguments,[Parameter(Mandatory)][string]$WorkingDirectory)
    $result = @{ Registered=$false; Method=''; Message=''; Errors=@() }
    try {
        $action = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $Arguments -WorkingDirectory $WorkingDirectory
        $trigger = New-ScheduledTaskTrigger -AtLogOn
        $principal = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
        $settings = New-ScheduledTaskSettingsSet -Compatibility Win8 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Days 30)
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'EndpointOps Standard tray companion. Runs limited in the user session and displays endpoint status.' -Force -ErrorAction Stop | Out-Null
        $result.Registered = $true; $result.Method = 'PowerShell ScheduledTasks group SID'; $result.Message = "Registered $TaskPath$TaskName using BUILTIN\\Users SID."
        return $result
    } catch { $result.Errors += ('PowerShell SID registration failed: ' + $_.Exception.Message) }
    try {
        $action = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $Arguments -WorkingDirectory $WorkingDirectory
        $trigger = New-ScheduledTaskTrigger -AtLogOn
        $principal = New-ScheduledTaskPrincipal -GroupId 'BUILTIN\Users' -RunLevel Limited
        $settings = New-ScheduledTaskSettingsSet -Compatibility Win8 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Days 30)
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'EndpointOps Standard tray companion. Runs limited in the user session and displays endpoint status.' -Force -ErrorAction Stop | Out-Null
        $result.Registered = $true; $result.Method = 'PowerShell ScheduledTasks BUILTIN\\Users'; $result.Message = "Registered $TaskPath$TaskName using BUILTIN\\Users."
        return $result
    } catch { $result.Errors += ('PowerShell BUILTIN\\Users registration failed: ' + $_.Exception.Message) }
    try {
        $tn = $TaskPath + $TaskName
        $tr = ('"{0}" {1}' -f $PowerShellExe,$Arguments)
        $output = & schtasks.exe /Create /TN $tn /SC ONLOGON /TR $tr /RL LIMITED /F 2>&1
        if ($LASTEXITCODE -eq 0) {
            $result.Registered = $true; $result.Method = 'schtasks.exe ONLOGON'; $result.Message = (($output | Out-String).Trim())
            return $result
        }
        $result.Errors += ('schtasks.exe failed: ' + (($output | Out-String).Trim()))
    } catch { $result.Errors += ('schtasks.exe exception: ' + $_.Exception.Message) }
    $result.Message = ($result.Errors -join ' | ')
    return $result
}

function Register-PromptRequestProcessorTask {
    # Runs as SYSTEM (needs to write HKLM:\Software\Policies\EndpointOps and
    # trigger the real update task), unlike the tray/prompt tasks above which
    # run limited in the user session. The prompt/tray scripts already try to
    # start this task on-demand right after a user choice (best-effort -- a
    # standard user session can't always start a SYSTEM task); the periodic
    # trigger here is the safety net that guarantees a queued request is
    # eventually consumed even when that on-demand start fails.
    param([Parameter(Mandatory)][string]$TaskPath,[Parameter(Mandatory)][string]$TaskName,[Parameter(Mandatory)][string]$ScriptPath,[Parameter(Mandatory)][string]$TrayConfigPath,[string]$ExecutionPolicy = 'AllSigned')
    $result = @{ Registered=$false; Message='' }
    try {
        Import-Module ScheduledTasks -ErrorAction Stop
        $argument = "-NoProfile -ExecutionPolicy $ExecutionPolicy -File `"$ScriptPath`" -ConfigPath `"$TrayConfigPath`""
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $argument
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Minutes 15)
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -Compatibility Win8 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'EndpointOps elevated request processor. Consumes queued Update/Postpone/Pick-Date-and-Time choices and commits protected policy state.' -Force -ErrorAction Stop | Out-Null
        $result.Registered = $true
        $result.Message = "Registered $TaskPath$TaskName as SYSTEM."
    } catch {
        $result.Message = "Could not register $TaskPath$TaskName`: $($_.Exception.Message)"
        Write-AgentLocalLog $result.Message 'WARN'
    }
    return $result
}

function Save-TrayDeploymentStatus {
    param([Parameter(Mandatory)]$Result)
    try {
        $root = Get-AgentInstallRoot
        $stateDir = Join-Path $root 'State'
        if (-not (Test-Path -LiteralPath $stateDir)) { New-Item -Path $stateDir -ItemType Directory -Force | Out-Null }
        $Result | ConvertTo-Json -Depth 12 | Save-JsonAtomic -Path (Join-Path $stateDir 'tray-deployment-last.json')
        Set-ReadableDirectoryForUsers -Path $stateDir
    } catch { }
}

function New-TrayStartupShortcut {
    param([Parameter(Mandatory)][string]$ShortcutPath,[Parameter(Mandatory)][string]$PowerShellExe,[Parameter(Mandatory)][string]$Arguments,[Parameter(Mandatory)][string]$WorkingDirectory)
    try {
        $shortcutDir = Split-Path -Parent $ShortcutPath
        if (-not (Test-Path -LiteralPath $shortcutDir)) { New-Item -Path $shortcutDir -ItemType Directory -Force | Out-Null }
        $wsh = New-Object -ComObject WScript.Shell
        $shortcut = $wsh.CreateShortcut($ShortcutPath)
        $shortcut.TargetPath = $PowerShellExe
        $shortcut.Arguments = $Arguments
        $shortcut.WorkingDirectory = $WorkingDirectory
        $shortcut.Description = 'EndpointOps Tray Companion'
        $shortcut.Save()
        Copy-ReadableFileForUsers -Path $ShortcutPath
        return $true
    } catch {
        return $false
    }
}

function Remove-TrayStartupShortcut {
    param([Parameter(Mandatory)][string]$ShortcutPath)
    $result = @{ Removed=$false; Path=$ShortcutPath; Message='' }
    try {
        if (-not (Test-Path -LiteralPath $ShortcutPath)) {
            $result.Removed = $true
            $result.Message = 'Tray startup shortcut was already absent.'
            return $result
        }
        Remove-Item -LiteralPath $ShortcutPath -Force -ErrorAction Stop
        $result.Removed = $true
        $result.Message = 'Tray startup shortcut removed because the scheduled task is the active launcher.'
    } catch {
        $result.Message = $_.Exception.Message
    }
    return $result
}

function Get-TrayTaskInfoSafe {
    param([string]$TaskPath,[string]$TaskName)
    $info = @{ Exists=$false; State='Unknown'; LastTaskResult=''; LastRunTime=''; NextRunTime='' }
    try {
        $task = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop
        $info.Exists = $true
        $info.State = [string]$task.State
        try {
            $taskInfo = $task | Get-ScheduledTaskInfo -ErrorAction Stop
            $info.LastTaskResult = [string]$taskInfo.LastTaskResult
            if ($taskInfo.LastRunTime) { $info.LastRunTime = ([datetime]$taskInfo.LastRunTime).ToString('o') }
            if ($taskInfo.NextRunTime) { $info.NextRunTime = ([datetime]$taskInfo.NextRunTime).ToString('o') }
        } catch { }
    } catch { }
    return $info
}


function Save-AgentArtifactFromApi {
    param([object]$Config,[string]$Path,[string]$DestinationPath,[hashtable]$Body)
    $result = @{ Saved=$false; Message=''; Sha256=''; Version=''; Source=$Path }
    try {
        $payload = Invoke-AgentApi -Path $Path -Body $Body -Config $Config -UseAgentAuth
        if (-not $payload -or -not [bool]$payload.ok) { throw "Artifact API returned ok=false." }
        if ((Test-AgentObjectProperty -Object $payload -Name 'Available') -and -not [bool]$payload.Available) { throw ([string]($payload.Reason | Out-String)).Trim() }
        if (-not (Test-AgentObjectProperty -Object $payload -Name 'ContentBase64') -or [string]::IsNullOrWhiteSpace([string]$payload.ContentBase64)) { throw 'Artifact API did not return ContentBase64.' }
        $bytes = [Convert]::FromBase64String([string]$payload.ContentBase64)
        [System.IO.File]::WriteAllBytes($DestinationPath, $bytes)
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $DestinationPath).Hash.ToLowerInvariant()
        if ((Test-AgentObjectProperty -Object $payload -Name 'Sha256') -and -not [string]::IsNullOrWhiteSpace([string]$payload.Sha256)) {
            $expected = ([string]$payload.Sha256).ToLowerInvariant()
            if ($actual -ne $expected) { throw "Artifact hash mismatch. Expected $expected but got $actual" }
            $result.Sha256 = $expected
        } else { $result.Sha256 = $actual }
        if (Test-AgentObjectProperty -Object $payload -Name 'Version') { $result.Version = [string]$payload.Version }
        $result.Saved = $true
        $result.Message = "Downloaded artifact from $Path."
    } catch {
        $result.Message = $_.Exception.Message
    }
    return $result
}

function Resolve-AgentServerOriginUrl {
    # A script URL in a server response may be relative to the server, or absolute only when it points
    # at the server's own origin (scheme, host and port). Anything else is refused: there is no reason
    # to fetch from a host the endpoint was never enrolled with.
    param([object]$Config,[string]$Url)
    $base = ([string]$Config.ServerUrl).TrimEnd('/')
    if ($Url -match '^https?://') {
        try {
            $want = [System.Uri]$base
            $got = [System.Uri]$Url
        } catch { throw "Script URL '$Url' could not be parsed." }
        if ($got.Scheme -ne $want.Scheme -or $got.Host -ne $want.Host -or $got.Port -ne $want.Port) {
            throw "Script URL '$Url' is not on the server this endpoint enrolled with ($base)."
        }
        return $Url
    }
    return ($base + '/' + $Url.TrimStart('/'))
}

function Save-AgentStaticArtifact {
    param([object]$Config,[string]$RelativePath,[string]$DestinationPath)
    $result = @{ Saved=$false; Message=''; Source=''; Sha256='' }
    try {
        $uri = Resolve-AgentServerOriginUrl -Config $Config -Url $RelativePath
        Set-AgentServerCertValidation -Config $Config
        $client = New-Object System.Net.WebClient
        $client.DownloadFile($uri, $DestinationPath)
        $result.Saved = $true
        $result.Source = $uri
        $result.Sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $DestinationPath).Hash.ToLowerInvariant()
        $result.Message = "Downloaded artifact from $uri."
    } catch {
        $result.Message = $_.Exception.Message
    }
    return $result
}

# --- Update Proxy / Cache ---
# Settings arrive via the check-in response's UpdateProxyCache field rather than local agent config.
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

function Test-ProxyDestinationIpDisallowed {
    <#
    A compromised trusted route-selection signer could otherwise point the fleet at a
    never-legitimate destination: cloud metadata (link-local), loopback, multicast, or an
    IANA-reserved/documentation range. RFC1918 private-LAN ranges are not rejected, because a site
    cache node usually sits on the local private network.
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
    Same validation as Test-UpdateProxyUrlAllowed, but also returns the specific resolved IP that
    was checked.

    A caller that validates a URL and then connects via Invoke-WebRequest lets .NET resolve the
    hostname again, independently: an attacker controlling DNS (a short or zero-TTL record) can
    answer this check with a benign IP and the later resolution with a disallowed one. Callers that
    go on to make a real connection must connect to the IP this function returns directly (see
    Invoke-IpPinnedProxyRequest) rather than let Invoke-WebRequest re-resolve the hostname.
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

function Copy-HttpBodyToStream {
    <#
    Streams an HTTP response body off the live socket straight into $Target, so peak memory is one
    80KB buffer no matter how big the body is.

    Chunked bodies are decoded as they stream rather than from a fully materialised string.

    $Prefetched carries the bytes already pulled off the socket while reading the headers (the first
    read nearly always overshoots the header terminator); they are consumed before the socket is
    touched again. That buffer is only ever read from here, never written to.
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
    Makes an HTTP(S) GET connecting directly to $ResolvedIp instead of letting Invoke-WebRequest
    re-resolve the URL's hostname at connect time; see Test-UpdateProxyUrlAllowedResolved for why.
    Windows PowerShell 5.1 / .NET Framework's HttpWebRequest has no supported hook to pin the remote
    connection IP while still controlling SNI/Host, so this uses a raw TcpClient connected to the
    literal IP, wrapped in SslStream.AuthenticateAsClient($uri.Host). SNI and certificate-name
    validation are driven by that hostname parameter, independent of which IP the socket connected
    to, so HTTPS behaves like a normal connection. Reuses the EndpointOpsCertValidator pin/trust-all
    logic Set-UpdateProxyCertValidation uses, passed directly to SslStream's constructor instead of
    via the process-wide ServicePointManager callback, so it is scoped to this one connection.
    #>
    param(
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][string]$ResolvedIp,
        [hashtable]$Headers = @{},
        [int]$TimeoutSec = 15,
        [string]$PinSha256 = '',
        [bool]$AllowInsecureTls = $false,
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
            $pin = $PinSha256.Trim().ToLowerInvariant()
            [EndpointOpsCertValidator]::PinSha256 = $pin
            [EndpointOpsCertValidator]::TrustAll = ($AllowInsecureTls -and -not $pin)
            $validationCallback = [Delegate]::CreateDelegate([System.Net.Security.RemoteCertificateValidationCallback], [EndpointOpsCertValidator], 'Validate')
            $ssl = New-Object System.Net.Security.SslStream($networkStream, $false, $validationCallback)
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
        # In-memory path for the node's small JSON health/selection answers. Capped so a misbehaving
        # node cannot balloon the agent's memory.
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

function Join-ProxyUrlPath {
    param([string]$BaseUrl, [string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $BaseUrl }
    return ($BaseUrl.TrimEnd('/') + '/' + $Path.TrimStart('/'))
}

function Set-UpdateProxyCertValidation {
    <#
    The proxy/cache node's TLS certificate is typically self-signed (the Core's "Add a cache node"
    wizard generates one), so the agent needs its own trust mechanism for it; .NET's default
    validation would reject it with a generic "The underlying connection was closed".

    Prefers exact SHA-256 pin verification against $PinSha256 (the node's own certificate
    fingerprint, captured server-side and passed through check-in), the same trust-on-first-use
    model the main server connection uses. Falls back to
    UpdateProxyCache.Security.AllowInsecureProxyTls's blanket trust-all only when no pin is
    available.

    This callback is process-wide ([ServicePointManager] has no per-request scope in Windows
    PowerShell 5.1), so callers must set it immediately before their own request, as
    Set-AgentServerCertValidation does for the main server connection. It uses the compiled
    EndpointOpsCertValidator (defined once, above) rather than a PowerShell scriptblock; see that
    class's comment.
    #>
    param([string]$PinSha256, [bool]$AllowInsecure)
    $pin = ([string]$PinSha256).Trim().ToLowerInvariant()
    if ($pin -or $AllowInsecure) {
        [EndpointOpsCertValidator]::PinSha256 = $pin
        [EndpointOpsCertValidator]::TrustAll = [bool]$AllowInsecure
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = [Delegate]::CreateDelegate([System.Net.Security.RemoteCertificateValidationCallback], [EndpointOpsCertValidator], 'Validate')
    } else {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $null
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
        # The node's /health requires the fleet-shared AuthToken by default (RequireAuthToken=true),
        # so it is sent as the Authorization header.
        $healthHeaders = @{}
        if (-not [string]::IsNullOrWhiteSpace([string]$Settings.Security.AuthToken)) { $healthHeaders['Authorization'] = "Bearer $($Settings.Security.AuthToken)" }
        $response = Invoke-IpPinnedProxyRequest -Url $healthUrl -ResolvedIp $healthCheck.ResolvedIp -Headers $healthHeaders -TimeoutSec $timeout -PinSha256 ([string](Get-UpdateProxyObjectProperty $Proxy 'TlsPinSha256' '')) -AllowInsecureTls ([bool]$Settings.Security.AllowInsecureProxyTls)
        $load = 0
        $status = 'Healthy'
        # A 2xx with an empty or malformed body is not healthy: these defaults stand only if the body
        # parses.
        $bodyParsed = $false
        try {
            $body = $response.Content | ConvertFrom-Json
            if ($body.PSObject.Properties.Name -contains 'loadPercent') { $load = [int]$body.loadPercent }
            elseif ($body.PSObject.Properties.Name -contains 'LoadPercent') { $load = [int]$body.LoadPercent }
            if ($body.PSObject.Properties.Name -contains 'status') { $status = [string]$body.status }
            elseif ($body.PSObject.Properties.Name -contains 'Status') { $status = [string]$body.Status }
            $bodyParsed = $true
        } catch {
            Write-AgentLocalLog -Level 'WARN' -Message "Proxy/cache health check at $healthUrl returned HTTP $($response.StatusCode) with a body that is not valid JSON: $($_.Exception.Message). Treating the node as unhealthy rather than assuming it is idle."
        }
        if (-not $bodyParsed) {
            return [pscustomobject]@{ Healthy = $false; Status = 'UnreadableHealthResponse'; LoadPercent = 0; Error = 'Health endpoint returned a body that could not be parsed as JSON.' }
        }
        $maxLoad = [int](Get-UpdateProxyObjectProperty $Proxy 'MaxLoadPercent' $Settings.LoadBalancer.MaxProxyLoadPercent)
        $underLoad = ($load -le 0 -or $load -le $maxLoad)
        $healthError = if ($underLoad) { '' } else { "Proxy load $load exceeds threshold $maxLoad" }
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
            Write-AgentLocalLog "Skipping proxy '$([string](Get-UpdateProxyObjectProperty $proxy 'Name' 'unnamed-proxy'))' because it is cross-site and cross-site fallback is disabled. EndpointSite=$EndpointSite ProxySite=$proxySite" 'WARN'
            continue
        }
        $health = Test-UpdateProxyHealth -Proxy $proxy -Settings $Settings
        if (-not $health.Healthy) {
            # Logged so a proxy failing health leaves a trail. AuthToken presence is logged, not the
            # value, since a missing or empty token is a common cause of a false-negative health
            # check.
            $hasToken = -not [string]::IsNullOrWhiteSpace([string]$Settings.Security.AuthToken)
            Write-AgentLocalLog "Proxy '$([string](Get-UpdateProxyObjectProperty $proxy 'Name' 'unnamed-proxy'))' health check failed. Status=$($health.Status) Error=$($health.Error) AuthTokenConfigured=$hasToken" 'WARN'
        }
        if ($health.Healthy) {
            $reason = if ($sameSite) { 'SameSiteHealthyPriority' } else { 'CrossSiteHealthyPriority' }
            return [pscustomobject]@{ RouteType='Proxy'; Name=[string](Get-UpdateProxyObjectProperty $proxy 'Name' 'unnamed-proxy'); Url=[string](Get-UpdateProxyObjectProperty $proxy 'Url' ''); Site=$proxySite; Reason=$reason; SameSite=$sameSite; CrossSiteFallback=($EndpointSite -and -not $sameSite); Health=$health; TlsPinSha256=[string](Get-UpdateProxyObjectProperty $proxy 'TlsPinSha256' '') }
        }
    }
    return $null
}

function Test-ProxyResponseHasCaseAlias {
    # The signature covers selectedProxy and reason. PowerShell reads properties without regard to
    # case, so a response that also carries SelectedProxy or Reason could put unsigned data where the
    # signed value is empty or null.
    param($Response)
    foreach ($signedName in @('selectedProxy', 'reason')) {
        foreach ($name in @($Response.PSObject.Properties.Name)) {
            if ($name -ieq $signedName -and $name -cne $signedName) { return $true }
        }
    }
    return $false
}

function Test-ProxySelectionSignature {
    # Verifies an /api/proxy/select response against the pinned trusted
    # certificate(s) in UpdateProxyCache.Security.TrustedProxyMetadataSigningCertificates.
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

function Test-UpdateProxyOriginRegistered {
    # The selected destination must be one of the nodes the server registered: the signature proves
    # who chose the URL, not that it is one of this site's nodes. With no nodes registered there is
    # nothing to compare against.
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
        Write-AgentLocalLog 'Update Proxy / Cache load-balancer URL is blank, invalid, or not HTTPS; skipping load-balancer selection.' 'WARN'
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
        $headers = @{}
        if (-not [string]::IsNullOrWhiteSpace([string]$Settings.Security.AuthToken)) { $headers['Authorization'] = "Bearer $($Settings.Security.AuthToken)" }
        # url shares lb.Url's host:port (it's lb.Url + a path + query string),
        # so the IP already validated+resolved for lb.Url is the correct pin
        # here too. Invoke-RestMethod has no IP-pinning hook either, so this
        # uses the same raw request helper and parses the JSON body itself.
        $rawResponse = Invoke-IpPinnedProxyRequest -Url $builder.Uri.AbsoluteUri -ResolvedIp $lbCheck.ResolvedIp -Headers $headers -TimeoutSec $timeout -AllowInsecureTls ([bool]$Settings.Security.AllowInsecureProxyTls)
        if ($rawResponse.StatusCode -lt 200 -or $rawResponse.StatusCode -ge 300) {
            throw "Load-balancer selection request returned HTTP $($rawResponse.StatusCode)"
        }
        $response = $rawResponse.Content | ConvertFrom-Json
        if (Test-ProxyResponseHasCaseAlias -Response $response) {
            Write-AgentLocalLog 'Load-balancer response carries keys that differ only by case from signed ones; refusing it.' 'WARN'
            return $null
        }
        $selected = $response.selectedProxy
        if ($Settings.Security.RequireSignedProxyMetadata) {
            $sigOk = Test-ProxySelectionSignature -Response $response -TrustedCertificates $Settings.Security.TrustedProxyMetadataSigningCertificates -TrustedKeyIds $Settings.Security.TrustedProxyMetadataSigningKeyIds
            if (-not $sigOk) {
                Write-AgentLocalLog 'Load-balancer response failed signature verification (missing, invalid, expired, or from an untrusted key) while RequireSignedProxyMetadata=true. Treating as no valid selection.' 'WARN'
                return $null
            }
        } else {
            Write-AgentLocalLog 'UpdateProxyCache.Security.RequireSignedProxyMetadata=false -- trusting the load-balancer response without verifying its signature. Not recommended for production.' 'WARN'
        }
        if ($selected -and -not [string]::IsNullOrWhiteSpace([string]$selected.url) -and (Test-UpdateProxyUrlAllowed -Url ([string]$selected.url) -AllowInsecureLabMode:$Settings.Security.AllowInsecureProxyTls) -and (Test-UpdateProxyOriginRegistered -Settings $Settings -Url ([string]$selected.url))) {
            $site = [string]$selected.site
            $sameSite = ($EndpointSite -and $site -and $site.Trim().ToLowerInvariant() -eq $EndpointSite.Trim().ToLowerInvariant())
            return [pscustomobject]@{ RouteType='Proxy'; Name=[string]$selected.name; Url=[string]$selected.url; Site=$site; Reason=[string](Get-UpdateProxyObjectProperty $response 'reason' 'LoadBalancerSelected'); SameSite=$sameSite; CrossSiteFallback=($EndpointSite -and -not $sameSite); Health=[pscustomobject]@{ Healthy=$true; Status='SelectedByLoadBalancer'; LoadPercent=0; Error='' } }
        }
        Write-AgentLocalLog 'Load-balancer response did not contain a valid selectedProxy.url. Falling back to static/direct policy.' 'WARN'
    } catch {
        Write-AgentLocalLog "Load-balancer selection failed: $($_.Exception.Message)" 'WARN'
    }
    return $null
}

function Select-UpdateProxyRoute {
    param([Parameter(Mandatory)]$Config)
    $settings = Get-UpdateProxyCacheSettings -Config $Config
    if (-not $settings.Enabled) {
        return [pscustomobject]@{ RouteType='Direct'; Reason='FeatureDisabled' }
    }
    $mode = ([string]$settings.Mode).Trim().ToLowerInvariant()
    $endpointSite = Get-EndpointProxySite -Config $Config
    $route = $null
    if ($mode -in @('direct','directonly','direct only')) {
        return [pscustomobject]@{ RouteType='Direct'; Reason='ModeDirect' }
    }
    if ($settings.LoadBalancer.Enabled -or $mode -match 'load|traffic') {
        $route = Select-LoadBalancerUpdateProxy -Settings $settings -EndpointSite $endpointSite
    }
    if (-not $route -and ($mode -match 'static|proxy|fallback|required' -or @($settings.ProxyServers).Count -gt 0 -or -not [string]::IsNullOrWhiteSpace($settings.PreferredProxyUrl))) {
        $route = Select-StaticUpdateProxy -Settings $settings -EndpointSite $endpointSite
    }
    if ($route) {
        Write-AgentLocalLog "Selected update proxy/cache route. Name=$($route.Name) Url=$($route.Url) Site=$($route.Site) Reason=$($route.Reason)"
        return $route
    }
    if ($settings.DirectInternetFallback -and -not $settings.RequireProxyWhenEnabled -and $mode -notmatch 'required') {
        return [pscustomobject]@{ RouteType='Direct'; Reason='DirectFallbackNoHealthyProxy' }
    }
    return [pscustomobject]@{ RouteType='Blocked'; Reason='NoAllowedRoute' }
}

function Get-UpdateProxyCacheSettings {
    param([Parameter(Mandatory)]$Config)
    $src = $null
    if ($Config.PSObject.Properties.Name -contains 'UpdateProxyCache' -and $Config.UpdateProxyCache) { $src = $Config.UpdateProxyCache }
    $lbSrc = if ($src -and $src.PSObject.Properties.Name -contains 'LoadBalancer' -and $src.LoadBalancer) { $src.LoadBalancer } else { $null }
    $secSrc = if ($src -and $src.PSObject.Properties.Name -contains 'Security' -and $src.Security) { $src.Security } else { $null }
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
            AllowCrossSiteFallback = [bool](Get-UpdateProxyObjectProperty $lbSrc 'AllowCrossSiteFallback' $true)
            HealthCheckPath = [string](Get-UpdateProxyObjectProperty $lbSrc 'HealthCheckPath' '/health')
            SelectionPath = [string](Get-UpdateProxyObjectProperty $lbSrc 'SelectionPath' '/api/proxy/select')
            MaxProxyLoadPercent = [int](Get-UpdateProxyObjectProperty $lbSrc 'MaxProxyLoadPercent' 85)
            FailoverAfterSeconds = [int](Get-UpdateProxyObjectProperty $lbSrc 'FailoverAfterSeconds' 15)
        }
        Security = [pscustomobject]@{
            AllowInsecureProxyTls = [bool](Get-UpdateProxyObjectProperty $secSrc 'AllowInsecureProxyTls' $false)
            RequireSignedProxyMetadata = [bool](Get-UpdateProxyObjectProperty $secSrc 'RequireSignedProxyMetadata' $true)
            AuthToken = [string](Get-UpdateProxyObjectProperty $secSrc 'AuthToken' '')
            TrustedProxyMetadataSigningCertificates = @(Get-UpdateProxyObjectProperty $secSrc 'TrustedProxyMetadataSigningCertificates' @())
            TrustedProxyMetadataSigningKeyIds = @(Get-UpdateProxyObjectProperty $secSrc 'TrustedProxyMetadataSigningKeyIds' @())
        }
        Cache = [pscustomobject]@{
            CacheWinGetDownloadsWherePossible = [bool](Get-UpdateProxyObjectProperty $cacheSrc 'CacheWinGetDownloadsWherePossible' $true)
        }
    }
    if ($src -and $src.PSObject.Properties.Name -contains 'ProxyServers' -and $src.ProxyServers) { $settings.ProxyServers = @($src.ProxyServers) }
    return $settings
}

# --- WinGet pull-through mirror trust flow (ported from EndpointOps.ps1) ---
function Get-SafeFileName {
    param([Parameter(Mandatory)] [string]$Name)
    $invalid = [System.IO.Path]::GetInvalidFileNameChars() -join ''
    $regex = '[{0}]' -f [Regex]::Escape($invalid)
    return (($Name -replace $regex, '_') -replace '\s+', '_')
}

function Save-AgentCommandLog {
    <#
    Copies a failed external command's captured stdout/stderr out of the pass's temp directory into
    the agent's own Logs folder, which survives it. Invoke-StandardExternalCommand writes both
    streams into $Script:WingetCacheTempDir, and the app-update pass removes that directory in its
    finally block.

    Best-effort and silent on failure: this is diagnostics, and a diagnostics problem must never
    become the reason an update run fails.
    #>
    param([object]$Result, [string]$Label)
    try {
        if ($null -eq $Result) { return }
        $logDir = Join-Path (Get-AgentInstallRoot) 'Logs'
        if (-not (Test-Path -LiteralPath $logDir)) { New-Item -Path $logDir -ItemType Directory -Force | Out-Null }
        $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
        $streams = @(@{ Path = $Result.StdOutPath; Suffix = 'out' }, @{ Path = $Result.StdErrPath; Suffix = 'err' })
        # An installer's own log, when the pinned-install path asked it to
        # write one -- the only evidence an installer that prints nothing to
        # stdout leaves behind.
        if ($Result.PSObject.Properties['InstallerLogPath'] -and $Result.InstallerLogPath) { $streams += @{ Path = [string]$Result.InstallerLogPath; Suffix = 'installer' } }
        foreach ($stream in $streams) {
            $src = [string]$stream.Path
            if ([string]::IsNullOrWhiteSpace($src) -or -not (Test-Path -LiteralPath $src)) { continue }
            if ((Get-Item -LiteralPath $src).Length -le 0) { continue }
            Copy-Item -LiteralPath $src -Destination (Join-Path $logDir ("{0}-{1}-{2}.log" -f (Get-SafeFileName $Label), $stamp, $stream.Suffix)) -Force -ErrorAction SilentlyContinue
        }
    } catch { }
}

function Invoke-StandardExternalCommand {
    <#
    Lean process runner for winget calls. Captures stdout to a temp file (parsed by the caller) and
    returns the exit code.
    #>
    param(
        [Parameter(Mandatory)] [string]$FilePath,
        [Parameter(Mandatory)] [string[]]$Arguments,
        [Parameter(Mandatory)] [string]$LogName,
        [int]$TimeoutSeconds = 600
    )
    $safeLogName = Get-SafeFileName $LogName
    $stdoutPath = Join-Path $Script:WingetCacheTempDir $safeLogName
    $stderrPath = Join-Path $Script:WingetCacheTempDir ($safeLogName -replace '\.log$', '.err.log')
    try {
        # A Process constructed directly, not Start-Process -PassThru: that object has no cached
        # native handle, so .ExitCode can be $null for a command that exits quickly.
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $FilePath
        # .NET Framework's ProcessStartInfo has no ArgumentList, so the command line is built here.
        # Only arguments that need quoting get it, via the CommandLineToArgvW rule the
        # scheduled-task/VBS call sites use; quoting everything changes what a callee sees (cmd.exe
        # reads a quoted leading token as the command name).
        $psi.Arguments = (($Arguments | ForEach-Object {
                    if ($_ -match '[\s"]') { Convert-CommandLineArgument -Value $_ } else { $_ }
                }) -join ' ')
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $process = New-Object System.Diagnostics.Process
        $process.StartInfo = $psi
        [void]$process.Start()
        # Read both pipes asynchronously. Waiting on exit first while a child
        # fills a pipe buffer deadlocks it -- winget is perfectly capable of
        # producing more output than a pipe holds.
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill() } catch { }
            $exitCode = 124
        } else {
            $exitCode = $process.ExitCode
            # An exit code that cannot be read is a failure; the caller decides whether a package
            # installed from this value.
            if ($null -eq $exitCode) { $exitCode = 125 }
        }
        try { [System.IO.File]::WriteAllText($stdoutPath, $stdoutTask.Result) } catch { }
        try { [System.IO.File]::WriteAllText($stderrPath, $stderrTask.Result) } catch { }
        try { $process.Dispose() } catch { }
    } catch {
        $exitCode = 1
        Set-Content -LiteralPath $stderrPath -Value $_.Exception.Message -Encoding UTF8 -ErrorAction SilentlyContinue
    }
    return [pscustomobject]@{ ExitCode = [int]$exitCode; StdOutPath = $stdoutPath; StdErrPath = $stderrPath }
}

function ConvertFrom-WingetShowOutput {
    <#
    Parses `winget show --id <id> --version <v> --exact` text output into
    the fields needed to mirror + locally reinstall that exact installer:
    PackageId, Version, InstallerType, InstallerUrl, InstallerSha256.
    Output is a flat list of "Label: Value" lines with an "Installer:" header line introducing a
    block of two-space-indented "  Sub Label: Value" lines.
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

        if ($line -notmatch '^\s{2}\S') { $inInstaller = $false; continue }
        if ($line -match '^\s{2}Installer Type:\s*(?<v>.+)$') { $result.InstallerType = $Matches['v'].Trim() }
        elseif ($line -match '^\s{2}Installer Url:\s*(?<v>.+)$') { $result.InstallerUrl = $Matches['v'].Trim() }
        elseif ($line -match '^\s{2}Installer SHA256:\s*(?<v>.+)$') { $result.InstallerSha256 = $Matches['v'].Trim().ToLowerInvariant() }

        if ($result.InstallerUrl -and $result.InstallerSha256) { $haveInstaller = $true }
    }
    return $result
}

function Add-WingetSourceIfNeeded {
    param([Parameter(Mandatory)] $Args, $Settings, [string]$Source)
    if ($Args.Contains('--source')) { return }
    $configuredSource = ''
    if ($Settings -and $Settings.PSObject.Properties.Name -contains 'Source') { $configuredSource = [string]$Settings.Source }
    if (-not [string]::IsNullOrWhiteSpace($configuredSource)) {
        [void]$Args.Add('--source'); [void]$Args.Add($configuredSource.Trim())
    } elseif (-not [string]::IsNullOrWhiteSpace($Source)) {
        [void]$Args.Add('--source'); [void]$Args.Add($Source.Trim())
    }
}

function Get-MirroredWinGetInstaller {
    <#
    Fetches one already-resolved installer through the LAN pull-through cache and independently
    re-verifies the bytes against the SHA-256 the caller supplied. Returns LocalPath on success,
    $null on any failure.

    The url/hash pair comes from one of two places:

      * The agent's own update run resolves the pair with `winget show`, which needs a route to real
    WinGet infrastructure.
      * A Conform Package.Ensure plan may carry the pair in a policy the operator signed, for
    endpoints with no direct internet route.

    Everything after the pair is resolved is identical and security-relevant: the DNS-rebinding
    re-resolve, the IP-safety check, the TLS pin, the explicit non-2xx check and the independent
    hash verification.
    #>
    param(
        [Parameter(Mandatory)] [string]$InstallerUrl,
        [Parameter(Mandatory)] [string]$InstallerSha256,
        [Parameter(Mandatory)] [string]$DestinationPath,
        [Parameter(Mandatory)] [string]$ProxyUrl,
        [string]$TlsPinSha256 = '',
        $Settings,
        [string]$Describe = '',
        [string]$FallbackNote = ''
    )
    $suffix = if ([string]::IsNullOrWhiteSpace($FallbackNote)) { '' } else { " $FallbackNote" }
    $authToken = [string]$Settings.Security.AuthToken
    if ([string]::IsNullOrWhiteSpace($authToken)) {
        Write-AgentLocalLog ('WinGet cache: no UpdateProxyCache.Security.AuthToken configured.' + $suffix) 'WARN'
        return $null
    }
    $mirrorUri = $ProxyUrl.TrimEnd('/') + '/mirror/winget?url=' + [uri]::EscapeDataString($InstallerUrl) + '&sha256=' + $InstallerSha256
    # Re-resolve and re-validate the mirror host immediately before connecting, then pin the
    # connection, so DNS cannot rebind between the IP-safety check and the request.
    # PinSha256/AllowInsecureTls go straight to Invoke-IpPinnedProxyRequest, which sets the
    # EndpointOpsCertValidator fields.
    $mirrorCheck = Test-UpdateProxyUrlAllowedResolved -Url $mirrorUri -AllowInsecureLabMode:$Settings.Security.AllowInsecureProxyTls
    if (-not $mirrorCheck.Allowed) {
        Write-AgentLocalLog ("WinGet cache: mirror request for $Describe refused: destination fails the IP-safety check." + $suffix) 'WARN'
        return $null
    }
    try {
        # Invoke-IpPinnedProxyRequest (unlike Invoke-WebRequest) does not throw on a non-2xx status,
        # so check explicitly rather than writing an error body to disk.
        $mirrorResponse = Invoke-IpPinnedProxyRequest -Url $mirrorUri -ResolvedIp $mirrorCheck.ResolvedIp -Headers @{ Authorization = "Bearer $authToken" } -TimeoutSec 600 -PinSha256 $TlsPinSha256 -AllowInsecureTls ([bool]$Settings.Security.AllowInsecureProxyTls) -OutFile $DestinationPath
        if ($mirrorResponse.StatusCode -lt 200 -or $mirrorResponse.StatusCode -ge 300) {
            throw (Get-MirrorRefusalDetail -StatusCode $mirrorResponse.StatusCode -BodyPath $DestinationPath -InstallerUrl $InstallerUrl)
        }
    } catch {
        Write-AgentLocalLog ("WinGet cache: mirror request failed for ${Describe}: $($_.Exception.Message)." + $suffix) 'WARN'
        Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue
        return $null
    }
    $actualHash = (Get-FileHash -LiteralPath $DestinationPath -Algorithm SHA256).Hash
    if (-not ([string]$actualHash).Equals($InstallerSha256, [System.StringComparison]::OrdinalIgnoreCase)) {
        Write-AgentLocalLog ("WinGet cache: downloaded installer for $Describe failed independent SHA-256 verification. Discarding." + $suffix) 'ERROR'
        Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue
        return $null
    }
    Write-AgentLocalLog "WinGet cache: mirrored installer for $Describe verified (SHA-256 match) and ready at $DestinationPath"
    return [pscustomobject]@{ LocalPath = $DestinationPath }
}

function Get-CachedWinGetInstaller {
    <#
    Orchestrates the WinGet pull-through mirror's trust flow for one package:
    winget show (independent hash resolution) -> ask the node to mirror that
    exact URL+hash -> independently re-verify the downloaded bytes. Returns
    LocalPath/InstallerSha256/InstallerType on success, $null on ANY failure
    (caller falls through to a direct winget upgrade for that package).
    #>
    param(
        [Parameter(Mandatory)] [string]$WingetExe,
        [Parameter(Mandatory)] $Config,
        [Parameter(Mandatory)] [string]$PackageId,
        [Parameter(Mandatory)] [string]$TargetVersion,
        [Parameter(Mandatory)] [string]$ProxyUrl,
        [string]$TlsPinSha256 = '',
        $Settings
    )
    try {
        $safePackage = Get-SafeFileName $PackageId
        $showArgs = [System.Collections.Generic.List[string]]::new()
        foreach ($item in @('show', '--id', $PackageId, '--version', $TargetVersion, '--exact', '--accept-source-agreements')) { [void]$showArgs.Add($item) }
        $show = Invoke-StandardExternalCommand -FilePath $WingetExe -Arguments ([string[]]$showArgs.ToArray()) -LogName "winget-show-$safePackage.log"
        if ($show.ExitCode -ne 0) {
            Write-AgentLocalLog "WinGet cache: 'winget show' failed for '$PackageId' version $TargetVersion (exit $($show.ExitCode)); falling back to direct upgrade." 'WARN'
            return $null
        }
        $manifest = ConvertFrom-WingetShowOutput -Path $show.StdOutPath
        if ([string]::IsNullOrWhiteSpace($manifest.InstallerUrl) -or [string]::IsNullOrWhiteSpace($manifest.InstallerSha256)) {
            Write-AgentLocalLog "WinGet cache: could not resolve InstallerUrl/InstallerSha256 for '$PackageId' version $TargetVersion; falling back to direct upgrade." 'WARN'
            return $null
        }
        $extension = [System.IO.Path]::GetExtension($manifest.InstallerUrl)
        if ([string]::IsNullOrWhiteSpace($extension)) { $extension = '.bin' }
        $localPath = Join-Path $Script:WingetCacheTempDir ("wingetcache-$safePackage-$TargetVersion$extension")
        $mirrored = Get-MirroredWinGetInstaller -InstallerUrl $manifest.InstallerUrl -InstallerSha256 $manifest.InstallerSha256 -DestinationPath $localPath -ProxyUrl $ProxyUrl -TlsPinSha256 $TlsPinSha256 -Settings $Settings -Describe "'$PackageId' $TargetVersion" -FallbackNote 'Falling back to direct upgrade.'
        if (-not $mirrored) { return $null }
        return [pscustomobject]@{ LocalPath = $mirrored.LocalPath; InstallerSha256 = $manifest.InstallerSha256; InstallerType = $manifest.InstallerType }
    } catch {
        Write-AgentLocalLog "WinGet cache: unexpected error resolving cached installer for '$PackageId' version $TargetVersion`: $($_.Exception.Message). Falling back to direct upgrade." 'WARN'
        return $null
    }
}

# WinGet's own InstallerType vocabulary, mapped to the arguments that make that kind of installer run
# with no UI.
# A bare 'exe' is absent on purpose: it has no silent switch that holds across vendors, so it is
# refused until the operator supplies one. See Resolve-PinnedInstallerCommand.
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

# "Installed, but a reboot finishes it" (3010) and "installed and a reboot was started" (1641) are
# successes for MSI-based installers and vendor manifests that list them.
$Script:PinnedInstallerRebootSuccessCodes = @(1641, 3010)

# Each built-in type's own switch for writing an installer log, so a failure leaves something to read
# (these installers print nothing to stdout). Only added to the built-in arguments: an operator
# override is the vendor's own syntax, and appending a switch could change its meaning. nullsoft has
# no standard log switch.
$Script:PinnedInstallerLogArguments = @{
    'msi'  = @('/l*v', '{LOG}')
    'wix'  = @('/l*v', '{LOG}')
    'inno' = @('/LOG={LOG}')
    'burn' = @('/log', '{LOG}')
}

# Comfortably above the generic 600 s external-command timeout, because a
# large MSI legitimately runs longer than that and killing an installer
# mid-run is worse than waiting for it -- and still inside the 3600 s pass
# budget.
$Script:PinnedInstallerTimeoutSeconds = 1800

function Get-PackageInstallSettings {
    <#
    Reads the per-package silent-argument overrides out of local agent
    config (PackageInstall.SilentArguments: an object keyed by package id
    whose values are argument arrays).

    Deliberately NOT part of UpdateProxyCache: that section governs where an
    installer's bytes come from, this one governs how the resulting file is
    executed, and the Conform path stages bytes the same way while taking its
    arguments from the operator-SIGNED policy instead of from here.

    Written against raw PSObject properties rather than either agent's own
    config helpers, because both agents carry a copy of this function and the
    helper sets differ between them.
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
    The message for a non-2xx answer from the cache node, built from what the node said. A 403 is
    almost always the node's mirror allowlist refusing the vendor's host, and the fix is one click
    in Core. The node's JSON error text is read from the response body the request already wrote to
    disk, capped and stripped of control characters, because it ends up in a log line.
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
    Decides how to execute an installer whose bytes are already pinned and
    independently verified, and REFUSES when it cannot decide. Returns an
    object carrying FilePath/Arguments/ArgumentSource, or $null having logged
    the reason.

    Refusing is the point of the function, not an edge case. An installer
    launched with no silent argument runs as SYSTEM on session 0's invisible
    desktop: it cannot be seen, answered or proven to have finished, and it
    holds the pass open until the budget expires. The absence of an instruction is not permission to
    improvise one.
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
        Write-AgentLocalLog ("Refusing to install {0}: no installer type was resolved and no silent arguments were supplied, so there is no way to run it unattended." -f $describe) 'ERROR'
        return $null
    } elseif ($Script:PinnedInstallerUnsupportedTypes -contains $typeKey) {
        Write-AgentLocalLog ("Refusing to install {0}: InstallerType '{1}' is not installable by running a file, and this path has no mechanism for it." -f $describe, $typeKey) 'ERROR'
        return $null
    } else {
        Write-AgentLocalLog ("Refusing to install {0}: InstallerType '{1}' has no silent arguments that hold across vendors. Supply them for this package before it can be installed unattended." -f $describe, $typeKey) 'ERROR'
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
    Runs an installer whose bytes have already been verified against a hash
    the operator controls, with arguments resolved by Resolve-PinnedInstallerCommand.

    Returns the runner's result object, or $null when no command could be
    resolved. $null is a REFUSAL, not a retryable failure: a caller must not
    fall through to an unpinned install on it, because installing whatever
    the default source offers under that id is the opposite of what pinning
    the bytes meant.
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
        Write-AgentLocalLog ("Refusing to install '{0}': the install root could not be secured this run, and the installer's arguments come from config in it." -f $PackageId) 'ERROR'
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
    if ($usedBuiltIn -and $Script:PinnedInstallerLogArguments.ContainsKey($typeKey) -and -not [string]::IsNullOrWhiteSpace([string]$Script:WingetCacheTempDir)) {
        $installerLogPath = Join-Path $Script:WingetCacheTempDir ("installer-$safePackage.log")
        foreach ($template in $Script:PinnedInstallerLogArguments[$typeKey]) { [void]$arguments.Add(([string]$template).Replace('{LOG}', $installerLogPath)) }
    }
    Write-AgentLocalLog ("Installing '{0}' from the verified local installer using {1}." -f $PackageId, $command.ArgumentSource)
    $result = Invoke-StandardExternalCommand -FilePath $command.FilePath -Arguments ([string[]]$arguments.ToArray()) -LogName "install-pinned-$safePackage.log" -TimeoutSeconds $Script:PinnedInstallerTimeoutSeconds
    $result | Add-Member -NotePropertyName InstallerLogPath -NotePropertyValue $installerLogPath -Force
    $result | Add-Member -NotePropertyName RebootRequired -NotePropertyValue $false -Force
    if ($Script:PinnedInstallerRebootSuccessCodes -contains [int]$result.ExitCode) {
        # Reported to the caller as the success it is; the original code is
        # kept so nothing about the run is hidden.
        $result | Add-Member -NotePropertyName OriginalExitCode -NotePropertyValue ([int]$result.ExitCode) -Force
        $result.RebootRequired = $true
        $result.ExitCode = 0
        Write-AgentLocalLog ("'{0}' installed; it reported exit {1}, which means a reboot is needed to finish." -f $PackageId, $result.OriginalExitCode) 'WARN'
    }
    return $result
}

function ConvertFrom-WingetUpgradeListOutput {
    <#
    Best-effort positional parser for `winget upgrade` table output (winget has no JSON output mode
    for this command). Column boundaries are derived from the header row's own text positions
    (Name/Id/Version/Available/Source), which is robust against package names containing single
    embedded spaces. winget's column layout is not a documented, versioned format, so parse failures
    just yield an empty pending list, which the caller treats as "nothing to do."
    #>
    param([Parameter(Mandatory)][string]$Path)
    $items = [System.Collections.Generic.List[object]]::new()
    if (-not (Test-Path -LiteralPath $Path)) { return $items }
    $lines = @(Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction SilentlyContinue)
    $headerIndex = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^Name\s+Id\s+Version') { $headerIndex = $i; break }
    }
    if ($headerIndex -lt 0 -or ($headerIndex + 2) -ge $lines.Count) { return $items }
    $header = $lines[$headerIndex]
    $nameCol = $header.IndexOf('Name'); $idCol = $header.IndexOf('Id'); $versionCol = $header.IndexOf('Version')
    $availableCol = $header.IndexOf('Available'); $sourceCol = $header.IndexOf('Source')
    if ($idCol -lt 0 -or $versionCol -lt 0) { return $items }
    for ($i = $headerIndex + 2; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if ([string]::IsNullOrWhiteSpace($line) -or $line -match '^\d+ upgrades? available' -or $line -match '^-+$') { continue }
        if ($idCol -ge $line.Length) { continue }
        $idEnd = if ($versionCol -gt $idCol) { $versionCol } else { $line.Length }
        $versionEnd = if ($availableCol -gt $versionCol) { $availableCol } else { $line.Length }
        $availableEnd = if ($sourceCol -gt $availableCol -and $availableCol -ge 0) { $sourceCol } else { $line.Length }
        $name = if ($nameCol -ge 0 -and $nameCol -lt $idCol) { $line.Substring($nameCol, [Math]::Max(0, $idCol - $nameCol)).Trim() } else { '' }
        $id = $line.Substring($idCol, [Math]::Max(0, [Math]::Min($idEnd, $line.Length) - $idCol)).Trim()
        $version = if ($versionCol -lt $line.Length) { $line.Substring($versionCol, [Math]::Max(0, [Math]::Min($versionEnd, $line.Length) - $versionCol)).Trim() } else { '' }
        $available = if ($availableCol -ge 0 -and $availableCol -lt $line.Length) { $line.Substring($availableCol, [Math]::Max(0, [Math]::Min($availableEnd, $line.Length) - $availableCol)).Trim() } else { '' }
        if (-not $id) { continue }
        $items.Add([pscustomobject]@{ Id = $id; Name = $name; FromVersion = $version; ToVersion = $available })
    }
    return $items
}

function Get-WingetPendingUpdates {
    param([Parameter(Mandatory)][string]$WingetExe, [string[]]$Exclusions)
    $args = [System.Collections.Generic.List[string]]::new()
    foreach ($item in @('upgrade', '--include-unknown', '--accept-source-agreements')) { [void]$args.Add($item) }
    $result = Invoke-StandardExternalCommand -FilePath $WingetExe -Arguments ([string[]]$args.ToArray()) -LogName 'winget-upgrade-list.log'
    $all = @(ConvertFrom-WingetUpgradeListOutput -Path $result.StdOutPath)
    if ($Exclusions -and $Exclusions.Count -gt 0) {
        $excludeSet = @($Exclusions | ForEach-Object { $_.Trim().ToLowerInvariant() })
        $all = @($all | Where-Object { $excludeSet -notcontains $_.Id.ToLowerInvariant() })
    }
    return $all
}

function Resolve-WingetExecutable {
    <#
    winget.exe as found by Get-Command is normally the per-user App Execution Alias stub under
    %LOCALAPPDATA%\Microsoft\WindowsApps, a reparse point that requires interactive desktop-bridge
    activation to launch. It resolves fine but launching it fails from a non-interactive SYSTEM
    process (which is how this agent's scheduled task runs). The failure is silent: the launch
    produces no output, so Get-WingetPendingUpdates' parser sees an empty file and reports "0
    pending", indistinguishable from an up-to-date endpoint.

    Prefer the real installed binary under Program Files\WindowsApps, which SYSTEM can launch
    directly. Multiple versions can exist during an in-place App Installer upgrade; take the newest
    by version-sortable folder name. Falls back to Get-Command's resolution (fine for an
    interactive/user-context caller, and a safety net for a nonstandard layout) rather than failing
    outright.
    #>
    $real = Get-ChildItem -Path 'C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*_*__8wekyb3d8bbwe\winget.exe' -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1
    if ($real -and (Test-Path -LiteralPath $real.FullName)) {
        return [pscustomobject]@{ Source = $real.FullName }
    }
    $cmd = Get-Command 'winget.exe' -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { return [pscustomobject]@{ Source = $cmd.Source } }
    return $null
}

# ---- vs-layout-begin ----
$Script:VsInstallerDirectoryOverride = $null
function Get-PackageLayoutRule {
    <#
    The layout mapped to a package id, or $null. A row that does not carry a
    valid layout name and a plausible Visual Studio major version is treated as
    absent rather than repaired: both fields become a URL path and a vswhere
    range below.
    #>
    param($Settings, [string]$PackageId)
    if ([string]::IsNullOrWhiteSpace($PackageId)) { return $null }
    $wanted = $PackageId.Trim().ToLowerInvariant()
    foreach ($row in @(Get-UpdateProxyObjectProperty $Settings 'PackageLayouts' @())) {
        if (-not $row) { continue }
        if (([string](Get-UpdateProxyObjectProperty $row 'PackageId' '')).Trim().ToLowerInvariant() -ne $wanted) { continue }
        $layout = [string](Get-UpdateProxyObjectProperty $row 'Layout' '')
        $major = 0
        if ($layout -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') { return $null }
        if (-not [int]::TryParse([string](Get-UpdateProxyObjectProperty $row 'VsMajorVersion' ''), [ref]$major) -or $major -lt 15 -or $major -gt 99) { return $null }
        return [pscustomobject]@{ PackageId = $PackageId; Layout = $layout; VsMajorVersion = $major }
    }
    return $null
}

function Get-VsInstallerDirectory {
    if ($Script:VsInstallerDirectoryOverride) { return $Script:VsInstallerDirectoryOverride }
    return (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer')
}

function Get-VsInstanceInfo {
    <# The installed instance whose version is in [Major.0, Major+1.0), read from vswhere; $null when there is none. #>
    param([int]$MajorVersion)
    $vswhere = Join-Path (Get-VsInstallerDirectory) 'vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere)) { return $null }
    $range = '[{0}.0,{1}.0)' -f $MajorVersion, ($MajorVersion + 1)
    $result = Invoke-StandardExternalCommand -FilePath $vswhere -Arguments @('-all', '-products', '*', '-version', $range, '-format', 'json') -LogName ("vswhere-{0}.log" -f $MajorVersion) -TimeoutSeconds 120
    if ($result.ExitCode -ne 0) { return $null }
    try {
        $parsed = @(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($result.StdOutPath)))
    } catch { return $null }
    foreach ($instance in $parsed) {
        if ($instance -and $instance.installationPath -and $instance.installationVersion) {
            return [pscustomobject]@{ InstallPath = [string]$instance.installationPath; Version = [string]$instance.installationVersion }
        }
    }
    return $null
}

function Invoke-VsLayoutUpdate {
    <#
    Updates one Visual Studio instance from a network layout served by the
    proxy/cache node. The endpoint never reaches Microsoft: --noWeb, and a
    layout that is not reachable on the node ends the attempt before the
    installer is started. Payload integrity is the installer's own (it verifies Microsoft's
    signatures on the manifests and catalogs), not the node's and not this function's.

    Never passes --wait (the installer rejects it with exit 87). This never goes
    through the pinned-installer path and never falls back to a direct download.

    Outcome: Updated | Refused | Failed. Refused means nothing was started and
    says why; Failed means the installer ran or the layout was unreachable.
    #>
    param(
        [Parameter(Mandatory)] $Rule,
        $Route = $null,
        [int]$TimeoutSeconds = 7200
    )
    $out = { param($o, $d, $code, $from, $to) [pscustomobject]@{ Outcome = $o; Detail = $d; ExitCode = $code; FromVersion = $from; ToVersion = $to } }
    if (-not $Route -or [string]$Route.RouteType -ne 'Proxy' -or [string]::IsNullOrWhiteSpace([string]$Route.Url)) {
        return (& $out 'Refused' 'no healthy proxy/cache route; a layout is only ever served by the node and endpoints never fetch one from Microsoft' $null '' '')
    }
    $baseUri = $null
    if (-not [Uri]::TryCreate(([string]$Route.Url).TrimEnd('/') + '/layouts/' + $Rule.Layout + '/', [UriKind]::Absolute, [ref]$baseUri) -or $baseUri.Scheme -notin @('http', 'https') -or $baseUri.UserInfo) {
        return (& $out 'Refused' 'the proxy/cache URL is not a plain http or https address' $null '' '')
    }
    if ($baseUri.Scheme -eq 'https' -and -not [string]::IsNullOrWhiteSpace([string]$Route.TlsPinSha256)) {
        return (& $out 'Refused' 'the node is reached over https with a pinned self-signed certificate, which the Visual Studio installer cannot validate; serve layouts over http or a CA-trusted certificate' $null '' '')
    }
    $installerDir = Get-VsInstallerDirectory
    $setupExe = Join-Path $installerDir 'setup.exe'
    if (-not (Test-Path -LiteralPath $setupExe)) {
        return (& $out 'Refused' "the Visual Studio installer was not found at $setupExe" $null '' '')
    }
    $before = Get-VsInstanceInfo -MajorVersion ([int]$Rule.VsMajorVersion)
    if (-not $before) {
        return (& $out 'Refused' "no installed Visual Studio instance with major version $($Rule.VsMajorVersion) was found by vswhere" $null '' '')
    }
    $channelUri = $baseUri.AbsoluteUri + 'ChannelManifest.json'
    try {
        $null = Invoke-WebRequest -Uri $channelUri -Method Head -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
    } catch {
        return (& $out 'Failed' "the layout is not reachable on the node ($channelUri): $($_.Exception.Message)" $null $before.Version '')
    }
    $arguments = @('update', '--installPath', $before.InstallPath, '--layoutUri', $baseUri.AbsoluteUri, '--channelUri', $channelUri, '--noWeb', '--quiet', '--norestart')
    $run = Invoke-StandardExternalCommand -FilePath $setupExe -Arguments $arguments -LogName ("vs-layout-update-{0}.log" -f $Rule.Layout) -TimeoutSeconds $TimeoutSeconds
    if ($run.ExitCode -ne 0 -and $run.ExitCode -ne 3010) {
        Save-AgentCommandLog -Result $run -Label ("vs-layout-update-{0}" -f (Get-SafeFileName $Rule.Layout))
        $why = if ($run.ExitCode -eq 124) { "did not finish within ${TimeoutSeconds}s and was stopped" } else { "exited with code $($run.ExitCode)" }
        return (& $out 'Failed' "the Visual Studio installer $why" $run.ExitCode $before.Version '')
    }
    $after = Get-VsInstanceInfo -MajorVersion ([int]$Rule.VsMajorVersion)
    if (-not $after) {
        return (& $out 'Failed' 'the installer reported success but vswhere no longer finds the instance' $run.ExitCode $before.Version '')
    }
    try { $regressed = ([version]$after.Version -lt [version]$before.Version) } catch { $regressed = $true }
    if ($regressed) {
        return (& $out 'Failed' "the installer reported success but the version went from $($before.Version) to $($after.Version)" $run.ExitCode $before.Version $after.Version)
    }
    $detail = if ($run.ExitCode -eq 3010) { 'updated; a restart is required to finish' } else { 'updated' }
    return (& $out 'Updated' $detail $run.ExitCode $before.Version $after.Version)
}
# ---- vs-layout-end ----

$Script:UserPromptPolicyStatePath = 'HKLM:\Software\Policies\EndpointOps'

function Get-StandardUserPromptDeferral {
    # Returns the time a user-chosen postponement lasts until, or $null when none
    # is in force. The state is written only by the elevated request processor,
    # which clamps it to UserPrompt.MaxDeferralMinutes; a standard user cannot
    # write this key. Enterprise mode makes the same check (Test-UserPromptDeferral).
    #
    # Fails OPEN: an unreadable key means no deferral is honoured. Suppressing
    # patching on an error is the harmful direction, and the deferral is a
    # courtesy to the user, not a security control. A value further out than the
    # configured maximum (plus slack) is treated as corrupt for the same reason.
    param($UserPromptSettings)
    if ($null -eq $UserPromptSettings) { return $null }
    if (-not (Test-AgentObjectProperty -Object $UserPromptSettings -Name 'Enabled') -or -not [bool]$UserPromptSettings.Enabled) { return $null }
    if ((Test-AgentObjectProperty -Object $UserPromptSettings -Name 'RespectDeferralState') -and -not [bool]$UserPromptSettings.RespectDeferralState) { return $null }
    try {
        if (-not (Test-Path -LiteralPath $Script:UserPromptPolicyStatePath)) { return $null }
        $state = Get-ItemProperty -LiteralPath $Script:UserPromptPolicyStatePath -ErrorAction Stop
        if (-not (Test-AgentObjectProperty -Object $state -Name 'DeferredUntil')) { return $null }
        $raw = [string]$state.DeferredUntil
        if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
        $until = [datetime]::Parse($raw, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
        $now = Get-Date
        if ($until -le $now) { return $null }
        $maxMinutes = 10080
        if (Test-AgentObjectProperty -Object $UserPromptSettings -Name 'MaxDeferralMinutes') { try { $maxMinutes = [int]$UserPromptSettings.MaxDeferralMinutes } catch { $maxMinutes = 10080 } }
        if ($maxMinutes -lt 5) { $maxMinutes = 5 }
        if ($until -gt $now.AddMinutes($maxMinutes + 5)) {
            Write-AgentLocalLog ("Ignoring a stored update deferral until {0}: it is further out than UserPrompt.MaxDeferralMinutes={1} allows." -f $until.ToString('o'), $maxMinutes) 'WARN'
            return $null
        }
        return $until
    } catch {
        Write-AgentLocalLog ("Could not evaluate the user's update deferral; updates will proceed: {0}" -f $_.Exception.Message) 'WARN'
        return $null
    }
}

function Reset-StandardUserPromptSkipState {
    # After an update pass that left nothing pending, the postpone budget starts over, as in
    # Enterprise mode's Reset-UserPromptSkipState. Touches only SkipCount and DeferredUntil, and only
    # when either is set; the restart-after-skips arming state is left alone.
    param($UserPromptSettings)
    if ($null -eq $UserPromptSettings) { return }
    if (-not (Test-AgentObjectProperty -Object $UserPromptSettings -Name 'Enabled') -or -not [bool]$UserPromptSettings.Enabled) { return }
    if ((Test-AgentObjectProperty -Object $UserPromptSettings -Name 'ResetSkipCountAfterUpdaterRun') -and -not [bool]$UserPromptSettings.ResetSkipCountAfterUpdaterRun) { return }
    try {
        if (-not (Test-Path -LiteralPath $Script:UserPromptPolicyStatePath)) { return }
        $state = Get-ItemProperty -LiteralPath $Script:UserPromptPolicyStatePath -ErrorAction Stop
        $hasSkips = $false
        if ((Test-AgentObjectProperty -Object $state -Name 'SkipCount') -and -not [string]::IsNullOrWhiteSpace([string]$state.SkipCount)) {
            try { $hasSkips = ([int]$state.SkipCount -ne 0) } catch { $hasSkips = $true }
        }
        $hasDeferral = (Test-AgentObjectProperty -Object $state -Name 'DeferredUntil') -and -not [string]::IsNullOrWhiteSpace([string]$state.DeferredUntil)
        if (-not $hasSkips -and -not $hasDeferral) { return }
        New-ItemProperty -LiteralPath $Script:UserPromptPolicyStatePath -Name 'SkipCount' -Value 0 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -LiteralPath $Script:UserPromptPolicyStatePath -Name 'DeferredUntil' -Value '' -PropertyType String -Force | Out-Null
        Write-AgentLocalLog 'Update pass left nothing pending; the user prompt skip count and deferral were reset.'
    } catch {
        Write-AgentLocalLog ("Could not reset the user prompt skip state: {0}" -f $_.Exception.Message) 'WARN'
    }
}

function Invoke-WindowsStandardAppUpdates {
    <#
    Off-by-default, DryRun-by-default app-update loop with a blanket Enabled/Exclusions shape, like
    the Linux/macOS Standard agents. Uses the WinGet pull-through mirror trust flow above per
    pending package where a proxy/cache route is available, falling through to a direct `winget
    upgrade` otherwise.
    #>
    param($Config, $Settings, [bool]$RolloutPaused, $ProxySettings, $UserPromptSettings = $null)
    $started = (Get-Date).ToString('o')
    # PowerShell's hashtable '+' operator throws on a duplicate key, so early returns clone $base and
    # assign overrides rather than merging with '+'.
    $newBase = { @{ Attempted = $false; CaughtUp = $false; PendingBeforeCount = 0; UpdatedCount = 0; UpdatedApps = @(); DryRun = [bool]$Settings.DryRun; StartedAt = $started; EndedAt = $started; UpdateProxyCache = @{} } }
    if (-not $Settings.Enabled) { $r = &$newBase; $r.Message = 'WindowsAppUpdates.Enabled=false.'; return [pscustomobject]$r }
    if ($RolloutPaused) { $r = &$newBase; $r.Attempted = $true; $r.Message = 'Fleet rollout is paused by an administrator; no updates performed this check-in.'; return [pscustomobject]$r }
    $userDeferredUntil = Get-StandardUserPromptDeferral -UserPromptSettings $UserPromptSettings
    if ($userDeferredUntil) { $r = &$newBase; $r.Attempted = $true; $r.Message = "Updates were postponed by the user until $($userDeferredUntil.ToString('o')); no updates performed this check-in."; return [pscustomobject]$r }
    $winget = Resolve-WingetExecutable
    if (-not $winget -or -not $winget.Source) { $r = &$newBase; $r.Attempted = $true; $r.Message = 'WinGet is not present on this endpoint.'; return [pscustomobject]$r }
    $Script:WingetCacheTempDir = Join-Path $env:TEMP ('EndpointOpsWinGetUpgrade-' + [guid]::NewGuid().ToString('N'))
    New-Item -Path $Script:WingetCacheTempDir -ItemType Directory -Force | Out-Null
    try {
        $pending = @(Get-WingetPendingUpdates -WingetExe $winget.Source -Exclusions @($Settings.Exclusions))
        if ($pending.Count -eq 0) { $r = &$newBase; $r.Attempted = $true; $r.CaughtUp = $true; $r.EndedAt = (Get-Date).ToString('o'); $r.Message = 'No pending updates.'; return [pscustomobject]$r }
        if ($Settings.DryRun) { $r = &$newBase; $r.Attempted = $true; $r.PendingBeforeCount = $pending.Count; $r.EndedAt = (Get-Date).ToString('o'); $r.Message = "Dry run: $($pending.Count) package(s) would be updated. No changes made."; return [pscustomobject]$r }

        $proxyCfg = [pscustomobject]@{ UpdateProxyCache = ($ProxySettings) }
        $route = Select-UpdateProxyRoute -Config $proxyCfg
        $proxySettingsObj = Get-UpdateProxyCacheSettings -Config $proxyCfg
        # Same formula Select-UpdateProxyRoute uses to decide whether its own fallback to Direct is
        # allowed, so a per-item cache miss under a healthy 'Proxy' route is governed by the same
        # policy as the route-level 'Blocked' decision.
        $proxyModeLower = ([string]$proxySettingsObj.Mode).Trim().ToLowerInvariant()
        $directFallbackAllowed = [bool]$proxySettingsObj.DirectInternetFallback -and -not [bool]$proxySettingsObj.RequireProxyWhenEnabled -and $proxyModeLower -notmatch 'required'
        $packageInstallSettings = Get-PackageInstallSettings -Config $Config

        # A cumulative budget for the whole pass: each mirror fetch is bounded only by its own 600s
        # read timeout and packages are processed sequentially. Remaining packages are left pending
        # for the next run.
        $appUpdateBudgetSeconds = 3600
        try {
            $configuredBudget = [int](Get-UpdateProxyObjectProperty $Settings 'MaxPassSeconds' 0)
            if ($configuredBudget -gt 0) { $appUpdateBudgetSeconds = [Math]::Max(60, [Math]::Min(86400, $configuredBudget)) }
        } catch { }
        $passDeadline = (Get-Date).AddSeconds($appUpdateBudgetSeconds)
        $budgetExceeded = $false
        $skippedForBudget = 0

        foreach ($item in $pending) {
            if ((Get-Date) -ge $passDeadline) {
                $budgetExceeded = $true
                $skippedForBudget++
                continue
            }
            $installed = $false
            $installRefused = $false
            $installFailedExitCode = $null
            $layoutRule = Get-PackageLayoutRule -Settings $Settings -PackageId $item.Id
            if ($layoutRule) {
                # A package whose installer is a web bootstrapper updates from a
                # layout on the node or not at all. The pinned-installer path would
                # run the small bootstrapper, which downloads gigabytes from
                # Microsoft, and so would the direct upgrade below.
                $layoutTimeout = 7200
                try { $layoutTimeout = [Math]::Max(600, [Math]::Min(14400, [int](Get-UpdateProxyObjectProperty $Settings 'LayoutInstallTimeoutSeconds' 7200))) } catch { }
                $layoutResult = Invoke-VsLayoutUpdate -Rule $layoutRule -Route $route -TimeoutSeconds $layoutTimeout
                $layoutLevel = if ($layoutResult.Outcome -eq 'Updated') { 'INFO' } else { 'WARN' }
                Write-AgentLocalLog ("Layout update of '{0}' from layout '{1}': {2} - {3} ({4} -> {5})." -f $item.Id, $layoutRule.Layout, $layoutResult.Outcome, $layoutResult.Detail, $layoutResult.FromVersion, $layoutResult.ToVersion) $layoutLevel
                continue
            }
            if ($route -and $route.RouteType -eq 'Proxy' -and $proxySettingsObj.Cache.CacheWinGetDownloadsWherePossible) {
                $cached = Get-CachedWinGetInstaller -WingetExe $winget.Source -Config $proxyCfg -PackageId $item.Id -TargetVersion $item.ToVersion -ProxyUrl $route.Url -TlsPinSha256 ([string]$route.TlsPinSha256) -Settings $proxySettingsObj
                if ($cached) {
                    try {
                        $installOverride = Get-PinnedInstallerArgumentOverride -Settings $packageInstallSettings -PackageId $item.Id
                        $installResult = Invoke-PinnedInstaller -PackageId $item.Id -LocalInstallerPath $cached.LocalPath -InstallerType $cached.InstallerType -SilentArgumentOverride $installOverride -OverrideSource 'the PackageInstall.SilentArguments override in local config'
                        # $null is a refusal that has already logged its own
                        # reason, and is NOT an exit code to be compared.
                        $installRefused = ($null -eq $installResult)
                        $installed = (-not $installRefused -and $installResult.ExitCode -eq 0)
                        if (-not $installRefused -and -not $installed) { $installFailedExitCode = $installResult.ExitCode }
                        # The winget log is kept on failure because the pass deletes its temp
                        # directory at the end.
                        if ($installed) {
                            Write-AgentLocalLog ("Installed '{0}' {1} from the local mirror." -f $item.Id, $item.ToVersion)
                        } elseif (-not $installRefused) {
                            Write-AgentLocalLog ("Install of '{0}' {1} from the local mirror FAILED with exit code {2}." -f $item.Id, $item.ToVersion, $installResult.ExitCode) 'WARN'
                            Save-AgentCommandLog -Result $installResult -Label ("install-pinned-{0}" -f (Get-SafeFileName $item.Id))
                        }
                    } finally {
                        # Drop the mirrored installer as soon as its install attempt is over, pass or
                        # fail, so peak temp-disk use is the largest single installer. The directory
                        # itself (and the winget logs in it) is cleaned up by the outer finally.
                        Remove-Item -LiteralPath $cached.LocalPath -Force -ErrorAction SilentlyContinue
                    }
                }
            }
            if (-not $installed -and -not $directFallbackAllowed) {
                # Each failure case gets its own message, naming what actually happened.
                # A refusal may reach the direct upgrade below when policy permits, unlike on the
                # Conform path: the hash here came from `winget show`, not an operator signature, so a
                # direct upgrade fetches the same bytes under the same upstream manifest, which
                # carries the vendor's real silent switches.
                if ($installRefused) {
                    Write-AgentLocalLog ("Skipping '{0}': its installer was mirrored and verified, but there is no approved way to run it unattended (see the refusal above), and direct internet fallback is disallowed by policy. Add a PackageInstall.SilentArguments entry for it." -f $item.Id) 'WARN'
                } elseif ($null -ne $installFailedExitCode) {
                    Write-AgentLocalLog ("Skipping '{0}': its installer was mirrored and verified, but the install itself failed with exit code {1}. The proxy/cache route is healthy -- the saved installer log is the evidence, not the mirror." -f $item.Id, $installFailedExitCode) 'WARN'
                } else {
                    Write-AgentLocalLog "Skipping '$($item.Id)': not cached via the proxy/cache route (or no healthy route available) and direct internet fallback is disallowed by policy (UpdateProxyCache.RequireProxyWhenEnabled/DirectInternetFallback)." 'WARN'
                }
                continue
            }
            if (-not $installed) {
                $upgradeArgs = [System.Collections.Generic.List[string]]::new()
                foreach ($a in @('upgrade', '--id', $item.Id, '--exact', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity')) { [void]$upgradeArgs.Add($a) }
                $upgradeResult = Invoke-StandardExternalCommand -FilePath $winget.Source -Arguments ([string[]]$upgradeArgs.ToArray()) -LogName "winget-upgrade-$(Get-SafeFileName $item.Id).log"
                if ($upgradeResult.ExitCode -eq 0) {
                    Write-AgentLocalLog ("WinGet: upgraded '{0}' to {1} over a direct route." -f $item.Id, $item.ToVersion)
                } else {
                    Write-AgentLocalLog ("WinGet: direct upgrade of '{0}' to {1} FAILED with exit code {2}." -f $item.Id, $item.ToVersion, $upgradeResult.ExitCode) 'WARN'
                    Save-AgentCommandLog -Result $upgradeResult -Label ("winget-upgrade-{0}" -f (Get-SafeFileName $item.Id))
                }
            }
        }

        if ($budgetExceeded) {
            Write-AgentLocalLog "App-update pass hit its ${appUpdateBudgetSeconds}s budget; $skippedForBudget of $($pending.Count) pending package(s) were left for the next run." 'WARN'
        }

        $remaining = @(Get-WingetPendingUpdates -WingetExe $winget.Source -Exclusions @($Settings.Exclusions))
        $remainingIds = @($remaining | ForEach-Object { $_.Id.ToLowerInvariant() })
        $events = @($pending | Where-Object { $remainingIds -notcontains $_.Id.ToLowerInvariant() } | ForEach-Object {
            [pscustomobject]@{ Id = $_.Id; Name = $_.Name; FromVersion = $_.FromVersion; ToVersion = $_.ToVersion; Result = 'updated' }
        })
        # Select-UpdateProxyRoute returns the route directly (Name/Url/Site/Reason/Health); the
        # telemetry shape is assembled from the route's own fields.
        $isProxy = ($route -and $route.RouteType -eq 'Proxy')
        $telemetry = @{
            Enabled = [bool]$proxySettingsObj.Enabled
            SelectionMode = [string]$proxySettingsObj.ProxySelectionMode
            SelectedProxyName = if ($isProxy) { [string]$route.Name } else { '' }
            SelectedProxyUrl = if ($isProxy) { [string]$route.Url } else { '' }
            DirectFallbackUsed = [bool]($route -and $route.RouteType -eq 'Direct')
            FallbackReason = if ($route -and $route.RouteType -ne 'Proxy') { [string]$route.Reason } else { '' }
            ProxyHealthStatus = if ($isProxy -and $route.Health) { [string]$route.Health.Status } else { 'NotChecked' }
            LastProxyError = if ($route -and $route.RouteType -eq 'Blocked') { [string]$route.Reason } else { '' }
            CacheHitMiss = 'NotReported'
        }
        return [pscustomobject]@{
            Attempted = $true; CaughtUp = ($remaining.Count -eq 0); PendingBeforeCount = $pending.Count; UpdatedCount = $events.Count; UpdatedApps = $events
            DryRun = $false; StartedAt = $started; EndedAt = (Get-Date).ToString('o'); Message = if ($budgetExceeded) { "Updated $($events.Count) of $($pending.Count) pending package(s); $skippedForBudget left for the next run after the ${appUpdateBudgetSeconds}s pass budget was reached." } else { "Updated $($events.Count) of $($pending.Count) pending package(s)." }
            UpdateProxyCache = $telemetry
        }
    } finally {
        Remove-Item -LiteralPath $Script:WingetCacheTempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# Roots a Microsoft-published installer must chain to: Microsoft Root
# Certificate Authority 2010 and 2011, the roots of Microsoft's own
# product-signing PCAs. Pinned here rather than read from config or the
# server, because the files these gate are run as SYSTEM.
$Script:MicrosoftProductSigningRootThumbprints = @(
    '3B1EFD3A66EA28B16697394703A72CA340A05BD5',
    '8F43288AD272F3103B6FB1428485EA3014C0BCFE'
)

function Assert-MicrosoftSignedArtifact {
    <#
    The WinGet prerequisites (VC++ redistributable, VCLibs, UI.Xaml, the
    App Installer bundle) are Microsoft's binaries, not EndpointOps's, so the
    EndpointOps signer pin cannot apply. Their RSA manifest only proves the
    server vouched for them, and the server is exactly what this gate must not
    have to trust. Before anything is executed or provisioned as SYSTEM the
    file must carry a valid Authenticode signature whose signer is
    Microsoft Corporation and whose chain ends at one of the pinned Microsoft
    roots. Revocation is not re-checked here: Status=Valid already came from
    WinVerifyTrust, and endpoints that cannot reach a CRL must not lose the
    self-heal for that reason alone. $Signature is injectable.
    #>
    param([string]$Path, [string]$What = 'Installer', [object]$Signature = $null)
    if ($null -eq $Signature) { $Signature = Get-AuthenticodeSignature -LiteralPath $Path }
    if ($null -eq $Signature -or [string]$Signature.Status -ne 'Valid' -or $null -eq $Signature.SignerCertificate) {
        throw ("{0} is not validly Authenticode-signed (status: {1}); refusing to run it." -f $What, $(if ($Signature) { $Signature.Status } else { 'unknown' }))
    }
    $signer = $Signature.SignerCertificate
    if ([string]$signer.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(\s*,|$)') {
        throw ("{0} is signed by '{1}', not Microsoft Corporation; refusing to run it." -f $What, $signer.Subject)
    }
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    [void]$chain.Build($signer)
    $elements = @($chain.ChainElements)
    $rootThumbprint = if ($elements.Count -gt 0) { ([string]$elements[$elements.Count - 1].Certificate.Thumbprint).ToUpperInvariant() } else { '' }
    if ($Script:MicrosoftProductSigningRootThumbprints -notcontains $rootThumbprint) {
        throw ("{0} is signed by a certificate that does not chain to a pinned Microsoft root (root thumbprint: {1}); refusing to run it." -f $What, $rootThumbprint)
    }
}

function Install-MissingWinGet {
    param([string]$MsixBundlePath,[string]$VCLibsPath,[string]$UiXamlPath)
    $result = [ordered]@{ Attempted = $true; Installed = $false; Message = '' }
    try {
        if ($VCLibsPath -and (Test-Path -LiteralPath $VCLibsPath -PathType Leaf)) {
            Assert-MicrosoftSignedArtifact -Path $VCLibsPath -What 'Microsoft.VCLibs package'
            Add-AppxProvisionedPackage -Online -PackagePath $VCLibsPath -SkipLicense -ErrorAction Stop | Out-Null
        }
        if ($UiXamlPath -and (Test-Path -LiteralPath $UiXamlPath -PathType Leaf)) {
            Assert-MicrosoftSignedArtifact -Path $UiXamlPath -What 'Microsoft.UI.Xaml package'
            Add-AppxProvisionedPackage -Online -PackagePath $UiXamlPath -SkipLicense -ErrorAction Stop | Out-Null
        }
        if ($MsixBundlePath -and (Test-Path -LiteralPath $MsixBundlePath -PathType Leaf)) {
            Assert-MicrosoftSignedArtifact -Path $MsixBundlePath -What 'App Installer (WinGet) bundle'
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

function Assert-WinGetCacheArtifactTrust {
    param([object]$Config,[object]$Response,[string]$ActualSha256,[string]$Component)
    $requireSigned = $true
    if (Test-AgentObjectProperty -Object $Config -Name 'RequireSignedWinGetCacheArtifacts') { $requireSigned = [bool]$Config.RequireSignedWinGetCacheArtifacts }
    if (-not $requireSigned) { return 'Signed WinGet cache artifact verification is disabled by endpoint config; lab mode only.' }
    if (-not (Test-AgentObjectProperty -Object $Response -Name 'ArtifactTrust') -or $null -eq $Response.ArtifactTrust) { throw 'Signed WinGet cache artifact required, but ArtifactTrust is missing.' }
    $trust = $Response.ArtifactTrust
    if (-not (Test-AgentObjectProperty -Object $trust -Name 'Manifest') -or $null -eq $trust.Manifest) { throw 'Signed WinGet cache artifact required, but ArtifactTrust.Manifest is missing.' }
    if ([string]$trust.Mode -ne 'SignedManifest') { throw 'Unsupported WinGet cache artifact trust mode.' }
    if ([string]$trust.SignatureAlgorithm -ne $UpdateSignatureAlgorithm) { throw 'Unsupported WinGet cache artifact signature algorithm.' }
    if ([string]$trust.Canonicalization -ne $UpdateSignatureCanonicalization) { throw 'Unsupported WinGet cache artifact canonicalization.' }
    $manifest = $trust.Manifest
    $checks = [ordered]@{
        ArtifactType = "wingetcache-$Component"
        FileName = [string]$Response.FileName
        Sha256 = $ActualSha256
        Version = [string]$Response.Version
        SignatureAlgorithm = $UpdateSignatureAlgorithm
        Canonicalization = $UpdateSignatureCanonicalization
    }
    foreach ($key in $checks.Keys) {
        if ([string](Get-AgentObjectValue -Object $manifest -Name $key -Default '') -ne [string]$checks[$key]) { throw "WinGet cache artifact manifest $key mismatch." }
    }
    $keyId = [string](Get-AgentObjectValue -Object $manifest -Name 'KeyId' -Default '')
    $trustedKeyIds = @(Get-AgentListValue $Config.TrustedUpdateSigningKeyIds | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    if ([string]::IsNullOrWhiteSpace($keyId) -or $trustedKeyIds.Count -eq 0 -or ($trustedKeyIds -notcontains $keyId)) { throw "WinGet cache artifact signing key is not pinned: $keyId" }
    if ([string]::IsNullOrWhiteSpace([string]$trust.SignatureBase64)) { throw 'Signed WinGet cache artifact required, but SignatureBase64 is missing.' }
    $signature = [Convert]::FromBase64String([string]$trust.SignatureBase64)
    $manifestBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-AgentCanonicalJson $manifest))
    $certs = @(Get-TrustedUpdateCertificates -Config $Config)
    if ($certs.Count -eq 0) { throw 'No trusted update signing certificates are pinned on this endpoint.' }
    foreach ($cert in $certs) {
        if (Test-AgentUpdateSignature -Certificate $cert -Data $manifestBytes -Signature $signature) {
            return "WinGet cache artifact signature verified with pinned key $keyId."
        }
    }
    throw 'WinGet cache artifact signature verification failed.'
}

function Save-WinGetCacheArtifact {
    param([object]$Config,[string]$Component,[string]$DestinationPath)
    $result = @{ Saved=$false; Message=''; Sha256=''; Version=''; TrustVerified=$false }
    try {
        $payload = Invoke-AgentApi -Path '/api/agent/wingetcache' -Body @{ Component = $Component } -Config $Config -UseAgentAuth
        if (-not $payload -or -not [bool]$payload.ok) { throw "WinGet cache API returned ok=false." }
        if ((Test-AgentObjectProperty -Object $payload -Name 'Available') -and -not [bool]$payload.Available) { throw ([string]($payload.Reason | Out-String)).Trim() }
        if (-not (Test-AgentObjectProperty -Object $payload -Name 'ContentBase64') -or [string]::IsNullOrWhiteSpace([string]$payload.ContentBase64)) { throw 'WinGet cache API did not return ContentBase64.' }
        $bytes = [Convert]::FromBase64String([string]$payload.ContentBase64)
        [System.IO.File]::WriteAllBytes($DestinationPath, $bytes)
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $DestinationPath).Hash.ToLowerInvariant()
        if ((Test-AgentObjectProperty -Object $payload -Name 'Sha256') -and -not [string]::IsNullOrWhiteSpace([string]$payload.Sha256)) {
            $expected = ([string]$payload.Sha256).ToLowerInvariant()
            if ($actual -ne $expected) { throw "WinGet cache artifact hash mismatch for $Component. Expected $expected but got $actual" }
        }
        $trustMessage = Assert-WinGetCacheArtifactTrust -Config $Config -Response $payload -ActualSha256 $actual -Component $Component
        $result.TrustVerified = $true
        if (Test-AgentObjectProperty -Object $payload -Name 'Version') { $result.Version = [string]$payload.Version }
        $result.Saved = $true
        $result.Sha256 = $actual
        $result.Message = "Downloaded $Component. $trustMessage"
    } catch {
        $result.Message = $_.Exception.Message
        if (Test-Path -LiteralPath $DestinationPath) { Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue }
    }
    return $result
}

function Test-VCRedistPresent {
    # vcruntime140.dll is the classic Win32 Visual C++ Redistributable
    # winget.exe itself dynamically links against -- checking for it
    # directly in System32 is simpler and faster than parsing the
    # Programs-and-Features uninstall registry keys, and is exactly what a
    # missing-dependency crash actually depends on.
    return (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\vcruntime140.dll') -PathType Leaf)
}

function Install-VCRedist {
    param([string]$InstallerPath)
    $result = [ordered]@{ Attempted = $true; Installed = $false; Message = '' }
    try {
        if (-not ($InstallerPath -and (Test-Path -LiteralPath $InstallerPath -PathType Leaf))) {
            throw "VC++ Redistributable installer not found at $InstallerPath"
        }
        Assert-MicrosoftSignedArtifact -Path $InstallerPath -What 'VC++ Redistributable installer'
        $proc = Start-Process -FilePath $InstallerPath -ArgumentList @('/install', '/quiet', '/norestart') -Wait -PassThru
        # vc_redist.x64.exe's own exit codes: 0 = installed, 3010 = installed,
        # reboot required (still a success, not a failure to report as one),
        # 1638 = a newer or equal version is already present (also fine).
        if ($proc.ExitCode -notin @(0, 3010, 1638)) {
            throw "vc_redist.x64.exe exited with code $($proc.ExitCode)"
        }
        if (-not (Test-VCRedistPresent)) { throw 'Installer reported success but vcruntime140.dll is still not present.' }
        $result.Installed = $true
        $result.Message = if ($proc.ExitCode -eq 3010) { 'VC++ Redistributable installed; a reboot is pending.' } else { 'VC++ Redistributable installed successfully.' }
    } catch {
        $result.Message = "VC++ Redistributable installation failed: $($_.Exception.Message)"
    }
    return [pscustomobject]$result
}

function Invoke-WinGetPrerequisiteCheck {
    param([object]$Config,[object]$ServerSettings)
    $result = @{ Attempted=$false; AlreadyPresent=$false; Installed=$false; Message='WinGet prerequisite check not run.'; VCRedistAttempted=$false; VCRedistAlreadyPresent=$false; VCRedistInstalled=$false; VCRedistMessage='' }
    try {
        $localEnabled = $true
        if (Test-AgentObjectProperty -Object $Config -Name 'WinGetPrereqCheckEnabled') { $localEnabled = [bool]$Config.WinGetPrereqCheckEnabled }
        if (-not $localEnabled) { $result.Message = 'WinGet prerequisite check is disabled by local agent config.'; return [pscustomobject]$result }
        $serverEnabled = $false
        if ($ServerSettings -and (Test-AgentObjectProperty -Object $ServerSettings -Name 'Enabled')) { $serverEnabled = [bool]$ServerSettings.Enabled }
        if (-not $serverEnabled) { $result.Message = 'WinGet prerequisite check is disabled by server policy.'; return [pscustomobject]$result }
        $result.Attempted = $true
        # The VC++ Redistributable check runs unconditionally, before the WinGet-presence early
        # return: winget.exe needs it at runtime even when WinGet itself is already present.
        if (Test-VCRedistPresent) {
            $result.VCRedistAlreadyPresent = $true
        } else {
            $result.VCRedistAttempted = $true
            Write-AgentLocalLog 'VC++ Redistributable not detected on this endpoint; attempting self-heal install from server cache.' 'WARN'
            $vcTempDir = Join-Path $env:TEMP ('EndpointOpsVCRedist-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $vcTempDir -Force | Out-Null
            try {
                $vcredistDest = Join-Path $vcTempDir 'vc_redist.x64.exe'
                $vcredistGet = Save-WinGetCacheArtifact -Config $Config -Component 'VCRedist' -DestinationPath $vcredistDest
                if (-not $vcredistGet.Saved) { throw "Could not download VC++ Redistributable: $($vcredistGet.Message)" }
                $vcInstallResult = Install-VCRedist -InstallerPath $vcredistDest
                $result.VCRedistInstalled = [bool]$vcInstallResult.Installed
                $result.VCRedistMessage = $vcInstallResult.Message
            } finally {
                Remove-Item -LiteralPath $vcTempDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        $existing = Resolve-WingetExecutable
        if ($existing -and $existing.Source) { $result.AlreadyPresent = $true; $result.Message = "WinGet already present at $($existing.Source)."; return [pscustomobject]$result }
        Write-AgentLocalLog 'WinGet not detected on this endpoint; attempting self-heal install from server cache.' 'WARN'
        $tempDir = Join-Path $env:TEMP ('EndpointOpsWinGetPrereq-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
        try {
            $vclibsDest = Join-Path $tempDir 'Microsoft.VCLibs.appx'
            $uixamlDest = Join-Path $tempDir 'Microsoft.UI.Xaml.appx'
            $bundleDest = Join-Path $tempDir 'Microsoft.DesktopAppInstaller.msixbundle'
            $vclibsGet = Save-WinGetCacheArtifact -Config $Config -Component 'VCLibs' -DestinationPath $vclibsDest
            $uixamlGet = Save-WinGetCacheArtifact -Config $Config -Component 'UiXaml' -DestinationPath $uixamlDest
            $bundleGet = Save-WinGetCacheArtifact -Config $Config -Component 'MsixBundle' -DestinationPath $bundleDest
            if (-not $bundleGet.Saved) { throw "Could not download WinGet installer bundle: $($bundleGet.Message)" }
            $installResult = Install-MissingWinGet -MsixBundlePath $bundleDest -VCLibsPath $(if ($vclibsGet.Saved) { $vclibsDest } else { '' }) -UiXamlPath $(if ($uixamlGet.Saved) { $uixamlDest } else { '' })
            $result.Installed = [bool]$installResult.Installed
            $result.Message = $installResult.Message
        } finally {
            Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    } catch {
        $result.Message = "WinGet prerequisite check failed: $($_.Exception.Message)"
    }
    return [pscustomobject]$result
}

function Invoke-StandardTrayCompanionPolicy {
    param([object]$Config,[object]$TraySettings,[object]$UserPromptSettings,[object]$BrandingSettings)
    $result = @{ Attempted=$false; Installed=$false; Enabled=$false; Message='Tray companion not configured.'; TrayScriptPath=''; PromptScriptPath=''; TrayConfigPath=''; TrayTaskPath=''; TrayTaskName=''; StartupShortcutPath=''; StartupShortcutInstalled=$false; StartupShortcutMessage=''; LaunchAttempted=$false; LaunchMessage=''; Task=@{}; TrayDownloaded=$false; TrayDownloadSource=''; TrayDownloadMessage=''; TrayScriptSha256=''; TrayScriptVersion=''; PromptDownloaded=$false; PromptDownloadSource=''; PromptDownloadMessage=''; PromptScriptSha256=''; TaskRegistered=$false; TaskRegisterMethod=''; TaskRegisterMessage=''; RunKeyInstalled=$false; RunKeyMessage=''; DeploymentStatusPath=''  }
    try {
        if ($null -eq $TraySettings) { return $result }
        Write-AgentLocalLog 'Evaluating TrayCompanion policy.'
        $result.Attempted = $true
        $enabled = $false
        if (Test-AgentObjectProperty -Object $TraySettings -Name 'Enabled') { $enabled = [bool]$TraySettings.Enabled }
        $result.Enabled = $enabled
        $taskName = if((Test-AgentObjectProperty -Object $TraySettings -Name 'TrayTaskName') -and $TraySettings.TrayTaskName){[string]$TraySettings.TrayTaskName}else{'EndpointOpsTray'}
        $taskPath = if((Test-AgentObjectProperty -Object $TraySettings -Name 'TrayTaskPath') -and $TraySettings.TrayTaskPath){[string]$TraySettings.TrayTaskPath}else{'\EndpointOps\'}
        $taskPath = Normalize-TrayTaskPath -TaskPath $taskPath
        # SYSTEM unregisters and force-registers whatever task these name, so
        # a server-chosen value could delete or overwrite any scheduled task on
        # the machine (Defender's, or this agent's own). Only a tray-named task
        # in the EndpointOps folder is accepted; anything else falls back to
        # the default.
        if ($taskName -notmatch '^EndpointOpsTray[A-Za-z0-9._-]{0,48}$' -or $taskPath -ne '\EndpointOps\') {
            Write-AgentLocalLog ("TrayCompanion task '{0}{1}' from server policy is outside \EndpointOps\EndpointOpsTray*; using \EndpointOps\EndpointOpsTray instead. Set TrayCompanion.TrayTaskName to a name starting with EndpointOpsTray and TrayTaskPath to \EndpointOps\ in Core to stop this warning." -f $taskPath, $taskName) 'WARN'
            $taskName = 'EndpointOpsTray'
            $taskPath = '\EndpointOps\'
        }
        $result.TrayTaskName = $taskName
        $result.TrayTaskPath = $taskPath
        $useExecutionPolicyBypass = $false
        if (Test-AgentObjectProperty -Object $TraySettings -Name 'UseExecutionPolicyBypass') { $useExecutionPolicyBypass = [bool]$TraySettings.UseExecutionPolicyBypass }
        $installStartupShortcut = $true
        if (Test-AgentObjectProperty -Object $TraySettings -Name 'InstallStartupShortcut') { $installStartupShortcut = [bool]$TraySettings.InstallStartupShortcut }
        $launchForCurrentUser = $true
        if (Test-AgentObjectProperty -Object $TraySettings -Name 'LaunchForCurrentUser') { $launchForCurrentUser = [bool]$TraySettings.LaunchForCurrentUser }
        $startupPath = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup\EndpointOpsTray.lnk'
        $result.StartupShortcutPath = $startupPath
        if (-not $enabled) {
            try { Unregister-ScheduledTask -TaskName $taskName -TaskPath $taskPath -Confirm:$false -ErrorAction SilentlyContinue } catch { }
            $runKeyCleanup = Remove-TrayRunKeyFallback
            $result.RunKeyMessage = [string]$runKeyCleanup.Message
            $startupCleanup = Remove-TrayStartupShortcut -ShortcutPath $startupPath
            $result.StartupShortcutMessage = [string]$startupCleanup.Message
            $result.Message = 'TrayCompanion.Enabled=false; tray task/startup shortcut are not installed.'
            return $result
        }
        $installRoot = Get-AgentInstallRoot
        if (-not (Test-Path -LiteralPath $installRoot)) { New-Item -Path $installRoot -ItemType Directory -Force | Out-Null }
        $trayScriptPath = Join-Path $installRoot 'EndpointOpsTray.ps1'
        $result.TrayScriptPath = $trayScriptPath
        $downloaded = $false
        $artifactSource = ''
        $artifactMessage = ''
        $artifactApi = if((Test-AgentObjectProperty -Object $TraySettings -Name 'TrayScriptApi') -and $TraySettings.TrayScriptApi){[string]$TraySettings.TrayScriptApi}else{'/api/agent/tray-companion'}
        # Appended to ServerUrl and sent with this agent's credentials, so it
        # must stay a plain path on that server: '@host', '//host' or a
        # scheme would move the authenticated request somewhere else.
        if ($artifactApi -notmatch '^/api/agent/[A-Za-z0-9/_-]+$') { $artifactApi = '/api/agent/tray-companion' }
        $artifact = Save-AgentArtifactFromApi -Config $Config -Path $artifactApi -DestinationPath $trayScriptPath -Body @{ Platform='Windows'; AgentVersion=$AgentVersion; Hostname=$env:COMPUTERNAME }
        if ([bool]$artifact.Saved) {
            $downloaded = $true
            $artifactSource = $artifact.Source
            $artifactMessage = $artifact.Message
            $result.TrayScriptSha256 = [string]$artifact.Sha256
            $result.TrayScriptVersion = [string]$artifact.Version
        } else {
            $rel = if((Test-AgentObjectProperty -Object $TraySettings -Name 'TrayScriptUrl') -and $TraySettings.TrayScriptUrl){[string]$TraySettings.TrayScriptUrl}else{'/EndpointOpsTray.ps1'}
            $uri = Resolve-AgentServerOriginUrl -Config $Config -Url $rel
            try {
                Set-AgentServerCertValidation -Config $Config
                Invoke-WebRequest -Uri $uri -OutFile $trayScriptPath -UseBasicParsing -ErrorAction Stop | Out-Null
                $downloaded = $true
                $artifactSource = $uri
                $artifactMessage = 'Downloaded tray script from static URL fallback.'
            } catch {
                if (-not (Test-Path -LiteralPath $trayScriptPath)) { throw "Could not download tray companion. Authenticated artifact API error: $($artifact.Message). Static URL fallback $uri failed: $($_.Exception.Message)" }
                $artifactSource = 'existing-local-file'
                $artifactMessage = "Using existing local tray script because download failed. Authenticated artifact API error: $($artifact.Message). Static URL fallback failed: $($_.Exception.Message)"
            }
        }
        $result.TrayDownloaded = [bool]$downloaded
        $result.TrayDownloadSource = $artifactSource
        $result.TrayDownloadMessage = $artifactMessage
        if ($downloaded -and (Test-AgentObjectProperty -Object $TraySettings -Name 'TrayScriptSha256') -and $TraySettings.TrayScriptSha256) {
            $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $trayScriptPath).Hash.ToLowerInvariant()
            $expected = ([string]$TraySettings.TrayScriptSha256).ToLowerInvariant()
            if ($expected -and $actual -ne $expected) { throw "Tray script hash mismatch. Expected $expected but got $actual" }
            $result.TrayScriptSha256 = $actual
        } elseif (Test-Path -LiteralPath $trayScriptPath) {
            try { $result.TrayScriptSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $trayScriptPath).Hash.ToLowerInvariant() } catch { }
        }
        if ($downloaded) {
            # Always verified, regardless of UseExecutionPolicyBypass (which only selects the
            # -ExecutionPolicy flag of the launched task). Checks Status and then the pinned
            # EndpointOps signer, not merely generic Authenticode chain trust, as
            # Invoke-AgentSelfUpdate does for self-update downloads.
            $trayAuthenticode = Get-AuthenticodeSignature -LiteralPath $trayScriptPath
            if ($trayAuthenticode.Status -ne 'Valid') { throw "Downloaded tray script is not validly Authenticode-signed (status: $($trayAuthenticode.Status)). Rejected." }
            Assert-TrustedAuthenticodeSigner -Config $Config -Signature $trayAuthenticode -What 'Downloaded tray script'
        }
        Copy-ReadableFileForUsers -Path $trayScriptPath
        try { Unblock-File -LiteralPath $trayScriptPath -ErrorAction SilentlyContinue } catch { }
        $promptScriptPath = Join-Path $installRoot 'EndpointOpsUserPrompt.ps1'
        $result.PromptScriptPath = $promptScriptPath
        $promptRel = if((Test-AgentObjectProperty -Object $TraySettings -Name 'UserPromptScriptUrl') -and $TraySettings.UserPromptScriptUrl){[string]$TraySettings.UserPromptScriptUrl}else{'/EndpointOpsUserPrompt.ps1'}
        $promptArtifact = Save-AgentStaticArtifact -Config $Config -RelativePath $promptRel -DestinationPath $promptScriptPath
        if ([bool]$promptArtifact.Saved) {
            $result.PromptDownloaded = $true
            $result.PromptDownloadSource = [string]$promptArtifact.Source
            $result.PromptDownloadMessage = [string]$promptArtifact.Message
            $result.PromptScriptSha256 = [string]$promptArtifact.Sha256
            # Always verified, regardless of UseExecutionPolicyBypass; see the tray-script check
            # above.
            $promptAuthenticode = Get-AuthenticodeSignature -LiteralPath $promptScriptPath
            if ($promptAuthenticode.Status -ne 'Valid') { throw "Downloaded user prompt script is not validly Authenticode-signed (status: $($promptAuthenticode.Status)). Rejected." }
            Assert-TrustedAuthenticodeSigner -Config $Config -Signature $promptAuthenticode -What 'Downloaded user prompt script'
            Copy-ReadableFileForUsers -Path $promptScriptPath
            try { Unblock-File -LiteralPath $promptScriptPath -ErrorAction SilentlyContinue } catch { }
        } else {
            $result.PromptDownloadMessage = [string]$promptArtifact.Message
            Write-AgentLocalLog ("Could not download user prompt script: {0}" -f $promptArtifact.Message) 'WARN'
        }

        # The elevated request processor consumes what Update/Postpone/Pick Date/Time write to the
        # queue and is the only thing allowed to commit protected state to
        # HKLM:\Software\Policies\EndpointOps or trigger a real update run. Deployed and re-registered
        # on every check-in, like the prompt/tray scripts.
        $processorScriptPath = Join-Path $installRoot 'EndpointOpsPromptRequestProcessor.ps1'
        $result.ProcessorScriptPath = $processorScriptPath
        # Downloaded beside the live file and moved over it only after it
        # verifies. Writing straight over the live path would leave an
        # unverified script where the already-registered SYSTEM task runs it
        # every 15 minutes, whether or not the check below then throws.
        $processorStagingPath = $processorScriptPath + '.download'
        Remove-Item -LiteralPath $processorStagingPath -Force -ErrorAction SilentlyContinue
        $processorArtifact = Save-AgentStaticArtifact -Config $Config -RelativePath '/EndpointOpsPromptRequestProcessor.ps1' -DestinationPath $processorStagingPath
        if ([bool]$processorArtifact.Saved) {
            $result.ProcessorDownloaded = $true
            $result.ProcessorDownloadMessage = [string]$processorArtifact.Message
            $result.ProcessorScriptSha256 = [string]$processorArtifact.Sha256
            # Always verified, regardless of UseExecutionPolicyBypass; see the tray-script check
            # above. Most important of the three: the request processor runs elevated and is the only
            # thing allowed to commit protected state to HKLM.
            try {
                $processorAuthenticode = Get-AuthenticodeSignature -LiteralPath $processorStagingPath
                if ($processorAuthenticode.Status -ne 'Valid') { throw "Downloaded request processor script is not validly Authenticode-signed (status: $($processorAuthenticode.Status)). Rejected." }
                Assert-TrustedAuthenticodeSigner -Config $Config -Signature $processorAuthenticode -What 'Downloaded request processor script'
                Move-Item -LiteralPath $processorStagingPath -Destination $processorScriptPath -Force
            } finally {
                Remove-Item -LiteralPath $processorStagingPath -Force -ErrorAction SilentlyContinue
            }
            try { Unblock-File -LiteralPath $processorScriptPath -ErrorAction SilentlyContinue } catch { }
            $processorTaskName = 'EndpointOpsPromptRequestProcessor'
            $processorTaskPath = '\EndpointOps\'
            $processorTrayConfigPath = Join-Path $installRoot 'tray-config.json'
            # Always AllSigned. This task runs as SYSTEM, and the execution
            # policy is the check Windows itself repeats on every launch, so a
            # file changed after the verification above still cannot run.
            # UseExecutionPolicyBypass is server policy and only applies to the
            # user-context tray launcher.
            $processorRegistration = Register-PromptRequestProcessorTask -TaskPath $processorTaskPath -TaskName $processorTaskName -ScriptPath $processorScriptPath -TrayConfigPath $processorTrayConfigPath -ExecutionPolicy 'AllSigned'
            $result.ProcessorTaskRegistered = [bool]$processorRegistration.Registered
            $result.ProcessorTaskMessage = [string]$processorRegistration.Message
        } else {
            Remove-Item -LiteralPath $processorStagingPath -Force -ErrorAction SilentlyContinue
            $result.ProcessorDownloadMessage = [string]$processorArtifact.Message
            Write-AgentLocalLog ("Could not download request processor script: {0}" -f $processorArtifact.Message) 'WARN'
        }
        $trayPolicy = [ordered]@{}
        foreach($name in @('Enabled','ShowStatus','AllowUserPrompt','ContactServiceDeskEnabled','ServiceDeskEmail','ServiceDeskSubject','ServiceDeskBody','RequireConfirmation','BrandName','BrandAccentColor','BrandLogoDataUri','TrayTaskName','TrayTaskPath','RefreshSeconds','Notes','UseExecutionPolicyBypass','InstallStartupShortcut','LaunchForCurrentUser','ShowBalloonOnStart','ShowRebootWarning','ShowToastNotifications','AllowStandardUsersToRequestUpdate','MinimumMinutesBetweenManualRuns')) {
            if(Test-AgentObjectProperty -Object $TraySettings -Name $name) { $trayPolicy[$name] = $TraySettings.$name }
        }
        $trayPolicy['TrayTaskName'] = $taskName
        $trayPolicy['TrayTaskPath'] = $taskPath
        $trayPolicy['StandardStatusOnly'] = $true
        # UserPrompt/Branding content (Message, MaxSkips, ServiceDesk fields, logo, etc.) comes from
        # server policy. Plumbing fields (paths/task names, set below) are endpoint-local and must not
        # be overridable by server data.
        $userPromptPolicy = [ordered]@{}
        foreach($name in @('Message','PostponeMinutes','MaxSkips','AllowPickDateTime','ShowLastSuccessfulUpdate','ContactServiceDeskEnabled','ServiceDeskEmail','ServiceDeskSubject','ServiceDeskBody','RunUpdaterWhenMaxSkipsReached','CountPickDateTimeAsSkip','StartUpdaterTaskOnUpdate','MaxDeferralMinutes','MaxRequestAgeMinutes','MaxRequestsPerRun','RestartAfterMaxSkips','RestartCountdownSeconds','RestartBusinessHoursStart','RestartBusinessHoursEnd')) {
            if(Test-AgentObjectProperty -Object $UserPromptSettings -Name $name) { $userPromptPolicy[$name] = $UserPromptSettings.$name }
        }
        $userPromptPolicy['Enabled'] = $true
        $userPromptPolicy['PromptTaskName'] = 'EndpointOpsUserPrompt'
        $userPromptPolicy['PromptTaskPath'] = '\EndpointOps\'
        $userPromptPolicy['ScriptPath'] = $promptScriptPath
        $userPromptPolicy['RequestQueuePath'] = (Join-Path $installRoot 'UserPromptRequests')
        $userPromptPolicy['RequestProcessorTaskName'] = 'EndpointOpsPromptRequestProcessor'
        $userPromptPolicy['RequestProcessorTaskPath'] = '\EndpointOps\'
        $userPromptPolicy['StartRequestProcessorTaskOnUserChoice'] = $true
        $brandingPolicy = [ordered]@{}
        foreach($name in @('Enabled','UserPromptLogoEnabled','LogoPath','LogoDataUri','MaxLogoBytes')) {
            if(Test-AgentObjectProperty -Object $BrandingSettings -Name $name) { $brandingPolicy[$name] = $BrandingSettings.$name }
        }
        $trayConfig = [ordered]@{
            SchemaVersion = $AgentVersion
            LocalRoot = $installRoot
            ScheduledTask = [ordered]@{ TaskName='EndpointOpsStandardAgent'; TaskPath='\EndpointOps\' }
            TrayCompanion = $trayPolicy
            UserPrompt = $userPromptPolicy
            Branding = $brandingPolicy
            StandardAgent = [ordered]@{ Enabled=$true; InstallRoot=$installRoot; AgentVersion=$AgentVersion; ConfigPath=$ConfigPath; ServerUrl=[string]$Config.ServerUrl }
        }
        $trayConfigPath = Join-Path $installRoot 'tray-config.json'
        $result.TrayConfigPath = $trayConfigPath
        $trayConfig | ConvertTo-Json -Depth 12 | Save-JsonAtomic -Path $trayConfigPath
        Copy-ReadableFileForUsers -Path $trayConfigPath
        $realPsExe = 'powershell.exe'
        $realArgs = New-TrayLaunchArguments -TrayScriptPath $trayScriptPath -TrayConfigPath $trayConfigPath -UseExecutionPolicyBypass:$useExecutionPolicyBypass
        $stubPath = Join-Path $installRoot 'EndpointOpsTrayLauncher.vbs'
        New-HiddenLaunchStub -StubPath $stubPath -PowerShellExe $realPsExe -Arguments $realArgs -WorkingDirectory (Split-Path -Parent $trayScriptPath) | Out-Null
        $psExe = 'wscript.exe'
        $args = Convert-CommandLineArgument -Value $stubPath
        $taskRegistration = Register-TrayScheduledTaskRobust -TaskPath $taskPath -TaskName $taskName -PowerShellExe $psExe -Arguments $args -WorkingDirectory (Split-Path -Parent $trayScriptPath)
        $result.TaskRegistered = [bool]$taskRegistration.Registered
        $result.TaskRegisterMethod = [string]$taskRegistration.Method
        $result.TaskRegisterMessage = [string]$taskRegistration.Message
        Write-AgentLocalLog ("Tray task registration: Registered={0}; Method={1}; Message={2}" -f $result.TaskRegistered,$result.TaskRegisterMethod,$result.TaskRegisterMessage)
        if ($result.TaskRegistered) {
            $runKeyCleanup = Remove-TrayRunKeyFallback
            $result.RunKeyInstalled = $false
            $result.RunKeyMessage = [string]$runKeyCleanup.Message
            Write-AgentLocalLog ("Tray Run key fallback cleanup: Removed={0}; Message={1}" -f $runKeyCleanup.Removed,$result.RunKeyMessage)
            $startupCleanup = Remove-TrayStartupShortcut -ShortcutPath $startupPath
            $result.StartupShortcutInstalled = $false
            $result.StartupShortcutMessage = [string]$startupCleanup.Message
            Write-AgentLocalLog ("Tray startup shortcut cleanup: Removed={0}; Message={1}" -f $startupCleanup.Removed,$result.StartupShortcutMessage)
        } else {
            $runKey = Set-TrayRunKeyFallback -PowerShellExe $psExe -Arguments $args
            $result.RunKeyInstalled = [bool]$runKey.Installed
            $result.RunKeyMessage = [string]$runKey.Message
            Write-AgentLocalLog ("Tray Run key fallback: Installed={0}; Message={1}" -f $result.RunKeyInstalled,$result.RunKeyMessage)
            if ($installStartupShortcut) {
                $result.StartupShortcutInstalled = New-TrayStartupShortcut -ShortcutPath $startupPath -PowerShellExe $psExe -Arguments $args -WorkingDirectory (Split-Path -Parent $trayScriptPath)
                if ($result.StartupShortcutInstalled) {
                    $result.StartupShortcutMessage = 'Startup shortcut fallback installed for next user logon.'
                } else {
                    $result.StartupShortcutMessage = 'Could not install tray startup shortcut fallback.'
                }
                Write-AgentLocalLog ("Tray startup shortcut fallback: Installed={0}; Message={1}" -f $result.StartupShortcutInstalled,$result.StartupShortcutMessage)
            }
        }
        if ($launchForCurrentUser) {
            $result.LaunchAttempted = $true
            if ($result.TaskRegistered) {
                try {
                    Start-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction Stop
                    $result.LaunchMessage = 'Start-ScheduledTask was called. If a user is currently logged on, the tray should appear in that user session; otherwise it appears at next logon.'
                } catch {
                    try {
                        schtasks.exe /Run /TN ($taskPath + $taskName) | Out-Null
                        $result.LaunchMessage = 'schtasks /Run was called. If a user is currently logged on, the tray should appear in that user session; otherwise it appears at next logon.'
                    } catch {
                        $result.LaunchMessage = 'Could not start the tray task immediately. It will start at next user logon. ' + $_.Exception.Message
                    }
                }
            } else {
                $result.LaunchMessage = 'Tray scheduled task registration failed; fallback launchers were installed for next user logon only.'
            }
        }
        Start-Sleep -Milliseconds 500
        $result.Task = Get-TrayTaskInfoSafe -TaskPath $taskPath -TaskName $taskName
        $result.Installed = ([bool]$result.TaskRegistered -or [bool]$result.StartupShortcutInstalled -or [bool]$result.RunKeyInstalled)
        $statusPath = Join-Path (Join-Path $installRoot 'State') 'tray-deployment-last.json'
        $result.DeploymentStatusPath = $statusPath
        Save-TrayDeploymentStatus -Result $result
        $result.Message = "Tray companion installed as $taskPath$taskName. TaskRegistered=$($result.TaskRegistered); RunKeyFallback=$($result.RunKeyInstalled); StartupShortcutFallback=$($result.StartupShortcutInstalled). $($result.LaunchMessage)"
    } catch {
        $result.Message = $_.Exception.Message
        Write-AgentLocalLog ("Tray companion policy failed: {0}" -f $_.Exception.Message) 'ERROR'
        Save-TrayDeploymentStatus -Result $result
    }
    return $result
}


function New-AgentSelfUninstallPlan {
    param([object]$Config)
    $result = @{ Attempted=$true; Scheduled=$false; Message='Remote uninstall plan was not created.'; CleanupScript=''; PayloadPath='' }
    try {
        $installRoot = Split-Path -Parent $ConfigPath
        if (-not $installRoot) { $installRoot = "$env:ProgramData\EndpointOpsStandard" }
        $payloadPath = Join-Path $env:TEMP ('EndpointOpsStandardAgent-Uninstall-' + [guid]::NewGuid().ToString() + '.json')
        $cleanupScript = Join-Path $env:TEMP ('EndpointOpsStandardAgent-Uninstall-' + [guid]::NewGuid().ToString() + '.ps1')
        [ordered]@{ InstallRoot=$installRoot; ConfigPath=$ConfigPath; RequestedAt=(Get-Date).ToString('o') } | ConvertTo-Json -Depth 5 | Save-JsonAtomic -Path $payloadPath
        @'
param([string]$PayloadPath)
Start-Sleep -Seconds 8
$ErrorActionPreference = 'SilentlyContinue'
$payload = $null
try { $payload = Get-Content -LiteralPath $PayloadPath -Raw | ConvertFrom-Json } catch { }
$installRoot = if ($payload -and $payload.InstallRoot) { [string]$payload.InstallRoot } else { "$env:ProgramData\EndpointOpsStandard" }
try { Unregister-ScheduledTask -TaskName 'EndpointOpsStandardAgent' -TaskPath '\EndpointOps\' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
try { Unregister-ScheduledTask -TaskName 'EndpointOpsStandardAgent' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
try { Unregister-ScheduledTask -TaskName 'EndpointOpsStandardAgent-PolicyCheck' -TaskPath '\EndpointOps\' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
try { Unregister-ScheduledTask -TaskName 'EndpointOpsStandardAgent-Telemetry' -TaskPath '\EndpointOps\' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
try { Unregister-ScheduledTask -TaskName 'EndpointOpsTray' -TaskPath '\EndpointOps\' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
try { Unregister-ScheduledTask -TaskName 'EndpointOpsTray' -Confirm:$false -ErrorAction SilentlyContinue } catch { }
try { Remove-ItemProperty -LiteralPath 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'EndpointOpsTray' -Force -ErrorAction SilentlyContinue } catch { }
try { Remove-Item -LiteralPath (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup\EndpointOpsTray.lnk') -Force -ErrorAction SilentlyContinue } catch { }
try { Remove-Item -LiteralPath $installRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }
try { Remove-Item -LiteralPath $PayloadPath -Force -ErrorAction SilentlyContinue } catch { }
try { Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue } catch { }
'@ | Set-Content -LiteralPath $cleanupScript -Encoding UTF8
        $result.Scheduled = $true
        $result.CleanupScript = $cleanupScript
        $result.PayloadPath = $payloadPath
        $result.Message = 'Remote uninstall accepted. Cleanup will run after this report is submitted.'
    } catch {
        $result.Message = $_.Exception.Message
    }
    return $result
}

function Start-AgentSelfUninstall {
    param([hashtable]$Plan)
    if (-not $Plan -or -not $Plan.Scheduled -or -not $Plan.CleanupScript) { return }
    try {
        # -WindowStyle Hidden on Start-Process is not honored once the OS routes the new
        # console through Windows Terminal (the Windows 11 default terminal host), which
        # would otherwise leave a visible blank terminal window during self-uninstall.
        # CreateNoWindow prevents a console from being allocated in the first place.
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = 'powershell.exe'
        $psi.Arguments = ('-NoProfile -ExecutionPolicy Bypass -File {0} -PayloadPath {1}' -f (Convert-CommandLineArgument -Value ([string]$Plan.CleanupScript)),(Convert-CommandLineArgument -Value ([string]$Plan.PayloadPath)))
        $psi.CreateNoWindow = $true
        $psi.UseShellExecute = $false
        [void][System.Diagnostics.Process]::Start($psi)
    } catch { }
}

function Get-AgentTransportHint {
    <#
    .SYNOPSIS
        Turn a transport-layer failure into something an admin can act on.
    .DESCRIPTION
        Turns the raw .NET message and stack trace of a transport failure into a message an admin
        can act on. For example, after the server's certificate is replaced, "Could not establish
        trust relationship for the SSL/TLS secure channel" is reported with its cause (the
        endpoint's PinnedServerCertSha256 no longer matches) and the fix (re-issue the enrolment
        package, which carries the current pin).

        Same treatment the Linux and macOS agents give URLError/SSLError. Returns '' when the
        failure is not a transport one, so every other error keeps its existing output.
    #>
    param($ErrorRecord, [string]$ServerUrl)
    $text = ''
    $ex = $ErrorRecord.Exception
    $depth = 0
    while ($ex -and $depth -lt 8) { $text += ' ' + [string]$ex.Message; $ex = $ex.InnerException; $depth++ }
    $where = if ([string]::IsNullOrWhiteSpace($ServerUrl)) { 'the EndpointOps server' } else { $ServerUrl }
    if ($text -match 'trust relationship|SSL/TLS|SecureChannelFailure|certificate') {
        return ("Could not establish a trusted TLS connection to {0}. The most likely cause is that the server's certificate has been replaced since this endpoint enrolled, so PinnedServerCertSha256 in agent-config.json no longer matches it. Generate a fresh enrolment package from Core > Deploy Agents (it carries the current pin) and re-run the installer; it keeps this endpoint's existing identity. If the server uses a CA-issued certificate, check that this machine trusts the issuing CA." -f $where)
    }
    if ($text -match 'Unable to connect|actively refused|timed out|timeout|could not be resolved|No such host|unreachable') {
        return ("Could not reach {0}. Check that the host and port are reachable from this endpoint (firewall, VPN, wrong port) and that the server is running." -f $where)
    }
    return ''
}

function Get-AgentLastFailurePath {
    Join-Path (Join-Path (Get-AgentInstallRoot) 'State') 'last-failure.json'
}

function Write-AgentLastFailure {
    <#
    .SYNOPSIS
        Remember a failed run until the server has been told about it.
    .DESCRIPTION
        An endpoint that cannot reach the server looks exactly like one that is switched off: both
        stop checking in, and the console says "stale". The agent knows which it was (for example
        "Fatal Standard agent error: (504) Gateway Timeout" in its own log), so the failure is
        recorded here and sent with a later check-in.

        current-status.json cannot carry it, because each run overwrites that file. This file is
        separate, survives a successful run, and accumulates: "failed 12 times since Tuesday, last
        because X" says far more than one message.
    #>
    param([string]$Message,[string]$Hint,[int]$ExitCode=1)
    try {
        $path = Get-AgentLastFailurePath
        $dir = Split-Path -Parent $path
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
        $now = (Get-Date).ToString('o')
        $first = $now; $count = 0
        if (Test-Path -LiteralPath $path) {
            try {
                $prev = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($prev.FirstFailureAt) { $first = [string]$prev.FirstFailureAt }
                if ($prev.FailureCount) { $count = [int]$prev.FailureCount }
            } catch { }
        }
        if ($Message.Length -gt 1000) { $Message = $Message.Substring(0, 1000) }
        if ($Hint.Length -gt 1000) { $Hint = $Hint.Substring(0, 1000) }
        [ordered]@{
            FirstFailureAt = $first
            LastFailureAt  = $now
            FailureCount   = $count + 1
            Message        = $Message
            Hint           = $Hint
            ExitCode       = $ExitCode
        } | ConvertTo-Json -Compress | Save-JsonAtomic -Path $path
    } catch { }
}

function Read-AgentLastFailure {
    try {
        $path = Get-AgentLastFailurePath
        if (-not (Test-Path -LiteralPath $path)) { return $null }
        return (Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json)
    } catch { return $null }
}

$Script:EndpointOpsRunStartedAt = (Get-Date).ToString('o')
trap {
    $message = $_.Exception.Message
    try {
        $hintUrl = ''
        try { if (Test-Path -LiteralPath $ConfigPath) { $hintUrl = [string](Read-AgentConfig).ServerUrl } } catch { }
        $hint = Get-AgentTransportHint -ErrorRecord $_ -ServerUrl $hintUrl
        if ($hint) { Write-AgentLocalLog $hint 'ERROR' }
        Write-AgentLastFailure -Message $message -Hint $hint -ExitCode 1
        # Only a failure to REACH the server counts towards falling back. A bug
        # in this script is not evidence the server has gone, and Get-AgentTransportHint
        # returns '' for everything that is not a transport failure.
        if ($hint -and (Test-Path -LiteralPath $ConfigPath)) {
            $streakConfig = Read-AgentConfig
            $streakConfig | Add-Member -NotePropertyName ServerUrlConsecutiveFailures -NotePropertyValue ((Get-AgentServerUrlFailureCount -Config $streakConfig) + 1) -Force
            Save-AgentConfig $streakConfig
        }
    } catch { }
    try { Write-AgentLocalLog ("Fatal Standard agent error: {0}`n{1}" -f $message, $_.ScriptStackTrace) 'ERROR' } catch { }
    try {
        $fatalConfig = if (Test-Path -LiteralPath $ConfigPath) { Read-AgentConfig } else { [pscustomobject]@{ ServerUrl='' } }
        Write-AgentLocalStatus -Config $fatalConfig -StartedAt $Script:EndpointOpsRunStartedAt -Result 'Failed' -ExitCode 1 -Message $message
    } catch { }
    exit 1
}

# A second instance must not start while one is already running: the two runs would duplicate every
# download, hash and install attempt.
if (-not (Enter-AgentSingleInstanceLock -ConfigPath $ConfigPath -Mode $Mode)) {
    if (Test-AgentRunInFlight) {
        # Benign: the work is happening in the other process. Logged, and not written to the status
        # file, since the run holding the lock already published CurrentlyRunning there.
        try { Write-AgentLocalLog 'Another EndpointOps Standard agent run is already in progress on this machine; exiting without starting a second one.' 'WARN' } catch { }
        exit 0
    }
    # The lock is held but nothing is actually running behind it. Record a
    # failure rather than exiting quietly: a run that silently does nothing
    # is indistinguishable from a healthy one, and that is exactly what an
    # attacker squatting on the mutex would want it to look like.
    $lockMessage = 'The single-instance lock is held but no agent run is in progress. Refusing to run; this endpoint will not check in until the lock is released.'
    try { Write-AgentLocalLog $lockMessage 'ERROR' } catch { }
    try {
        $lockConfig = if (Test-Path -LiteralPath $ConfigPath) { Read-AgentConfig } else { [pscustomobject]@{ ServerUrl = '' } }
        Write-AgentLocalStatus -Config $lockConfig -StartedAt $Script:EndpointOpsRunStartedAt -Result 'Failed' -ExitCode 1 -Message $lockMessage
    } catch { }
    exit 1
}
Set-AgentBackgroundPriority

$config = Read-AgentConfig
# After the config is read, not before: the check-in has to happen either way,
# and a root found weak is repaired here and the steps that act on files from
# it are withheld below.
$Script:InstallRootSecure = Assert-AgentInstallRootSecure
Test-InstalledAgentArtifactSignature -Config $config

if ($Mode -ne 'Checkin') {
    # PolicyCheck and Telemetry only ever run against an already-enrolled
    # endpoint -- enrollment stays the Checkin tier's job alone, so an
    # endpoint that has not completed its first Checkin yet simply has
    # nothing for either of these runs to do.
    if (-not $config.AgentId -or -not $config.AgentSecret) {
        try { Write-AgentLocalLog "No AgentId/AgentSecret configured yet; skipping this $Mode run until the Checkin tier completes enrollment." 'INFO' } catch { }
        exit 0
    }
    if ($Mode -eq 'PolicyCheck') {
        # Asks the server whether anything changed. When something did, this
        # run becomes a full Checkin (same lock, same code, same checks) rather
        # than waiting up to an hour for the scheduled one; it never runs jobs
        # or policy through a lighter path of its own.
        try {
            $policyCheckResponse = Invoke-AgentApi -Path '/api/agent/policy-check' -Body @{ AgentVersion = $AgentVersion; Platform = 'Windows' } -Config $config -UseAgentAuth -SkipMtls
        } catch {
            try { Write-AgentLocalLog ("PolicyCheck run failed: {0}" -f $_.Exception.Message) 'WARN' } catch { }
            exit 0
        }
        $policyState = Read-PolicyCheckState
        $escalation = Get-PolicyEscalationDecision -Response $policyCheckResponse -State $policyState -NowEpoch ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
        Set-AgentTierIntervals -Response $policyCheckResponse -State $policyState
        $policyState['LastCheckedAt'] = (Get-Date).ToString('o')
        if ($escalation.Reason -in @('unchanged', 'seed')) { Set-AgentActedDigests -State $policyState -Response $policyCheckResponse }
        elseif ($escalation.Reason -eq 'invalid') { try { Write-AgentLocalLog 'The server sent no valid policy digest; not acting on this PolicyCheck.' 'WARN' } catch { } }
        if (-not $escalation.Escalate) {
            Write-PolicyCheckState -State $policyState
            exit 0
        }
        # The PolicyCheck mutex must stay referenced while the Checkin one is
        # taken, or the first can be collected and released mid-run.
        $Script:PolicyCheckMutex = $Script:AgentSingleInstanceMutex
        if (-not (Enter-AgentSingleInstanceLock -ConfigPath $ConfigPath -Mode 'Checkin')) {
            try { Write-AgentLocalLog 'A Checkin run is already in progress; it will pick up the change.' 'INFO' } catch { }
            Write-PolicyCheckState -State $policyState
            exit 0
        }
        $policyState['LastEscalationEpoch'] = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        Write-PolicyCheckState -State $policyState
        try { Write-AgentLocalLog ("{0} detected; running a full Checkin now." -f $escalation.Reason) 'INFO' } catch { }
        $Script:PolicySnapshot = $policyCheckResponse
        $Mode = 'Checkin'
    }
    if ($Mode -eq 'Telemetry') {
        # Reuses /api/agent/policy-check to learn the current
        # SoftwareInventory/HardwareInventory settings -- this tier has no
        # checkin/jobs call of its own in the same run to learn them from,
        # and those settings are not cached locally between runs.
        try {
            $telemetryPolicy = Invoke-AgentApi -Path '/api/agent/policy-check' -Body @{ AgentVersion = $AgentVersion; Platform = 'Windows' } -Config $config -UseAgentAuth
            $softwareInventorySettings = Get-SoftwareInventorySettings -Config $config -ServerSettings $telemetryPolicy.SoftwareInventory
            $hardwareInventorySettings = Get-HardwareInventorySettings -Config $config -ServerSettings $telemetryPolicy.HardwareInventory
            $telemetryBody = @{ Hostname = $env:COMPUTERNAME; Platform = 'Windows'; AgentVersion = $AgentVersion }
            $telemetryBody = Add-InstalledSoftwareInventoryToBody -Body $telemetryBody -Settings $softwareInventorySettings
            $telemetryBody = Add-HardwareInventoryToBody -Body $telemetryBody -Settings $hardwareInventorySettings
            Invoke-AgentApi -Path '/api/agent/telemetry' -Body $telemetryBody -Config $config -UseAgentAuth | Out-Null
            try { Write-AgentLocalLog 'Telemetry run completed.' 'INFO' } catch { }
        } catch {
            try { Write-AgentLocalLog ("Telemetry run failed: {0}" -f $_.Exception.Message) 'WARN' } catch { }
        }
        exit 0
    }
}

# Before anything that can download and run code as SYSTEM: every such gate refuses when no
# Authenticode signer is pinned.
try {
    $authenticodePin = Initialize-AgentAuthenticodePin -Config $config
    if ($authenticodePin.Changed) { Write-AgentLocalLog $authenticodePin.Message 'WARN' }
    elseif (-not $authenticodePin.Thumbprint -and $authenticodePin.Message -notlike 'An Authenticode signer pin is already configured*') { Write-AgentLocalLog $authenticodePin.Message 'ERROR' }
} catch {
    Write-AgentLocalLog ("Could not establish the local Authenticode signer pin: {0}. Signed downloads stay refused until it is set; re-run the EndpointOps Standard agent installer on this endpoint." -f $_.Exception.Message) 'ERROR'
}

$serverUrlFallback = @{ Changed = $false }
if ($config.PSObject.Properties['AgentId'] -and $config.AgentId) { $serverUrlFallback = Invoke-AgentServerUrlFallback -Config $config }
$hostname = $env:COMPUTERNAME
$runStartedAt = $Script:EndpointOpsRunStartedAt
# Publish the in-flight run before the long-running work starts, so the Core and the Tray can both see
# CurrentlyRunning.
Write-AgentLocalStatus -Config $config -StartedAt $runStartedAt -Result 'Running' -CurrentlyRunning
$osMeta = Get-WindowsOsMetadata
$installedPrograms = @(Get-InstalledPrograms)
$securityInventory = Get-SecurityProductInventory -Programs $installedPrograms
$agentCompliance = New-AgentCompliancePayload
$os = $osMeta.OS

try {
    if (-not $config.AgentId -or -not $config.AgentSecret) {
        if (-not $config.EnrollmentToken) { throw 'No AgentId/AgentSecret and no EnrollmentToken are configured.' }
        $enrollBody = Add-HashtableToBody -Body @{ EnrollmentToken = [string]$config.EnrollmentToken; Hostname = $hostname; OS = $os; Platform = 'Windows'; MachineGuid = Get-MachineGuid; AgentVersion = $AgentVersion } -Values $osMeta
        $enrollBody = Add-AgentComplianceToBody -Body $enrollBody -Compliance $agentCompliance
        $enrollBody = Add-HashtableToBody -Body $enrollBody -Values $securityInventory
        $enrollBody['EndpointInventory'] = $securityInventory
        $resp = Invoke-AgentApi -Path '/api/agent/enroll' -Body $enrollBody -Config $config
        $config | Add-Member -NotePropertyName AgentId -NotePropertyValue $resp.AgentId -Force
        $config | Add-Member -NotePropertyName AgentSecret -NotePropertyValue $resp.AgentSecret -Force
        $config.EnrollmentToken = ''
        if (Test-AgentObjectProperty -Object $resp -Name 'ClientCertificate') {
            $config | Add-Member -NotePropertyName ClientCertificatePem -NotePropertyValue $resp.ClientCertificate.CertificatePem -Force
            $config | Add-Member -NotePropertyName ClientCertificatePrivateKeyPem -NotePropertyValue $resp.ClientCertificate.PrivateKeyPem -Force
        }
        if (Test-AgentObjectProperty -Object $resp -Name 'AgentMtlsPort') {
            $config | Add-Member -NotePropertyName AgentMtlsPort -NotePropertyValue $resp.AgentMtlsPort -Force
        }
        $serverUrlSync = Update-AgentServerUrlIfChanged -Config $config -Response $resp
        Save-AgentConfig $config
    }

    $checkinBody = Add-HashtableToBody -Body @{ Hostname = $hostname; OS = $os; Platform = 'Windows'; MachineGuid = Get-MachineGuid; AgentVersion = $AgentVersion; LocalTime = (Get-Date).ToString('o') } -Values $osMeta
    $checkinBody = Add-AgentComplianceToBody -Body $checkinBody -Compliance $agentCompliance
    $checkinBody = Add-HashtableToBody -Body $checkinBody -Values $securityInventory
    $checkinBody['EndpointInventory'] = $securityInventory
    $pendingFailure = Read-AgentLastFailure
    if ($pendingFailure) { $checkinBody['LastFailure'] = $pendingFailure }
    if ($null -eq $Script:PolicySnapshot) { $Script:PolicySnapshot = Get-AgentPolicySnapshot -Config $config }
    $checkinResponse = Invoke-AgentApi -Path '/api/agent/checkin' -Body $checkinBody -Config $config -UseAgentAuth
    # Only once the server says it kept it. A server older than this agent
    # ignores the field and does not acknowledge, so the record survives and is
    # sent again rather than being thrown away unseen.
    if ($pendingFailure -and (Test-AgentObjectProperty -Object $checkinResponse -Name 'LastFailureAcknowledged') -and $checkinResponse.LastFailureAcknowledged) {
        try { Remove-Item -LiteralPath (Get-AgentLastFailurePath) -Force -ErrorAction Stop } catch { }
    }
    if ((Get-AgentServerUrlFailureCount -Config $config) -gt 0) {
        $config | Add-Member -NotePropertyName ServerUrlConsecutiveFailures -NotePropertyValue 0 -Force
        Save-AgentConfig $config
    }
    if (Test-AgentObjectProperty -Object $checkinResponse -Name 'ClientCertificate') {
        # Reissued on the server's cadence (ClientCertReissueThresholdDays); only present in the
        # response when a reissue was due.
        $config | Add-Member -NotePropertyName ClientCertificatePem -NotePropertyValue $checkinResponse.ClientCertificate.CertificatePem -Force
        $config | Add-Member -NotePropertyName ClientCertificatePrivateKeyPem -NotePropertyValue $checkinResponse.ClientCertificate.PrivateKeyPem -Force
        Save-AgentConfig $config
    }
    if ((Test-AgentObjectProperty -Object $checkinResponse -Name 'AgentMtlsPort') -and $checkinResponse.AgentMtlsPort -ne $config.AgentMtlsPort) {
        $config | Add-Member -NotePropertyName AgentMtlsPort -NotePropertyValue $checkinResponse.AgentMtlsPort -Force
        Save-AgentConfig $config
    }
} catch {
    if ([string]$_.Exception.Message -like 'AGENT_DECOMMISSIONED:*') {
        $refusalReason = ([string]$_.Exception.Message) -replace '^AGENT_DECOMMISSIONED:\s*', ''
        $refusalMeaning = 'The server refused the request and gave the reason above.'
        if ($refusalReason -match '(?i)revok|retire') { $refusalMeaning = 'An administrator retired this endpoint or revoked its credentials.' }
        elseif ($refusalReason -match '(?i)invalid agent credentials') { $refusalMeaning = "The server does not recognise this endpoint's credentials. Its record was most likely removed from inventory (or its secret was replaced). Run a fresh enrolment package from Core > Deploy Agents if it should be managed." }
        try { Write-AgentLocalLog ("Server refused check-in ({0}). {1} Exiting cleanly." -f $refusalReason, $refusalMeaning) 'WARN' } catch { }
        try { Write-AgentLocalStatus -Config $config -StartedAt $Script:EndpointOpsRunStartedAt -Result 'Retired' -ExitCode 0 -Message ("Server refused check-in: {0}" -f $refusalReason) } catch { }
        exit 0
    }
    throw
}
$checkinServerUrlSync = Update-AgentServerUrlIfChanged -Config $config -Response $checkinResponse
if ($checkinServerUrlSync.Changed) { $serverUrlSync = $checkinServerUrlSync }
if ($serverUrlFallback.Changed -and -not ($serverUrlSync -and $serverUrlSync.Changed)) { $serverUrlSync = $serverUrlFallback }
if (-not $serverUrlSync) { $serverUrlSync = @{ Changed = $false } }

$jobs = Invoke-AgentApi -Path '/api/agent/jobs' -Body @{ AgentVersion=$AgentVersion; Platform='Windows' } -Config $config -UseAgentAuth

# Only attempted when this endpoint's local config opts in, so endpoints outside the Conform cohort
# make no extra round-trip. Wrapped in try/catch because a failure here (broker missing, trust file
# missing, a bad plan) must never break the rest of check-in/reporting; Invoke-ConformCapabilityBroker
# already turns per-plan failures into a reported result.
# Resolved before the Conform block below because Invoke-ConformReconciliation gates a BitLocker
# encrypt plan on it.
$bitLockerEscrowSettings = Get-BitLockerEscrowSettings -Config $config -ServerSettings $checkinResponse.BitLockerEscrow
if ($jobs -and $jobs.BitLockerEscrow) { $bitLockerEscrowSettings = Get-BitLockerEscrowSettings -Config $config -ServerSettings $jobs.BitLockerEscrow }

$conformResults = @()
$conformServerSettings = $checkinResponse.Conform
if ($jobs -and $jobs.Conform) { $conformServerSettings = $jobs.Conform }
$conformSettingsForReconcile = Get-ConformSettings -Config $config -ServerSettings $conformServerSettings
if ($conformSettingsForReconcile.Enabled -and $Script:InstallRootSecure -eq $false) {
    Write-AgentLocalLog 'Conform: withheld this run because the install root could not be secured (see the CRITICAL entry above).' 'ERROR'
} elseif ($conformSettingsForReconcile.Enabled) {
    try {
        $conformReconcileBody = @{ AgentVersion=$AgentVersion; Platform='Windows' }
        $conformBrokerFeatures = Get-ConformBrokerFeatures -Config $config -BrokerPath $conformSettingsForReconcile.BrokerPath
        if ($conformBrokerFeatures) { $conformReconcileBody.BrokerFeatures = $conformBrokerFeatures }
        $conformReconcileResponse = Invoke-AgentApi -Path '/api/agent/reconcile' -Body $conformReconcileBody -Config $config -UseAgentAuth
        $conformResults = @(Invoke-ConformReconciliation -BitLockerEscrowSettings $bitLockerEscrowSettings -Config $config -ReconcileResponse $conformReconcileResponse)
        Write-ConformReconcileSummary -ReconcileResponse $conformReconcileResponse -Results $conformResults
    } catch {
        Write-AgentLocalLog ("EndpointOps Conform reconciliation attempt failed (non-fatal): {0}" -f $_.Exception.Message) 'WARN'
    }
} elseif ($null -ne $conformServerSettings -and (Test-AgentObjectProperty -Object $conformServerSettings -Name 'Enabled')) {
    Write-AgentLocalLog 'Conform: switched off on the server (Conform.Enabled is false in Core), so nothing was reconciled.'
} else {
    Write-AgentLocalLog 'Conform: the server sent no Conform setting and local config does not enable it, so nothing was reconciled.'
}
$softwareInventorySettings = Get-SoftwareInventorySettings -Config $config -ServerSettings $checkinResponse.SoftwareInventory
if ($jobs -and $jobs.SoftwareInventory) { $softwareInventorySettings = Get-SoftwareInventorySettings -Config $config -ServerSettings $jobs.SoftwareInventory }
$hardwareInventorySettings = Get-HardwareInventorySettings -Config $config -ServerSettings $checkinResponse.HardwareInventory
if ($jobs -and $jobs.HardwareInventory) { $hardwareInventorySettings = Get-HardwareInventorySettings -Config $config -ServerSettings $jobs.HardwareInventory }
$neighbourDiscoverySettings = Get-NeighbourDiscoverySettings -ServerSettings $checkinResponse.NeighbourDiscovery
if ($jobs -and $jobs.NeighbourDiscovery) { $neighbourDiscoverySettings = Get-NeighbourDiscoverySettings -ServerSettings $jobs.NeighbourDiscovery }
$serviceCheckSettings = Get-ServiceCheckSettings -Config $config -ServerSettings $checkinResponse.ServiceChecks
if ($jobs -and $jobs.ServiceChecks) { $serviceCheckSettings = Get-ServiceCheckSettings -Config $config -ServerSettings $jobs.ServiceChecks }
$complianceProductSettings = Get-ComplianceProductSettings -Config $config -ServerSettings $checkinResponse.ComplianceProducts
if ($jobs -and $jobs.ComplianceProducts) { $complianceProductSettings = Get-ComplianceProductSettings -Config $config -ServerSettings $jobs.ComplianceProducts }
$complianceProductResults = @(Get-ComplianceProductResults -Programs $installedPrograms -Settings $complianceProductSettings)
$trayCompanionSettings = $checkinResponse.TrayCompanion
if ($jobs -and $jobs.TrayCompanion) { $trayCompanionSettings = $jobs.TrayCompanion }
$userPromptSettings = $checkinResponse.UserPrompt
if ($jobs -and $jobs.UserPrompt) { $userPromptSettings = $jobs.UserPrompt }
$brandingSettings = $checkinResponse.Branding
if ($jobs -and $jobs.Branding) { $brandingSettings = $jobs.Branding }
$trayCompanionResult = Invoke-StandardTrayCompanionPolicy -Config $config -TraySettings $trayCompanionSettings -UserPromptSettings $userPromptSettings -BrandingSettings $brandingSettings
$wingetPrereqSettings = $checkinResponse.WinGetPrereq
if ($jobs -and $jobs.WinGetPrereq) { $wingetPrereqSettings = $jobs.WinGetPrereq }
$wingetPrereqResult = Invoke-WinGetPrerequisiteCheck -Config $config -ServerSettings $wingetPrereqSettings
Write-AgentLocalLog ("WinGet prerequisite check result: Attempted={0}; AlreadyPresent={1}; Installed={2}; Message={3}" -f $wingetPrereqResult.Attempted,$wingetPrereqResult.AlreadyPresent,$wingetPrereqResult.Installed,$wingetPrereqResult.Message)
Write-AgentLocalLog ("VC++ Redistributable check result: Attempted={0}; AlreadyPresent={1}; Installed={2}; Message={3}" -f $wingetPrereqResult.VCRedistAttempted,$wingetPrereqResult.VCRedistAlreadyPresent,$wingetPrereqResult.VCRedistInstalled,$wingetPrereqResult.VCRedistMessage)
$windowsAppUpdateSettings = $checkinResponse.WindowsAppUpdates
if ($jobs -and $jobs.WindowsAppUpdates) { $windowsAppUpdateSettings = $jobs.WindowsAppUpdates }
$proxyCacheSettings = $checkinResponse.UpdateProxyCache
# Compare-only: logs when the server advertises different pins, never applies them.
$advertisedAgentUpdateTrust = if ($jobs -and $jobs.AgentUpdateTrust) { $jobs.AgentUpdateTrust } else { $checkinResponse.AgentUpdateTrust }
[void](Update-AgentUpdateTrustIfChanged -Config $config -Response $advertisedAgentUpdateTrust)
$rolloutPaused = [bool]$jobs.RolloutPaused
$windowsAppUpdateResult = Invoke-WindowsStandardAppUpdates -Config $config -Settings $windowsAppUpdateSettings -RolloutPaused $rolloutPaused -ProxySettings $proxyCacheSettings -UserPromptSettings $userPromptSettings
if ($windowsAppUpdateResult.CaughtUp) { Reset-StandardUserPromptSkipState -UserPromptSettings $userPromptSettings }
Write-AgentLocalLog ("Windows app update result: Attempted={0}; PendingBeforeCount={1}; UpdatedCount={2}; Message={3}" -f $windowsAppUpdateResult.Attempted,$windowsAppUpdateResult.PendingBeforeCount,$windowsAppUpdateResult.UpdatedCount,$windowsAppUpdateResult.Message)
$serviceCheckRows = @(Get-AgentServiceCheckResults -Settings $serviceCheckSettings)
$serviceCheckSummary = New-ServiceCheckSummary -Rows $serviceCheckRows -Enabled ([bool]$serviceCheckSettings.Enabled)
$combinedCompliance = @($agentCompliance.Results) + @($serviceCheckRows)
$combinedSummary = $agentCompliance.Summary
$combinedSummary.ServiceCheckCount = $serviceCheckSummary.Checked
$combinedSummary.NonCompliantResultCount = [int]$combinedSummary.NonCompliantResultCount + [int]$serviceCheckSummary.Failed
$combinedSummary.OverallCompliant = ([bool]$combinedSummary.OverallCompliant -and [bool]$serviceCheckSummary.OverallCompliant)
$agentUpdateResult = @{ Attempted=$false; Updated=$false; Message='No update requested.' }
$agentUninstallResult = @{ Attempted=$false; Scheduled=$false; Message='No uninstall requested.' }
$pendingAgentUninstall = $false
$autoUpdate = $true
if ($null -ne $config.AutoUpdate) { $autoUpdate = [bool]$config.AutoUpdate }
foreach ($job in @($jobs.Jobs)) {
    $action = [string]$job.Action; if (-not $action) { $action = [string]$job.Type }
    if ($action -match 'AgentUninstall|UninstallAgent|RemoveAgent') { $agentUninstallResult = New-AgentSelfUninstallPlan -Config $config; $pendingAgentUninstall = [bool]$agentUninstallResult.Scheduled }
}
if ($autoUpdate -and -not $pendingAgentUninstall) { $agentUpdateResult = Invoke-AgentSelfUpdate -Config $config }
foreach ($job in @($jobs.Jobs)) {
    $action = [string]$job.Action; if (-not $action) { $action = [string]$job.Type }
    # Skipped when the automatic update above already asked the server this run: asking again repeats the same download, and after a
    # successful update it would install the same build a second time and overwrite the .bak of the previous version with the new one.
    if ((-not $pendingAgentUninstall) -and (-not $agentUpdateResult.Attempted) -and $action -match 'AgentUpdate|UpdateAgent|SelfUpdate') { $agentUpdateResult = Invoke-AgentSelfUpdate -Config $config -Force }
}
Write-AgentLocalLog ("Agent self-update result: Attempted={0}; Updated={1}; LatestVersion={2}; SignatureVerified={3}; Message={4}" -f $agentUpdateResult.Attempted,$agentUpdateResult.Updated,$agentUpdateResult.LatestVersion,$agentUpdateResult.SignatureVerified,$agentUpdateResult.Message)

# Keeps this endpoint's capability broker current via the same channel the agent script's own
# self-update just used; see Invoke-ConformBrokerSelfUpdate. Only attempted when Conform is enabled
# locally.
$conformBrokerUpdateResult = @{ Attempted = $false; Updated = $false; Message = 'No update attempted.' }
if ($autoUpdate -and -not $pendingAgentUninstall) {
    $conformSettingsForUpdate = Get-ConformSettings -Config $config -ServerSettings $conformServerSettings
    if ($conformSettingsForUpdate.Enabled) {
        $conformBrokerUpdateResult = Invoke-ConformBrokerSelfUpdate -Config $config -BrokerPath $conformSettingsForUpdate.BrokerPath
        Write-AgentLocalLog ("Capability broker update result: Attempted={0}; Updated={1}; Message={2}" -f $conformBrokerUpdateResult.Attempted,$conformBrokerUpdateResult.Updated,$conformBrokerUpdateResult.Message)
    }
}

# Generic "policy applied from server" audit trail: every family here is server-authoritative and wins
# over prior state on each check-in, so the applied state is reported back.
$policyChanges = @()
$policyFamilies = @{ SoftwareInventory = $softwareInventorySettings; NeighbourDiscovery = $neighbourDiscoverySettings; ServiceChecks = $serviceCheckSettings; ComplianceProducts = $complianceProductSettings; TrayCompanion = $trayCompanionSettings; UpdateProxyCache = $proxyCacheSettings; Conform = $conformServerSettings }
foreach ($familyName in $policyFamilies.Keys) {
    $sync = Sync-PolicySnapshot -Config $config -Family $familyName -Value $policyFamilies[$familyName]
    if ($sync.Changed) { $policyChanges += @{ Setting = $familyName; Previous = $sync.Previous; Current = $sync.Current } }
}
# Always persist, not just on change: the first run's baseline write (Sync-PolicySnapshot) must reach
# disk, or later runs would compare against an empty cache.
Save-AgentConfig $config

$reportBody = Add-HashtableToBody -Body @{ RunId = [guid]::NewGuid().ToString(); ComputerName = $hostname; Hostname = $hostname; Platform = 'Windows'; OS = $os; StartedAt = (Get-Date).ToString('o'); EndedAt = (Get-Date).ToString('o'); ExitCode = 0; UpdateMode = 'StandardAgentCheckIn'; AgentVersion = $AgentVersion; JobsAvailable = @($jobs.Jobs).Count; AgentUpdate = $agentUpdateResult; AgentUninstall = $agentUninstallResult; TrayCompanion = $trayCompanionResult; WinGetPrereq = $wingetPrereqResult; PackageUpdate = $windowsAppUpdateResult; UpdateProxyCache = $windowsAppUpdateResult.UpdateProxyCache; Compliance = $combinedCompliance; ComplianceSummary = $combinedSummary; ServiceChecks = $serviceCheckRows; ServiceCheckSummary = $serviceCheckSummary; ServiceChecksCollectedAt = $serviceCheckSummary.CollectedAt; ComplianceProducts = $complianceProductResults; SecureBoot = $agentCompliance.SecureBoot; BitLocker = $agentCompliance.BitLocker; RequiredSoftware = $agentCompliance.RequiredSoftware; ServerUrlChanged = [bool]$serverUrlSync.Changed; ServerUrlPrevious = $serverUrlSync.Previous; ServerUrlCurrent = $serverUrlSync.Current; PolicyChanges = $policyChanges; ConformResults = $conformResults; ConformBrokerUpdate = $conformBrokerUpdateResult } -Values $osMeta
$reportBody = Add-HashtableToBody -Body $reportBody -Values $securityInventory
$reportBody['EndpointInventory'] = $securityInventory
$reportBody = Add-InstalledSoftwareInventoryToBody -Body $reportBody -Settings $softwareInventorySettings
$reportBody = Add-HardwareInventoryToBody -Body $reportBody -Settings $hardwareInventorySettings
$reportBody = Add-NetworkNeighboursToBody -Body $reportBody -Settings $neighbourDiscoverySettings
$bitLockerEscrowResult = $null
try { $bitLockerEscrowResult = Invoke-AgentBitLockerEscrow -Config $config -Settings $bitLockerEscrowSettings }
catch { Write-AgentLocalLog -Level 'ERROR' -Message "BitLocker escrow failed and was skipped for this check-in. $($_.Exception.Message)" }
if ($bitLockerEscrowResult) { $reportBody['BitLockerEscrow'] = $bitLockerEscrowResult }
Invoke-AgentApi -Path '/api/agent/report' -Body $reportBody -Config $config -UseAgentAuth | Out-Null
Write-AgentLocalStatus -Config $config -StartedAt $runStartedAt -Result 'Success' -ExitCode 0 -Message 'Standard agent check-in completed.' -Summary $combinedSummary
Complete-PolicyCheckState -Snapshot $Script:PolicySnapshot
if ($pendingAgentUninstall) { Start-AgentSelfUninstall -Plan $agentUninstallResult; Write-Host "EndpointOps Standard Agent uninstall queued for $hostname"; exit 0 }
Write-Host "EndpointOps Standard Agent check-in completed for $hostname"

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCC9bLisK3/Ne7wI
# Fxl3dhFl7HnZUgeJzGpgEE6p25Q/r6CCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIMGd
# VBXFooyZoRxUKXBG7QF75jrs+zxQWUwp7jOWsS26MA0GCSqGSIb3DQEBAQUABIIB
# AGdQdfCQya+wm4UAcy+CTBppIPwiZSUUrKr9LC8qGUzo58Wz+kW1wtNWRvikUsci
# iTUmgBL5AiEBL3i6EFYW1+aGLXQLDv0bnWZqeSyXnG7if9cAtRHLW9NRfnDIrC1p
# 427D7uXPtYuoF74UAznh2fSdMl7kyzLw/zwgaM8LNVJYmGEUzo1x3WeXMZYPPbNN
# FmXq5bS7lm5DTfOvNhpS79IKJ21ipEPWA8JgDXUOfP0Uuy7/OA/4lSWhm4oQvjlQ
# L9W/TrDCqag31Fft+zR3g9mpAGuhN012khhuFYaqf/8IKV2jkxgn4wPEhAjQ9XJz
# sd3/VdKXlvkxU5W64x4yPss=
# SIG # End signature block
