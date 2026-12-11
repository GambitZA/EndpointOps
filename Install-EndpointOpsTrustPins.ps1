#requires -version 5.1
<#
Install-EndpointOpsTrustPins.ps1

Deploys the trust pins the Windows Enterprise agent needs before it will accept
a self-update from an operator-managed share (EnterpriseAgentUpdate), and keeps
them current. The pins live in the endpoint's LOCAL
%ProgramData%\EndpointOps\local-security-policy.json, never on the share: that
file decides what the share's contents must prove, so whoever can write the
share must not be able to write it.

Everything here is operator-initiated. Nothing reads a pin from the update
share, and only PUBLIC certificates are ever handled: a file that contains
private key material is refused, never read further.

  -Action Bundle   (anywhere; no elevation)
      Turns the public signing certificate into one pin bundle file:
        .\Install-EndpointOpsTrustPins.ps1 -Action Bundle `
            -CertificatePath .\Server\agent-update-signing.cert.pem `
            -KeyId endpointops-agent-signing-v1 -OutFile .\trust-pins.json
      Add -AuthenticodeCertificatePath <public code-signing .cer/.pem> (or
      -AuthenticodeThumbprint) to carry the Authenticode signer pin as well.
      The bundle is deterministic: the same inputs give the same bytes.

  -Action Apply    (on the endpoint, elevated)
      Merges the bundle into the local policy. Idempotent: running it again
      changes nothing. Existing settings are kept, and a second key is added
      beside the first, which is how a key is rotated: Apply the new bundle,
      publish releases signed by the new key, then Revoke the old one.
        .\Install-EndpointOpsTrustPins.ps1 -Action Apply -BundlePath .\trust-pins.json `
            -ExpectedThumbprint <SHA-1 or SHA-256 of the certificate>
      The bundle is trusted only if you confirm the certificate's thumbprint
      (read it from the certificate yourself, not from the bundle), or if the
      bundle sits in a location only Administrators/SYSTEM can write. -Replace
      drops every other update-signing pin instead of adding to them.

  -Action Revoke   (on the endpoint, elevated)
      Removes a key id and/or a certificate (by thumbprint) and/or an
      Authenticode signer pin:
        .\Install-EndpointOpsTrustPins.ps1 -Action Revoke -KeyId endpointops-agent-signing-v1
        .\Install-EndpointOpsTrustPins.ps1 -Action Revoke -Thumbprint <SHA-1 or SHA-256>

  -Action Verify   (on the endpoint)
      Reads the policy and reports every problem: unreadable or malformed
      pins, an expired or non-RSA certificate, missing key id or certificate,
      and any ACL that lets a non-administrator change the file or its
      folder. Exit code 0 means no errors; 1 means at least one. Add
      -BundlePath and/or -ExpectedThumbprint to confirm a specific key is
      what is pinned.

Re-provisioning an already installed endpoint needs no reinstall: run Apply
there (GPO startup script, your management platform, or Invoke-Command).
-PolicyPath writes to another file instead (for example to stage one for
Group Policy Preferences); -SkipAcl is accepted only together with it, and
whatever deploys the staged file must give it an Administrators/SYSTEM-only ACL.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Bundle', 'Apply', 'Revoke', 'Verify')][string]$Action,
    [string]$CertificatePath,
    [string]$KeyId,
    [string[]]$AuthenticodeThumbprint = @(),
    [string]$AuthenticodeCertificatePath,
    [string]$OutFile,
    [string]$BundlePath,
    [string]$ExpectedThumbprint,
    [string]$Thumbprint,
    [switch]$Replace,
    [switch]$Force,
    [switch]$AllowExpired,
    [string]$AgentAccount,
    [switch]$HardenDirectory,
    [string]$PolicyPath,
    [switch]$SkipAcl
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Script:BundleType = 'endpointops-trust-pins'
$Script:BundleVersion = 1
$Script:MaxCertificateBytes = 64KB
$Script:MaxBundleBytes = 256KB
$Script:KeyIdPattern = '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z'
$Script:PinListNames = @('TrustedUpdateSigningKeyIds', 'TrustedUpdateSigningCertificates', 'TrustedUpdateSigningCertificateFiles', 'TrustedAuthenticodeThumbprints')
# SYSTEM, BUILTIN\Administrators, NT SERVICE\TrustedInstaller.
$Script:TrustedWriterSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')

function Get-DefaultPolicyPath {
    return (Join-Path $env:ProgramData 'EndpointOps\local-security-policy.json')
}

function Test-IsElevatedAdministrator {
    $principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ---------------------------------------------------------------- thumbprints

function ConvertTo-CertificateThumbprint {
    # SHA-1 (40) or SHA-256 (64) hex, upper-case. Separators and the invisible
    # characters a copy out of the certificate dialog carries are removed first;
    # anything else that is not hex is refused rather than guessed at.
    param([string]$Value)
    $text = ([string]$Value) -replace '[\s:\u200E\u200F\u202A-\u202E]', ''
    if ($text -notmatch '^([0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$') { throw "'$Value' is not a SHA-1 (40 hex) or SHA-256 (64 hex) thumbprint" }
    return $text.ToUpperInvariant()
}

function ConvertTo-AuthenticodeThumbprint {
    # The agent's Authenticode pin is a SHA-1 thumbprint; its reader drops
    # anything else, which would silently turn a typo into "no pin".
    param([string]$Value)
    $text = ConvertTo-CertificateThumbprint -Value $Value
    if ($text.Length -ne 40) { throw "'$Value' is not a SHA-1 thumbprint; the Authenticode pin takes 40 hex characters" }
    return $text
}

# --------------------------------------------------------------- certificates

function New-CertificateInfo {
    param([Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate, [string]$Label)
    if ($Certificate.HasPrivateKey) { throw "$Label carries a private key; only a public certificate may be used" }
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate)
    $isRsa = ($null -ne $rsa)
    $keySize = 0
    if ($isRsa) { $keySize = $rsa.KeySize; $rsa.Dispose() }
    $sha256 = ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($Certificate.RawData)) -replace '-', '')
    $b64 = [System.Convert]::ToBase64String($Certificate.RawData)
    $lines = for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) }
    return [pscustomobject]@{
        Sha1 = $Certificate.Thumbprint.ToUpperInvariant()
        Sha256 = $sha256.ToUpperInvariant()
        Subject = $Certificate.Subject
        NotBefore = $Certificate.NotBefore.ToUniversalTime()
        NotAfter = $Certificate.NotAfter.ToUniversalTime()
        IsRsa = $isRsa
        KeySize = $keySize
        Pem = ("-----BEGIN CERTIFICATE-----`n" + ($lines -join "`n") + "`n-----END CERTIFICATE-----`n")
    }
}

function ConvertFrom-CertificateBytes {
    # Strict reader for a certificate FILE the operator names: exactly one PEM
    # certificate or a DER certificate. A PFX, a private key, a bundle of several
    # certificates, or anything unparsable is refused.
    param([Parameter(Mandatory)][byte[]]$Bytes, [string]$Label = 'certificate')
    $text = [System.Text.Encoding]::ASCII.GetString($Bytes)
    if ($text -match 'PRIVATE KEY') { throw "$Label contains private key material; refusing to read it. Only a public certificate may be used here." }
    if ($text -match '-----BEGIN CERTIFICATE-----') {
        $found = [regex]::Matches($text, '-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', [System.Text.RegularExpressions.RegexOptions]::Singleline)
        if ($found.Count -ne 1) { throw "$Label must hold exactly one certificate (found $($found.Count))" }
        try { $der = [System.Convert]::FromBase64String(($found[0].Groups[1].Value -replace '\s', '')) }
        catch { throw "$Label has a certificate body that is not valid base64" }
    } else {
        $der = $Bytes
    }
    try { $type = [System.Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($der) }
    catch { throw "$Label is not a certificate" }
    if ($type -ne [System.Security.Cryptography.X509Certificates.X509ContentType]::Cert) { throw "$Label is a $type, not a single public certificate" }
    try { $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $der) }
    catch { throw "$Label could not be parsed as a certificate: $($_.Exception.Message)" }
    return (New-CertificateInfo -Certificate $cert -Label $Label)
}

function Read-PublicCertificateFile {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "certificate file not found: $Path" }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Length -eq 0) { throw "certificate file is empty: $Path" }
    if ($item.Length -gt $Script:MaxCertificateBytes) { throw "certificate file is larger than $($Script:MaxCertificateBytes) bytes: $Path" }
    return (ConvertFrom-CertificateBytes -Bytes ([System.IO.File]::ReadAllBytes($item.FullName)) -Label $Path)
}

function ConvertFrom-PinnedCertificateText {
    # Mirrors how the agent reads a pinned certificate (headers stripped,
    # whitespace ignored, base64 DER) so Verify judges exactly what the agent
    # will load. Returns the certificate info, or throws.
    param([Parameter(Mandatory)][string]$Text)
    $clean = ($Text -replace '-----BEGIN CERTIFICATE-----', '') -replace '-----END CERTIFICATE-----', ''
    $bytes = [System.Convert]::FromBase64String(($clean -replace '\s', ''))
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $bytes)
    return (New-CertificateInfo -Certificate $cert -Label 'pinned certificate')
}

function Test-CertificateUsable {
    # Findings for a certificate that parsed but could not do its job.
    param($Info, [switch]$AllowExpired)
    $problems = New-Object System.Collections.Generic.List[string]
    if (-not $Info.IsRsa) { $problems.Add('is not an RSA certificate, and the agent verifies RSA signatures only') }
    elseif ($Info.KeySize -lt 2048) { $problems.Add("has a $($Info.KeySize)-bit RSA key; 2048 bits is the minimum") }
    $now = [datetime]::UtcNow
    if ($Info.NotBefore -gt $now) { $problems.Add("is not valid until $($Info.NotBefore.ToString('yyyy-MM-dd'))") }
    if ($Info.NotAfter -lt $now -and -not $AllowExpired) { $problems.Add("expired on $($Info.NotAfter.ToString('yyyy-MM-dd'))") }
    return @($problems)
}

# ------------------------------------------------------------------- bundles

function New-TrustPinBundle {
    param(
        [Parameter(Mandatory)][string]$CertificatePath,
        [Parameter(Mandatory)][string]$KeyId,
        [string[]]$AuthenticodeThumbprint = @(),
        [string]$AuthenticodeCertificatePath,
        [switch]$AllowExpired
    )
    $id = $KeyId.Trim()
    if ($id -notmatch $Script:KeyIdPattern) { throw "key id '$KeyId' is not valid (letters, digits, '.', '_' and '-', starting with a letter or digit)" }
    $info = Read-PublicCertificateFile -Path $CertificatePath
    $problems = @(Test-CertificateUsable -Info $info -AllowExpired:$AllowExpired)
    if ($problems.Count -gt 0) { throw "the signing certificate $($problems -join '; ')" }
    $daysLeft = ($info.NotAfter - [datetime]::UtcNow).TotalDays
    if ($daysLeft -lt 0) { Write-Warning "the signing certificate expired on $($info.NotAfter.ToString('yyyy-MM-dd')); it was bundled only because -AllowExpired was given" }
    elseif ($daysLeft -lt 30) { Write-Warning "the signing certificate expires on $($info.NotAfter.ToString('yyyy-MM-dd')); plan its replacement" }

    $pins = New-Object System.Collections.Generic.List[string]
    foreach ($t in @($AuthenticodeThumbprint)) {
        if ([string]::IsNullOrWhiteSpace($t)) { continue }
        $n = ConvertTo-AuthenticodeThumbprint -Value $t
        if (-not $pins.Contains($n)) { $pins.Add($n) }
    }
    if (-not [string]::IsNullOrWhiteSpace($AuthenticodeCertificatePath)) {
        $codeInfo = Read-PublicCertificateFile -Path $AuthenticodeCertificatePath
        if (-not $pins.Contains($codeInfo.Sha1)) { $pins.Add($codeInfo.Sha1) }
    }
    return [ordered]@{
        BundleType = $Script:BundleType
        BundleVersion = $Script:BundleVersion
        KeyId = $id
        CertificatePem = $info.Pem
        CertificateSha1 = $info.Sha1
        CertificateSha256 = $info.Sha256
        CertificateSubject = $info.Subject
        CertificateNotAfter = $info.NotAfter.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        AuthenticodeThumbprints = @($pins)
    }
}

function Read-TrustPinBundle {
    # Strict: an unknown type or version, a bad key id, a certificate that does
    # not hash to the thumbprints the bundle declares, or a malformed Authenticode
    # pin is refused. The declared thumbprints are only a corruption check; what
    # makes a bundle trusted is decided by Assert-BundleSourceTrusted.
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "bundle not found: $Path" }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Length -gt $Script:MaxBundleBytes) { throw "bundle is larger than $($Script:MaxBundleBytes) bytes: $Path" }
    try { $raw = ([System.IO.File]::ReadAllText($item.FullName, [System.Text.Encoding]::UTF8)).TrimStart([char]0xFEFF) | ConvertFrom-Json }
    catch { throw "bundle is not valid JSON: $($_.Exception.Message)" }
    function Field($o, [string]$n) { if ($o -and $o.PSObject.Properties[$n]) { return $o.PSObject.Properties[$n].Value } return $null }
    if ((Field $raw 'BundleType') -cne $Script:BundleType) { throw "not an EndpointOps trust-pin bundle (BundleType)" }
    if ([string](Field $raw 'BundleVersion') -ne [string]$Script:BundleVersion) { throw "unsupported bundle version '$(Field $raw 'BundleVersion')'" }
    $id = ([string](Field $raw 'KeyId')).Trim()
    if ($id -notmatch $Script:KeyIdPattern) { throw "bundle key id '$id' is not valid" }
    $pem = [string](Field $raw 'CertificatePem')
    if ([string]::IsNullOrWhiteSpace($pem)) { throw 'bundle carries no certificate' }
    $info = ConvertFrom-CertificateBytes -Bytes ([System.Text.Encoding]::ASCII.GetBytes($pem)) -Label 'the bundle certificate'
    foreach ($pair in @(@('CertificateSha1', $info.Sha1), @('CertificateSha256', $info.Sha256))) {
        $declared = ([string](Field $raw $pair[0])) -replace '[\s:]', ''
        if ($declared.ToUpperInvariant() -cne $pair[1]) { throw "bundle is damaged: the certificate does not match its declared $($pair[0])" }
    }
    $code = New-Object System.Collections.Generic.List[string]
    foreach ($t in @(Field $raw 'AuthenticodeThumbprints')) {
        if ($null -eq $t) { continue }
        $n = ConvertTo-AuthenticodeThumbprint -Value ([string]$t)
        if (-not $code.Contains($n)) { $code.Add($n) }
    }
    return [pscustomobject]@{ KeyId = $id; Certificate = $info; AuthenticodeThumbprints = @($code) }
}

function Get-AclWriteFindings {
    # Who, beyond SYSTEM and Administrators, could change an object with this
    # ACL. Pure over an ACL object so it can be driven with a synthetic one.
    param([Parameter(Mandatory)]$Acl, [string]$Label = 'path', [switch]$CheckOwner)
    $findings = New-Object System.Collections.Generic.List[string]
    $fsr = [System.Security.AccessControl.FileSystemRights]
    # Individual write-capable bits, not the Modify/Write convenience values: those
    # also carry Synchronize, which a plain read grant has too.
    $writeRights = $fsr::WriteData -bor $fsr::AppendData -bor $fsr::WriteExtendedAttributes -bor $fsr::WriteAttributes -bor $fsr::Delete -bor $fsr::DeleteSubdirectoriesAndFiles -bor $fsr::ChangePermissions -bor $fsr::TakeOwnership
    foreach ($rule in $Acl.Access) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        if (-not ([int]$rule.FileSystemRights -band [int]$writeRights)) { continue }
        try {
            if ($rule.IdentityReference -is [System.Security.Principal.SecurityIdentifier]) { $sid = $rule.IdentityReference.Value }
            else { $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }
        } catch {
            $findings.Add("$Label grants write access to '$($rule.IdentityReference)', which cannot be resolved to a SID to confirm it is an administrator")
            continue
        }
        if ($Script:TrustedWriterSids -notcontains $sid) { $findings.Add("$Label can be changed by '$($rule.IdentityReference)' ($sid); only SYSTEM and Administrators may") }
    }
    if ($CheckOwner) {
        try {
            $owner = $Acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            if ($Script:TrustedWriterSids -notcontains $owner) { $findings.Add("$Label is owned by $owner, and an owner can rewrite its ACL; it must be owned by SYSTEM or Administrators") }
        } catch { $findings.Add("$Label's owner could not be determined: $($_.Exception.Message)") }
    }
    return @($findings)
}

function Get-PathWriteFindings {
    param([Parameter(Mandatory)][string]$Path, [switch]$CheckOwner)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return @("'$Path' is a link, which is not followed") }
    try { $acl = Get-Acl -LiteralPath $item.FullName -ErrorAction Stop }
    catch { return @("the ACL of '$Path' cannot be read: $($_.Exception.Message)") }
    return @(Get-AclWriteFindings -Acl $acl -Label "'$Path'" -CheckOwner:$CheckOwner)
}

function Assert-BundleSourceTrusted {
    # A bundle is operator input, but operator input can arrive by a writable
    # share. Either the operator confirms the certificate's thumbprint
    # independently, or the bundle must sit where only administrators can change it.
    param([Parameter(Mandatory)][string]$BundlePath, [Parameter(Mandatory)]$Bundle, [string]$ExpectedThumbprint)
    if (-not [string]::IsNullOrWhiteSpace($ExpectedThumbprint)) {
        $expected = ConvertTo-CertificateThumbprint -Value $ExpectedThumbprint
        if ($expected -ne $Bundle.Certificate.Sha1 -and $expected -ne $Bundle.Certificate.Sha256) {
            throw "the bundle's certificate (SHA-1 $($Bundle.Certificate.Sha1)) is not the one you named; refusing to pin it"
        }
        return 'thumbprint confirmed by the operator'
    }
    $full = (Resolve-Path -LiteralPath $BundlePath).ProviderPath
    $findings = @(Get-PathWriteFindings -Path $full) + @(Get-PathWriteFindings -Path (Split-Path -Parent $full))
    if ($findings.Count -gt 0) {
        throw ("the bundle is not in a location only administrators control, and no -ExpectedThumbprint was given:`n  " + ($findings -join "`n  ") +
            "`nRead the certificate's thumbprint yourself and pass it as -ExpectedThumbprint, or move the bundle somewhere Administrators/SYSTEM-only.")
    }
    return 'bundle location is administrator-only'
}

# -------------------------------------------------------------------- policy

function New-DefaultPolicyMap {
    # The same values the agent assumes when the file is absent or silent, written
    # out so a new file says what it enforces.
    $m = [ordered]@{
        RequireSignedConfig = $true
        RequireSignedRequiredFilesManifest = $true
        RequireSignedComplianceCsv = $true
        RequireInstalledArtifactSignature = $false
    }
    foreach ($n in $Script:PinListNames) { $m[$n] = @() }
    return $m
}

function ConvertTo-PolicyMap {
    param($Policy)
    if ($null -eq $Policy) { return (New-DefaultPolicyMap) }
    $m = [ordered]@{}
    foreach ($p in $Policy.PSObject.Properties) { $m[$p.Name] = $p.Value }
    foreach ($n in $Script:PinListNames) {
        if (-not $m.Contains($n) -or $null -eq $m[$n]) { $m[$n] = @(); continue }
        $value = $m[$n]
        if ($value -is [string]) { $m[$n] = @($value) }
        elseif ($value -is [System.Array]) { $m[$n] = @($value | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ }) }
        else { throw "the policy's $n is a $($value.GetType().Name), not a list; fix or remove it before pins can be managed" }
    }
    return $m
}

function Get-PolicyMapJson {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Map)
    return ((ConvertTo-Json -InputObject $Map -Depth 8) -replace "`r`n", "`n").TrimEnd() + "`n"
}

function Read-ExistingPolicy {
    param([Parameter(Mandatory)][string]$Path, [switch]$Force)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try {
        $text = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
        $obj = $text | ConvertFrom-Json
        if ($null -eq $obj -or $obj -isnot [System.Management.Automation.PSCustomObject]) { throw 'the file is not a JSON object' }
        return $obj
    } catch {
        if ($Force) { Write-Warning "the existing policy is unreadable ($($_.Exception.Message)); -Force rebuilds it from defaults and keeps the old file as .previous"; return $null }
        throw "the existing policy at '$Path' is unreadable ($($_.Exception.Message)). Repair it, or use -Force to rebuild it (the old file is kept as .previous)."
    }
}

function Merge-TrustPinsIntoPolicy {
    param($Policy, [Parameter(Mandatory)]$Bundle, [switch]$Replace)
    $map = ConvertTo-PolicyMap -Policy $Policy
    $before = Get-PolicyMapJson -Map $map
    $notes = New-Object System.Collections.Generic.List[string]

    if ($Replace) {
        if (@($map['TrustedUpdateSigningCertificateFiles']).Count -gt 0) { $notes.Add('-Replace cleared TrustedUpdateSigningCertificateFiles') }
        $map['TrustedUpdateSigningKeyIds'] = @($Bundle.KeyId)
        $map['TrustedUpdateSigningCertificates'] = @($Bundle.Certificate.Pem)
        $map['TrustedUpdateSigningCertificateFiles'] = @()
        if (@($Bundle.AuthenticodeThumbprints).Count -gt 0) { $map['TrustedAuthenticodeThumbprints'] = @($Bundle.AuthenticodeThumbprints) }
    } else {
        $ids = New-Object System.Collections.Generic.List[string]
        foreach ($i in @($map['TrustedUpdateSigningKeyIds'])) { if (-not [string]::IsNullOrWhiteSpace($i)) { $ids.Add(([string]$i).Trim()) } }
        if (-not $ids.Contains($Bundle.KeyId)) { $ids.Add($Bundle.KeyId) }
        $map['TrustedUpdateSigningKeyIds'] = @($ids)

        $certs = New-Object System.Collections.Generic.List[string]
        $have = $false
        foreach ($c in @($map['TrustedUpdateSigningCertificates'])) {
            $certs.Add([string]$c)
            try { if ((ConvertFrom-PinnedCertificateText -Text ([string]$c)).Sha1 -eq $Bundle.Certificate.Sha1) { $have = $true } }
            catch { $notes.Add('an existing inline certificate pin is unreadable and was kept; Verify will report it, Revoke or -Replace removes it') }
        }
        if (-not $have) { $certs.Add($Bundle.Certificate.Pem) }
        $map['TrustedUpdateSigningCertificates'] = @($certs)

        $pins = New-Object System.Collections.Generic.List[string]
        foreach ($p in @($map['TrustedAuthenticodeThumbprints'])) { $pins.Add([string]$p) }
        foreach ($p in @($Bundle.AuthenticodeThumbprints)) {
            $already = $false
            foreach ($e in $pins) { try { if ((ConvertTo-AuthenticodeThumbprint -Value $e) -eq $p) { $already = $true } } catch { } }
            if (-not $already) { $pins.Add($p) }
        }
        $map['TrustedAuthenticodeThumbprints'] = @($pins)
    }
    $after = Get-PolicyMapJson -Map $map
    return [pscustomobject]@{ Map = $map; Changed = ($before -cne $after); Notes = @($notes) }
}

function Remove-TrustPinsFromPolicy {
    param($Policy, [string]$KeyId, [string]$Thumbprint, [string[]]$AuthenticodeThumbprint = @())
    if ([string]::IsNullOrWhiteSpace($KeyId) -and [string]::IsNullOrWhiteSpace($Thumbprint) -and @($AuthenticodeThumbprint).Count -eq 0) {
        throw 'Revoke needs -KeyId, -Thumbprint or -AuthenticodeThumbprint'
    }
    $map = ConvertTo-PolicyMap -Policy $Policy
    $before = Get-PolicyMapJson -Map $map
    $notes = New-Object System.Collections.Generic.List[string]

    if (-not [string]::IsNullOrWhiteSpace($KeyId)) {
        $wanted = $KeyId.Trim()
        $keep = @(@($map['TrustedUpdateSigningKeyIds']) | Where-Object { ([string]$_).Trim() -cne $wanted })
        if ($keep.Count -eq @($map['TrustedUpdateSigningKeyIds']).Count) { $notes.Add("key id '$wanted' was not pinned") }
        $map['TrustedUpdateSigningKeyIds'] = $keep
    }
    if (-not [string]::IsNullOrWhiteSpace($Thumbprint)) {
        $target = ConvertTo-CertificateThumbprint -Value $Thumbprint
        $isTarget = { param($info) ($info.Sha1 -eq $target -or $info.Sha256 -eq $target) }
        $removed = 0
        $keepCerts = New-Object System.Collections.Generic.List[string]
        foreach ($c in @($map['TrustedUpdateSigningCertificates'])) {
            $hit = $false
            try { $hit = [bool](& $isTarget (ConvertFrom-PinnedCertificateText -Text ([string]$c))) } catch { $notes.Add('an unreadable inline certificate pin was kept') }
            if ($hit) { $removed++ } else { $keepCerts.Add([string]$c) }
        }
        $map['TrustedUpdateSigningCertificates'] = @($keepCerts)
        $keepFiles = New-Object System.Collections.Generic.List[string]
        foreach ($f in @($map['TrustedUpdateSigningCertificateFiles'])) {
            $hit = $false
            try { $hit = [bool](& $isTarget (ConvertFrom-PinnedCertificateText -Text ([System.IO.File]::ReadAllText([string]$f)))) } catch { $notes.Add("the certificate file '$f' could not be read, so it was kept") }
            if ($hit) { $removed++ } else { $keepFiles.Add([string]$f) }
        }
        $map['TrustedUpdateSigningCertificateFiles'] = @($keepFiles)
        if ($removed -eq 0) { $notes.Add("no pinned certificate matched $target") }
    }
    foreach ($t in @($AuthenticodeThumbprint)) {
        if ([string]::IsNullOrWhiteSpace($t)) { continue }
        $n = ConvertTo-AuthenticodeThumbprint -Value $t
        $keepPins = @(@($map['TrustedAuthenticodeThumbprints']) | Where-Object { $e = [string]$_; $same = $false; try { $same = ((ConvertTo-AuthenticodeThumbprint -Value $e) -eq $n) } catch { }; -not $same })
        if ($keepPins.Count -eq @($map['TrustedAuthenticodeThumbprints']).Count) { $notes.Add("Authenticode pin $n was not present") }
        $map['TrustedAuthenticodeThumbprints'] = $keepPins
    }
    if (@($map['TrustedUpdateSigningKeyIds']).Count -eq 0 -or (@($map['TrustedUpdateSigningCertificates']).Count + @($map['TrustedUpdateSigningCertificateFiles']).Count) -eq 0) {
        $notes.Add('this endpoint now has no complete update-signing pin, so it will refuse every share update until a new bundle is applied')
    }
    $after = Get-PolicyMapJson -Map $map
    return [pscustomobject]@{ Map = $map; Changed = ($before -cne $after); Notes = @($notes) }
}

function Test-TrustPinPolicy {
    # Everything Verify can say about the pins in a policy, judged the way the
    # agent will read them. Each result is an ERROR (updates cannot work or the
    # pins are unsafe), a WARN, or OK.
    param($Policy, [object]$Bundle, [string]$ExpectedThumbprint)
    $r = New-Object System.Collections.Generic.List[object]
    function Add-R([string]$Level, [string]$Message) { $r.Add([pscustomobject]@{ Level = $Level; Message = $Message }) }
    if ($null -eq $Policy) {
        Add-R 'ERROR' 'there is no local-security-policy.json; an Enterprise endpoint with no pins refuses every share update'
        return $r.ToArray()
    }
    try { $map = ConvertTo-PolicyMap -Policy $Policy } catch { Add-R 'ERROR' $_.Exception.Message; return $r.ToArray() }

    $ids = @(@($map['TrustedUpdateSigningKeyIds']) | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    if ($ids.Count -eq 0) { Add-R 'ERROR' 'no update signing key id is pinned' }
    foreach ($i in $ids) {
        if ($i -notmatch $Script:KeyIdPattern) { Add-R 'ERROR' "pinned key id '$i' is not a valid key id" } else { Add-R 'OK' "key id pinned: $i" }
    }

    $usable = New-Object System.Collections.Generic.List[object]
    $sources = @()
    foreach ($c in @($map['TrustedUpdateSigningCertificates'])) { $sources += , @('inline certificate', [string]$c) }
    foreach ($f in @($map['TrustedUpdateSigningCertificateFiles'])) {
        try { $sources += , @("certificate file '$f'", [System.IO.File]::ReadAllText([string]$f)) }
        catch { Add-R 'ERROR' "certificate file '$f' cannot be read: $($_.Exception.Message)" }
    }
    foreach ($s in $sources) {
        try {
            $info = ConvertFrom-PinnedCertificateText -Text $s[1]
            $problems = @(Test-CertificateUsable -Info $info)
            if ($problems.Count -gt 0) { Add-R 'ERROR' "$($s[0]) $($info.Sha1) $($problems -join '; ')" }
            else { Add-R 'OK' "$($s[0]) $($info.Sha1) ($($info.Subject)), valid until $($info.NotAfter.ToString('yyyy-MM-dd'))"; $usable.Add($info) }
            if ($info.NotAfter -gt [datetime]::UtcNow -and ($info.NotAfter - [datetime]::UtcNow).TotalDays -lt 30) { Add-R 'WARN' "$($s[0]) $($info.Sha1) expires within 30 days" }
        } catch { Add-R 'ERROR' "$($s[0]) is not a readable certificate and the agent will skip it: $($_.Exception.Message)" }
    }
    if ($sources.Count -eq 0) { Add-R 'ERROR' 'no update signing certificate is pinned' }
    elseif ($usable.Count -eq 0) { Add-R 'ERROR' 'no pinned update signing certificate is usable' }

    $rawPins = @(@($map['TrustedAuthenticodeThumbprints']) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($rawPins.Count -eq 0) { Add-R 'WARN' 'no Authenticode signer thumbprint is pinned: a downloaded script need only chain to a certificate Windows trusts' }
    foreach ($p in $rawPins) {
        try { Add-R 'OK' "Authenticode signer pinned: $(ConvertTo-AuthenticodeThumbprint -Value ([string]$p))" }
        catch { Add-R 'ERROR' "Authenticode pin '$p' is malformed; the agent treats a malformed pin as a refusal" }
    }

    if (-not [string]::IsNullOrWhiteSpace($ExpectedThumbprint)) {
        try {
            $want = ConvertTo-CertificateThumbprint -Value $ExpectedThumbprint
            if (@($usable | Where-Object { $_.Sha1 -eq $want -or $_.Sha256 -eq $want }).Count -gt 0) { Add-R 'OK' "the certificate $want is pinned" }
            else { Add-R 'ERROR' "the certificate $want is NOT pinned" }
        } catch { Add-R 'ERROR' $_.Exception.Message }
    }
    if ($Bundle) {
        if ($ids -cnotcontains $Bundle.KeyId) { Add-R 'ERROR' "the bundle's key id '$($Bundle.KeyId)' is not pinned" } else { Add-R 'OK' "the bundle's key id '$($Bundle.KeyId)' is pinned" }
        if (@($usable | Where-Object { $_.Sha1 -eq $Bundle.Certificate.Sha1 }).Count -eq 0) { Add-R 'ERROR' "the bundle's certificate $($Bundle.Certificate.Sha1) is not pinned" } else { Add-R 'OK' "the bundle's certificate is pinned" }
    }
    return $r.ToArray()
}

# --------------------------------------------------------------- permissions

function Set-PolicyFileAcl {
    # Administrators and SYSTEM full control, nothing inherited, owned by
    # Administrators when this process may set that. -ReadAccount additionally
    # reads the file, for a non-administrator service account the task runs as.
    param([Parameter(Mandatory)][string]$Path, [string]$ReadAccount)
    $sid = { param($v) New-Object System.Security.Principal.SecurityIdentifier($v) }
    $build = {
        param([bool]$WithOwner)
        $sec = New-Object System.Security.AccessControl.FileSecurity
        $sec.SetAccessRuleProtection($true, $false)
        foreach ($s in @('S-1-5-18', 'S-1-5-32-544')) {
            $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((& $sid $s), 'FullControl', 'Allow')))
        }
        if (-not [string]::IsNullOrWhiteSpace($ReadAccount)) {
            try { $reader = (New-Object System.Security.Principal.NTAccount($ReadAccount)).Translate([System.Security.Principal.SecurityIdentifier]) }
            catch { throw "-AgentAccount '$ReadAccount' could not be resolved to an account: $($_.Exception.Message)" }
            $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($reader, 'Read', 'Allow')))
        }
        if ($WithOwner) { $sec.SetOwner((& $sid 'S-1-5-32-544')) }
        return $sec
    }
    try { Set-Acl -LiteralPath $Path -AclObject (& $build $true) }
    catch {
        # Setting the owner needs a privilege an ordinary elevated shell has; when it
        # is missing the DACL is still applied and Verify reports the owner.
        Set-Acl -LiteralPath $Path -AclObject (& $build $false)
    }
}

function Initialize-PolicyDirectory {
    param([Parameter(Mandatory)][string]$Path, [switch]$Harden)
    $dirAcl = {
        param([bool]$WithOwner = $true)
        $sec = New-Object System.Security.AccessControl.DirectorySecurity
        $sec.SetAccessRuleProtection($true, $false)
        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        foreach ($s in @('S-1-5-18', 'S-1-5-32-544')) {
            $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($s)), 'FullControl', $inherit, 'None', 'Allow')))
        }
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')), 'ReadAndExecute', $inherit, 'None', 'Allow')))
        if ($WithOwner) { $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544'))) }
        return $sec
    }
    $applyDirAcl = {
        # Setting the owner needs a privilege; without it the DACL alone is applied
        # and the owner is reported by Verify.
        try { Set-Acl -LiteralPath $Path -AclObject (& $dirAcl $true) }
        catch { Set-Acl -LiteralPath $Path -AclObject (& $dirAcl $false) }
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
        & $applyDirAcl
        return
    }
    $findings = @(Get-PathWriteFindings -Path $Path -CheckOwner)
    if ($findings.Count -eq 0) { return }
    if (-not $Harden) {
        throw ("the policy folder '$Path' can be changed by someone who is not an administrator, so a pin written there could be replaced:`n  " + ($findings -join "`n  ") +
            "`nRe-run with -HardenDirectory to make it Administrators/SYSTEM-write only (Users keep read), or fix the folder yourself.")
    }
    & $applyDirAcl
    $left = @(Get-PathWriteFindings -Path $Path)
    if ($left.Count -gt 0) { throw ("could not make '$Path' administrator-only:`n  " + ($left -join "`n  ")) }
}

function Write-TrustPolicyFile {
    # Writes the policy beside itself, then swaps it in, so a reader never sees a
    # half-written file. The previous version is kept as .previous.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][System.Collections.IDictionary]$Map, [string]$ReadAccount, [switch]$SkipAcl, [switch]$HardenDirectory)
    $dir = Split-Path -Parent $Path
    if ($SkipAcl) { if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null } }
    else { Initialize-PolicyDirectory -Path $dir -Harden:$HardenDirectory }
    if (Test-Path -LiteralPath $Path) {
        $existing = Get-Item -LiteralPath $Path -Force
        if (($existing.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw "'$Path' is a link; refusing to write through it" }
    }
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes((Get-PolicyMapJson -Map $Map))
    $temp = Join-Path $dir ('.local-security-policy.' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [System.IO.File]::WriteAllBytes($temp, $bytes)
        if (-not $SkipAcl) { Set-PolicyFileAcl -Path $temp -ReadAccount $ReadAccount }
        if (Test-Path -LiteralPath $Path) {
            $previous = $Path + '.previous'
            Copy-Item -LiteralPath $Path -Destination $previous -Force
            if (-not $SkipAcl) { Set-PolicyFileAcl -Path $previous -ReadAccount $ReadAccount }
            [System.IO.File]::Replace($temp, $Path, [NullString]::Value, $true)
        } else {
            Move-Item -LiteralPath $temp -Destination $Path
        }
    } finally {
        if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
    }
    if (-not $SkipAcl) {
        Set-PolicyFileAcl -Path $Path -ReadAccount $ReadAccount
        $left = @(Get-PathWriteFindings -Path $Path)
        if ($left.Count -gt 0) { throw ("the policy was written but its permissions are not administrator-only:`n  " + ($left -join "`n  ")) }
    }
}

function Test-PolicyPermissionsClean {
    param([Parameter(Mandatory)][string]$Path)
    return (@(Get-PathWriteFindings -Path $Path -CheckOwner).Count -eq 0 -and @(Get-PathWriteFindings -Path (Split-Path -Parent $Path)).Count -eq 0)
}

# ------------------------------------------------------------------- actions

function Write-PinSummary {
    param($Map)
    Write-Host ("  key ids:        {0}" -f ((@($Map['TrustedUpdateSigningKeyIds']) -join ', ')))
    foreach ($c in @($Map['TrustedUpdateSigningCertificates'])) {
        try { $i = ConvertFrom-PinnedCertificateText -Text ([string]$c); Write-Host ("  certificate:    SHA-1 {0}  SHA-256 {1}" -f $i.Sha1, $i.Sha256) } catch { Write-Host '  certificate:    (unreadable entry)' }
    }
    foreach ($f in @($Map['TrustedUpdateSigningCertificateFiles'])) { Write-Host "  certificate file: $f" }
    Write-Host ("  Authenticode:   {0}" -f $(if (@($Map['TrustedAuthenticodeThumbprints']).Count -gt 0) { @($Map['TrustedAuthenticodeThumbprints']) -join ', ' } else { '(none pinned)' }))
}

function Invoke-TrustPinAction {
    param([hashtable]$Arguments)
    $a = $Arguments
    $explicitPath = -not [string]::IsNullOrWhiteSpace($a.PolicyPath)
    $path = if ($explicitPath) { [System.IO.Path]::GetFullPath($a.PolicyPath) } else { Get-DefaultPolicyPath }
    if ($a.SkipAcl -and -not $explicitPath) { throw '-SkipAcl is only accepted together with an explicit -PolicyPath (a staging file); the live policy is always protected' }

    switch ($a.Action) {
        'Bundle' {
            if ([string]::IsNullOrWhiteSpace($a.CertificatePath) -or [string]::IsNullOrWhiteSpace($a.KeyId) -or [string]::IsNullOrWhiteSpace($a.OutFile)) { throw 'Bundle needs -CertificatePath, -KeyId and -OutFile' }
            $bundle = New-TrustPinBundle -CertificatePath $a.CertificatePath -KeyId $a.KeyId -AuthenticodeThumbprint @($a.AuthenticodeThumbprint) -AuthenticodeCertificatePath $a.AuthenticodeCertificatePath -AllowExpired:$a.AllowExpired
            $json = ((ConvertTo-Json -InputObject $bundle -Depth 5) -replace "`r`n", "`n").TrimEnd() + "`n"
            $target = [System.IO.Path]::GetFullPath($a.OutFile)
            $parent = Split-Path -Parent $target
            if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
            [System.IO.File]::WriteAllBytes($target, (New-Object System.Text.UTF8Encoding($false)).GetBytes($json))
            Write-Host "Wrote $target"
            Write-Host "  key id:          $($bundle.KeyId)"
            Write-Host "  SHA-1:           $($bundle.CertificateSha1)"
            Write-Host "  SHA-256:         $($bundle.CertificateSha256)"
            Write-Host 'Give the thumbprint to whoever runs Apply, by a channel other than the bundle itself, as -ExpectedThumbprint.'
            return 0
        }
        'Apply' {
            if ([string]::IsNullOrWhiteSpace($a.BundlePath)) { throw 'Apply needs -BundlePath' }
            if (-not $explicitPath -and -not (Test-IsElevatedAdministrator)) { throw 'Apply writes the protected local policy; run it from an elevated PowerShell' }
            $bundle = Read-TrustPinBundle -Path $a.BundlePath
            $problems = @(Test-CertificateUsable -Info $bundle.Certificate -AllowExpired:$a.AllowExpired)
            if ($problems.Count -gt 0) { throw "the bundle's certificate $($problems -join '; ')" }
            $why = Assert-BundleSourceTrusted -BundlePath $a.BundlePath -Bundle $bundle -ExpectedThumbprint $a.ExpectedThumbprint
            $existing = Read-ExistingPolicy -Path $path -Force:$a.Force
            $merge = Merge-TrustPinsIntoPolicy -Policy $existing -Bundle $bundle -Replace:$a.Replace
            $fileExists = Test-Path -LiteralPath $path
            $aclClean = $true
            if ($fileExists -and -not $a.SkipAcl) { $aclClean = Test-PolicyPermissionsClean -Path $path }
            if ($merge.Changed -or -not $fileExists -or -not $aclClean) {
                Write-TrustPolicyFile -Path $path -Map $merge.Map -ReadAccount $a.AgentAccount -SkipAcl:$a.SkipAcl -HardenDirectory:$a.HardenDirectory
                if ($merge.Changed -or -not $fileExists) { Write-Host "Pinned key '$($bundle.KeyId)' in $path ($why)." }
                else { Write-Host "The pins were already in place; permissions on $path were repaired." }
            } else {
                Write-Host "Already up to date: key '$($bundle.KeyId)' is pinned in $path and nothing was changed."
            }
            foreach ($n in $merge.Notes) { Write-Warning $n }
            Write-PinSummary -Map $merge.Map
            return 0
        }
        'Revoke' {
            if (-not $explicitPath -and -not (Test-IsElevatedAdministrator)) { throw 'Revoke writes the protected local policy; run it from an elevated PowerShell' }
            $existing = Read-ExistingPolicy -Path $path -Force:$a.Force
            if ($null -eq $existing) { Write-Host "There is no policy at $path; nothing to revoke."; return 0 }
            $merge = Remove-TrustPinsFromPolicy -Policy $existing -KeyId $a.KeyId -Thumbprint $a.Thumbprint -AuthenticodeThumbprint @($a.AuthenticodeThumbprint)
            if ($merge.Changed) {
                Write-TrustPolicyFile -Path $path -Map $merge.Map -ReadAccount $a.AgentAccount -SkipAcl:$a.SkipAcl -HardenDirectory:$a.HardenDirectory
                Write-Host "Revoked in $path."
            } else { Write-Host 'Nothing matched; the policy is unchanged.' }
            foreach ($n in $merge.Notes) { Write-Warning $n }
            Write-PinSummary -Map $merge.Map
            return 0
        }
        'Verify' {
            $bundle = $null
            if (-not [string]::IsNullOrWhiteSpace($a.BundlePath)) { $bundle = Read-TrustPinBundle -Path $a.BundlePath }
            $existing = $null
            $results = New-Object System.Collections.Generic.List[object]
            try { $existing = Read-ExistingPolicy -Path $path } catch { $results.Add([pscustomobject]@{ Level = 'ERROR'; Message = $_.Exception.Message }) }
            if (-not $results.Count) { foreach ($r in @(Test-TrustPinPolicy -Policy $existing -Bundle $bundle -ExpectedThumbprint $a.ExpectedThumbprint)) { $results.Add($r) } }
            if ($existing -and -not $a.SkipAcl) {
                foreach ($f in @(Get-PathWriteFindings -Path $path -CheckOwner)) { $results.Add([pscustomobject]@{ Level = 'ERROR'; Message = $f }) }
                $dir = Split-Path -Parent $path
                foreach ($f in @(Get-PathWriteFindings -Path $dir)) { $results.Add([pscustomobject]@{ Level = 'ERROR'; Message = $f }) }
            }
            foreach ($r in $results) { Write-Host ("{0,-5} {1}" -f $r.Level, $r.Message) }
            $errors = @($results | Where-Object { $_.Level -eq 'ERROR' }).Count
            if ($errors -gt 0) { Write-Host "$errors error(s) in $path"; return 1 }
            Write-Host "No errors in $path"
            return 0
        }
    }
}

# ===== main =====
try {
    $result = @(Invoke-TrustPinAction -Arguments @{
        Action = $Action; CertificatePath = $CertificatePath; KeyId = $KeyId; AuthenticodeThumbprint = $AuthenticodeThumbprint
        AuthenticodeCertificatePath = $AuthenticodeCertificatePath; OutFile = $OutFile; BundlePath = $BundlePath
        ExpectedThumbprint = $ExpectedThumbprint; Thumbprint = $Thumbprint; Replace = $Replace; Force = $Force
        AllowExpired = $AllowExpired; AgentAccount = $AgentAccount; HardenDirectory = $HardenDirectory; PolicyPath = $PolicyPath; SkipAcl = $SkipAcl
    })
    exit ([int]$result[-1])
} catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCELyGOTIrUXUnR
# WG6qL4Zz09PCklpj+zLZoKtjI1AhpaCCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIHgk
# cYzfdoIUzM+sL7J4mxCUTXPp0ypuBXjGFtcKF6IKMA0GCSqGSIb3DQEBAQUABIIB
# AAQipzyGtz+gxkLkD6pBD3kVrgIk1rFx9OEcZJDIcGiOWh9ASCF5z3x7obnQru8S
# tSXBIVMIHh+iHK7U5eDGEGpjmdf3dcPeunHp5CL+U/7ltsFnKfN1qRMDG++0xWT2
# Jic+MRVGhWlt8ot6stmGTufnrJmUNLN5yERzvpL5tU+4YPhGVg5MIzvXwkOjGv//
# 0krnONK8iALDFjcxybE2NxE7e/ohUu5jX8vaYlNKsoUzzNWXpduoHMci3jvb7SE2
# ddXs3YCK6DbDvw+HToud7is0wfK0nPRnN9TgKAaoRG0SJw640jNcL1wzT5k2a4jv
# iGGMO85ebraM+L9VhV2oXdg=
# SIG # End signature block
