#requires -version 5.1
<#
Signs EndpointOps PowerShell scripts with an existing code-signing certificate.
This script does not create a certificate. Use your enterprise code-signing process.

Also builds and signs the Standard Windows installer EXE
(Standard/windows/EndpointOpsStandardAgentSetup.iss ->
Standard/windows/dist/EndpointOpsStandardAgentSetup.exe) as part of the
same pass, using Inno Setup's ISCC.exe, so the installer always matches the
release being signed. Skips
the EXE step (with a warning, not a failure) if Inno Setup isn't installed,
so this script still works standalone for pure PowerShell signing.

Also builds and signs EndpointOps Conform's capability broker
(endpointops-broker/ -> Standard/windows/dist/endpointops-broker.exe) the
same way, so the compiled artifact is built from the release being signed
and is reachable by anyone who enrolls an endpoint. Skips the broker step (with a warning, not a
failure) if `cargo` isn't on PATH, so this script still works standalone.

Also builds and signs the Conform Signer companion app
(Server/EndpointOpsConformSigner.py -> Server/dist/EndpointOpsConformSigner.exe)
via PyInstaller, reusing the same code-signing certificate as the two exes
above, so every compiled artifact carries one Authenticode identity. The admin
downloads and runs a real .exe rather than installing Python and running
`python3 script.py`. Skips the step (with a warning, not a failure) if PyInstaller isn't
installed, so this script still works standalone.
#>
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [Parameter(Mandatory)][string]$CertificateThumbprint,
    [string]$Path = $PSScriptRoot,
    [string]$TimestampServer = '',
    [switch]$SkipStandardInstallerBuild,
    [switch]$SkipBrokerBuild,
    [switch]$SkipConformSignerBuild
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Path)) { $Path = (Get-Location).ProviderPath }
$cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert |
    Where-Object { $_.Thumbprint -replace ' ','' -eq ($CertificateThumbprint -replace ' ','') } |
    Select-Object -First 1
if (-not $cert) { throw "Code-signing certificate not found: $CertificateThumbprint" }

# Sign every .ps1 first, then compile the Standard installer EXE, then sign the EXE,
# so the installer payload contains the signed script bytes.
function Remove-ExistingSignatureBlock {
    # Strip any existing signature block before re-signing: Set-AuthenticodeSignature can
    # reuse the old block's content-length boundary and truncate bytes added right at it.
    param([string]$FilePath)
    # Byte-level: nothing is decoded or re-encoded, so
    # the BOM (or its absence) and every line's own CRLF/LF survive untouched and
    # the signature covers the bytes the author reviewed. Only the signature block
    # and the blank separator lines above it are removed.
    $bytes = [System.IO.File]::ReadAllBytes($FilePath)
    $marker = [System.Text.Encoding]::ASCII.GetBytes('# SIG # Begin signature block')
    $markerAt = -1
    for ($i = 0; $i -le $bytes.Length - $marker.Length; $i++) {
        if ($i -gt 0 -and $bytes[$i - 1] -ne 10) { continue }
        $hit = $true
        for ($j = 0; $j -lt $marker.Length; $j++) {
            if ($bytes[$i + $j] -ne $marker[$j]) { $hit = $false; break }
        }
        if (-not $hit) { continue }
        $after = $i + $marker.Length
        if ($after -eq $bytes.Length -or $bytes[$after] -eq 10 -or $bytes[$after] -eq 13) { $markerAt = $i; break }
    }
    if ($markerAt -lt 0) { return }
    # Trailing blank lines are dropped: Set-AuthenticodeSignature writes a blank separator
    # before the block it appends, so keeping them would add a line per signing pass.
    # Re-signing an unchanged tree is then a no-op at the byte level.
    $keep = $markerAt
    while ($keep -gt 0) {
        $lineStart = $keep - 1
        while ($lineStart -gt 0 -and $bytes[$lineStart - 1] -ne 10) { $lineStart-- }
        $blank = $true
        for ($k = $lineStart; $k -lt $keep; $k++) {
            if ($bytes[$k] -notin 9, 10, 11, 12, 13, 32) { $blank = $false; break }
        }
        if (-not $blank) { break }
        $keep = $lineStart
    }
    $kept = New-Object byte[] $keep
    if ($keep -gt 0) { [System.Array]::Copy($bytes, 0, $kept, 0, $keep) }
    [System.IO.File]::WriteAllBytes($FilePath, $kept)
}

# .claude\ is excluded: it holds git worktrees of this repo, so scanning it would sign
# duplicate copies. Matched on the path segment, not a substring.
$scripts = @((Get-ChildItem -LiteralPath $Path -Recurse -File -Filter *.ps1 |
    Where-Object { $_.FullName -notmatch '(^|[\\/])\.claude([\\/]|$)' } |
    Sort-Object FullName).FullName)
foreach ($target in $scripts) {
    if ($PSCmdlet.ShouldProcess($target, 'Strip existing signature block')) {
        Remove-ExistingSignatureBlock -FilePath $target
    }
    $params = @{ FilePath = $target; Certificate = $cert }
    if (-not [string]::IsNullOrWhiteSpace($TimestampServer)) { $params.TimestampServer = $TimestampServer }
    if ($PSCmdlet.ShouldProcess($target, 'Sign file')) {
        $result = Set-AuthenticodeSignature @params
        [pscustomobject]@{ Path=$target; Status=$result.Status; StatusMessage=$result.StatusMessage }
    }
}

if (-not $SkipStandardInstallerBuild) {
    $issPath = Join-Path $Path 'Standard\windows\EndpointOpsStandardAgentSetup.iss'
    if (Test-Path -LiteralPath $issPath) {
        $isccCmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
        $isccPath = if ($isccCmd) { $isccCmd.Source } else {
            @(
                "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
                "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
                "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
            ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        }
        if ($isccPath -and $PSCmdlet.ShouldProcess($issPath, 'Compile Inno Setup installer')) {
            Write-Host "Compiling Standard Windows installer: $issPath"
            & $isccPath $issPath
            if ($LASTEXITCODE -ne 0) { throw "ISCC.exe failed compiling ${issPath}: exit code $LASTEXITCODE" }
            $exePath = Join-Path $Path 'Standard\windows\dist\EndpointOpsStandardAgentSetup.exe'
            if ((Test-Path -LiteralPath $exePath) -and $PSCmdlet.ShouldProcess($exePath, 'Sign file')) {
                $exeParams = @{ FilePath = $exePath; Certificate = $cert }
                if (-not [string]::IsNullOrWhiteSpace($TimestampServer)) { $exeParams.TimestampServer = $TimestampServer }
                $exeResult = Set-AuthenticodeSignature @exeParams
                [pscustomobject]@{ Path=$exePath; Status=$exeResult.Status; StatusMessage=$exeResult.StatusMessage }
            }
        } elseif (-not $isccPath) {
            Write-Warning "Inno Setup (ISCC.exe) not found -- skipping the Standard installer EXE build. Install it (winget install JRSoftware.InnoSetup) to include it in this signed release, or pass -SkipStandardInstallerBuild to silence this warning."
        }
    }
}

if (-not $SkipBrokerBuild) {
    $brokerManifest = Join-Path $Path 'endpointops-broker\Cargo.toml'
    if (Test-Path -LiteralPath $brokerManifest) {
        $cargoCmd = Get-Command cargo.exe -ErrorAction SilentlyContinue
        $cargoPath = if ($cargoCmd) { $cargoCmd.Source } else {
            $candidate = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
            if (Test-Path -LiteralPath $candidate) { $candidate } else { $null }
        }
        if ($cargoPath -and $PSCmdlet.ShouldProcess($brokerManifest, 'cargo build --release')) {
            Write-Host "Building EndpointOps Conform's capability broker: $brokerManifest"
            # Build from inside the crate so cargo reads endpointops-broker\.cargo\config.toml (static C runtime, build-path remapping).
            Push-Location (Split-Path -Parent $brokerManifest)
            try { & $cargoPath build --release --locked } finally { Pop-Location }
            if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed for ${brokerManifest}: exit code $LASTEXITCODE" }
            $builtExePath = Join-Path $Path 'endpointops-broker\target\release\endpointops-broker.exe'
            if (-not (Test-Path -LiteralPath $builtExePath)) { throw "cargo build reported success but $builtExePath does not exist." }
            $distDir = Join-Path $Path 'Standard\windows\dist'
            if (-not (Test-Path -LiteralPath $distDir)) { New-Item -ItemType Directory -Path $distDir -Force | Out-Null }
            $brokerDistPath = Join-Path $distDir 'endpointops-broker.exe'
            # Copy rather than sign in place under target/, which is build output;
            # the dist/ copy is the distributable artifact.
            Copy-Item -LiteralPath $builtExePath -Destination $brokerDistPath -Force
            if ($PSCmdlet.ShouldProcess($brokerDistPath, 'Sign file')) {
                $brokerParams = @{ FilePath = $brokerDistPath; Certificate = $cert }
                if (-not [string]::IsNullOrWhiteSpace($TimestampServer)) { $brokerParams.TimestampServer = $TimestampServer }
                $brokerResult = Set-AuthenticodeSignature @brokerParams
                [pscustomobject]@{ Path=$brokerDistPath; Status=$brokerResult.Status; StatusMessage=$brokerResult.StatusMessage }
            }
        } elseif (-not $cargoPath) {
            Write-Warning "cargo (Rust) not found -- skipping the Conform capability broker build. Install it (https://rustup.rs) to include it in this signed release, or pass -SkipBrokerBuild to silence this warning. Until this has been run at least once with cargo available, enrollment packages will not include the broker and Conform capabilities will not work on newly enrolled endpoints."
        }
    }
}

if (-not $SkipConformSignerBuild) {
    $signerScript = Join-Path $Path 'Server\EndpointOpsConformSigner.py'
    if (Test-Path -LiteralPath $signerScript) {
        $pyInstallerCmd = Get-Command pyinstaller.exe -ErrorAction SilentlyContinue
        $pyInstallerAvailable = $false
        if ($pyInstallerCmd) {
            $pyInstallerAvailable = $true
        } else {
            # PyInstaller may be installed only as a Python module; check that too.
            & py -m PyInstaller --version *> $null
            if ($LASTEXITCODE -eq 0) { $pyInstallerAvailable = $true }
        }
        if ($pyInstallerAvailable -and $PSCmdlet.ShouldProcess($signerScript, 'PyInstaller build')) {
            Write-Host "Building the Conform Signer companion app: $signerScript"
            $distDir = Join-Path $Path 'Server\dist'
            $buildDir = Join-Path $Path 'Server\build'
            & py -m PyInstaller --onefile --windowed --name EndpointOpsConformSigner --collect-all cryptography --distpath $distDir --workpath $buildDir --specpath (Join-Path $Path 'Server') $signerScript
            if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed building ${signerScript}: exit code $LASTEXITCODE" }
            $signerExePath = Join-Path $distDir 'EndpointOpsConformSigner.exe'
            if (-not (Test-Path -LiteralPath $signerExePath)) { throw "PyInstaller reported success but $signerExePath does not exist." }
            if ($PSCmdlet.ShouldProcess($signerExePath, 'Sign file')) {
                $signerParams = @{ FilePath = $signerExePath; Certificate = $cert }
                if (-not [string]::IsNullOrWhiteSpace($TimestampServer)) { $signerParams.TimestampServer = $TimestampServer }
                $signerResult = Set-AuthenticodeSignature @signerParams
                [pscustomobject]@{ Path=$signerExePath; Status=$signerResult.Status; StatusMessage=$signerResult.StatusMessage }
            }
        } elseif (-not $pyInstallerAvailable) {
            Write-Warning "PyInstaller not found -- skipping the Conform Signer exe build. Install it (py -m pip install pyinstaller) to include it in this signed release, or pass -SkipConformSignerBuild to silence this warning."
        }
    }
}

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDetc8tVSxv4k94
# Gda8UpDp9oE2p15RcWZbNVJuvPrFKKCCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIGw1
# garxfQcKNfBhr7uBXcPUx0TS/OKH0dniIFe2R8d0MA0GCSqGSIb3DQEBAQUABIIB
# ADJSmIPU9wcxKs9+mNcAEe70fwLRxggCcHlUxhyNOMEXIGf9CzZ7/sFW19+8r5Wi
# 0FVoqC61HfKvRKHeIUHp6NwO+co90x3tNVGUyTXCqHyBLx9Ad2Rn15H1Sx4vFYX7
# h02Nrr/A7izxyygyLjSpnyzX8nCJy+mbVkOLUNBytLPUt4PO6CqnRYhcxc9rhiv8
# /VmAgMClxFsiDeNEAwQnHHi56Qg0npcBVhlXxRAZSwKsTZtWdnTRTtvO0M2ccar6
# rVSK1ULyX5Tc03o6xhd0DMjZd9jGACoVgzIfWXitIHGvXA0G7gSlPL757XVj2xv0
# 297aVykJSzU+RzvKZ4EXd/I=
# SIG # End signature block
