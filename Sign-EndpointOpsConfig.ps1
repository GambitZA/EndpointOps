#requires -version 5.1
<#
Signs an EndpointOps config/manifest/list file (e.g. EndpointOps.config.json,
RequiredFiles.json, ComplianceSoftware.csv, UninstallList.csv, Exclusions.csv)
so that endpoints can verify it was not tampered with on the network config
share before trusting anything inside it.

Signing matters because policy/config files on a network share are otherwise
unauthenticated: write access to the share could silently disable every
integrity check the agent has (hash verification, fallback behaviour, and so
on).

The private key used here should NOT be the same key used to sign
PowerShell scripts (Sign-EndpointOpsScripts.ps1) unless you intend to share
trust between the two; a dedicated config-signing certificate is
recommended. The certificate's public half must be pinned locally on every
endpoint at:
    %ProgramData%\EndpointOps\config-signing-trust.json
NOT on the network share -- an attacker who can write the share must not
also be able to swap the certificate that validates the share's contents.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$CertificateThumbprint,
    [ValidateSet('CurrentUser', 'LocalMachine')][string]$StoreLocation = 'CurrentUser'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Path)) { throw "File not found: $Path" }

$cert = Get-ChildItem "Cert:\$StoreLocation\My" |
    Where-Object { ($_.Thumbprint -replace ' ', '') -eq ($CertificateThumbprint -replace ' ', '') } |
    Select-Object -First 1
if (-not $cert) { throw "Signing certificate not found in Cert:\$StoreLocation\My: $CertificateThumbprint" }
if (-not $cert.HasPrivateKey) { throw "Certificate does not have an accessible private key: $CertificateThumbprint" }

$rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
if (-not $rsa) { throw 'Certificate does not contain an RSA private key.' }

$data = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Path).ProviderPath)
$signature = $rsa.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
$signatureB64 = [System.Convert]::ToBase64String($signature)

$sigPath = "$Path.sig"
if ($PSCmdlet.ShouldProcess($sigPath, 'Write signature file')) {
    Set-Content -LiteralPath $sigPath -Value $signatureB64 -Encoding ASCII -NoNewline
    Write-Host "Signed $Path"
    Write-Host "  Signature: $sigPath"
    Write-Host "  Certificate thumbprint: $($cert.Thumbprint)"
    Write-Host 'Ensure the matching public certificate is pinned in %ProgramData%\EndpointOps\config-signing-trust.json on every endpoint (see config-signing-trust.example.json).'
}

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBdl3XaXrBg4OA0
# 6Tkznf52dPYIz5t4yFSqGR94OxcV2qCCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIBeC
# YvNTO6EdXqgsViVY6wNP3S1lz8TpxmuoXHL/YN77MA0GCSqGSIb3DQEBAQUABIIB
# AF79R/zHdyj/1D8q1n4vBrCOuJzRgZM5aXihcSjiDFGo25szzVv73Bj2T51BUAdN
# fGd1MMhEheD0pkNRKmZL1vHYyZW9I6Hqfca/gEcmGOXlL72DNvYZR57mTQ+WzqXp
# 5UyEaHL7iUQtYPWDnvEBRLVIMjU1/bE87AX5LBAn5Qz40ksiFJ727p1UKlzj0GkY
# pnKunBU9jPOGe/7KqiLnEaD0QMoWUVXc+LYA9wy4i5oL3+KKDlUMv7U9ZlW3cqlr
# QHYvPea84J4BnXSqwR9tiWs1pOHQRR73IUv05HiubMq15QWAn/dK9d4t0XqODkMs
# 9Ta97mfBPxEgakZasywi8ZU=
# SIG # End signature block
