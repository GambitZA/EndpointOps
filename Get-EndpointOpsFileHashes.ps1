#requires -version 5.1
<#
Creates a hash inventory for the toolkit files. Use this inventory when submitting the toolkit
for EPP review, change control, or narrow allowlisting.
#>
[CmdletBinding()]
param(
    [string]$Path = $PSScriptRoot,
    [string]$OutputPath = (Join-Path $PSScriptRoot 'EndpointOps.filehashes.csv')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Path)) { $Path = (Get-Location).ProviderPath }
$items = Get-ChildItem -LiteralPath $Path -File -Recurse |
    Where-Object { $_.Name -ne (Split-Path -Leaf $OutputPath) } |
    Sort-Object FullName |
    ForEach-Object {
        $hash = Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256
        [pscustomobject]@{
            RelativePath = $_.FullName.Substring((Resolve-Path -LiteralPath $Path).Path.Length).TrimStart('\','/')
            LengthBytes  = $_.Length
            SHA256       = $hash.Hash
            LastWriteUtc = $_.LastWriteTimeUtc.ToString('o')
        }
    }
$items | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
Write-Host "Hash inventory written to: $OutputPath" -ForegroundColor Green

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAi/hZAdQw3ry1l
# Cnr8NndQz6964KLpY5IFAgF+0LCuDaCCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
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
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIPZW
# Lz01DppIRI/6YRXY0PcqH7IRXIIXYfjrTBNwSmDsMA0GCSqGSIb3DQEBAQUABIIB
# AH9dFluxXnC6Pj95I6ArFf2Qf9jY/C36l9QlXxR9folPtbUb2nTbF6SiDmQZZ4cz
# qteasl3ML1CP0IZGw/SIes/EWoVqjf4Na1Pw/zWe/q1NuGokc/bfqfwoCeuPTrJU
# vcROBbveqWCPm8U955oj5GPkoDPKaoeYYdUS9OW/DZMUtSbtAaLSLFqgkDM/MEBP
# KE0C1k/VDIT03Zq/LLsfPbIk5xFtOPVT+e8Fib7JduvYAxosxaAG2+c8o+Byq3+l
# QAmaPuB+D0Xe5Ckw+0eJwDy4MTLTUVCZBmXCfvEg8lYoc8mUnQV8xIoJiKuAB4pv
# DDy1rNmhZqA25xGbOdr7JZw=
# SIG # End signature block
