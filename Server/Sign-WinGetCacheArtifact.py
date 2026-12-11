#!/usr/bin/env python3
r"""Offline signer for cached WinGet prerequisite artifacts.

Run this on a Windows release workstation that holds the release signing
private key. This
script never runs on the EndpointOps server itself and the private key it
uses must never be copied there; only the corresponding public certificate
is pinned server-side via TrustedUpdateSigningKeyIds.

This script REQUIRES Windows (pwsh/powershell.exe on PATH) and will refuse
to sign anything otherwise. It first confirms, via PowerShell's native
Get-AuthenticodeSignature, that the staged artifact carries a currently
Valid Microsoft signature -- osslsigncode on Linux cannot reliably verify
these MSIX/APPX signatures (it chokes on an unhandled critical certificate
extension in Microsoft's chain and doesn't apply Authenticode's
timestamp-based grace period for the short-lived leaf certificate), so this
check intentionally runs on Windows, where it works correctly. Only after
that passes does it produce this platform's own signed manifest.

The refresh job (endpointops-wingetcache-refresh.py) only downloads and
stages candidate artifacts; it does NOT verify Microsoft's signature. This
script is where that verification actually happens, and it is a
human-in-the-loop step: it does not run automatically, so a
compromised server can never mint a validly-signed WinGet artifact on its
own -- an operator must run this, on Windows, for each staged artifact.

Usage:
    python3 Sign-WinGetCacheArtifact.py \
        --artifact C:\staging\Microsoft.DesktopAppInstaller.msixbundle \
        --component MsixBundle \
        --private-key D:\secure\offline\toolkit-release-signing.pem \
        --key-id endpointops-toolkit-release-v1 \
        --version 1.24.0.0

Produces, next to the artifact:
    <artifact>.manifest.json
    <artifact>.manifest.sig
Both must be copied alongside the artifact on the server for
WinGetCache.RequireSignedArtifacts (default true) to allow it to be served
to agents.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SIGNATURE_ALGORITHM = "rsa-pkcs1v15-sha256"
CANONICALIZATION = "json-sort-keys-no-whitespace-v1"
VALID_COMPONENTS = ("MsixBundle", "VCLibs", "UiXaml", "VCRedist")


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def canonical_json_bytes(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def load_private_key(key_path: Path):
    """Loads the PEM private key, prompting for a passphrase only if the key
    is actually encrypted (it has been since the 2026-07-20 key custody
    hardening -- see project_release_deploy_runbook memory)."""
    import getpass
    from cryptography.hazmat.primitives import serialization
    key_bytes = key_path.read_bytes()
    try:
        return serialization.load_pem_private_key(key_bytes, password=None)
    except TypeError:
        passphrase = getpass.getpass(f"Passphrase for {key_path.name}: ").encode("utf-8")
        return serialization.load_pem_private_key(key_bytes, password=passphrase)


def sign_with_private_key(private_key, data: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    return private_key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def verify_microsoft_authenticode_signature(artifact_path: Path) -> str:
    """Confirm artifact_path carries a currently Valid Microsoft Authenticode
    signature using PowerShell's native Get-AuthenticodeSignature. Raises
    RuntimeError on anything other than a clean Microsoft-signed pass; never
    silently continues on ambiguous output."""
    powershell = shutil.which("pwsh") or shutil.which("powershell")
    if not powershell:
        raise RuntimeError("PowerShell (pwsh or powershell.exe) was not found on PATH. This script must run on Windows so Get-AuthenticodeSignature can correctly verify Microsoft's MSIX/APPX signature.")
    script = (
        "$ErrorActionPreference = 'Stop'; "
        f"$sig = Get-AuthenticodeSignature -LiteralPath '{artifact_path}'; "
        "if ($sig.Status -ne 'Valid') { Write-Output \"RESULT:FAIL:Status=$($sig.Status):$($sig.StatusMessage)\"; exit 1 } "
        "$subject = $sig.SignerCertificate.Subject; "
        "if ($subject -notmatch 'O=Microsoft Corporation') { Write-Output \"RESULT:FAIL:UnexpectedSigner:$subject\"; exit 1 } "
        "Write-Output \"RESULT:OK:$subject\"; exit 0"
    )
    result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=60)
    output = (result.stdout or "").strip()
    if result.returncode != 0 or "RESULT:OK:" not in output:
        raise RuntimeError(f"Microsoft Authenticode verification failed for {artifact_path.name}: {output or result.stderr.strip()}")
    return output.split("RESULT:OK:", 1)[1].strip()


def main(argv) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--artifact", required=True, help="Path to the staged WinGet cache artifact to sign")
    parser.add_argument("--component", required=True, choices=VALID_COMPONENTS, help="Which WinGetCache component this artifact is")
    parser.add_argument("--private-key", required=True, help="PEM-encoded RSA private key (offline only, never on the server)")
    parser.add_argument("--key-id", required=True, help="Key identifier that must be pinned in WinGetCache.TrustedUpdateSigningKeyIds on the server and in the endpoint's TrustedUpdateSigningKeyIds")
    parser.add_argument("--version", required=True, help="Version string this artifact represents (matches WinGetCache.Version)")
    parser.add_argument("--skip-microsoft-signature-check", action="store_true", help="DANGEROUS: skip the Get-AuthenticodeSignature check. Only for testing with deliberately unsigned files; never use this for a real release.")
    args = parser.parse_args(argv)

    artifact_path = Path(args.artifact).expanduser().resolve()
    if not artifact_path.is_file():
        print(f"Artifact not found: {artifact_path}", file=sys.stderr)
        return 1
    key_path = Path(args.private_key).expanduser()
    if not key_path.is_file():
        print(f"Private key not found: {key_path}", file=sys.stderr)
        return 1

    if args.skip_microsoft_signature_check:
        print("WARNING: --skip-microsoft-signature-check was passed. Microsoft's signature was NOT verified.", file=sys.stderr)
    else:
        signer = verify_microsoft_authenticode_signature(artifact_path)
        print(f"Microsoft Authenticode signature verified: {signer}")

    sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
    manifest = {
        "ArtifactType": f"wingetcache-{args.component}",
        "FileName": artifact_path.name,
        "Sha256": sha256,
        "Version": args.version,
        "KeyId": args.key_id,
        "SignatureAlgorithm": SIGNATURE_ALGORITHM,
        "Canonicalization": CANONICALIZATION,
        "SignedAt": now_iso(),
    }
    private_key = load_private_key(key_path)
    signature = sign_with_private_key(private_key, canonical_json_bytes(manifest))
    signature_b64 = base64.b64encode(signature).decode("ascii")

    manifest_path = artifact_path.with_name(artifact_path.name + ".manifest.json")
    signature_path = artifact_path.with_name(artifact_path.name + ".manifest.sig")
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    signature_path.write_text(signature_b64 + "\n", encoding="utf-8")

    print(f"Signed {artifact_path.name} with key {args.key_id}")
    print(f"  Manifest:  {manifest_path}")
    print(f"  Signature: {signature_path}")
    print("Set WinGetCache.Version to match and ensure WinGetCache.TrustedUpdateSigningKeyIds includes this KeyId on the server.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
