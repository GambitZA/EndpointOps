#!/usr/bin/env python3
"""Convert a plaintext secret file to its encrypted at-rest (.enc) form.

EndpointOpsServer.py transparently decrypts a `<path>.enc` file if one exists
(see get_secret_from_file) but nothing in the web app ever creates one --
secrets such as Authentication/Sso.ClientSecretFile and
LogForwarding.Wazuh.ApiTokenFile are provisioned out-of-band by an operator
placing a plaintext file at the configured path, and stay in plaintext
forever. Run this immediately after provisioning such a secret to encrypt it
in place, using the same key-encryption-key EndpointOpsServer.py itself
would use, and remove the plaintext original.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import sys

try:
    import grp
    import pwd
except ImportError:  # Linux only, matches EndpointOpsServer.py
    grp = None
    pwd = None

DEFAULT_KEY_FILE = pathlib.Path("/etc/endpointops-privileged/webapp-secrets/secret-store.key")
SERVICE_USER = "endpointops"
SERVICE_GROUP = "endpointops"


def local_secret_encryption_key(key_file: pathlib.Path) -> bytes:
    from cryptography.fernet import Fernet

    # mkdir's mode applies only to the final component, so each missing parent is created and tightened explicitly.
    for parent in reversed(key_file.parent.parents):
        if parent == pathlib.Path(parent.root) or parent.exists():
            continue
        parent.mkdir(mode=0o750, exist_ok=True)
        parent.chmod(0o750)
    key_file.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    # Also tighten an existing leaf: exist_ok=True leaves whatever mode it had.
    key_file.parent.chmod(0o750)
    if not key_file.exists():
        key_file.write_bytes(Fernet.generate_key())
        # A chmod failure must abort the run: this key protects every secret the tool encrypts, and the plaintext original is deleted later.
        key_file.chmod(0o400)
        # Owned by the web app's own account, not root: only the running
        # EndpointOpsServer.py process needs to decrypt these secrets again.
        _chown(key_file)
    return key_file.read_bytes().strip()


def encrypt_secret_at_rest(plaintext: str, key_file: pathlib.Path) -> bytes:
    from cryptography.fernet import Fernet

    return Fernet(local_secret_encryption_key(key_file)).encrypt(plaintext.encode("utf-8"))


def _chown(path: pathlib.Path) -> None:
    if not (pwd and grp):
        return
    try:
        uid = pwd.getpwnam(SERVICE_USER).pw_uid
        gid = grp.getgrnam(SERVICE_GROUP).gr_gid
        os.chown(path, uid, gid)
    except KeyError:
        pass


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Encrypt a plaintext secret file at rest (e.g. an OIDC "
        "client secret or Wazuh API token file) with the same key "
        "EndpointOpsServer.py uses, and remove the plaintext original."
    )
    ap.add_argument(
        "secret_file",
        help="Path to the plaintext secret file (the value configured as "
        "Sso.ClientSecretFile or LogForwarding.Wazuh.ApiTokenFile).",
    )
    ap.add_argument(
        "--key-file",
        default=str(DEFAULT_KEY_FILE),
        help=f"Key-encryption-key file (default: {DEFAULT_KEY_FILE})",
    )
    args = ap.parse_args()

    if os.geteuid() != 0:
        raise SystemExit("Run as root.")

    secret_path = pathlib.Path(args.secret_file).expanduser()
    if not secret_path.exists() or not secret_path.is_file():
        raise SystemExit(f"Plaintext secret file not found: {secret_path}")

    plaintext = secret_path.read_text(encoding="utf-8").strip()
    if not plaintext:
        raise SystemExit(f"Plaintext secret file is empty: {secret_path}")

    key_file = pathlib.Path(args.key_file)
    encrypted_path = secret_path.with_suffix(secret_path.suffix + ".enc")
    encrypted_path.write_bytes(encrypt_secret_at_rest(plaintext, key_file))
    # If the encrypted copy cannot be locked down this must abort, so the plaintext original below is not deleted.
    encrypted_path.chmod(0o400)
    _chown(encrypted_path)

    secret_path.unlink()
    print(f"Encrypted {secret_path} -> {encrypted_path}")
    print("The plaintext original has been removed; EndpointOpsServer.py will use the .enc file transparently.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
