"""Creates the BitLocker recovery-key escrow keypair.

Logic only: this module never prompts. The Conform Signer's escrow wizard owns
every window and hands the passphrase in, so a passphrase is never read from a
terminal and there is a single prompt implementation to keep correct.

Outputs, and where each belongs:

  endpointops-escrow.pub.pem   The public key. Set on the Core as
                               BitLockerEscrow.PublicKeyFile. Not a secret.
  endpointops-escrow.key.json  The private key, wrapped under the passphrase
                               (Argon2id -> AES-256-GCM). Goes in the Core's
                               DataDir so it travels inside the encrypted
                               backup, with a second copy kept off the Core.
                               Useless without the passphrase.

The passphrase is never written anywhere. Nothing in EndpointOps can reset it.

RSA-4096 with OAEP-SHA256 rather than a hybrid envelope: the sealing happens in
the Windows agent, which has RSA-OAEP built in and no X25519. A recovery
password is about 55 bytes, far inside OAEP's 446-byte ceiling at this size.

The envelope constants must stay identical to the server's
(ESCROW_PRIVATE_KEY_ENVELOPE_FORMAT and the Argon2 bounds in
EndpointOpsServer.py); Validate-BitLockerEscrowStore.py cross-checks them.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
from datetime import datetime, timezone
from pathlib import Path

ENVELOPE_FORMAT = "endpointops-escrow-private-key-v1"
KEY_NAME = "endpointops-escrow"
PUBLIC_SUFFIX = ".pub.pem"
PRIVATE_SUFFIX = ".key.json"

# Deliberately heavier than a login-latency budget would allow: the passphrase
# is unwrapped only when an operator reveals a recovery key, a rare deliberate
# act, and it is the whole defence against an offline guess at a stolen DataDir.
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST_KIB = 256 * 1024
ARGON2_LANES = 4
MIN_PASSPHRASE_LENGTH = 16
MIN_DISTINCT_CHARACTERS = 8

DEFAULT_CORE_DATA_DIR = "/var/lib/endpointops-app"
DEFAULT_CORE_PUBLIC_KEY_DIR = "/etc/endpointops/escrow"
CORE_SERVICE_ACCOUNT = "endpointops"

_SYNC_FOLDER_MARKERS = ("onedrive", "dropbox", "google drive", "googledrive", "icloud", "box sync", "nextcloud", "owncloud", "sharepoint")


class EscrowKeyError(Exception):
    """A problem the operator can fix; the message names the cause and the fix."""


class EscrowKeyExists(EscrowKeyError):
    pass


def key_paths(out_dir) -> tuple[Path, Path]:
    folder = Path(out_dir)
    return folder / (KEY_NAME + PUBLIC_SUFFIX), folder / (KEY_NAME + PRIVATE_SUFFIX)


def derive_wrapping_key(passphrase: str, salt: bytes) -> bytes:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

    return Argon2id(
        salt=salt,
        length=32,
        iterations=ARGON2_TIME_COST,
        lanes=ARGON2_LANES,
        memory_cost=ARGON2_MEMORY_COST_KIB,
    ).derive(passphrase.encode("utf-8"))


def public_key_fingerprint(public_der: bytes) -> str:
    """SHA-256 of the DER SubjectPublicKeyInfo, never of the PEM text.

    PEM carries whitespace that the writer and a later reader will not agree
    on. This is the value an operator compares between this tool and the Core,
    so it is computed over bytes that cannot drift. The server derives it the
    same way.
    """
    return hashlib.sha256(public_der).hexdigest()


def build_envelope(private_der: bytes, public_der: bytes, passphrase: str) -> dict:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    fingerprint = public_key_fingerprint(public_der)
    # Authenticated, not merely recorded: a wrapped key cannot be paired with a
    # different public key without the open failing.
    aad = (ENVELOPE_FORMAT + ":" + fingerprint).encode("utf-8")
    ciphertext = AESGCM(derive_wrapping_key(passphrase, salt)).encrypt(nonce, private_der, aad)
    return {
        "Format": ENVELOPE_FORMAT,
        "Kdf": "argon2id",
        "KdfSaltB64": base64.b64encode(salt).decode(),
        "KdfTimeCost": ARGON2_TIME_COST,
        "KdfMemoryCostKib": ARGON2_MEMORY_COST_KIB,
        "KdfLanes": ARGON2_LANES,
        "Cipher": "aes-256-gcm",
        "NonceB64": base64.b64encode(nonce).decode(),
        "CiphertextB64": base64.b64encode(ciphertext).decode(),
        "PublicKeyFingerprint": fingerprint,
        "CreatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def passphrase_problem(passphrase: str) -> str:
    """Empty when acceptable, otherwise the reason and what to do about it."""
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        return (f"The passphrase is {len(passphrase)} characters. Use at least {MIN_PASSPHRASE_LENGTH}: "
                "it is the only protection on the wrapped key, and a longer phrase of several words is easiest to remember.")
    if len(set(passphrase)) < MIN_DISTINCT_CHARACTERS:
        return (f"The passphrase repeats too few different characters (needs at least {MIN_DISTINCT_CHARACTERS} different ones). "
                "Use a phrase of several unrelated words, or let your password manager generate one.")
    return ""


def sync_folder_warning(folder) -> str:
    """Names a cloud-sync folder, since the wrapped key would be uploaded.

    Advisory only: the file is wrapped, so this is not a block. It matters
    because the passphrase is the sole protection and a copy that reaches a
    cloud account is a copy someone else can attack offline.
    """
    text = str(folder).lower().replace("\\", "/")
    for marker in _SYNC_FOLDER_MARKERS:
        if marker in text:
            return ("This folder looks like it is synced to a cloud service, so the wrapped key would be uploaded there. "
                    "It is useless without the passphrase, but pick a local folder if you can. "
                    "The second copy is better on a USB drive or another machine you control.")
    return ""


def existing_key_files(out_dir) -> list[Path]:
    return [p for p in key_paths(out_dir) if p.exists()]


def _write_new(path: Path, payload: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        descriptor = os.open(str(path), flags, mode)
    except FileExistsError as exc:
        raise EscrowKeyExists(_exists_message(path)) from exc
    try:
        os.write(descriptor, payload)
    finally:
        os.close(descriptor)


def _exists_message(path: Path) -> str:
    return (f"{path.name} already exists in {path.parent}. Every recovery key already escrowed was sealed to that key pair, "
            "so replacing it would make those records unopenable while they still look fine. "
            "Choose a different folder, or move the old pair aside on purpose first.")


def generate_escrow_pair(out_dir, passphrase: str) -> dict:
    """Writes the pair into out_dir and returns its paths and fingerprint.

    Never overwrites. If the second file cannot be written the first is removed,
    so a half-made pair is never left behind to be mistaken for a real one.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    folder = Path(out_dir)
    if not folder.is_dir():
        raise EscrowKeyError(f"{folder} is not a folder that exists. Choose a folder you can write to.")
    problem = passphrase_problem(passphrase)
    if problem:
        raise EscrowKeyError(problem)
    public_path, private_path = key_paths(folder)
    for path in (public_path, private_path):
        if path.exists():
            raise EscrowKeyExists(_exists_message(path))

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    public_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    # Serialised unencrypted only to be wrapped on the next line; it never
    # reaches disk in this form.
    private_der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    envelope = build_envelope(private_der, public_der, passphrase)

    try:
        _write_new(public_path, public_pem, 0o644)
        try:
            _write_new(private_path, (json.dumps(envelope, indent=2) + "\n").encode("utf-8"), 0o600)
        except BaseException:
            public_path.unlink(missing_ok=True)
            raise
    except EscrowKeyError:
        raise
    except OSError as exc:
        raise EscrowKeyError(f"Could not write the key files to {folder}: {exc}. Choose a folder you can write to.") from exc

    return {"PublicKeyPath": public_path, "PrivateKeyPath": private_path, "Fingerprint": envelope["PublicKeyFingerprint"]}


def copy_wrapped_key(private_path, dest_dir) -> Path:
    """Copies the wrapped key to a second location and proves the copy is identical."""
    source = Path(private_path)
    folder = Path(dest_dir)
    if not folder.is_dir():
        raise EscrowKeyError(f"{folder} is not a folder that exists. Choose the USB drive or other location for the second copy.")
    if folder.resolve() == source.resolve().parent:
        raise EscrowKeyError("That is the folder the key was just made in, so it would not be a second copy. "
                             "Choose a different drive, a USB stick or another machine.")
    target = folder / source.name
    if target.exists():
        raise EscrowKeyExists(_exists_message(target))
    try:
        shutil.copyfile(source, target)
        same = hashlib.sha256(source.read_bytes()).digest() == hashlib.sha256(target.read_bytes()).digest()
    except OSError as exc:
        target.unlink(missing_ok=True)
        raise EscrowKeyError(f"Could not copy to {folder}: {exc}. Check the drive is connected and writable, or choose another location.") from exc
    if not same:
        target.unlink(missing_ok=True)
        raise EscrowKeyError(f"The copy in {folder} did not match the original, so it was removed. Try again, or use a different drive.")
    return target


def core_install_commands(public_path, private_path, ssh_target: str, data_dir: str = DEFAULT_CORE_DATA_DIR) -> str:
    """Exact commands that place the two files on the Core.

    Each file is staged in /tmp and installed with the right owner and mode in
    one step, so the web service account can read both and the wrapped key is
    not left world-readable. Commands start with sudo unless the login is root,
    where sudo is usually not installed and is not needed.
    """
    target = (ssh_target or "").strip() or "<user>@<core-address>"
    folder = str(data_dir or "").strip().rstrip("/") or DEFAULT_CORE_DATA_DIR
    public_path, private_path = Path(public_path), Path(private_path)
    remote_public = f"{DEFAULT_CORE_PUBLIC_KEY_DIR}/{public_path.name}"
    remote_private = f"{folder}/{private_path.name}"
    login_user = target.rpartition("@")[0].strip().lower() if "@" in target else ""
    sudo = "" if login_user == "root" else "sudo "
    return (
        f'scp "{public_path}" "{private_path}" {target}:/tmp/\n'
        f'ssh {target} "{sudo}install -d -m 0755 {DEFAULT_CORE_PUBLIC_KEY_DIR} '
        f'&& {sudo}install -m 0644 -o root -g root /tmp/{public_path.name} {remote_public} '
        f'&& {sudo}install -m 0600 -o {CORE_SERVICE_ACCOUNT} -g {CORE_SERVICE_ACCOUNT} /tmp/{private_path.name} {remote_private} '
        f'&& rm -f /tmp/{public_path.name} /tmp/{private_path.name}"'
    )
