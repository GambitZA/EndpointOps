#!/usr/bin/env python3
"""Break-glass: open an escrowed BitLocker recovery key without the Core.

Why this exists at all. The escrow store is there for the moment an endpoint
will not boot, and the single most likely cause of needing several recovery
keys at once -- a site outage, a failed host, ransomware -- is also the most
likely thing to have taken the Core with it. An escrow store that can only be
read by the server that collected it is not an escrow store.

So this deliberately depends on as little as possible. It does not import the
web app, does not need SQLCipher, does not read any config file, and does not
talk to anything. It needs three things, all of which should already be in the
operator's disaster-recovery kit:

  1. the passphrase-wrapped escrow private key  (endpointops-escrow.key.json)
  2. the sealed record for the volume            (from a backup, or exported)
  3. the escrow passphrase                        (from a password manager)

Where the sealed records come from. Normally the Core exports them; if the Core
is gone, they are inside the latest backup archive, at
`data/endpointops.db` -- which, since portable backups landed, is a plaintext
SQLite file and can be read with the stdlib. `--from-backup-db` does that
directly, so the only tooling needed is a Python interpreter.

Usage (any machine with Python 3.9+ and `cryptography`; never on the server if
the server is the thing that is compromised):

    python3 Open-EscrowedBitLockerKey.py \\
        --private-key endpointops-escrow.key.json \\
        --from-backup-db endpointops.db \\
        --endpoint LT-0042

    python3 Open-EscrowedBitLockerKey.py \\
        --private-key endpointops-escrow.key.json \\
        --ciphertext-b64-file sealed.txt \\
        --protector-guid 7b1d9a64-3c2e-4f55-9a11-0c5e6d7f8a9b

The passphrase is never taken from an argument or an environment variable: a
command line is readable by every process running as the same user, and an
environment variable is inherited by every child. It is read from a terminal
when there is one and from stdin when there is not, so this works both
interactively and from a scripted recovery runbook -- see read_passphrase for
why that is not simply getpass.

There is no GUI dependency here on purpose. This has to work over SSH on a
rescue host at three in the morning, which is the one situation SIGNING.md's
"never a terminal prompt" rule cannot be met and should not be pretended to be.
Nothing is written to disk, and each key is printed once to stdout.

Exit codes: 0 opened, 2 bad invocation, 3 nothing matched, 4 could not open.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import sqlite3
import sys
from pathlib import Path

ENVELOPE_FORMAT = "endpointops-escrow-private-key-v1"
PAYLOAD_FORMAT = "endpointops-bitlocker-recovery-v1"

EXIT_BAD_USAGE = 2
EXIT_NOT_FOUND = 3
EXIT_CANNOT_OPEN = 4


def validate_recovery_password(value) -> str:
    """Same structural rules the server and the agent apply: 48 digits in
    eight groups of six, each group a 16-bit value times 11. Re-checked here
    because a key that cannot work should be reported as such now, not typed
    into a recovery prompt by somebody who has no other copy."""
    digits = "".join(str(value or "").split()).replace("-", "")
    if len(digits) != 48 or not digits.isdigit():
        raise ValueError(f"not a 48-digit recovery password (got {len(digits)} digits)")
    groups = [digits[i:i + 6] for i in range(0, 48, 6)]
    for index, group in enumerate(groups, start=1):
        number = int(group)
        if number % 11 != 0 or number // 11 > 0xFFFF:
            raise ValueError(f"group {index} ('{group}') is not a valid recovery-password block")
    return "-".join(groups)


def read_passphrase() -> str:
    """Reads the escrow passphrase from a terminal if there is one, otherwise
    from stdin.

    Not simply getpass.getpass(). On Windows getpass reads the console handle
    directly through msvcrt rather than stdin, so with input redirected it
    blocks forever with no prompt and no error -- this repository has already
    paid for that lesson once, in the signing tooling. Since a break-glass
    recovery may well be driven from a runbook or a rescue script, stdin has to
    work, and an unattended tool that hangs silently is worse than one that
    prints an unmasked prompt.

    When stdin is not a terminal the prompt says so, because the operator
    should know the value was not masked.
    """
    try:
        interactive = sys.stdin is not None and sys.stdin.isatty()
    except Exception:
        interactive = False
    if interactive:
        return getpass.getpass("Escrow passphrase: ")
    print("Escrow passphrase (reading from stdin; it will not be masked): ",
          end="", flush=True, file=sys.stderr)
    line = sys.stdin.readline()
    if not line:
        return ""
    print(file=sys.stderr)
    return line.rstrip("\r\n")


def unwrap_private_key(envelope: dict, passphrase: str):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

    if str(envelope.get("Format") or "") != ENVELOPE_FORMAT:
        raise ValueError("that file is not an EndpointOps escrow private key envelope")
    fingerprint = str(envelope.get("PublicKeyFingerprint") or "")
    key = Argon2id(
        salt=base64.b64decode(envelope["KdfSaltB64"]),
        length=32,
        iterations=int(envelope["KdfTimeCost"]),
        lanes=int(envelope["KdfLanes"]),
        memory_cost=int(envelope["KdfMemoryCostKib"]),
    ).derive(passphrase.encode("utf-8"))
    aad = (ENVELOPE_FORMAT + ":" + fingerprint).encode("utf-8")
    try:
        der = AESGCM(key).decrypt(
            base64.b64decode(envelope["NonceB64"]),
            base64.b64decode(envelope["CiphertextB64"]),
            aad,
        )
    except Exception as exc:
        raise ValueError("the escrow passphrase is incorrect, or the envelope has been altered") from exc
    return serialization.load_der_private_key(der, password=None), fingerprint


def open_sealed(private_key, ciphertext_b64: str, expected_guid: str = "") -> dict:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    plaintext = private_key.decrypt(
        base64.b64decode(ciphertext_b64),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None),
    )
    payload = json.loads(plaintext.decode("utf-8"))
    if str(payload.get("Format") or "") != PAYLOAD_FORMAT:
        raise ValueError("the sealed payload is not a recovery-key payload")
    sealed_guid = str(payload.get("ProtectorGuid") or "").strip().strip("{}").lower()
    wanted = str(expected_guid or "").strip().strip("{}").lower()
    if wanted and sealed_guid != wanted:
        # The same binding the server enforces. It matters more here, not less:
        # whoever is running this is about to read a key out to somebody.
        raise ValueError(
            f"the sealed payload is for protector {sealed_guid}, not {wanted}"
        )
    return {
        "ProtectorGuid": sealed_guid,
        "DriveLetter": str(payload.get("DriveLetter") or ""),
        "RecoveryPassword": validate_recovery_password(payload.get("RecoveryPassword")),
    }


def records_from_backup_db(db_path: Path, endpoint: str, protector_guid: str) -> list:
    """Reads escrow rows straight out of a restored/extracted datastore.

    Plain sqlite3, no SQLCipher: since portable backups landed, the datastore
    inside a backup archive is a plaintext SQLite file precisely so it can be
    read on a host that has nothing installed. If this is handed an encrypted
    database it fails with a clear message rather than a binary error.
    """
    try:
        conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    except Exception as exc:
        raise ValueError(f"could not open {db_path}: {exc}") from exc
    try:
        try:
            rows = conn.execute(
                "SELECT endpoint_identity, protector_guid, drive_letter, volume_label, "
                "ciphertext_b64, superseded_at FROM bitlocker_recovery_keys"
            ).fetchall()
        except sqlite3.DatabaseError as exc:
            raise ValueError(
                f"{db_path} is not a readable plaintext datastore ({exc}). A datastore taken from "
                f"a server directory is SQLCipher-encrypted; use the copy from inside a backup "
                f"archive, which is plaintext by design."
            ) from exc
    finally:
        conn.close()
    wanted_endpoint = endpoint.strip().lower()
    wanted_guid = protector_guid.strip().strip("{}").lower()
    out = []
    for endpoint_identity, guid, drive, label, ciphertext, superseded in rows:
        if wanted_endpoint and str(endpoint_identity or "").lower() != wanted_endpoint:
            continue
        if wanted_guid and str(guid or "").lower() != wanted_guid:
            continue
        out.append({
            "Endpoint": endpoint_identity, "ProtectorGuid": guid, "DriveLetter": drive,
            "VolumeLabel": label, "CiphertextB64": ciphertext, "SupersededAt": superseded,
        })
    return out


def main(argv) -> int:
    parser = argparse.ArgumentParser(
        description="Break-glass: open an escrowed BitLocker recovery key without the "
                    "EndpointOps Core, using only the wrapped escrow private key, a sealed "
                    "record and the escrow passphrase.")
    parser.add_argument("--private-key", required=True,
                        help="the passphrase-wrapped escrow private key (endpointops-escrow.key.json)")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--from-backup-db",
                        help="a plaintext datastore from inside a backup archive (data/endpointops.db)")
    source.add_argument("--ciphertext-b64-file",
                        help="a file holding one sealed record's base64 ciphertext")
    parser.add_argument("--endpoint", default="", help="limit to one endpoint")
    parser.add_argument("--protector-guid", default="", help="limit to one protector GUID")
    parser.add_argument("--include-superseded", action="store_true",
                        help="also show protectors already retired on the endpoint")
    try:
        args = parser.parse_args(argv[1:])
    except SystemExit as exc:
        # argparse raises SystemExit(0) for --help and SystemExit(2) for a bad invocation; both are passed through.
        if not exc.code:
            raise
        return EXIT_BAD_USAGE

    try:
        envelope = json.loads(Path(args.private_key).expanduser().read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"Could not read the escrow private key: {exc}", file=sys.stderr)
        return EXIT_BAD_USAGE

    if args.ciphertext_b64_file:
        try:
            records = [{
                "Endpoint": args.endpoint or "(given directly)",
                "ProtectorGuid": args.protector_guid,
                "DriveLetter": "", "VolumeLabel": "", "SupersededAt": "",
                "CiphertextB64": Path(args.ciphertext_b64_file).expanduser().read_text(
                    encoding="utf-8").strip(),
            }]
        except OSError as exc:
            print(f"Could not read the ciphertext file: {exc}", file=sys.stderr)
            return EXIT_BAD_USAGE
    else:
        try:
            records = records_from_backup_db(
                Path(args.from_backup_db).expanduser(), args.endpoint, args.protector_guid)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return EXIT_BAD_USAGE
        if not args.include_superseded:
            records = [r for r in records if not str(r.get("SupersededAt") or "")]

    if not records:
        print("No escrow records matched. Try without --endpoint/--protector-guid to list what is "
              "present, or add --include-superseded.", file=sys.stderr)
        return EXIT_NOT_FOUND

    print(f"{len(records)} escrow record(s) matched.")
    # Asked for once, after we know there is something to open, so a typo in
    # the filters does not cost a passphrase entry.
    passphrase = read_passphrase()
    if not passphrase:
        print("No passphrase entered.", file=sys.stderr)
        return EXIT_BAD_USAGE
    try:
        private_key, fingerprint = unwrap_private_key(envelope, passphrase)
    except Exception as exc:
        print(f"Could not unwrap the escrow private key: {exc}", file=sys.stderr)
        return EXIT_CANNOT_OPEN
    print(f"Escrow key fingerprint: {fingerprint}")
    print()

    opened = 0
    for record in records:
        label = f"{record['Endpoint']} {record.get('DriveLetter') or ''}".strip()
        try:
            result = open_sealed(private_key, record["CiphertextB64"], record.get("ProtectorGuid") or "")
        except Exception as exc:
            print(f"  {label}: COULD NOT OPEN -- {exc}", file=sys.stderr)
            continue
        opened += 1
        print(f"  Endpoint        : {record['Endpoint']}")
        print(f"  Volume          : {result['DriveLetter'] or record.get('DriveLetter') or '(unknown)'}")
        print(f"  Key ID          : {result['ProtectorGuid']}")
        print(f"  Recovery password: {result['RecoveryPassword']}")
        if str(record.get("SupersededAt") or ""):
            print(f"  NOTE            : retired on {record['SupersededAt']}; it may no longer work.")
        print()

    if not opened:
        return EXIT_CANNOT_OPEN
    print("Each password above is now spent: anyone who has seen it can unlock that volume until")
    print("its protector is replaced. Retire them with a BitLocker.Ensure policy carrying")
    print("RemoveProtectorGuid once the endpoints are reachable again.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
