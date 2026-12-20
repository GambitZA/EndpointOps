#!/usr/bin/env python3
"""EndpointOps privileged-queue signer.

Fixes the reviewed finding that the web application both decides what to
queue for the root-owned broker AND holds the HMAC key used to sign those
requests -- meaning a compromised web app could sign arbitrary requests in
its own process memory.

This is a small, separate service:
  - Runs as its own unprivileged system account (endpointops-signer), never
    root and never the web app's account (endpointops).
  - Is the ONLY process that can read the queue signing secret
    (/etc/endpointops-privileged/request-signing.key must be chmod 0600,
    owned by endpointops-signer:endpointops-signer -- NOT readable by the
    endpointops web-app account).
  - Listens on a local Unix domain socket. The web app connects, sends the
    unsigned request JSON, and gets back a signature -- it never sees the
    key material itself.
  - Independently re-validates every request against the same root-owned
    operation allowlist the privileged helper uses, before it will sign
    anything. A web app compromise can therefore, at most, ask this service
    to sign requests that already satisfy the allowlist; it cannot exfiltrate
    or reuse the key, and it cannot get a signature for anything outside the
    allowlisted operations/commands/paths.

This service holds no execution privilege of its own -- it cannot install
packages, run commands, or touch endpoints. It only signs. The actual
execution boundary remains the root-owned endpointops-privileged-helper.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import socket
import socketserver
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

VERSION = "26.12.22"
DEFAULT_SOCKET_PATH = Path("/run/endpointops-privileged/queue-signer.sock")
DEFAULT_SECRET_FILE = Path("/etc/endpointops-privileged/request-signing.key")
DEFAULT_ALLOWLIST_FILE = Path("/etc/endpointops-privileged/operation-allowlist.json")
REQUEST_CANONICALIZATION = "json-sort-keys-no-whitespace-v1"
MAX_MESSAGE_BYTES = 16384

DEFAULT_OPERATION_ALLOWLIST: Dict[str, Any] = {
    "Operations": {
        "dependencies-update": {"PackageManagers": ["auto", "apt", "dnf", "yum", "zypper"]},
        "os-kernel-update": {"PackageManagers": ["auto", "apt", "dnf", "yum", "zypper"]},
        "toolkit-update": {
            "UpdateCommands": ["/usr/local/sbin/endpointops-toolkit-update"],
            "InstallPaths": {
                "APP_ROOT": ["/opt/endpointops-app"],
                "CONFIG_DIR": ["/etc/endpointops"],
                "DATA_DIR": ["/var/lib/endpointops-app"],
                "LOG_DIR": ["/var/log/endpointops-app"],
            },
        },
        "toolkit-git-update": {
            "UpdateCommands": ["/usr/local/sbin/endpointops-toolkit-update"],
            "InstallPaths": {
                "APP_ROOT": ["/opt/endpointops-app"],
                "CONFIG_DIR": ["/etc/endpointops"],
                "DATA_DIR": ["/var/lib/endpointops-app"],
                "LOG_DIR": ["/var/log/endpointops-app"],
            },
        },
        "restore-backup": {
            "UploadDirs": ["/var/lib/endpointops-app/system-restore-uploads"],
            "InstallPaths": {
                "CONFIG_DIR": ["/etc/endpointops"],
                "DATA_DIR": ["/var/lib/endpointops-app"],
                "LOG_DIR": ["/var/log/endpointops-app"],
            },
        },
        "acme-renew-now": {"Enabled": True},
        "restart-broker-service": {"Enabled": True},
        "agent-update-trust-change": {"Enabled": True},
        "conform-policy-trust-pin": {"Enabled": True},
        "agent-fleet-job": {"Enabled": True},
        # Starts one of three fixed scan units (the target names it, never a unit name or a command).
        "vulnerability-scan-now": {"Enabled": True, "Targets": ["scan", "kb-sync", "kev-refresh"]},
    }
}


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def assert_root_owned_not_writable(path: Path, label: str) -> None:
    st = path.stat()
    if st.st_uid != 0:
        raise PermissionError(f"{label} must be owned by root: {path}")
    if st.st_mode & 0o022:
        raise PermissionError(f"{label} must not be writable by group/other: {path}")


def load_operation_allowlist(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return DEFAULT_OPERATION_ALLOWLIST
    if not path.is_file() or path.is_symlink():
        raise PermissionError(f"Operation allowlist is not a regular file: {path}")
    assert_root_owned_not_writable(path, "Operation allowlist")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Operation allowlist must be a JSON object.")
    return data


# The only (Type, Action) pairs the web app produces: AgentUpdate/UpdateAgent and AgentLifecycle/UninstallAgent. Allowlisted as a pair so a mixed combination is refused.
ALLOWED_FLEET_JOB_ACTIONS: Dict[str, frozenset] = {
    "AgentUpdate": frozenset({"UpdateAgent"}),
    "AgentLifecycle": frozenset({"UninstallAgent"}),
}

# Structural bounds on a single fleet-job entry (shape and size of whatever is sent). Not an exact per-type key allowlist, so the signer is not coupled to the web app's field set.
MAX_FLEET_JOB_KEYS = 32
MAX_FLEET_JOB_KEY_LENGTH = 64
MAX_FLEET_JOB_VALUE_LENGTH = 4096
MAX_FLEET_JOB_LIST_LENGTH = 64


def _assert_fleet_job_shape(job: Dict[str, Any]) -> None:
    """Bound one job entry's keys and values. Values must be primitives, or a
    short list of primitives -- never a nested dict or list of dicts, which is
    how an unbounded payload would be smuggled through a signed request."""
    if len(job) > MAX_FLEET_JOB_KEYS:
        raise PermissionError(
            f"agent-fleet-job Jobs entry has {len(job)} fields, over the {MAX_FLEET_JOB_KEYS} limit."
        )
    for key, value in job.items():
        if not isinstance(key, str) or not key or len(key) > MAX_FLEET_JOB_KEY_LENGTH:
            raise PermissionError(
                f"agent-fleet-job Jobs entry field name must be a string of at most "
                f"{MAX_FLEET_JOB_KEY_LENGTH} characters: {key!r}"
            )
        if isinstance(value, list):
            if len(value) > MAX_FLEET_JOB_LIST_LENGTH:
                raise PermissionError(
                    f"agent-fleet-job Jobs entry field {key} has {len(value)} elements, over the "
                    f"{MAX_FLEET_JOB_LIST_LENGTH} limit."
                )
            items = value
        else:
            items = [value]
        for item in items:
            if isinstance(item, bool) or item is None or isinstance(item, int) or isinstance(item, float):
                continue
            if isinstance(item, str):
                if len(item) > MAX_FLEET_JOB_VALUE_LENGTH:
                    raise PermissionError(
                        f"agent-fleet-job Jobs entry field {key} exceeds "
                        f"{MAX_FLEET_JOB_VALUE_LENGTH} characters."
                    )
                continue
            raise PermissionError(
                f"agent-fleet-job Jobs entry field {key} must be a string, number, boolean, null, "
                f"or a short list of those -- got {type(item).__name__}."
            )


def validate_request_policy(data: Dict[str, Any], allowlist: Dict[str, Any]) -> None:
    """Mirrors endpointops-privileged-helper.py's check of the same name.

    Kept as an independent copy deliberately: this service must not import
    code that only root can read, and it must not trust the web app's own
    (in-process, therefore attacker-controllable) notion of what is allowed.
    """
    operation = str(data.get("Operation") or "").strip()
    if not operation:
        raise PermissionError("Operation field is missing or blank.")
    operations = allowlist.get("Operations") if isinstance(allowlist.get("Operations"), dict) else {}
    policy = operations.get(operation) if isinstance(operations.get(operation), dict) else None
    if not policy:
        raise PermissionError(f"Operation is not present in root-owned allowlist: {operation}. This list was written by an older install; as root run: sudo bash /opt/endpointops-app/Server/merge-operation-allowlist.sh")
    if operation in {"dependencies-update", "os-kernel-update"}:
        pm = str(data.get("PackageManager") or "auto")
        allowed = [str(x) for x in policy.get("PackageManagers") or []]
        if allowed and pm not in allowed:
            raise PermissionError(f"PackageManager is not allowlisted for {operation}: {pm}")
    if operation in ("toolkit-update", "toolkit-git-update"):
        command = str(data.get("UpdateCommand") or "/usr/local/sbin/endpointops-toolkit-update")
        allowed_commands = [str(x) for x in policy.get("UpdateCommands") or []]
        if command not in allowed_commands:
            raise PermissionError(f"Toolkit update command is not allowlisted: {command}")
        requested_paths = data.get("InstallPaths") if isinstance(data.get("InstallPaths"), dict) else {}
        allowed_paths = policy.get("InstallPaths") if isinstance(policy.get("InstallPaths"), dict) else {}
        for key in ("APP_ROOT", "CONFIG_DIR", "DATA_DIR", "LOG_DIR"):
            value = str(requested_paths.get(key) or "").strip()
            if not value:
                continue
            allowed_values = [str(x) for x in allowed_paths.get(key) or []]
            if allowed_values and value not in allowed_values:
                raise PermissionError(f"{key} is not allowlisted for toolkit update: {value}")
    if operation == "restore-backup":
        requested_paths = data.get("InstallPaths") if isinstance(data.get("InstallPaths"), dict) else {}
        allowed_paths = policy.get("InstallPaths") if isinstance(policy.get("InstallPaths"), dict) else {}
        for key in ("CONFIG_DIR", "DATA_DIR", "LOG_DIR"):
            value = str(requested_paths.get(key) or "").strip()
            if not value:
                continue
            allowed_values = [str(x) for x in allowed_paths.get(key) or []]
            if allowed_values and value not in allowed_values:
                raise PermissionError(f"{key} is not allowlisted for restore: {value}")
    if operation == "agent-update-trust-change":
        key_ids = data.get("TrustedUpdateSigningKeyIds") or []
        certs = data.get("TrustedUpdateSigningCertificates") or []
        cert_files = data.get("TrustedUpdateSigningCertificateFiles") or []
        thumbprints = data.get("TrustedAuthenticodeThumbprints") or []
        for name, value in (("TrustedUpdateSigningKeyIds", key_ids), ("TrustedUpdateSigningCertificates", certs), ("TrustedUpdateSigningCertificateFiles", cert_files), ("TrustedAuthenticodeThumbprints", thumbprints)):
            if not isinstance(value, list) or len(value) > 32 or any(not isinstance(x, str) or len(x) > 16384 for x in value):
                raise PermissionError(f"{name} must be a list of at most 32 strings, each at most 16384 characters.")
        max_age = data.get("MaxManifestAgeDays", 0)
        if not isinstance(max_age, int) or isinstance(max_age, bool) or max_age < 0 or max_age > 36500:
            raise PermissionError("MaxManifestAgeDays must be an integer between 0 and 36500.")
    if operation == "conform-policy-trust-pin":
        key_id = data.get("KeyId")
        pem = data.get("CertificatePem")
        if not isinstance(key_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", key_id):
            raise PermissionError("conform-policy-trust-pin KeyId must be 1-128 characters of letters, digits and . _ : - only.")
        if not isinstance(pem, str) or not pem.strip() or len(pem) > 16384 or "PRIVATE KEY" in pem:
            raise PermissionError("conform-policy-trust-pin CertificatePem must be one public certificate of at most 16384 characters.")
        if not isinstance(data.get("ReplaceExisting", False), bool):
            raise PermissionError("conform-policy-trust-pin ReplaceExisting must be true or false.")
        replaces = data.get("ReplacesFingerprints", [])
        if not isinstance(replaces, list) or len(replaces) > 32 or any(not isinstance(x, str) or len(x) > 256 for x in replaces):
            raise PermissionError("conform-policy-trust-pin ReplacesFingerprints must be a list of at most 32 strings.")
    if operation == "vulnerability-scan-now":
        allowed_targets = [str(x) for x in policy.get("Targets") or ["scan", "kb-sync", "kev-refresh"]]
        if str(data.get("Target") or "") not in allowed_targets:
            raise PermissionError(f"vulnerability-scan-now Target must be one of {allowed_targets}.")
    if operation == "agent-fleet-job":
        jobs = data.get("Jobs") if isinstance(data.get("Jobs"), list) else None
        if not jobs or len(jobs) > 500:
            raise PermissionError("agent-fleet-job request must carry a non-empty Jobs list of at most 500 entries.")
        for job in jobs:
            if not isinstance(job, dict) or not str(job.get("Id") or "").strip() or not str(job.get("Type") or "").strip() or not str(job.get("Action") or "").strip():
                raise PermissionError("agent-fleet-job request contains a Jobs entry missing Id/Type/Action.")
            job_type = str(job.get("Type") or "")
            job_action = str(job.get("Action") or "")
            # The pair is the constraint: AgentLifecycle+UpdateAgent is as illegitimate as an invented action.
            if job_type not in ALLOWED_FLEET_JOB_ACTIONS:
                raise PermissionError(f"agent-fleet-job Jobs entry Type is not allowlisted: {job_type}")
            if job_action not in ALLOWED_FLEET_JOB_ACTIONS[job_type]:
                raise PermissionError(
                    f"agent-fleet-job Jobs entry Action is not allowlisted for Type {job_type}: "
                    f"{job_action} (allowed: {sorted(ALLOWED_FLEET_JOB_ACTIONS[job_type])})"
                )
            _assert_fleet_job_shape(job)


def read_signing_secret(path: Path) -> bytes:
    if not path.exists() or not path.is_file() or path.is_symlink():
        raise PermissionError(f"Queue signing secret is missing or not a regular file: {path}")
    st = path.stat()
    if st.st_mode & 0o077:
        raise PermissionError(f"Queue signing secret must not be readable by group/other: {path}")
    secret = path.read_text(encoding="utf-8").strip()
    if len(secret) < 32:
        raise PermissionError(f"Queue signing secret is too short: {path}")
    return secret.encode("utf-8")


def sign_request(request: Dict[str, Any], secret: bytes, key_id: str) -> Dict[str, Any]:
    signature_meta = {
        "Algorithm": "hmac-sha256",
        "KeyId": key_id,
        "SignedAt": now_iso(),
        "Canonicalization": REQUEST_CANONICALIZATION,
    }
    covered = dict(request)
    covered["RequestSignature"] = signature_meta
    digest = hmac.new(secret, canonical_json_bytes(covered), hashlib.sha256).hexdigest()
    signature_meta["Signature"] = digest
    return signature_meta


def peer_uid(conn: socket.socket) -> int:
    # SO_PEERCRED: struct ucred { pid_t pid; uid_t uid; gid_t gid; }
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _, uid, _ = struct.unpack("3i", creds)
    return uid


class SignerHandler(socketserver.BaseRequestHandler):
    allowed_uids: frozenset[int] = frozenset()
    secret_file: Path = DEFAULT_SECRET_FILE
    allowlist_file: Path = DEFAULT_ALLOWLIST_FILE
    key_id: str = "endpointops-privileged-queue-v1"

    def handle(self) -> None:
        try:
            uid = peer_uid(self.request)
            if uid not in self.allowed_uids:
                self._reply({"Error": f"Unauthorized caller uid {uid}"})
                return
            raw = self.request.recv(MAX_MESSAGE_BYTES + 1)
            if len(raw) > MAX_MESSAGE_BYTES:
                self._reply({"Error": "Request too large."})
                return
            request = json.loads(raw.decode("utf-8"))
            if not isinstance(request, dict):
                raise ValueError("Request must be a JSON object.")
            allowlist = load_operation_allowlist(self.allowlist_file)
            validate_request_policy(request, allowlist)
            secret = read_signing_secret(self.secret_file)
            signature_meta = sign_request(request, secret, self.key_id)
            self._reply({"RequestSignature": signature_meta})
        except Exception as exc:
            logging.getLogger("endpointops-queue-signer").warning("Signing request rejected: %s", exc)
            self._reply({"Error": str(exc)})

    def _reply(self, payload: Dict[str, Any]) -> None:
        try:
            self.request.sendall(canonical_json_bytes(payload))
        except Exception:
            pass


class UnixSocketServer(socketserver.UnixStreamServer):
    allow_reuse_address = True


def serve(socket_path: Path, secret_file: Path, allowlist_file: Path, key_id: str, allowed_uids: frozenset[int]) -> None:
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    if socket_path.exists():
        socket_path.unlink()
    handler = type("BoundSignerHandler", (SignerHandler,), {
        "secret_file": secret_file,
        "allowlist_file": allowlist_file,
        "key_id": key_id,
        "allowed_uids": allowed_uids,
    })
    server = UnixSocketServer(str(socket_path), handler)
    os.chmod(socket_path, 0o660)
    logging.getLogger("endpointops-queue-signer").info("Listening on %s", socket_path)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        socket_path.unlink(missing_ok=True)


def resolve_allowed_uids() -> frozenset[int]:
    import pwd
    uids = []
    for name in ("endpointops",):
        try:
            uids.append(pwd.getpwnam(name).pw_uid)
        except KeyError as e:
            raise SystemExit(
                f"endpointops-queue-signer: required service account {name!r} not found; "
                "refusing to start rather than accept requests from any local uid"
            ) from e
    return frozenset(uids)


def main(argv) -> int:
    import argparse
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="EndpointOps privileged-queue signer daemon")
    parser.add_argument("--socket-path", default=str(DEFAULT_SOCKET_PATH))
    parser.add_argument("--secret-file", default=str(DEFAULT_SECRET_FILE))
    parser.add_argument("--allowlist-file", default=str(DEFAULT_ALLOWLIST_FILE))
    parser.add_argument("--key-id", default="endpointops-privileged-queue-v1")
    args = parser.parse_args(argv)
    serve(Path(args.socket_path), Path(args.secret_file), Path(args.allowlist_file), str(args.key_id), resolve_allowed_uids())
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
