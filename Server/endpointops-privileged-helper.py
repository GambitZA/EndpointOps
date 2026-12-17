#!/usr/bin/env python3
"""Narrow privileged helper for EndpointOps Server.

This helper is intended to be installed root-owned at:
  /usr/local/sbin/endpointops-privileged-helper

v5.26.06.0.25 uses a queued systemd broker model. The web process writes a
bounded request file as the unprivileged service account. A separate root-owned
systemd oneshot service runs this helper outside the web service sandbox. Web
queueing is controlled by main configuration policy flags before requests reach
this helper.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import threading
import pwd
import grp
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

VERSION = "26.12.15"
DEPENDENCY_PACKAGES = ["python3", "python3-pip", "unzip", "rsync", "curl", "ca-certificates", "python3-cryptography", "git", "gnupg"]
# sqlcipher3-binary ships as a self-contained PyPI wheel because no native package provides a consistent SQLCipher binding; it is reconciled here so it survives dependency-update runs.
# `cvss` (vulnerability severity parsing) is a soft dependency: labels degrade to "Unknown" if it is missing.
# `paramiko` and `cryptography` are used by the web app and the CA, ACME and policy-signing modules, and share this Python environment.
# Versions are pinned for supply-chain control; keep in sync with the same pins in install-endpointops-server.sh, install-endpointops-server-helper.sh, and endpointops-toolkit-update.sh.
PIP_DEPENDENCY_PACKAGES = ["sqlcipher3-binary==0.6.0", "cvss==3.6", "paramiko==5.0.0", "cryptography==49.0.0", "PyYAML==6.0.3"]
LDAP_PACKAGES_BY_PM = {"apt": ["ldap-utils"], "dnf": ["openldap-clients"], "yum": ["openldap-clients"], "zypper": ["openldap2-client"]}
DEFAULT_QUEUE_DIR = Path("/var/lib/endpointops-app/dependency-requests")
DEFAULT_REPORT_PATH = Path("/var/lib/endpointops-app/system-update-last.json")
DEFAULT_ENABLE_FILE = Path("/etc/endpointops-privileged/dependency-update.enabled")
DEFAULT_UPLOAD_DIR = Path("/var/lib/endpointops-app/system-update-uploads")
DEFAULT_RESTORE_UPLOAD_DIR = Path("/var/lib/endpointops-app/system-restore-uploads")
DEFAULT_RESTORE_BACKUP_DIR = Path("/var/backups/endpointops-app")
DEFAULT_LOG_DIR = Path("/var/log/endpointops-app")
DEFAULT_TOOLKIT_UPDATE_LOG = DEFAULT_LOG_DIR / "toolkit-update.log"
DEFAULT_SYSTEM_MAINTENANCE_LOG = DEFAULT_LOG_DIR / "system-maintenance.log"
DEFAULT_SIGNING_SECRET_FILE = Path("/etc/endpointops-privileged/request-signing.key")
DEFAULT_OPERATION_ALLOWLIST_FILE = Path("/etc/endpointops-privileged/operation-allowlist.json")
DEFAULT_ROOT_APPROVAL_DIR = Path("/etc/endpointops-privileged/approved-requests")
DEFAULT_TOOLKIT_TRUST_FILE = Path("/etc/endpointops-privileged/toolkit-update-trust.json")
# Root-owned, mode 0644: the web app reads this bundle to push it to endpoints on check-in but must never write it.
# assert_root_owned_not_writable() only rejects group/other write bits, so 0644 is compatible.
DEFAULT_AGENT_UPDATE_TRUST_FILE = Path("/etc/endpointops-privileged/agent-update-trust.json")
# Spool for fleet-wide agent jobs. The broker cannot write jobs.json directly (it is redirected into the encrypted datastore by the web app),
# so an approved request is dropped here, owned by the web app account, for the web app to apply.
DEFAULT_AGENT_FLEET_JOB_APPROVED_DIR = Path("/var/lib/endpointops-app/agent-fleet-job-approved")
DEFAULT_CONFORM_POLICY_TRUST_FILE = Path("/etc/endpointops-privileged/conform-policy-trust.json")
DEFAULT_CONFORM_SIGNER_FINGERPRINT_FILE = Path("/etc/endpointops-privileged/conform-signer-fingerprint")
DEFAULT_APP_ROOT = Path("/opt/endpointops-app")
# The hash-locked install set shipped with the toolkit, read from the app root because this script is installed to /usr/local/sbin while the toolkit lives under the app root.
LOCKED_REQUIREMENTS_FILE = DEFAULT_APP_ROOT / "Server" / "requirements-locked.txt"
# Same command endpointops-acme-renew.service runs; the Troubleshooter "Renew certificate now" action runs it on demand.
DEFAULT_SERVER_SCRIPT = DEFAULT_APP_ROOT / "Server" / "EndpointOpsServer.py"
DEFAULT_WEBAPP_CONFIG_FILE = Path("/etc/endpointops/EndpointOps.config.json")
DEFAULT_TOOLKIT_GIT_CONFIG_FILE = Path("/etc/endpointops-privileged/toolkit-git-update.json")
DEFAULT_ROLLOUT_PAUSE_FILE = Path("/etc/endpointops-privileged/rollout-paused")
TOOLKIT_UPDATE_SIGNATURE_ALGORITHM = "rsa-pkcs1v15-sha256"
TOOLKIT_UPDATE_CANONICALIZATION = "json-sort-keys-no-whitespace-v1"
TOOLKIT_UPDATE_ARTIFACT_TYPE = "toolkit-update-package"
MAX_REQUEST_BYTES = 16384
MAX_REQUEST_AGE_SECONDS = 3600
# Process only one web-triggered dependency update per broker invocation.
# Repeated package-manager runs are operationally noisy and should require
# separate administrator intent.
MAX_REQUESTS_PER_RUN = 1
MIN_TIMEOUT_SECONDS = 60
MAX_TIMEOUT_SECONDS = 1800
DEFAULT_COOLDOWN_SECONDS = 900
DEFAULT_STATE_PATH = Path("/var/lib/endpointops-app/system-update-state.json")
DEFAULT_REPORT_OWNER = "endpointops"
DEFAULT_REPORT_GROUP = "endpointops"
MAX_PROCESSED_IDS = 128
REQUEST_CANONICALIZATION = "json-sort-keys-no-whitespace-v1"


DEFAULT_OPERATION_ALLOWLIST: Dict[str, Any] = {
    "Operations": {
        "dependencies-update": {
            "PackageManagers": ["auto", "apt", "dnf", "yum", "zypper"],
        },
        "os-kernel-update": {
            "PackageManagers": ["auto", "apt", "dnf", "yum", "zypper"],
            # Payload-level allowlist. An empty list means a blanket upgrade (apt-get dist-upgrade / dnf upgrade); a non-empty list constrains os-kernel-update to only those packages, and anything outside is refused.
            "Packages": [],
        },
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
        # Both Troubleshooter "Fix" operations take no request parameters; the entry only needs a truthy placeholder key to pass the presence check.
        "acme-renew-now": {"Enabled": True},
        "restart-broker-service": {"Enabled": True},
        # Agent-update trust bundle changes (see run_agent_update_trust_change()). No payload allowlist: the bundle content is an admin decision, so the gate is root approval.
        "agent-update-trust-change": {"Enabled": True},
        # Pins the Conform policy-signing certificate (see run_conform_policy_trust_pin()). Gated by a content-bound root approval.
        "conform-policy-trust-pin": {"Enabled": True},
        # Fleet-wide (target=all/group/tag) AgentUpdate jobs and AgentLifecycle UninstallAgent jobs (see run_agent_fleet_job()). Small explicit AgentIds lists bypass this gate.
        "agent-fleet-job": {"Enabled": True},
        # Starts one of three fixed scan units (the target names it, never a unit name or a command).
        "vulnerability-scan-now": {"Enabled": True, "Targets": ["scan", "kb-sync", "kev-refresh"]},
    }
}


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _runtime_log_owner() -> Optional[tuple[int, int]]:
    try:
        user = pwd.getpwnam("endpointops")
        group = grp.getgrnam("endpointops")
        return user.pw_uid, group.gr_gid
    except Exception:
        return None


def _repair_log_path(path: Path) -> None:
    owner = _runtime_log_owner()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.parent.chmod(0o750)
        if owner:
            os.chown(path.parent, owner[0], owner[1])
    except Exception:
        pass
    try:
        path.touch(exist_ok=True)
        path.chmod(0o640)
        if owner:
            os.chown(path, owner[0], owner[1])
    except Exception:
        pass


def append_json_log(path: Path, event: Dict[str, Any]) -> None:
    try:
        _repair_log_path(path)
        event = dict(event)
        event.setdefault("GeneratedAt", now_iso())
        event.setdefault("Version", VERSION)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n")
        _repair_log_path(path)
    except Exception:
        # Logging must never prevent the root broker from writing its JSON report.
        pass


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def assert_root_owned_not_writable(path: Path, label: str, allow_group_read: bool = True) -> None:
    st = path.stat()
    if st.st_uid != 0:
        raise PermissionError(f"{label} must be owned by root: {path}")
    writable_mask = 0o022
    if st.st_mode & writable_mask:
        raise PermissionError(f"{label} must not be writable by group/other: {path}")
    if not allow_group_read and st.st_mode & 0o077:
        raise PermissionError(f"{label} must not be readable by group/other: {path}")


def assert_queue_signing_secret_owner(path: Path, label: str) -> None:
    """The queue signing secret is deliberately owned by the dedicated
    endpointops-signer account (not root, not the endpointops webapp
    account) so the separate signer service -- not this root process, and
    not the web app -- is the only non-root reader. Root can always read
    the file regardless of ownership, so this only needs to confirm the
    owner is one of the two trusted identities and that no other account
    (in particular the webapp's own service account) has any access bit."""
    st = path.stat()
    try:
        signer_uid = pwd.getpwnam("endpointops-signer").pw_uid
    except KeyError:
        signer_uid = None
    if st.st_uid != 0 and st.st_uid != signer_uid:
        raise PermissionError(f"{label} must be owned by root or the endpointops-signer account: {path}")
    if st.st_mode & 0o077:
        raise PermissionError(f"{label} must not be readable or writable by group/other: {path}")


def read_queue_signing_secret(path: Path) -> bytes:
    if not path.exists() or not path.is_file() or path.is_symlink():
        raise PermissionError(f"Queue signing secret is missing or not a regular file: {path}")
    assert_queue_signing_secret_owner(path, "Queue signing secret")
    secret = path.read_text(encoding="utf-8").strip()
    if len(secret) < 32:
        raise PermissionError(f"Queue signing secret is too short: {path}")
    return secret.encode("utf-8")


def verify_request_signature(data: Dict[str, Any], secret_file: Path, require_signature: bool) -> None:
    sig = data.get("RequestSignature") if isinstance(data.get("RequestSignature"), dict) else {}
    supplied = str(sig.get("Signature") or "").strip().lower()
    if not supplied:
        if require_signature:
            raise PermissionError("Missing privileged request signature.")
        return
    if str(sig.get("Algorithm") or "").lower() != "hmac-sha256":
        raise PermissionError("Unsupported privileged request signature algorithm.")
    if str(sig.get("Canonicalization") or REQUEST_CANONICALIZATION) != REQUEST_CANONICALIZATION:
        raise PermissionError("Unsupported privileged request signature canonicalization.")
    covered_sig = {k: v for k, v in sig.items() if k != "Signature"}
    covered = dict(data)
    covered["RequestSignature"] = covered_sig
    expected = hmac.new(read_queue_signing_secret(secret_file), canonical_json_bytes(covered), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, supplied):
        raise PermissionError("Invalid privileged request signature.")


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


def merge_missing_default_operations(path: Path) -> List[str]:
    """Add the operations this release knows about to an older root-owned allowlist; return the names added.

    The same additive merge as Server/merge-operation-allowlist.sh, run by the helper itself so an upgrade heals
    without any step the previous release's updater does not already perform: that updater installs this helper
    from the new tree, so the first broker run after the upgrade (the web app nudges one at start) lands here.
    Entries already in the file are never changed, loosened or removed. Only a regular, root-owned file that is
    not writable by group/other is touched; anything else is left alone and the normal checks report it.
    Failure is never fatal: the helper keeps working with the list it has and the refusal names the fix.
    """
    import tempfile
    try:
        if os.geteuid() != 0 or path.is_symlink() or not path.is_file():
            return []
        assert_root_owned_not_writable(path, "Operation allowlist")
        current = json.loads(path.read_text(encoding="utf-8"))
        operations = current.get("Operations") if isinstance(current, dict) else None
        if not isinstance(operations, dict):
            return []
        defaults = DEFAULT_OPERATION_ALLOWLIST["Operations"]
        added = [name for name in defaults if name not in operations]
        if not added:
            return []
        default_paths = defaults["toolkit-git-update"]["InstallPaths"]
        replacements = []
        for key in ("APP_ROOT", "CONFIG_DIR", "DATA_DIR", "LOG_DIR"):
            actual = ""
            for name in ("toolkit-git-update", "toolkit-update", "restore-backup"):
                entry = operations.get(name)
                listed = ((entry or {}).get("InstallPaths") or {}).get(key) if isinstance(entry, dict) else None
                if isinstance(listed, list) and len(listed) == 1 and isinstance(listed[0], str) and listed[0].startswith("/"):
                    actual = listed[0]
                    break
            if actual and actual != default_paths[key][0]:
                replacements.append((default_paths[key][0], actual))

        def localise(value: Any) -> Any:
            if isinstance(value, str):
                for old, new in replacements:
                    if value == old or value.startswith(old + "/"):
                        return new + value[len(old):]
                return value
            if isinstance(value, list):
                return [localise(x) for x in value]
            if isinstance(value, dict):
                return {k: localise(v) for k, v in value.items()}
            return value

        for name in added:
            operations[name] = localise(defaults[name])
        fd, tmp = tempfile.mkstemp(prefix=".operation-allowlist.", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(current, indent=2) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.chown(tmp, 0, 0)
            os.chmod(tmp, 0o644)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise
        append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {"Operation": "system-maintenance-queue", "Event": "allowlist-merged", "Added": added, "AllowlistFile": str(path)})
        return added
    except Exception as exc:
        try:
            append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {"Operation": "system-maintenance-queue", "Event": "allowlist-merge-failed", "Error": str(exc)[:300], "AllowlistFile": str(path)})
        except Exception:
            pass
        return []


def validate_request_policy(data: Dict[str, Any], allowlist: Dict[str, Any]) -> None:
    operation = str(data.get("Operation") or "dependencies-update")
    operations = allowlist.get("Operations") if isinstance(allowlist.get("Operations"), dict) else {}
    policy = operations.get(operation) if isinstance(operations.get(operation), dict) else None
    if not policy:
        raise PermissionError(f"Operation is not present in root-owned allowlist: {operation}. This list was written by an older install; as root run: sudo bash /opt/endpointops-app/Server/merge-operation-allowlist.sh")
    if operation in {"dependencies-update", "os-kernel-update"}:
        pm = str(data.get("PackageManager") or "auto")
        allowed = [str(x) for x in policy.get("PackageManagers") or []]
        if allowed and pm not in allowed:
            raise PermissionError(f"PackageManager is not allowlisted for {operation}: {pm}")
    if operation == "os-kernel-update":
        # Payload allowlist: when the policy pins a non-empty Packages list, every requested package must be in it, and a request naming none gets the whole allowlist.
        # An empty policy list allows a blanket upgrade.
        allowed_pkgs = [str(x) for x in policy.get("Packages") or []]
        requested_pkgs = validate_package_names([str(x) for x in (data.get("Packages") or [])])
        if allowed_pkgs:
            for pkg in requested_pkgs:
                if pkg not in allowed_pkgs:
                    raise PermissionError(f"Package is not allowlisted for os-kernel-update: {pkg}")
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
    if operation == "vulnerability-scan-now":
        allowed_targets = [str(x) for x in policy.get("Targets") or sorted(VULNERABILITY_RUN_UNITS)]
        if str(data.get("Target") or "") not in allowed_targets or str(data.get("Target") or "") not in VULNERABILITY_RUN_UNITS:
            raise PermissionError(f"vulnerability-scan-now Target must be one of {sorted(VULNERABILITY_RUN_UNITS)}.")
    if operation == "agent-update-trust-change":
        # Structural validation only; bounds reject malformed or oversized requests.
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
        validate_conform_trust_pin_shape(data)
    if operation == "agent-fleet-job":
        jobs = data.get("Jobs") if isinstance(data.get("Jobs"), list) else None
        if not jobs or len(jobs) > 500:
            raise PermissionError("agent-fleet-job request must carry a non-empty Jobs list of at most 500 entries.")
        for job in jobs:
            if not isinstance(job, dict) or not str(job.get("Id") or "").strip() or not str(job.get("Type") or "").strip() or not str(job.get("Action") or "").strip():
                raise PermissionError("agent-fleet-job request contains a Jobs entry missing Id/Type/Action.")
            if str(job.get("Type") or "") not in ("AgentUpdate", "AgentLifecycle"):
                raise PermissionError(f"agent-fleet-job Jobs entry Type is not allowlisted: {job.get('Type')}")


def load_toolkit_trust_config(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {
            "RequireSignedToolkitPackages": True,
            "TrustedSigningCertificates": [],
            "TrustedSigningKeyIds": [],
            "AllowToolkitVersionRollback": False,
            "RequireSignedGitTag": True,
            "TrustedGitTagSigningFingerprints": [],
            "TrustedGitTagSigningPublicKeys": [],
        }
    if not path.is_file() or path.is_symlink():
        raise PermissionError(f"Toolkit update trust config is not a regular file: {path}")
    assert_root_owned_not_writable(path, "Toolkit update trust config")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Toolkit update trust config must be a JSON object.")
    data.setdefault("RequireSignedToolkitPackages", True)
    data.setdefault("TrustedSigningCertificates", [])
    data.setdefault("TrustedSigningKeyIds", [])
    # Rollback floor for run_toolkit_update(): a validly-signed ZIP of an older release is refused unless rollback is explicitly allowed.
    data.setdefault("AllowToolkitVersionRollback", False)
    # Git-based toolkit updates (--git-ref) are trusted via a separate GPG-signed-tag scheme, with the same root-only trust file and an independent verification path.
    data.setdefault("RequireSignedGitTag", True)
    data.setdefault("TrustedGitTagSigningFingerprints", [])
    data.setdefault("TrustedGitTagSigningPublicKeys", [])
    return data


def load_agent_update_trust_config(path: Path) -> Dict[str, Any]:
    """Sole source of truth for the Standard agent self-update trust bundle
    (RequireSignedAgentUpdates/TrustedUpdateSigningKeyIds/
    TrustedUpdateSigningCertificates/TrustedUpdateSigningCertificateFiles/
    RequireInstalledArtifactSignature) -- root-owned, not writable by the web
    app's service account. Previously these lived in the web app's own
    EndpointOps.config.json, which the endpointops service account could
    write via the ordinary /api/config route -- letting a compromised (or, on
    a single-admin install, simply careless) web app plant its own trusted
    signing certificate and get a forged "update" accepted fleet-wide (the
    v19.26.08.1.1-era finding this file exists to close; see
    SECURITY-REVIEW-2026-08-16.md Path A/B). The only write path now is
    run_agent_update_trust_change(), gated by the same signature +
    root-approval-file requirement as every other unsigned broker operation.
    Absent file defaults to fail-closed (signing required, nothing pinned --
    updates simply fail verification until migrated/configured), mirroring
    load_toolkit_trust_config()'s posture."""
    if not path.exists():
        return {
            "RequireSignedAgentUpdates": True,
            "TrustedUpdateSigningKeyIds": [],
            "TrustedUpdateSigningCertificates": [],
            "TrustedUpdateSigningCertificateFiles": [],
            "RequireInstalledArtifactSignature": False,
            "TrustedAuthenticodeThumbprints": [],
            "MaxManifestAgeDays": 0,
        }
    if not path.is_file() or path.is_symlink():
        raise PermissionError(f"Agent update trust config is not a regular file: {path}")
    assert_root_owned_not_writable(path, "Agent update trust config")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Agent update trust config must be a JSON object.")
    data.setdefault("RequireSignedAgentUpdates", True)
    data.setdefault("TrustedUpdateSigningKeyIds", [])
    data.setdefault("TrustedUpdateSigningCertificates", [])
    data.setdefault("TrustedUpdateSigningCertificateFiles", [])
    data.setdefault("RequireInstalledArtifactSignature", False)
    # Authenticode thumbprint pin and manifest freshness floor; both default to not enforced.
    data.setdefault("TrustedAuthenticodeThumbprints", [])
    data.setdefault("MaxManifestAgeDays", 0)
    return data


def _coerce_str_list(value: Any, limit: int = 32) -> List[str]:
    """Normalise a value into a list of non-empty strings.

    Mirrors coerce_str_list() in EndpointOpsServer.py, duplicated rather than
    imported because this helper runs as root and deliberately shares no code
    with the unprivileged web app. A bare string is ONE element: strings are
    iterable, and iterating one here wrote a root-owned trust file holding a
    PEM as one character per entry, which no endpoint could rebuild a
    certificate from and which failed every agent self-update closed.
    """
    if value is None:
        return []
    if isinstance(value, (str, bytes)):
        items = [value]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        items = [value]
    out: List[str] = []
    for item in items:
        if isinstance(item, bytes):
            item = item.decode("utf-8", "replace")
        text = str(item)
        if text.strip():
            out.append(text)
    return out[:limit] if limit and limit > 0 else out


def agent_update_trust_bundle(requested: Dict[str, Any]) -> Dict[str, Any]:
    """The exact trust bundle an agent-update-trust-change request would write.

    Shared by run_agent_update_trust_change() (what is written) and
    request_content_sha256() (what a root approval is bound to), so the bytes
    an approver hashed and the bytes that land in the root-owned trust file
    cannot drift apart through two separate normalisations."""
    return {
        "RequireSignedAgentUpdates": bool(requested.get("RequireSignedAgentUpdates", True)),
        # _coerce_str_list: a single PEM or key id arrives as a string and must not be iterated per character.
        "TrustedUpdateSigningKeyIds": _coerce_str_list(requested.get("TrustedUpdateSigningKeyIds")),
        "TrustedUpdateSigningCertificates": _coerce_str_list(requested.get("TrustedUpdateSigningCertificates")),
        "TrustedUpdateSigningCertificateFiles": _coerce_str_list(requested.get("TrustedUpdateSigningCertificateFiles")),
        "RequireInstalledArtifactSignature": bool(requested.get("RequireInstalledArtifactSignature", False)),
        "TrustedAuthenticodeThumbprints": _coerce_str_list(requested.get("TrustedAuthenticodeThumbprints")),
        "MaxManifestAgeDays": max(0, int(requested.get("MaxManifestAgeDays") or 0)),
    }


def run_agent_update_trust_change(requested: Dict[str, Any], trust_file: Path) -> Dict[str, Any]:
    """Writes agent-update-trust.json as root. Only reached after
    verify_request_signature() and verify_root_approval() have both already
    passed in process_queue() -- the latter binds the approval to the
    SHA-256 of agent_update_trust_bundle(requested), which is exactly what is
    written here."""
    if os.geteuid() != 0:
        raise PermissionError("This helper must run as root.")
    new_trust = agent_update_trust_bundle(requested)
    # No owner/group: stays root:root. Mode 0644 so the web app can read it to push the bundle to endpoints, but not write it.
    write_json_atomic(trust_file, new_trust, mode=0o644)
    return {
        "Version": VERSION,
        "GeneratedAt": now_iso(),
        "Operation": "agent-update-trust-change",
        "Succeeded": True,
        "TrustFile": str(trust_file),
        "FriendlyMessage": "Agent update trust settings updated.",
    }

CONFORM_TRUST_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
CONFORM_TRUST_PEM_RE = re.compile(r"^-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=\n]+)\n-----END CERTIFICATE-----$")
CONFORM_TRUST_FINGERPRINT_RE = re.compile(r"^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$")


def conform_certificate_fingerprint(pem: str) -> str:
    """SHA-256 of the certificate's DER bytes as upper-case colon-separated hex, the form the signer app, the console and
    Create-RootApproval.py all display. Pure string handling so the hash an approval binds to needs no parser."""
    text = str(pem or "").strip().replace("\r\n", "\n")
    match = CONFORM_TRUST_PEM_RE.match(text)
    if not match:
        raise PermissionError("The signing certificate is not a single PEM certificate block (-----BEGIN CERTIFICATE----- ... -----END CERTIFICATE-----).")
    try:
        der = base64.b64decode("".join(match.group(1).split()), validate=True)
    except Exception:
        raise PermissionError("The signing certificate block is not valid base64. Copy the whole block again from the Conform Signer.")
    return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())


def validate_conform_trust_pin_shape(data: Dict[str, Any]) -> None:
    key_id = data.get("KeyId")
    pem = data.get("CertificatePem")
    if not isinstance(key_id, str) or not CONFORM_TRUST_KEY_ID_RE.match(key_id):
        raise PermissionError("KeyId must be 1-128 characters of letters, digits and . _ : - only.")
    if not isinstance(pem, str) or not pem.strip() or len(pem) > 16384 or "PRIVATE KEY" in pem:
        raise PermissionError("CertificatePem must be one public certificate of at most 16384 characters, never a private key.")
    confirmed = data.get("ConfirmedFingerprint")
    if not isinstance(confirmed, str) or not CONFORM_TRUST_FINGERPRINT_RE.match(confirmed):
        raise PermissionError("ConfirmedFingerprint must be the 32-byte SHA-256 fingerprint the administrator confirmed, as upper-case colon-separated hex.")
    if not isinstance(data.get("ReplaceExisting", False), bool):
        raise PermissionError("ReplaceExisting must be true or false.")
    replaces = data.get("ReplacesFingerprints", [])
    if not isinstance(replaces, list) or len(replaces) > 32 or any(not isinstance(x, str) or len(x) > 256 for x in replaces):
        raise PermissionError("ReplacesFingerprints must be a list of at most 32 strings.")


def conform_trust_pin_content(requested: Dict[str, Any]) -> Dict[str, Any]:
    """The exact content a conform-policy-trust-pin approval is bound to. The fingerprint is computed here from the
    certificate, never taken from the request, so the approver is shown, and approves, what the bytes really are."""
    validate_conform_trust_pin_shape(requested)
    pem = str(requested["CertificatePem"]).strip().replace("\r\n", "\n") + "\n"
    return {
        "KeyId": str(requested["KeyId"]),
        "CertificatePem": pem,
        "Fingerprint": conform_certificate_fingerprint(pem),
        "ReplaceExisting": bool(requested.get("ReplaceExisting", False)),
        "ReplacesFingerprints": sorted(str(x) for x in (requested.get("ReplacesFingerprints") or [])),
    }


def check_conform_trust_certificate(pem: str) -> None:
    """Parses the certificate and refuses anything the broker on an endpoint could not use or should not trust."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa
    try:
        cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    except Exception:
        raise PermissionError("The signing certificate could not be read. Copy the whole certificate again from the Conform Signer and request the trust again.")
    public_key = cert.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise PermissionError("The signing certificate does not hold an RSA key. Conform policies are signed with RSA; create the key again in the Conform Signer.")
    if public_key.key_size < 2048:
        raise PermissionError(f"The signing key is only {public_key.key_size} bits. It must be at least 2048; create a new key in the Conform Signer.")
    now = datetime.now(timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    if now > not_after:
        raise PermissionError(f"The signing certificate expired on {not_after.date().isoformat()}. Create a new key in the Conform Signer and trust that one.")
    if now < not_before:
        raise PermissionError(f"The signing certificate is not valid until {not_before.date().isoformat()}. Check this server's clock, then request the trust again.")


def read_conform_policy_trust_for_pin(trust_file: Path) -> List[str]:
    """The fingerprints of what is pinned now. An entry that cannot be read counts as a pin, never as nothing, so it
    can only be replaced deliberately."""
    if not os.path.lexists(trust_file):
        return []
    if trust_file.is_symlink() or not trust_file.is_file():
        raise PermissionError(f"{trust_file} is not a regular file, so it was left alone. Inspect it on the server console, remove it if it is not wanted, and request the trust again.")
    assert_root_owned_not_writable(trust_file, "Conform policy trust file")
    try:
        existing = json.loads(trust_file.read_text(encoding="utf-8"))
    except Exception:
        raise PermissionError(f"{trust_file} is not valid JSON, so it was left alone. Inspect it on the server console, move it aside if it is damaged, and request the trust again.")
    if not isinstance(existing, dict):
        raise PermissionError(f"{trust_file} is not a JSON object, so it was left alone. Inspect it on the server console, move it aside if it is damaged, and request the trust again.")
    fingerprints: List[str] = []
    for entry in _coerce_str_list(existing.get("TrustedPolicySigningCertificates")):
        try:
            fingerprints.append(conform_certificate_fingerprint(entry))
        except PermissionError:
            fingerprints.append("unreadable certificate")
    for entry in _coerce_str_list(existing.get("TrustedPolicySigningCertificateFiles")):
        fingerprints.append(f"certificate file {entry}")
    if _coerce_str_list(existing.get("TrustedPolicySigningKeyIds")) and not fingerprints:
        fingerprints.append("key id without a certificate")
    return sorted(set(fingerprints))


def run_conform_policy_trust_pin(requested: Dict[str, Any], trust_file: Path) -> Dict[str, Any]:
    """Pins the Conform policy-signing certificate in the root-owned trust file. Only reached after the request signature
    and a root approval bound to conform_trust_pin_content() have passed. The certificate is re-validated here, the
    fingerprint the administrator confirmed must match it, and a different key already pinned is replaced only when the
    request names exactly the keys it replaces."""
    if os.geteuid() != 0:
        raise PermissionError("This helper must run as root.")
    content = conform_trust_pin_content(requested)
    if content["Fingerprint"] != str(requested["ConfirmedFingerprint"]):
        raise PermissionError(f"The fingerprint the administrator confirmed ({requested['ConfirmedFingerprint']}) is not the fingerprint of the certificate in the request ({content['Fingerprint']}), so nothing was pinned. Request the trust again from the setup wizard and compare the fingerprint with the Conform Signer.")
    check_conform_trust_certificate(content["CertificatePem"])
    existing_fingerprints = read_conform_policy_trust_for_pin(trust_file)
    new_fingerprint = content["Fingerprint"]
    if existing_fingerprints == [new_fingerprint]:
        return {
            "Version": VERSION,
            "GeneratedAt": now_iso(),
            "Operation": "conform-policy-trust-pin",
            "Succeeded": True,
            "Unchanged": True,
            "TrustFile": str(trust_file),
            "Fingerprint": new_fingerprint,
            "FriendlyMessage": "This signing key was already trusted; nothing changed.",
        }
    if existing_fingerprints:
        if not content["ReplaceExisting"]:
            raise PermissionError(f"A different signing key is already trusted here ({', '.join(existing_fingerprints)}), and this request did not ask to replace it, so nothing was changed. If you are changing to a new key on purpose, request the trust again and choose to replace the old key.")
        if content["ReplacesFingerprints"] != existing_fingerprints:
            raise PermissionError(f"The keys trusted here changed after this request was made (now {', '.join(existing_fingerprints)}; the request replaces {', '.join(content['ReplacesFingerprints']) or 'nothing'}), so nothing was changed. Request the trust again to review the current keys.")
    elif content["ReplaceExisting"] or content["ReplacesFingerprints"]:
        raise PermissionError("This request replaces a trusted key, but none is trusted here now, so nothing was changed. Request the trust again to review what is trusted now.")
    new_trust = {
        "TrustedPolicySigningKeyIds": [content["KeyId"]],
        "TrustedPolicySigningCertificates": [content["CertificatePem"]],
    }
    write_json_atomic(trust_file, new_trust, mode=0o644)
    append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {
        "Operation": "conform-policy-trust-pin",
        "Event": "conform-policy-trust-pinned",
        "RequestId": str(requested.get("RequestId") or ""),
        "RequestedBy": str(requested.get("RequestedBy") or ""),
        "KeyId": content["KeyId"],
        "Fingerprint": new_fingerprint,
        "ReplacedFingerprints": existing_fingerprints,
        "TrustFile": str(trust_file),
    })
    return {
        "Version": VERSION,
        "GeneratedAt": now_iso(),
        "Operation": "conform-policy-trust-pin",
        "Succeeded": True,
        "TrustFile": str(trust_file),
        "Fingerprint": new_fingerprint,
        "ReplacedFingerprints": existing_fingerprints,
        "FriendlyMessage": "The Conform signing key is now trusted on this server.",
    }


CONFORM_SIGNER_APPROVAL_TYPE = "EndpointOps.ConformTrustApproval"
CONFORM_SIGNER_APPROVAL_ALGORITHM = "RSA-PKCS1v15-SHA256"
CONFORM_SIGNER_APPROVAL_SUFFIX = ".signer-approval"
CONFORM_SIGNER_APPROVAL_MAX_BYTES = 16384
CONFORM_SIGNER_APPROVAL_MAX_SECONDS = 3600
CONFORM_SIGNER_APPROVAL_CLOCK_SKEW_SECONDS = 300
CONFORM_AUTOMATIC_APPROVAL_VALID_SECONDS = 600
CONFORM_FINGERPRINT_HEX_RE = re.compile(r"^[0-9A-F]{64}$")


def normalise_conform_fingerprint(value: Any) -> str:
    """Upper-case colon-separated SHA-256 form, or "" when the value is not a 32-byte hex fingerprint. Colons, spaces and
    case are the only differences tolerated."""
    text = re.sub(r"[\s:]", "", str(value or "")).upper()
    if not CONFORM_FINGERPRINT_HEX_RE.match(text):
        return ""
    return ":".join(text[i:i + 2] for i in range(0, 64, 2))


def conform_fingerprints_equal(left: Any, right: Any) -> bool:
    a, b = normalise_conform_fingerprint(left), normalise_conform_fingerprint(right)
    return bool(a) and bool(b) and hmac.compare_digest(a.encode("ascii"), b.encode("ascii"))


def read_conform_trusted_certificates(trust_file: Path) -> List[tuple]:
    """(fingerprint, PEM) of every certificate pinned in the trust file, after the same ownership and shape checks the
    pin operation applies. Certificate files and bare key ids cannot sign an approval and are not listed."""
    read_conform_policy_trust_for_pin(trust_file)
    if not os.path.lexists(trust_file):
        return []
    existing = json.loads(trust_file.read_text(encoding="utf-8"))
    out = []
    for entry in _coerce_str_list(existing.get("TrustedPolicySigningCertificates")):
        try:
            out.append((conform_certificate_fingerprint(entry), entry))
        except PermissionError:
            continue
    return out


def read_conform_signer_preauthorisation(path: Path) -> str:
    """The fingerprint the server owner pre-authorised for the first signing key, or "" when none was recorded."""
    if not os.path.lexists(path):
        return ""
    if path.is_symlink() or not path.is_file():
        raise PermissionError(f"{path} is not a regular file, so the pre-authorised signing key was ignored. Inspect it on the server console and run Server/pin-conform-signer-fingerprint.sh again.")
    assert_root_owned_not_writable(path, "Conform Signer fingerprint file")
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return ""
    fingerprint = normalise_conform_fingerprint(text)
    if not fingerprint:
        raise PermissionError(f"{path} does not hold a SHA-256 fingerprint, so the pre-authorised signing key was ignored. Run Server/pin-conform-signer-fingerprint.sh again with the fingerprint shown in the Conform Signer.")
    return fingerprint


def read_conform_signer_approval_file(path: Path) -> Dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        raise PermissionError("The signed approval file could not be opened as a regular file. Sign the request in the Conform Signer again and upload the new file.")
    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > CONFORM_SIGNER_APPROVAL_MAX_BYTES:
            raise PermissionError("The signed approval file is empty, too large or not a regular file. Sign the request in the Conform Signer again and upload the new file.")
        raw = handle.read(CONFORM_SIGNER_APPROVAL_MAX_BYTES + 1)
    try:
        approval = json.loads(raw.decode("utf-8"))
    except Exception:
        raise PermissionError("The signed approval file is not valid JSON. Sign the request in the Conform Signer again and upload the new file.")
    if not isinstance(approval, dict):
        raise PermissionError("The signed approval file is not a JSON object. Sign the request in the Conform Signer again and upload the new file.")
    return approval


def _parse_signer_approval_time(value: Any, label: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(value or "").strip().replace("Z", "+00:00"))
    except Exception:
        raise PermissionError(f"The signed approval has no valid {label}. Sign the request in the Conform Signer again.")
    if parsed.tzinfo is None:
        raise PermissionError(f"The signed approval {label} has no time zone. Sign the request in the Conform Signer again.")
    return parsed.astimezone(timezone.utc)


def verify_conform_signer_approval(data: Dict[str, Any], approval: Dict[str, Any], trust_file: Path, now: Optional[datetime] = None) -> str:
    """Checks a trust-pin approval signed by the Conform Signer against the key pinned in the root-owned trust file and
    returns the fingerprint of the key that signed it. Everything is refused unless the approval names this request, this
    exact content, this new key and a signer that is trusted now, and carries a valid signature inside a window of at most
    an hour. The certificate used to verify is always the pinned one, never anything the approval or the web app supplies."""
    now = now or datetime.now(timezone.utc)
    if approval.get("Type") != CONFORM_SIGNER_APPROVAL_TYPE or approval.get("SchemaVersion") != 1:
        raise PermissionError("This file is not a Conform Signer approval for a signing-key change. Sign the pending request in the Conform Signer again.")
    if approval.get("SignatureAlgorithm") != CONFORM_SIGNER_APPROVAL_ALGORITHM:
        raise PermissionError("The signed approval uses a signature method this server does not accept. Update the Conform Signer and sign the request again.")
    if str(approval.get("Operation") or "") != "conform-policy-trust-pin":
        raise PermissionError("The signed approval is for a different kind of request. Sign the pending signing-key request in the Conform Signer.")
    approval_id = str(data.get("ApprovalId") or "")
    if not hmac.compare_digest(str(approval.get("ApprovalId") or "").encode("utf-8"), approval_id.encode("utf-8")):
        raise PermissionError("The signed approval was made for a different request than the one waiting. Download the pending request from the setup wizard again, sign it and upload the result.")
    content = conform_trust_pin_content(data)
    content_sha = approval_content_sha256(content)
    if not hmac.compare_digest(str(approval.get("Sha256") or "").strip().lower().encode("utf-8"), content_sha.encode("utf-8")):
        raise PermissionError("The signed approval does not match the content of the waiting request, so the request may have changed after it was signed. Download the pending request again, check it in the Conform Signer and sign it again.")
    if not conform_fingerprints_equal(approval.get("NewFingerprint"), content["Fingerprint"]):
        raise PermissionError("The signed approval names a different new key than the one in the waiting request. Download the pending request again and sign it again.")
    signature_b64 = approval.get("Signature")
    signing_fingerprint = normalise_conform_fingerprint(approval.get("SigningFingerprint"))
    if not isinstance(signature_b64, str) or not signature_b64 or not signing_fingerprint:
        raise PermissionError("The signed approval carries no signature or does not name the key that signed it. Sign the request in the Conform Signer again.")
    issued = _parse_signer_approval_time(approval.get("IssuedAt"), "issue time")
    expires = _parse_signer_approval_time(approval.get("ExpiresAt"), "expiry time")
    if now > expires:
        raise PermissionError("The signed approval has expired (an approval is valid for at most 1 hour). Sign the request in the Conform Signer again and upload the new file.")
    if (expires - issued).total_seconds() > CONFORM_SIGNER_APPROVAL_MAX_SECONDS or expires <= issued:
        raise PermissionError("The signed approval's validity is longer than 1 hour or ends before it starts, so it was refused. Sign the request again with the current Conform Signer.")
    if (issued - now).total_seconds() > CONFORM_SIGNER_APPROVAL_CLOCK_SKEW_SECONDS:
        raise PermissionError("The signed approval is dated in the future. Check the clock on the computer running the Conform Signer and on this server, then sign the request again.")
    trusted = read_conform_trusted_certificates(trust_file)
    if not trusted:
        raise PermissionError("No signing key is trusted on this server yet, so there is nothing that can sign an approval. Use the console approval for the first key, or pre-authorise the Conform Signer's fingerprint on the server.")
    signer_pem = ""
    for fingerprint, pem in trusted:
        if conform_fingerprints_equal(fingerprint, signing_fingerprint):
            signer_pem = pem
    if not signer_pem:
        raise PermissionError("The approval was signed by a key this server does not trust now. Only the signing key that is currently trusted can approve a change. Sign it with that key in the Conform Signer (choose the old key's file), or use the console approval.")
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except Exception:
        raise PermissionError("The signed approval's signature is not valid base64. Sign the request in the Conform Signer again.")
    covered = {k: v for k, v in approval.items() if k != "Signature"}
    if not verify_signature_with_certificate(signer_pem, canonical_json_bytes(covered), signature):
        raise PermissionError("The signature on the approval does not verify against the trusted key, so the file was changed or was not signed by it. Sign the request in the Conform Signer again.")
    return signing_fingerprint


def write_conform_automatic_root_approval(approval_dir: Path, data: Dict[str, Any], approved_by: str, source: str, extra: Dict[str, Any]) -> None:
    approval_id = str(data.get("ApprovalId") or "").strip()
    now = datetime.now(timezone.utc)
    approval = {
        "Approved": True,
        "ApprovalId": approval_id,
        "Operation": "conform-policy-trust-pin",
        "Sha256": request_content_sha256(data),
        "ApprovedBy": approved_by,
        "ApprovalSource": source,
        "CreatedAt": now.isoformat(timespec="seconds"),
        "ExpiresAt": (now + timedelta(seconds=CONFORM_AUTOMATIC_APPROVAL_VALID_SECONDS)).isoformat(timespec="seconds"),
    }
    approval.update(extra)
    write_json_atomic(approval_dir / f"{approval_id}.json", approval, mode=0o600)


def _log_conform_approval_event(data: Dict[str, Any], event: str, **fields: Any) -> None:
    append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {
        "Operation": "conform-policy-trust-pin",
        "Event": event,
        "RequestId": str(data.get("RequestId") or ""),
        "ApprovalId": str(data.get("ApprovalId") or ""),
        "RequestedBy": str(data.get("RequestedBy") or ""),
        **fields,
    })


def try_conform_trust_pin_automatic_approval(data: Dict[str, Any], approval_dir: Path, queue_dir: Path, trust_file: Path, signer_fingerprint_file: Path) -> str:
    """Gives a conform-policy-trust-pin request the root approval it would otherwise wait for on the console, in exactly two
    cases and only after the checks above: the Conform Signer signed it with the key trusted now (a rotation or
    replacement), or no key is trusted yet and the certificate is the fingerprint the server owner pre-authorised. Returns
    "" when an approval was written, otherwise a plain-language note on why the request keeps waiting for the console
    approval. Nothing here is reachable without the request's own signature and policy checks having passed first."""
    approval_id = str(data.get("ApprovalId") or "").strip()
    note = ""
    signer_approval_path = queue_dir / f"{approval_id}{CONFORM_SIGNER_APPROVAL_SUFFIX}"
    if os.path.lexists(signer_approval_path):
        try:
            signing_fingerprint = verify_conform_signer_approval(data, read_conform_signer_approval_file(signer_approval_path), trust_file)
            write_conform_automatic_root_approval(approval_dir, data, f"conform-signer:{signing_fingerprint}", "conform-signer", {"SigningFingerprint": signing_fingerprint})
            _log_conform_approval_event(data, "conform-signer-approval-accepted", SigningFingerprint=signing_fingerprint, NewFingerprint=conform_trust_pin_content(data)["Fingerprint"], Cause="The approval was signed by the signing key trusted now and matches this request exactly.")
            signer_approval_path.unlink(missing_ok=True)
            return ""
        except PermissionError as exc:
            note = f"The signed approval was refused: {exc}"
        except Exception as exc:
            note = f"The signed approval could not be read ({exc}). Sign the request in the Conform Signer again and upload the new file."
        _log_conform_approval_event(data, "conform-signer-approval-rejected", Cause=note)
        try:
            signer_approval_path.unlink(missing_ok=True)
        except OSError:
            pass
    try:
        preauthorised = read_conform_signer_preauthorisation(signer_fingerprint_file)
    except PermissionError as exc:
        _log_conform_approval_event(data, "conform-preauthorised-key-ignored", Cause=str(exc))
        return note or str(exc)
    if not preauthorised:
        return note
    content = conform_trust_pin_content(data)
    try:
        trusted_now = read_conform_policy_trust_for_pin(trust_file)
    except PermissionError as exc:
        return note or str(exc)
    if trusted_now or content["ReplaceExisting"] or content["ReplacesFingerprints"]:
        return note
    if not conform_fingerprints_equal(content["Fingerprint"], preauthorised):
        cause = f"The key in this request ({content['Fingerprint']}) is not the fingerprint pre-authorised on this server ({preauthorised}), so it waits for a console approval. If this is the right key, run Server/pin-conform-signer-fingerprint.sh with its fingerprint, or approve the request on the console."
        _log_conform_approval_event(data, "conform-preauthorised-key-not-used", Cause=cause)
        return note or cause
    write_conform_automatic_root_approval(approval_dir, data, f"preauthorised-fingerprint:{preauthorised}", "preauthorised-fingerprint", {"PreauthorisedFingerprint": preauthorised})
    _log_conform_approval_event(data, "conform-preauthorised-key-accepted", Fingerprint=content["Fingerprint"], Cause="No signing key was trusted yet and this certificate is the fingerprint pre-authorised on this server.")
    return ""


def run_agent_fleet_job(jobs: List[Dict[str, Any]], approved_dir: Path, request_id: str, report_owner: str, report_group: str) -> Dict[str, Any]:
    """Drops an approved fleet-wide AgentUpdate/AgentLifecycle job-list
    descriptor for the web app to pick up and actually enqueue. Deliberately
    does not write jobs.json itself: that store is transparently redirected
    into the SQLCipher-encrypted datastore by EndpointOpsServer.py's own
    read_json/write_json_atomic (see that file's MANAGED_STORE_DOC_NAMES),
    and this separate root process has no part in that redirection or the
    datastore's encryption key custody. The descriptor is chowned to the web
    app's own account -- root-approval already established this whole batch
    is authorised; the web app is trusted to apply an already-approved job
    list through its normal code path, just not to have decided on its own
    that a fleet-wide push or a multi-endpoint uninstall should happen."""
    if os.geteuid() != 0:
        raise PermissionError("This helper must run as root.")
    # request_id becomes a filesystem path component; apply the same format check as ApprovalId.
    if not re.match(r"^[A-Za-z0-9_.:-]{1,128}$", str(request_id or "")):
        raise PermissionError("agent-fleet-job RequestId is missing or has an invalid format.")
    # Enforce explicit directory permissions rather than relying on the process umask. Ownership is root by construction: this process (euid 0) creates the directory.
    approved_dir.mkdir(parents=True, exist_ok=True)
    # The web app has to list this directory and delete each descriptor once it has applied it, so the directory belongs to the
    # web app's account (mode 0700), not to root. Left root-owned the web app could neither read nor clear it: every approved fleet
    # job stayed unapplied and every later fleet request failed on the listing. The descriptor itself was already handed over
    # the same way. Opened with O_NOFOLLOW so a symlink the web app swapped in cannot make this root process change another path.
    dir_fd = os.open(str(approved_dir), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        if report_owner or report_group:
            dir_uid, dir_gid = resolve_uid_gid(report_owner, report_group)
            os.fchown(dir_fd, -1 if dir_uid is None else dir_uid, -1 if dir_gid is None else dir_gid)
        os.fchmod(dir_fd, 0o700)
    finally:
        os.close(dir_fd)
    descriptor = {
        "Version": VERSION,
        "GeneratedAt": now_iso(),
        "RequestId": request_id,
        "Jobs": jobs,
    }
    target = approved_dir / f"{request_id}.json"
    write_json_atomic(target, descriptor, mode=0o640, owner=report_owner, group=report_group)
    return {
        "Version": VERSION,
        "GeneratedAt": now_iso(),
        "Operation": "agent-fleet-job",
        "Succeeded": True,
        "ApprovedJobFile": str(target),
        "JobCount": len(jobs),
        "FriendlyMessage": "Fleet job(s) approved and handed to the web app to enqueue.",
    }


def assert_broker_production_safe(lab_mode, require_signature, require_root_approval, toolkit_trust_file,
                                  agent_update_trust_file=DEFAULT_AGENT_UPDATE_TRUST_FILE):
    """Refuse to process the privileged queue when a single escape hatch has
    collapsed a crown-jewel boundary, unless --lab-mode is set (the deliberate,
    loudly-logged opt-out). Mirrors the web app's ProductionMode guard on the
    other side of the queue. Raises RuntimeError on violation so the caller
    emits the standard JSON failure report and processes nothing."""
    if lab_mode:
        print("EndpointOps broker: WARNING -- --lab-mode set; security escape hatches permitted. Do NOT run against real endpoints.", file=sys.stderr)
        return
    violations = []
    if not require_signature:
        violations.append("--allow-unsigned-requests -- the broker would execute unsigned privileged requests")
    if not require_root_approval:
        violations.append("--no-root-approval-required -- privileged operations would run without the root-approval gate")
    # An unreadable trust file is itself a violation; the checks below must not be skipped.
    try:
        trust = load_toolkit_trust_config(toolkit_trust_file)
    except Exception as exc:  # noqa: BLE001
        trust = None
        violations.append(
            f"the toolkit trust file {toolkit_trust_file} could not be read ({exc}) -- its "
            "signing/rollback boundaries cannot be verified"
        )
    if isinstance(trust, dict):
        if not bool(trust.get("RequireSignedToolkitPackages", True)):
            violations.append("RequireSignedToolkitPackages=false (toolkit trust file) -- unsigned toolkit ZIPs would be accepted")
        if not bool(trust.get("RequireSignedGitTag", True)):
            violations.append("RequireSignedGitTag=false (toolkit trust file) -- unsigned git-pull updates would be accepted")
        if bool(trust.get("AllowToolkitVersionRollback", False)):
            violations.append("AllowToolkitVersionRollback=true (toolkit trust file) -- signed downgrades would be accepted")
    # Only RequireSignedAgentUpdates is checked: when false, an unsigned agent package is accepted fleet-wide.
    # The other agent-update settings default to not enforced, so they are not flagged.
    try:
        agent_trust = load_agent_update_trust_config(Path(agent_update_trust_file))
    except Exception as exc:  # noqa: BLE001
        agent_trust = None
        violations.append(
            f"the agent-update trust file {agent_update_trust_file} could not be read ({exc}) -- "
            "its agent-package signing boundary cannot be verified"
        )
    if isinstance(agent_trust, dict):
        if not bool(agent_trust.get("RequireSignedAgentUpdates", True)):
            violations.append(
                "RequireSignedAgentUpdates=false (agent-update trust file) -- unsigned agent "
                "self-update packages would be accepted fleet-wide"
            )
    if violations:
        lines = ["Refusing to process the privileged queue -- production mode but these crown-jewel boundaries are disabled:"]
        lines += [f"  - {v}" for v in violations]
        lines.append("Re-enable the boundary, or pass --lab-mode to run in lab mode deliberately.")
        raise RuntimeError("\n".join(lines))


def load_toolkit_git_config(path: Path) -> Dict[str, Any]:
    """GitRemoteUrl and GitDeployKeyFile deliberately live only here, a
    root-only config file the unprivileged web process cannot read -- so a
    compromised/forged web request can request a pull, but cannot redirect
    it to an attacker-controlled remote or exfiltrate the deploy key path.
    Unlike toolkit-update-trust.json this has no built-in default remote:
    with no file present, git-based updates simply cannot run."""
    if not path.exists():
        return {"GitRemoteUrl": "", "GitRef": "main", "GitDeployKeyFile": ""}
    if not path.is_file() or path.is_symlink():
        raise PermissionError(f"Toolkit git update config is not a regular file: {path}")
    assert_root_owned_not_writable(path, "Toolkit git update config")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Toolkit git update config must be a JSON object.")
    data.setdefault("GitRemoteUrl", "")
    data.setdefault("GitRef", "main")
    data.setdefault("GitDeployKeyFile", "")
    return data


def verify_signature_with_certificate(cert_text: str, data: bytes, signature: bytes) -> bool:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        cert_bytes = cert_text.encode("utf-8")
        try:
            cert = x509.load_pem_x509_certificate(cert_bytes)
        except ValueError:
            import base64 as _b64
            cert = x509.load_der_x509_certificate(_b64.b64decode("".join(cert_text.split())))
        cert.public_key().verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        return True
    except ImportError:
        pass
    except Exception:
        return False
    if not shutil.which("openssl"):
        return False
    import tempfile
    tmpdir = tempfile.mkdtemp(prefix="endpointops-toolkit-trust-")
    try:
        cert_path = Path(tmpdir) / "cert.pem"
        data_path = Path(tmpdir) / "manifest.json"
        sig_path = Path(tmpdir) / "manifest.sig"
        pub_path = Path(tmpdir) / "pubkey.pem"
        cert_path.write_text(cert_text, encoding="utf-8")
        data_path.write_bytes(data)
        sig_path.write_bytes(signature)
        p = subprocess.run(["openssl", "x509", "-pubkey", "-noout", "-in", str(cert_path)], text=True, capture_output=True, timeout=15)
        if p.returncode != 0:
            return False
        pub_path.write_text(p.stdout, encoding="utf-8")
        p = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(pub_path), "-signature", str(sig_path), str(data_path)], text=True, capture_output=True, timeout=15)
        return p.returncode == 0
    except Exception:
        return False
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def parse_version_tuple(version: str) -> tuple:
    """Parses a dotted version string (e.g. "12.26.07.0.16") into a tuple of
    ints for ordering comparisons. Non-numeric or missing segments sort as 0
    rather than raising, so a malformed/unexpected version string fails safe
    (compares as very old) instead of crashing the trust check."""
    parts = []
    for segment in str(version or "").strip().split("."):
        try:
            parts.append(int(segment))
        except ValueError:
            parts.append(0)
    return tuple(parts)


GIT_RELEASE_TAG_PATTERN = re.compile(r"^v?(?:\d{2}\.\d{2}\.\d+|(?:\d+\.)?\d{2}\.\d{2}\.[01]\.\d+)$")


def select_latest_signed_version(
    candidate_versions: List[str],
    installed_version: str,
    allow_rollback: bool,
    verify_fn,
) -> str:
    """Canonical selection rule for a git 'latest' update, kept here so it is
    unit-testable independently of the git/gpg plumbing that the shell script
    (endpointops-toolkit-update.sh) actually runs on the server.

    Given the candidate tag names present on the remote, pick the HIGHEST
    version that (a) is >= the installed rollback/downgrade floor unless
    rollback is explicitly permitted, and (b) is validly signed by a pinned
    key -- decided by iterating highest-first and calling verify_fn(tag) until
    one passes. Iterating highest-first (rather than picking the single highest
    then verifying) is deliberate and DoS-resistant: an attacker who can push a
    tag ref but cannot forge a trusted signature (e.g. a bogus 'v99...' tag)
    only causes that candidate to be skipped, not the whole update to fail --
    the next validly-signed tag down is still selected. verify_fn returning
    True must mean "this exact tag is a GPG-signed tag whose signer fingerprint
    is pinned", matching the shell's verify-tag block. Raises RuntimeError if no
    validly-signed candidate at or above the floor exists."""
    # Git release tags are "vX.Y..." but the installed manifest Version is
    # "X.Y..." (no leading v) -- strip it on both sides before comparing, or a
    # tag would parse as (0, ...) and always sort below the floor.
    def _strip_v(value: str) -> str:
        value = str(value or "").strip()
        return value[1:] if value[:1] in ("v", "V") else value

    floor = parse_version_tuple(_strip_v(installed_version)) if (installed_version and not allow_rollback) else None
    parsed = []
    for tag in candidate_versions:
        name = str(tag or "").strip()
        if not name or not GIT_RELEASE_TAG_PATTERN.match(name):
            continue
        parsed.append((parse_version_tuple(_strip_v(name)), name))
    # Highest version first; among equal versions prefer the exact string form
    # deterministically so the choice is stable across runs.
    parsed.sort(key=lambda x: (x[0], x[1]), reverse=True)
    considered = 0
    for version_tuple, name in parsed:
        if floor is not None and version_tuple < floor:
            # Sorted descending: once below the floor, everything after is too.
            break
        considered += 1
        if verify_fn(name):
            return name
    if considered == 0:
        raise RuntimeError(
            f"No git release tag at or above the installed version {installed_version!r} was found to resolve 'latest'."
        )
    raise RuntimeError(
        "No validly-signed git tag at or above the installed version was found; refusing to apply an unverified 'latest'."
    )


def read_installed_toolkit_version(install_paths: Optional[Dict[str, str]], *, allow_unreadable: bool = False) -> str:
    """Reads the Version currently installed at APP_ROOT/EndpointOps.manifest.json,
    used as the rollback/downgrade floor for a new toolkit update.

    Returns "" when there is genuinely no existing install -- a fresh install
    has nothing to roll back from, so the floor is correctly skipped.

    Raises when the manifest IS there but cannot be read or parsed, unless
    `allow_unreadable`. That distinction is the whole point of this change.
    The previous `except Exception: return ""` collapsed both cases into the
    same empty string, and an empty floor does not mean "no opinion", it means
    the downgrade check is skipped: `verify_toolkit_update_trust()` gates it on
    `if minimum_version and ...`, and the git path passes it through as
    GIT_MIN_VERSION. So a manifest that was unreadable for any reason --
    corrupted, truncated by a full disk, or made unreadable by someone who
    wanted exactly this -- silently turned off the protection that stops an
    older, known-vulnerable toolkit being installed over a current one. Fail
    closed instead, and say which file and why.

    `allow_unreadable` is threaded from AllowToolkitVersionRollback, the flag
    an operator already sets root-side to permit a deliberate downgrade. If
    they have accepted rollbacks then a missing floor is their stated
    intention, and a corrupt manifest must not also become the thing that
    blocks them from installing a fix for it.
    """
    app_root = Path(str((install_paths or {}).get("APP_ROOT") or DEFAULT_APP_ROOT)).expanduser()
    manifest_path = app_root / "EndpointOps.manifest.json"
    if not manifest_path.exists():
        return ""
    try:
        raw = manifest_path.read_text(encoding="utf-8")
    except OSError as exc:
        if allow_unreadable:
            return ""
        raise PermissionError(
            f"The installed toolkit manifest {manifest_path} exists but could not be read ({exc}). "
            "Refusing to proceed with no rollback/downgrade floor -- an unreadable manifest must not "
            "silently disable it. Fix the file's permissions, or set AllowToolkitVersionRollback=true "
            "root-side to deliberately proceed without a floor."
        ) from exc
    try:
        manifest = json.loads(raw)
        version = str(manifest.get("Version") or manifest.get("SchemaVersion") or "")
    except Exception as exc:  # noqa: BLE001 -- malformed JSON, or not an object
        if allow_unreadable:
            return ""
        raise PermissionError(
            f"The installed toolkit manifest {manifest_path} exists but could not be parsed ({exc}). "
            "Refusing to proceed with no rollback/downgrade floor. Repair the manifest, or set "
            "AllowToolkitVersionRollback=true root-side to deliberately proceed without a floor."
        ) from exc
    if not version:
        if allow_unreadable:
            return ""
        raise PermissionError(
            f"The installed toolkit manifest {manifest_path} carries no Version or SchemaVersion, so "
            "there is no rollback/downgrade floor to enforce. Repair the manifest, or set "
            "AllowToolkitVersionRollback=true root-side to deliberately proceed without a floor."
        )
    return version


def verify_toolkit_update_trust(zip_path: Path, actual_sha: str, minimum_version: str, trust: Dict[str, Any]) -> str:
    """Verify an offline-signed manifest accompanies the uploaded toolkit ZIP.

    The private key used to produce this signature never touches the running
    web application; only the public certificate is pinned here (root-owned,
    not writable by the web-app service account). This closes the gap where a
    compromised web app could otherwise queue an arbitrary self-consistent
    (hash-matches-itself) ZIP as a legitimate toolkit update.

    minimum_version is a rollback/downgrade floor (normally the currently
    installed version -- see read_installed_toolkit_version): the manifest's
    own Version must be >= this, not merely present. A validly-signed ZIP of
    an older release is still a validly-signed ZIP -- without this check, an
    attacker (or an admin re-uploading a stale file by mistake) could apply
    it and silently reintroduce a since-fixed vulnerability. Blank
    minimum_version skips the check entirely (fresh install, nothing to
    compare against).
    """
    if not bool(trust.get("RequireSignedToolkitPackages", True)):
        return "Signed toolkit package verification is disabled by root-owned trust config; not recommended for production."
    manifest_path = zip_path.with_name(zip_path.name + ".manifest.json")
    signature_path = zip_path.with_name(zip_path.name + ".sig")
    for p in (manifest_path, signature_path):
        if not p.exists() or not p.is_file() or p.is_symlink():
            raise PermissionError(f"Signed toolkit update required, but {p.name} is missing next to the uploaded package.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise PermissionError("Toolkit update manifest is not a JSON object.")
    # FileName is not checked: the upload name is generated per request and unknowable when the manifest is signed offline. Sha256 binds the manifest to the exact bytes.
    checks = {
        "ArtifactType": TOOLKIT_UPDATE_ARTIFACT_TYPE,
        "Sha256": actual_sha,
        "SignatureAlgorithm": TOOLKIT_UPDATE_SIGNATURE_ALGORITHM,
        "Canonicalization": TOOLKIT_UPDATE_CANONICALIZATION,
    }
    for key, expected in checks.items():
        if str(manifest.get(key) or "") != str(expected):
            raise PermissionError(f"Toolkit update manifest {key} mismatch.")
    manifest_version = str(manifest.get("Version") or "")
    if minimum_version and not bool(trust.get("AllowToolkitVersionRollback", False)):
        if parse_version_tuple(manifest_version) < parse_version_tuple(minimum_version):
            raise PermissionError(f"Toolkit update manifest Version {manifest_version!r} is older than the currently installed version {minimum_version!r}; refusing a rollback/downgrade. Set AllowToolkitVersionRollback=true root-side to permit a deliberate rollback.")
    key_id = str(manifest.get("KeyId") or "").strip()
    trusted_key_ids = [str(x).strip() for x in trust.get("TrustedSigningKeyIds") or [] if str(x).strip()]
    if not key_id or key_id not in trusted_key_ids:
        raise PermissionError(f"Toolkit update signing key is not pinned: {key_id or 'missing'}")
    signature_b64 = signature_path.read_text(encoding="utf-8").strip()
    import base64 as _b64
    try:
        signature = _b64.b64decode(signature_b64, validate=True)
    except Exception as exc:
        raise PermissionError(f"Toolkit update signature is not valid base64: {exc}")
    manifest_bytes = canonical_json_bytes(manifest)
    certs = [str(x) for x in trust.get("TrustedSigningCertificates") or [] if str(x).strip()]
    if not certs:
        raise PermissionError("No trusted toolkit update signing certificates are pinned root-side.")
    if not any(verify_signature_with_certificate(cert, manifest_bytes, signature) for cert in certs):
        raise PermissionError("Toolkit update signature verification failed.")
    return f"Toolkit update package signature verified with pinned key {key_id}."


SIGNATURE_VERIFIED_OPERATIONS = ("toolkit-update", "toolkit-git-update")
# Operations that only start a fixed unprivileged unit chosen from a hardcoded map: nothing for a root approver to review.
UNIT_START_OPERATIONS = ("vulnerability-scan-now",)
VULNERABILITY_RUN_UNITS = {
    "scan": "endpointops-vulnerability-scan.service",
    "kb-sync": "endpointops-vuln-kb-sync.service",
    "kev-refresh": "endpointops-kev-refresh.service",
}


def operation_skips_root_approval(operation: Any) -> bool:
    """Signature-verified toolkit operations carry their own cryptographic trust
    anchor -- run_toolkit_update() verifies the offline-signed manifest and
    run_toolkit_git_update() verifies the GPG-signed tag, both fail-closed,
    before anything is applied. The out-of-band root-approval file exists to gate
    the UNSIGNED package operations (dependencies-update/os-kernel-update), so it
    is redundant for these and is skipped for them -- this is what lets a
    UI-triggered toolkit/git-pull update proceed without a per-update root
    approval it has no way to supply, while the human gate stays on unsigned
    system changes. Named + testable so it cannot silently drift from the web
    side's matching exemption in sign_privileged_queue_request()."""
    return str(operation or "dependencies-update") in SIGNATURE_VERIFIED_OPERATIONS + UNIT_START_OPERATIONS


# Operations whose root approval is bound to the content it authorises (a trust bundle or job batch the web app chooses after it knows the ApprovalId).
CONTENT_BOUND_APPROVAL_OPERATIONS = ("agent-update-trust-change", "agent-fleet-job", "conform-policy-trust-pin")
# Operations the maintenance cooldown never applies to. The cooldown exists to stop repeated package-manager runs; it must not
# swallow an action an administrator explicitly asked for and a root operator explicitly approved. A content-bound approval is
# single-use, so skipping its request would also lose the approval and the work with it (a fleet job, a trust change and a
# policy-key pin approved within the cooldown of any other success were all dropped this way).
COOLDOWN_EXEMPT_OPERATIONS = ("toolkit-update", "toolkit-git-update") + CONTENT_BOUND_APPROVAL_OPERATIONS + UNIT_START_OPERATIONS
# A content-bound request whose approval does not exist yet is parked under
# this suffix instead of being rejected: its content hash is only knowable
# once the request exists, so the approval is necessarily written after it.
# The suffix keeps it out of endpointops-dependency-update.path's *.json glob,
# which would otherwise re-start the broker in a loop while it waits.
AWAITING_ROOT_APPROVAL_SUFFIX = ".awaiting-approval"
# Distinct-approver rule applies once this many console admins exist.
MAKER_CHECKER_MIN_ADMINS = 2


class RootApprovalPending(PermissionError):
    """The request is valid so far but its root approval has not been written
    yet. Subclasses PermissionError so any caller that does not handle the
    pending case still treats it as a refusal."""


def approval_content_sha256(value: Any) -> str:
    """Canonical SHA-256 an approval binds to: sorted keys, no whitespace,
    ASCII-escaped. Must stay byte-identical to the server's
    approval_content_sha256() and Create-RootApproval.py's copy."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def request_content_sha256(data: Dict[str, Any]) -> str:
    """Recomputes the content hash from the content the broker will act on.
    The request's own Sha256 field is written by the web app and is never
    trusted in place of this."""
    operation = str(data.get("Operation") or "")
    if operation == "agent-update-trust-change":
        return approval_content_sha256(agent_update_trust_bundle(data))
    if operation == "conform-policy-trust-pin":
        return approval_content_sha256(conform_trust_pin_content(data))
    if operation == "agent-fleet-job":
        jobs = data.get("Jobs")
        if not isinstance(jobs, list) or not jobs:
            raise PermissionError("agent-fleet-job request carries no Jobs list to bind an approval to.")
        return approval_content_sha256(jobs)
    raise PermissionError(f"Operation has no content-bound approval: {operation or 'missing'}")


def _approval_identity(value: Any) -> str:
    # Console usernames are matched case-insensitively everywhere else
    # (upsert_local_user, delete_local_user), so the same here.
    return str(value or "").strip().casefold()


def request_admin_count(data: Dict[str, Any]) -> int:
    """AdminCount as stamped by the web app. Missing or malformed is treated
    as a multi-admin install so the distinct-approver rule stays on."""
    value = data.get("AdminCount")
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return MAKER_CHECKER_MIN_ADMINS
    return value


def verify_content_bound_approval(data: Dict[str, Any], approval: Dict[str, Any], operation: str) -> None:
    """Binding and maker-checker rules for CONTENT_BOUND_APPROVAL_OPERATIONS.
    Everything here is mandatory: an approval written without Operation,
    Sha256 or ApprovedBy is refused rather than treated as a wildcard."""
    if str(approval.get("Operation") or "").strip() != operation:
        raise PermissionError(f"Root approval for {operation} must name that Operation explicitly.")
    approved_sha = str(approval.get("Sha256") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", approved_sha):
        raise PermissionError(f"Root approval for {operation} carries no Sha256 over the content it approves. Re-create it with Create-RootApproval.py --request-file so the approver sees and binds the content.")
    content_sha = request_content_sha256(data)
    if str(data.get("Sha256") or "").strip().lower() != content_sha:
        raise PermissionError(f"{operation} request Sha256 does not match the content it carries.")
    if not hmac.compare_digest(approved_sha, content_sha):
        raise PermissionError(f"Root approval Sha256 does not match the content of this {operation} request.")
    approved_by = _approval_identity(approval.get("ApprovedBy"))
    if not approved_by:
        raise PermissionError(f"Root approval for {operation} does not name its approver (ApprovedBy).")
    requested_by = _approval_identity(data.get("RequestedBy"))
    if not requested_by:
        raise PermissionError(f"{operation} request does not name its requester (RequestedBy).")
    if request_admin_count(data) >= MAKER_CHECKER_MIN_ADMINS:
        approver_identities = {approved_by, _approval_identity(approval.get("ApprovedBySudoUser"))} - {""}
        if requested_by in approver_identities:
            raise PermissionError(f"Root approval for {operation} was given by its own requester ({requested_by}); this install has more than one admin, so a different person must approve.")


def verify_root_approval(data: Dict[str, Any], approval_dir: Path, require_approval: bool, queue_dir: Optional[Path] = None, conform_trust_file: Optional[Path] = None, conform_signer_fingerprint_file: Optional[Path] = None) -> None:
    if not require_approval and not bool(data.get("RequiresRootApproval")):
        return
    operation = str(data.get("Operation") or "dependencies-update")
    content_bound = operation in CONTENT_BOUND_APPROVAL_OPERATIONS
    approval_id = str(data.get("ApprovalId") or "").strip()
    if not approval_id or not re.match(r"^[A-Za-z0-9_.:-]{1,128}$", approval_id):
        raise PermissionError("Root approval is required, but ApprovalId is missing or invalid.")
    approval_path = approval_dir / f"{approval_id}.json"
    if content_bound and str(data.get("Sha256") or "").strip().lower() != request_content_sha256(data):
        # Checked before parking as well as after, so a request whose stamp
        # disagrees with its own content is refused at once rather than held
        # for an approver to be shown.
        raise PermissionError(f"{operation} request Sha256 does not match the content it carries.")
    if content_bound and not os.path.lexists(approval_path) and operation == "conform-policy-trust-pin" and queue_dir is not None:
        automatic_note = try_conform_trust_pin_automatic_approval(
            data, approval_dir, queue_dir,
            conform_trust_file or DEFAULT_CONFORM_POLICY_TRUST_FILE,
            conform_signer_fingerprint_file or DEFAULT_CONFORM_SIGNER_FINGERPRINT_FILE,
        )
        if automatic_note:
            raise RootApprovalPending(f"Waiting for a root approval of this {operation} request: {approval_path}. {automatic_note}")
    if content_bound and not os.path.lexists(approval_path):
        raise RootApprovalPending(f"Waiting for a root approval of this {operation} request: {approval_path}")
    if not approval_path.exists() or not approval_path.is_file() or approval_path.is_symlink():
        raise PermissionError(f"Root approval file is missing: {approval_path}")
    assert_root_owned_not_writable(approval_path, "Root approval file", allow_group_read=False)
    approval = json.loads(approval_path.read_text(encoding="utf-8"))
    if not isinstance(approval, dict) or not bool(approval.get("Approved")):
        raise PermissionError("Root approval file is not approved.")
    if str(approval.get("ApprovalId") or approval_id) != approval_id:
        raise PermissionError("Root approval file ApprovalId mismatch.")
    expected_operation = str(approval.get("Operation") or "").strip()
    if expected_operation and expected_operation != operation:
        raise PermissionError("Root approval file Operation mismatch.")
    expected_sha = str(approval.get("Sha256") or "").strip().lower()
    if expected_sha and expected_sha != str(data.get("Sha256") or "").strip().lower():
        raise PermissionError("Root approval file Sha256 mismatch.")
    if content_bound:
        verify_content_bound_approval(data, approval, operation)
    expires_at = str(approval.get("ExpiresAt") or "").strip()
    if expires_at:
        try:
            expires = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            if datetime.now(timezone.utc) > expires.astimezone(timezone.utc):
                raise PermissionError("Root approval file has expired.")
        except PermissionError:
            raise
        except Exception:
            raise PermissionError("Root approval file ExpiresAt is invalid.")
    # Consume the approval on first successful use so it cannot be replayed.
    # Best-effort: a write-back failure must not block the already-verified operation.
    try:
        consumed = dict(approval)
        consumed["Approved"] = False
        consumed["ConsumedAt"] = now_iso()
        consumed["ConsumedByRequestId"] = str(data.get("RequestId") or "")
        write_json_atomic(approval_path, consumed, mode=0o600)
    except Exception:
        pass


def detect_package_manager() -> str:
    for pm in ("apt-get", "dnf", "yum", "zypper"):
        if shutil.which(pm):
            return "apt" if pm == "apt-get" else pm
    raise RuntimeError("No supported package manager found: apt-get, dnf, yum, or zypper.")


def dependency_commands(pm: str, include_ldap: bool) -> List[List[str]]:
    packages = list(DEPENDENCY_PACKAGES)
    if include_ldap:
        packages += LDAP_PACKAGES_BY_PM.get(pm, [])
    # A single shell-wrapped command (not two list entries) so the sequential
    # break-on-failure runner in run_dependency_update() sees one combined
    # exit code -- pip on some still-supported distros predates the
    # --break-system-packages flag (PEP 668, pip >=23.0), so this tries the
    # modern flag first and falls back to the plain form in the same step.
    pip_install = " && ".join(f"pip3 install --quiet {pkg}" for pkg in PIP_DEPENDENCY_PACKAGES)
    pip_install_modern = " && ".join(f"pip3 install --break-system-packages --quiet {pkg}" for pkg in PIP_DEPENDENCY_PACKAGES)
    # Preferred path: the hash-locked set shipped with the installed toolkit, which verifies every artifact's SHA-256.
    # The version-pinned commands are the fallback for hosts the lock does not cover (--require-hashes is all-or-nothing).
    locked = shlex.quote(str(LOCKED_REQUIREMENTS_FILE))
    pip_locked = f"pip3 install --quiet --require-hashes -r {locked}"
    pip_locked_modern = f"pip3 install --break-system-packages --quiet --require-hashes -r {locked}"
    pip_commands = [
        ["bash", "-c",
         f"if [ -f {locked} ]; then "
         f"{pip_locked_modern} || {pip_locked} || {{ "
         f"echo 'WARNING: hash-locked install failed; falling back to pinned-but-unverified installs' >&2; "
         f"{pip_install_modern} || {pip_install}; }}; "
         f"else "
         f"echo 'WARNING: {LOCKED_REQUIREMENTS_FILE} is missing; installing with version pins only, unverified' >&2; "
         f"{pip_install_modern} || {pip_install}; "
         f"fi"],
    ]
    if pm == "apt":
        return [["apt-get", "update"], ["apt-get", "install", "-y", *packages], *pip_commands]
    if pm == "dnf":
        return [["dnf", "install", "-y", *packages], *pip_commands]
    if pm == "yum":
        return [["yum", "install", "-y", *packages], *pip_commands]
    if pm == "zypper":
        return [["zypper", "--non-interactive", "refresh"], ["zypper", "--non-interactive", "install", *packages], *pip_commands]
    raise RuntimeError(f"Unsupported package manager: {pm}")


def ensure_enabled(enable_file: Path) -> None:
    if os.geteuid() != 0:
        raise PermissionError("This helper must run as root.")
    if not enable_file.exists():
        raise PermissionError(f"Dependency update broker is disabled. Missing root-owned enablement file: {enable_file}")
    st = enable_file.stat()
    if st.st_uid != 0:
        raise PermissionError(f"Dependency update enablement file is not owned by root: {enable_file}")
    if st.st_mode & 0o022:
        raise PermissionError(f"Dependency update enablement file is writable by group/other: {enable_file}")
    parent = enable_file.parent
    pst = parent.stat()
    if pst.st_uid != 0 or (pst.st_mode & 0o022):
        raise PermissionError(f"Dependency update enablement directory must be root-owned and not group/other writable: {parent}")


def resolve_uid_gid(owner: str = "", group: str = "") -> tuple[Optional[int], Optional[int]]:
    uid = gid = None
    if owner:
        try:
            uid = pwd.getpwnam(owner).pw_uid
        except KeyError:
            raise RuntimeError(f"Configured report owner does not exist: {owner}")
    if group:
        try:
            gid = grp.getgrnam(group).gr_gid
        except KeyError:
            raise RuntimeError(f"Configured report group does not exist: {group}")
    return uid, gid


def write_json_atomic(path: Path, obj: Dict[str, Any], mode: int = 0o640, owner: str = "", group: str = "") -> None:
    """Write JSON to `path` so it is never visible at a mode looser than
    `mode`, and never silently left at one.

    Deliberately a local copy of what Server/endpointops_secure_files.py does
    for the web-side key paths, NOT an import of it. This helper installs
    root-owned at /usr/local/sbin/endpointops-privileged-helper -- a different
    filesystem location from that package -- and imports nothing local by
    design, because it runs outside the web service's sandbox specifically so
    that nothing the unprivileged web account can reach decides what it does.
    Importing a sibling module would mean installing that module alongside
    this binary and giving it a new import surface, which is a packaging and
    trust-boundary change rather than a refactor.

    So: if the mechanism below is ever changed, change it in both places. The
    shared module's docstring lists all the instances of this pattern (f12,
    f97, f107, f109 here, plus a fifth in the secret-store rotation path) and
    why they ended up identical.

    The previous order was: write_text() the temp file at the process umask,
    chown it, os.replace it into place, and only THEN chmod the final path --
    with that chmod's PermissionError swallowed. Two consequences, and the
    first is the one that matters:

      the file was briefly visible AT ITS FINAL PATH at the umask's mode,
      not merely as a temp file. Callers ask for 0o600 here (the consumed
      root-approval record) and 0o640 (fleet reports, update state), and
      under a 022 umask all of those appeared as 0o644 first;

      a chmod that failed left it there permanently, with nothing raised.

    Now the mode is applied while the file is still at the temp path and
    therefore not yet visible under its real name, and os.replace carries it
    across. The chmod is still explicit because os.open()'s mode argument is
    masked by the umask, so passing it alone would not give an exact mode.

    Verified rather than assumed: if the mode cannot be set and what is
    actually on disk is looser than requested, this raises instead of
    continuing. A filesystem with no Unix mode semantics reports back
    something meaningless, so the check is on the resulting mode rather than
    on whether chmod succeeded.

    The temp name also now carries pid and thread id. `path.with_suffix(
    path.suffix + ".tmp")` is a single fixed name per target, so two
    concurrent writers of the same file used the same temp path and could
    interleave a half-written payload into the one that got replaced.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    payload = json.dumps(obj, indent=2) + "\n"
    try:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        fd = os.open(str(tmp), os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if owner or group:
            uid, gid = resolve_uid_gid(owner, group)
            os.chown(tmp, -1 if uid is None else uid, -1 if gid is None else gid)
        try:
            os.chmod(tmp, mode)
        except (OSError, NotImplementedError):
            pass
        actual = stat.S_IMODE(os.stat(tmp).st_mode)
        if actual & ~mode:
            raise PermissionError(
                f"could not restrict {path} to {oct(mode)} before publishing it (temp file is "
                f"{oct(actual)}) -- refusing to publish it at a looser mode than the caller asked for"
            )
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def clamp_timeout(value: Any) -> int:
    try:
        timeout = int(value)
    except Exception:
        timeout = 900
    return max(MIN_TIMEOUT_SECONDS, min(MAX_TIMEOUT_SECONDS, timeout))


def read_state(path: Path) -> Dict[str, Any]:
    try:
        if not path.exists():
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def write_state(path: Path, state: Dict[str, Any], owner: str, group: str) -> None:
    write_json_atomic(path, state, mode=0o640, owner=owner, group=group)


def run_dependency_update(include_ldap: bool, package_manager: str, timeout: int) -> Dict[str, Any]:
    if os.geteuid() != 0:
        raise PermissionError("This helper must run as root.")
    pm = package_manager if package_manager != "auto" else detect_package_manager()
    if pm not in {"apt", "dnf", "yum", "zypper"}:
        raise RuntimeError(f"Unsupported package manager: {pm}")
    commands = dependency_commands(pm, include_ldap)
    results = []
    for cmd in commands:
        started = now_iso()
        proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
        results.append({
            "Command": " ".join(cmd),
            "StartedAt": started,
            "EndedAt": now_iso(),
            "ExitCode": proc.returncode,
            "StdoutTail": proc.stdout[-65536:],
            "StderrTail": proc.stderr[-65536:],
        })
        if proc.returncode != 0:
            break
    return {
        "Version": VERSION,
        "GeneratedAt": now_iso(),
        "Operation": "dependencies-update",
        "PackageManager": pm,
        "IncludeLdapTools": include_ldap,
        "Succeeded": all(r["ExitCode"] == 0 for r in results),
        "Results": results,
    }



# Payload-level package allowlist. A package name is a conservative token so it can never be mistaken for a flag or shell metacharacter.
PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$")


def validate_package_names(packages: List[str]) -> List[str]:
    out: List[str] = []
    for p in packages or []:
        name = str(p).strip()
        if not name:
            continue
        if not PACKAGE_NAME_RE.match(name):
            raise PermissionError(f"Refusing an unsafe package name: {name!r}")
        out.append(name)
    return out


def os_kernel_update_commands(pm: str, packages: Optional[List[str]] = None) -> List[List[str]]:
    # A non-empty `packages` constrains the update to exactly those packages (upgrade-only, never install-new); an empty/None list is a blanket upgrade.
    pkgs = validate_package_names(packages or [])
    if pm == "apt":
        if pkgs:
            return [["apt-get", "update"], ["apt-get", "install", "--only-upgrade", "-y", "--", *pkgs]]
        return [["apt-get", "update"], ["apt-get", "dist-upgrade", "-y"]]
    if pm == "dnf":
        return [["dnf", "upgrade", "-y", "--", *pkgs]] if pkgs else [["dnf", "upgrade", "-y"]]
    if pm == "yum":
        return [["yum", "update", "-y", "--", *pkgs]] if pkgs else [["yum", "update", "-y"]]
    if pm == "zypper":
        if pkgs:
            return [["zypper", "--non-interactive", "refresh"], ["zypper", "--non-interactive", "update", "--", *pkgs]]
        return [["zypper", "--non-interactive", "refresh"], ["zypper", "--non-interactive", "update"]]
    raise RuntimeError(f"Unsupported package manager: {pm}")


def run_os_kernel_update(package_manager: str, timeout: int, packages: Optional[List[str]] = None) -> Dict[str, Any]:
    if os.geteuid() != 0:
        raise PermissionError("This helper must run as root.")
    pm = package_manager if package_manager != "auto" else detect_package_manager()
    if pm not in {"apt", "dnf", "yum", "zypper"}:
        raise RuntimeError(f"Unsupported package manager: {pm}")
    packages = validate_package_names(packages or [])
    commands = os_kernel_update_commands(pm, packages)
    results = []
    env = os.environ.copy()
    env.setdefault("DEBIAN_FRONTEND", "noninteractive")
    for cmd in commands:
        started = now_iso()
        proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, env=env)
        results.append({
            "Command": " ".join(cmd),
            "StartedAt": started,
            "EndedAt": now_iso(),
            "ExitCode": proc.returncode,
            "StdoutTail": proc.stdout[-65536:],
            "StderrTail": proc.stderr[-65536:],
        })
        if proc.returncode != 0:
            break
    return {
        "Version": VERSION,
        "GeneratedAt": now_iso(),
        "Operation": "os-kernel-update",
        "PackageManager": pm,
        "Packages": packages or "all (blanket upgrade)",
        "Succeeded": all(r["ExitCode"] == 0 for r in results),
        "RebootRequired": Path("/var/run/reboot-required").exists(),
        "RunningKernel": subprocess.run(["uname", "-r"], text=True, capture_output=True).stdout.strip(),
        "Results": results,
    }


def is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except Exception:
        return False


def validate_uploaded_zip(zip_path: Path, sha256: str, upload_dir: Path) -> str:
    if not zip_path.exists() or not zip_path.is_file() or zip_path.is_symlink():
        raise RuntimeError(f"Toolkit ZIP path is not a regular file: {zip_path}")
    if not is_relative_to(zip_path, upload_dir):
        raise RuntimeError(f"Toolkit ZIP must be inside upload directory {upload_dir}: {zip_path}")
    actual = __import__('hashlib').sha256(zip_path.read_bytes()).hexdigest()
    if sha256 and actual.lower() != sha256.lower():
        raise RuntimeError(f"Toolkit ZIP SHA256 mismatch. Expected {sha256}, got {actual}")
    return actual


def run_toolkit_update(zip_path_value: str, sha256: str, update_command: str, timeout: int, upload_dir: Path, install_paths: Optional[Dict[str, str]] = None, toolkit_trust_file: Path = DEFAULT_TOOLKIT_TRUST_FILE) -> Dict[str, Any]:
    if os.geteuid() != 0:
        raise PermissionError("This helper must run as root.")
    zip_path = Path(str(zip_path_value)).expanduser()
    actual_sha = validate_uploaded_zip(zip_path, sha256, upload_dir)
    trust = load_toolkit_trust_config(toolkit_trust_file)
    installed_version = read_installed_toolkit_version(
        install_paths, allow_unreadable=bool(trust.get("AllowToolkitVersionRollback", False))
    )
    trust_message = verify_toolkit_update_trust(zip_path, actual_sha, installed_version, trust)
    cmd = [update_command or "/usr/local/sbin/endpointops-toolkit-update", "--zip", str(zip_path), "--sha256", actual_sha]
    log_dir = Path(str((install_paths or {}).get("LOG_DIR") or DEFAULT_LOG_DIR)).expanduser()
    toolkit_log = log_dir / "toolkit-update.log"
    append_json_log(toolkit_log, {"Operation":"toolkit-update-broker", "Event":"start", "ZipPath":str(zip_path), "Sha256":actual_sha, "Command":cmd[0], "TimeoutSeconds":timeout, "TrustMessage":trust_message})
    env = os.environ.copy()
    for key in ("APP_ROOT", "CONFIG_DIR", "DATA_DIR", "LOG_DIR"):
        value = str((install_paths or {}).get(key) or "").strip()
        if value:
            env[key] = value
    started = now_iso()
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, env=env)
    stdout_tail = proc.stdout[-65536:]
    stderr_tail = proc.stderr[-65536:]
    previous_match = re.search(r"Previous version:\s*(.+)", stdout_tail)
    new_match = re.search(r"New version:\s*(.+)", stdout_tail)
    backup_match = re.search(r"Backup:\s*(.+)", stdout_tail)
    preserved_mode_match = re.search(r"Preserved mode:\s*(.+)", stdout_tail)
    previous_version = previous_match.group(1).strip() if previous_match else ""
    new_version = new_match.group(1).strip() if new_match else ""
    backup_path = backup_match.group(1).strip() if backup_match else ""
    preserved_mode = preserved_mode_match.group(1).strip() if preserved_mode_match else ""
    succeeded = proc.returncode == 0
    friendly = (f"Toolkit update applied successfully to build {new_version}." if succeeded and new_version else ("Toolkit update applied successfully." if succeeded else "Toolkit update failed."))
    append_json_log(toolkit_log, {"Operation":"toolkit-update-broker", "Event":"end", "Succeeded":succeeded, "ExitCode":proc.returncode, "PreviousVersion":previous_version, "NewVersion":new_version, "BackupPath":backup_path, "StdoutTail":stdout_tail[-4096:], "StderrTail":stderr_tail[-4096:]})
    return {
        "Version": VERSION,
        "GeneratedAt": now_iso(),
        "Operation": "toolkit-update",
        "Command": " ".join(cmd[:1] + ["--zip", str(zip_path), "--sha256", actual_sha]),
        "InstallPaths": {k: v for k, v in (install_paths or {}).items() if k in {"APP_ROOT", "CONFIG_DIR", "DATA_DIR", "LOG_DIR"}},
        "StartedAt": started,
        "EndedAt": now_iso(),
        "ExitCode": proc.returncode,
        "Succeeded": succeeded,
        "Sha256": actual_sha,
        "PreviousVersion": previous_version,
        "NewVersion": new_version,
        "BackupPath": backup_path,
        "PreservedDeploymentMode": preserved_mode,
        "FriendlyMessage": friendly,
        "TrustMessage": trust_message,
        "LogPath": str(toolkit_log),
        "StdoutTail": stdout_tail,
        "StderrTail": stderr_tail,
    }

def resolve_git_tag_trust(trust: Dict[str, Any], toolkit_trust_file: Path) -> tuple[bool, List[str], List[str]]:
    """Extracts and fail-closes on the git-tag-signing half of the trust
    config. Split out from run_toolkit_git_update() (which requires root and
    so cannot be exercised by an unprivileged test runner) so this decision
    -- and specifically its fail-closed behavior when signing is required
    but nothing is pinned -- can be unit-tested directly."""
    require_signed_tag = bool(trust.get("RequireSignedGitTag", True))
    trusted_fingerprints = [str(x).strip().upper().replace(" ", "") for x in trust.get("TrustedGitTagSigningFingerprints") or [] if str(x).strip()]
    trusted_pubkeys = [str(x) for x in trust.get("TrustedGitTagSigningPublicKeys") or [] if str(x).strip()]
    if require_signed_tag and (not trusted_fingerprints or not trusted_pubkeys):
        raise PermissionError(
            f"Signed git-tag verification is required, but {toolkit_trust_file} has no "
            "TrustedGitTagSigningFingerprints/TrustedGitTagSigningPublicKeys pinned. "
            "The requested ref will not be applied unverified."
        )
    return require_signed_tag, trusted_fingerprints, trusted_pubkeys


def run_toolkit_git_update(update_command: str, timeout: int, install_paths: Optional[Dict[str, str]], requested_git_ref: str, git_config_file: Path = DEFAULT_TOOLKIT_GIT_CONFIG_FILE, toolkit_trust_file: Path = DEFAULT_TOOLKIT_TRUST_FILE) -> Dict[str, Any]:
    if os.geteuid() != 0:
        raise PermissionError("This helper must run as root.")
    git_config = load_toolkit_git_config(git_config_file)
    remote_url = str(git_config.get("GitRemoteUrl") or "").strip()
    deploy_key = str(git_config.get("GitDeployKeyFile") or "").strip()
    if not remote_url:
        raise RuntimeError(f"Git-based toolkit updates are not configured: {git_config_file} has no GitRemoteUrl. To fix it, run on the server console: sudo bash /opt/endpointops-app/Server/pin-toolkit-update-source.sh")
    # The branch/tag is the one piece of the request the web admin chooses; the remote URL and deploy key come only from the root-only git_config_file.
    # The default "latest" resolves in the shell to the highest validly-signed release tag at or above the installed floor; an explicit ref allows a deliberate pin/rollback.
    ref = (requested_git_ref or str(git_config.get("GitRef") or "latest")).strip() or "latest"
    if not re.match(r"^[A-Za-z0-9._/-]+$", ref):
        raise RuntimeError(f"Git ref contains unsupported characters: {ref}")
    trust = load_toolkit_trust_config(toolkit_trust_file)
    require_signed_tag, trusted_fingerprints, trusted_pubkeys = resolve_git_tag_trust(trust, toolkit_trust_file)
    installed_version = read_installed_toolkit_version(
        install_paths, allow_unreadable=bool(trust.get("AllowToolkitVersionRollback", False))
    )
    allow_rollback = bool(trust.get("AllowToolkitVersionRollback", False))
    cmd = [update_command or "/usr/local/sbin/endpointops-toolkit-update", "--git-ref", ref]
    log_dir = Path(str((install_paths or {}).get("LOG_DIR") or DEFAULT_LOG_DIR)).expanduser()
    toolkit_log = log_dir / "toolkit-update.log"
    append_json_log(toolkit_log, {"Operation": "toolkit-git-update-broker", "Event": "start", "GitRemoteUrl": remote_url, "GitRef": ref, "Command": cmd[0], "TimeoutSeconds": timeout, "RequireSignedGitTag": require_signed_tag, "RollbackPermitted": allow_rollback})
    env = os.environ.copy()
    for key in ("APP_ROOT", "CONFIG_DIR", "DATA_DIR", "LOG_DIR"):
        value = str((install_paths or {}).get(key) or "").strip()
        if value:
            env[key] = value
    env["GIT_REMOTE_URL"] = remote_url
    if deploy_key:
        env["GIT_DEPLOY_KEY_FILE"] = deploy_key
    # Verification of the cloned tree happens in the shell script, which alone holds the .git object database, fed only from the root-only trust file via environment.
    env["GIT_TAG_REQUIRE_SIGNED"] = "1" if require_signed_tag else "0"
    env["GIT_TAG_TRUSTED_FINGERPRINTS"] = ",".join(trusted_fingerprints)
    env["GIT_TAG_TRUSTED_PUBKEYS"] = "\n".join(trusted_pubkeys)
    # Downgrade floor for `--git-ref latest` resolution in the shell: it must
    # not resolve to a tag older than what is installed unless a deliberate
    # rollback is permitted root-side. Mirrors the ZIP-update rollback floor in
    # verify_toolkit_update_trust(); an empty installed version (fresh install)
    # simply imposes no floor.
    env["GIT_MIN_VERSION"] = installed_version or ""
    env["GIT_ALLOW_ROLLBACK"] = "1" if allow_rollback else "0"
    started = now_iso()
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, env=env)
    stdout_tail = proc.stdout[-65536:]
    stderr_tail = proc.stderr[-65536:]
    previous_match = re.search(r"Previous version:\s*(.+)", stdout_tail)
    new_match = re.search(r"New version:\s*(.+)", stdout_tail)
    backup_match = re.search(r"Backup:\s*(.+)", stdout_tail)
    signer_match = re.search(r"Git tag signer:\s*(.+)", stdout_tail)
    previous_version = previous_match.group(1).strip() if previous_match else ""
    new_version = new_match.group(1).strip() if new_match else ""
    backup_path = backup_match.group(1).strip() if backup_match else ""
    signer_fingerprint = signer_match.group(1).strip() if signer_match else ""
    if signer_fingerprint == "N/A":
        signer_fingerprint = ""
    succeeded = proc.returncode == 0
    trust_message = (
        f"Git tag {ref} signature verified: trusted key {signer_fingerprint}." if signer_fingerprint
        else ("Signed git-tag verification is disabled by root-owned trust config; not recommended for production." if not require_signed_tag else "")
    )
    friendly = (f"Toolkit updated from git to build {new_version}." if succeeded and new_version else ("Toolkit updated from git." if succeeded else "Git-based toolkit update failed."))
    append_json_log(toolkit_log, {"Operation": "toolkit-git-update-broker", "Event": "end", "Succeeded": succeeded, "ExitCode": proc.returncode, "PreviousVersion": previous_version, "NewVersion": new_version, "BackupPath": backup_path, "TrustMessage": trust_message, "StdoutTail": stdout_tail[-4096:], "StderrTail": stderr_tail[-4096:]})
    return {
        "Version": VERSION,
        "GeneratedAt": now_iso(),
        "Operation": "toolkit-git-update",
        "Command": " ".join(cmd),
        "GitRef": ref,
        "InstallPaths": {k: v for k, v in (install_paths or {}).items() if k in {"APP_ROOT", "CONFIG_DIR", "DATA_DIR", "LOG_DIR"}},
        "StartedAt": started,
        "EndedAt": now_iso(),
        "ExitCode": proc.returncode,
        "Succeeded": succeeded,
        "PreviousVersion": previous_version,
        "NewVersion": new_version,
        "BackupPath": backup_path,
        "TrustMessage": trust_message,
        "FriendlyMessage": friendly,
        "LogPath": str(toolkit_log),
        "StdoutTail": stdout_tail,
        "StderrTail": stderr_tail,
    }


# Decompressed-size limits for a restore archive, enforced in the root broker. Expansion happens as root into /etc/endpointops and /var/lib/endpointops-app,
# often on the root filesystem, so unbounded size could take the host down.
# A real backup is mostly the incompressible SQLCipher datastore plus JSON config (about 5-10:1); the ratio ceiling catches zip bombs and the absolute caps are the backstop.
MAX_RESTORE_DECOMPRESSED_BYTES = 16 * 1024 * 1024 * 1024
MAX_RESTORE_ENTRY_BYTES = 8 * 1024 * 1024 * 1024
MAX_RESTORE_COMPRESSION_RATIO = 200


def _human_bytes(count: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if count < 1024 or unit == "TiB":
            return f"{count:.1f}{unit}" if unit != "B" else f"{count}B"
        count /= 1024.0
    return f"{count:.1f}TiB"


def validate_restore_zip_entries(zf: zipfile.ZipFile) -> None:
    """Re-validate archive-entry safety inside the root-owned broker, in
    addition to the web process's own check -- defense in depth for an
    untrusted archive about to be extracted with root privileges.

    Covers path traversal, absolute paths, symlinks, and (f112) how large the
    archive claims it will become. The size numbers here are the archive's own
    declared metadata and a liar can understate them, so these checks exist to
    refuse an obvious bomb fast and with a clear message; the enforcement that
    cannot be lied to is the bounded copy in run_restore_backup().
    """
    total_declared = 0
    total_compressed = 0
    for info in zf.infolist():
        name = info.filename
        if not name or name.startswith("/") or name.startswith("\\") or ":" in name:
            raise RuntimeError(f"Unsafe restore archive entry path: {name}")
        if ".." in Path(name).parts:
            raise RuntimeError(f"Unsafe restore archive entry path: {name}")
        mode = (info.external_attr >> 16) & 0xFFFF
        if mode and stat.S_ISLNK(mode):
            raise RuntimeError(f"Restore archive entry is a symlink, not allowed: {name}")
        if info.file_size > MAX_RESTORE_ENTRY_BYTES:
            raise RuntimeError(
                f"Restore archive entry {name} declares {_human_bytes(info.file_size)}, over the "
                f"{_human_bytes(MAX_RESTORE_ENTRY_BYTES)} per-entry limit; refusing to extract it."
            )
        total_declared += info.file_size
        total_compressed += info.compress_size
    if total_declared > MAX_RESTORE_DECOMPRESSED_BYTES:
        raise RuntimeError(
            f"Restore archive declares {_human_bytes(total_declared)} of decompressed content, over "
            f"the {_human_bytes(MAX_RESTORE_DECOMPRESSED_BYTES)} limit; refusing to extract it."
        )
    if total_compressed > 0:
        ratio = total_declared / total_compressed
        if ratio > MAX_RESTORE_COMPRESSION_RATIO:
            raise RuntimeError(
                f"Restore archive expands {ratio:.0f}x ({_human_bytes(total_compressed)} to "
                f"{_human_bytes(total_declared)}), over the {MAX_RESTORE_COMPRESSION_RATIO}x limit; "
                "refusing to extract what looks like a decompression bomb."
            )


def _copy_entry_bounded(src, out, name: str, remaining: int) -> int:
    """Copy one archive entry, stopping if it would exceed `remaining` bytes.
    Returns how many bytes were written.

    Replaces shutil.copyfileobj, which had no bound at all. This is the check
    that matters: validate_restore_zip_entries() can only consult the sizes the
    archive DECLARES, and a crafted archive can understate them, in which case
    the only thing standing between it and a full root filesystem is this loop.
    """
    chunk_size = 1024 * 1024
    written = 0
    while True:
        chunk = src.read(chunk_size)
        if not chunk:
            return written
        written += len(chunk)
        if written > remaining:
            raise RuntimeError(
                f"Restore archive entry {name} expanded past the "
                f"{_human_bytes(MAX_RESTORE_DECOMPRESSED_BYTES)} total decompressed limit (its "
                "declared size understated what it actually contains); aborting the restore."
            )
        out.write(chunk)


BACKUP_MANIFEST_MAGIC = "EndpointOpsBackup"


def _derive_backup_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    # Mirrors EndpointOpsServer.derive_backup_key exactly so this root CLI can
    # decrypt an archive the web app encrypted (and vice-versa).
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


def _decrypt_backup_archive(payload: bytes, passphrase: str) -> bytes:
    """Mirror of EndpointOpsServer.decrypt_backup_archive: [4-byte BE header len]
    [JSON header {Magic,KdfIterations,SaltB64}][Fernet token]."""
    from cryptography.fernet import Fernet, InvalidToken
    if len(payload) < 4:
        raise RuntimeError("Backup archive is truncated.")
    (header_len,) = struct.unpack(">I", payload[:4])
    header = json.loads(payload[4:4 + header_len].decode("utf-8"))
    if not isinstance(header, dict) or header.get("Magic") != BACKUP_MANIFEST_MAGIC:
        raise RuntimeError("Not an EndpointOps backup archive.")
    salt = base64.b64decode(str(header.get("SaltB64") or ""))
    key = _derive_backup_key(passphrase, salt, int(header.get("KdfIterations") or 390000))
    try:
        return Fernet(key).decrypt(payload[4 + header_len:])
    except InvalidToken:
        raise RuntimeError("Incorrect passphrase, or the backup archive is corrupted.")


def run_local_restore(archive_path: Path, passphrase_file: Optional[Path], upload_dir: Path, backup_dir: Path, install_paths: Dict[str, str], service_name: str) -> Dict[str, Any]:
    """Root-run disaster-recovery restore, independent of the web app. Because
    only root can run this (enforced below and in run_restore_backup) and the
    unprivileged web account has no path to invoke the broker except the signed+
    approved queue, running this *is* the authorization -- there is no separate
    root-approval file to create, and it works when Core is down.
    Decrypts the .eopsbackup here (the web app would otherwise do it), stages the
    plaintext zip inside the restore upload dir, and applies it via the same
    run_restore_backup() the queued path uses (safety backup -> extract ->
    restart)."""
    if os.geteuid() != 0:
        raise PermissionError("This helper must run as root.")
    archive_path = Path(archive_path).expanduser()
    if not archive_path.is_file() or archive_path.is_symlink():
        raise RuntimeError(f"Backup archive is not a regular file: {archive_path}")
    if passphrase_file:
        passphrase = Path(passphrase_file).expanduser().read_text(encoding="utf-8").strip()
    else:
        import getpass
        passphrase = getpass.getpass("Backup passphrase: ")
    if not passphrase:
        raise RuntimeError("A backup passphrase is required (via --passphrase-file or the prompt).")
    zip_bytes = _decrypt_backup_archive(archive_path.read_bytes(), passphrase)
    upload_dir.mkdir(parents=True, exist_ok=True)
    staged = upload_dir / f"local-restore-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.zip"
    staged.write_bytes(zip_bytes)
    try:
        staged.chmod(0o600)
    except PermissionError:
        pass
    try:
        sha = hashlib.sha256(zip_bytes).hexdigest()
        return run_restore_backup(str(staged), sha, upload_dir, install_paths, service_name, backup_dir)
    finally:
        try:
            staged.unlink()
        except Exception:
            pass


def run_restore_backup(archive_path_value: str, sha256: str, upload_dir: Path, install_paths: Optional[Dict[str, str]] = None, service_name: str = "endpointops-webapp.service", backup_dir: Path = DEFAULT_RESTORE_BACKUP_DIR) -> Dict[str, Any]:
    if os.geteuid() != 0:
        raise PermissionError("This helper must run as root.")
    archive_path = Path(str(archive_path_value)).expanduser()
    if not archive_path.exists() or not archive_path.is_file() or archive_path.is_symlink():
        raise RuntimeError(f"Restore archive path is not a regular file: {archive_path}")
    if not is_relative_to(archive_path, upload_dir):
        raise RuntimeError(f"Restore archive must be inside upload directory {upload_dir}: {archive_path}")
    # Hash and extract the same bytes from one read, so the file cannot be swapped between hashing and extraction.
    archive_bytes = archive_path.read_bytes()
    actual_sha = hashlib.sha256(archive_bytes).hexdigest()
    if sha256 and actual_sha.lower() != sha256.lower():
        raise RuntimeError(f"Restore archive SHA256 mismatch. Expected {sha256}, got {actual_sha}")

    config_dir = Path(str((install_paths or {}).get("CONFIG_DIR") or "/etc/endpointops")).expanduser()
    data_dir = Path(str((install_paths or {}).get("DATA_DIR") or "/var/lib/endpointops-app")).expanduser()
    log_dir = Path(str((install_paths or {}).get("LOG_DIR") or DEFAULT_LOG_DIR)).expanduser()
    restore_log = log_dir / "restore-backup.log"
    started = now_iso()
    append_json_log(restore_log, {"Operation": "restore-backup-broker", "Event": "start", "ArchivePath": str(archive_path), "Sha256": actual_sha})

    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
        validate_restore_zip_entries(zf)
        try:
            manifest = json.loads(zf.read("backup-manifest.json").decode("utf-8"))
        except Exception as exc:
            raise RuntimeError(f"Restore archive manifest is invalid: {exc}")
        if not isinstance(manifest, dict) or not manifest.get("EndpointOpsBackup"):
            raise RuntimeError("Not a recognized EndpointOps backup archive.")

        # Safety-net backup of the data in place, taken before anything is overwritten.
        backup_dir.mkdir(parents=True, exist_ok=True)
        pre_restore_tar = backup_dir / f"pre-restore-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.tar.gz"
        with tarfile.open(pre_restore_tar, "w:gz") as tf:
            if config_dir.exists():
                tf.add(config_dir, arcname="config")
            if data_dir.exists():
                tf.add(data_dir, arcname="data")
        try:
            pre_restore_tar.chmod(0o600)
        except PermissionError:
            pass

        extracted = {"Config": 0, "Data": 0, "Secrets": 0}
        written_total = 0
        for info in zf.infolist():
            name = info.filename
            if name == "backup-manifest.json" or name.endswith("/"):
                continue
            if name.startswith("config/"):
                dest = config_dir / name[len("config/"):]
                extracted["Config"] += 1
            elif name.startswith("data/"):
                dest = data_dir / name[len("data/"):]
                extracted["Data"] += 1
            elif name.startswith("secrets/"):
                dest = config_dir / "secrets" / name[len("secrets/"):]
                extracted["Secrets"] += 1
            else:
                continue
            if not is_relative_to(dest, config_dir) and not is_relative_to(dest, data_dir):
                raise RuntimeError(f"Restore entry resolves outside install paths: {name}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            try:
                with zf.open(info) as src, open(dest, "wb") as out:
                    written_total += _copy_entry_bounded(src, out, name, MAX_RESTORE_DECOMPRESSED_BYTES - written_total)
            except Exception:
                # Remove a partially-written file; the pre-restore safety tar is the recovery path for entries already written.
                try:
                    dest.unlink(missing_ok=True)
                except OSError:
                    pass
                raise

    restart_proc = subprocess.run(["systemctl", "restart", service_name], text=True, capture_output=True, timeout=60)
    succeeded = restart_proc.returncode == 0
    friendly = "Backup restored and web service restarted." if succeeded else "Backup restored but the web service failed to restart."
    append_json_log(restore_log, {"Operation": "restore-backup-broker", "Event": "end", "Succeeded": succeeded, "Extracted": extracted, "PreRestoreBackup": str(pre_restore_tar), "RestartExitCode": restart_proc.returncode})
    return {
        "Version": VERSION,
        "GeneratedAt": now_iso(),
        "Operation": "restore-backup",
        "StartedAt": started,
        "EndedAt": now_iso(),
        "Succeeded": succeeded,
        "ExitCode": restart_proc.returncode,
        "Sha256": actual_sha,
        "Extracted": extracted,
        "PreRestoreBackupPath": str(pre_restore_tar),
        "FriendlyMessage": friendly,
        "LogPath": str(restore_log),
        "StdoutTail": restart_proc.stdout[-4096:],
        "StderrTail": restart_proc.stderr[-4096:],
    }


def run_acme_renew_now(timeout: int) -> Dict[str, Any]:
    """Executor for the Troubleshooter wizard's "Renew certificate now" Fix
    action. Takes no parameters -- runs the exact same command
    endpointops-acme-renew.service's ExecStart= already runs on a timer, just
    triggered on demand, with --force-acme-renew added so a click on "Fix"
    always attempts a renewal rather than silently no-op'ing because the
    cert isn't inside its normal renewal window yet. No-op (fails fast) if
    TLS isn't actually in letsencrypt mode -- see run_acme_renew() in
    EndpointOpsServer.py, which this invokes as a subprocess rather than
    importing (this helper and the web server are separate top-level
    scripts, and running it out-of-process is exactly what the timer
    service already does)."""
    if os.geteuid() != 0:
        raise PermissionError("This helper must run as root.")
    started = now_iso()
    cmd = [sys.executable or "/usr/bin/python3", str(DEFAULT_SERVER_SCRIPT), "--config", str(DEFAULT_WEBAPP_CONFIG_FILE), "--run-acme-renew", "--force-acme-renew"]
    append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {"Operation": "acme-renew-now", "Event": "start", "Command": cmd})
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    succeeded = proc.returncode == 0
    friendly = "Certificate renewal attempted successfully." if succeeded else "Certificate renewal failed -- see StderrTail."
    return {
        "Version": VERSION,
        "GeneratedAt": now_iso(),
        "Operation": "acme-renew-now",
        "StartedAt": started,
        "EndedAt": now_iso(),
        "Succeeded": succeeded,
        "ExitCode": proc.returncode,
        "FriendlyMessage": friendly,
        "StdoutTail": proc.stdout[-4096:],
        "StderrTail": proc.stderr[-4096:],
    }


def run_restart_broker_service(timeout: int) -> Dict[str, Any]:
    """Executor for the Troubleshooter wizard's "Restart broker service" Fix
    action. The unit name is hardcoded here, never taken from the request --
    defense in depth against a compromised/buggy caller, even though the
    request itself is signed and (normally) root-approved. This is the same
    unit signal_system_broker() in EndpointOpsServer.py already starts, and
    is what actually processes this very request -- see
    queue_restart_broker_service()'s docstring for why the web side
    deliberately does not also call signal_system_broker() for this op."""
    if os.geteuid() != 0:
        raise PermissionError("This helper must run as root.")
    unit = "endpointops-dependency-update.service"
    started = now_iso()
    append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {"Operation": "restart-broker-service", "Event": "start", "Unit": unit})
    proc = subprocess.run(["systemctl", "restart", unit], text=True, capture_output=True, timeout=timeout)
    succeeded = proc.returncode == 0
    friendly = f"{unit} restarted." if succeeded else f"{unit} failed to restart -- see StderrTail."
    return {
        "Version": VERSION,
        "GeneratedAt": now_iso(),
        "Operation": "restart-broker-service",
        "StartedAt": started,
        "EndedAt": now_iso(),
        "Succeeded": succeeded,
        "ExitCode": proc.returncode,
        "FriendlyMessage": friendly,
        "StdoutTail": proc.stdout[-4096:],
        "StderrTail": proc.stderr[-4096:],
    }


def run_vulnerability_scan_now(target: str, timeout: int) -> Dict[str, Any]:
    """Starts one scan unit now without waiting for it (a scan can take many minutes; the unit records its own progress and
    result). The unit name comes from VULNERABILITY_RUN_UNITS, never from the request."""
    if os.geteuid() != 0:
        raise PermissionError("This helper must run as root.")
    unit = VULNERABILITY_RUN_UNITS.get(str(target or ""))
    if not unit:
        raise PermissionError(f"vulnerability-scan-now Target is not one of {sorted(VULNERABILITY_RUN_UNITS)}: {target!r}")
    started = now_iso()
    append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {"Operation": "vulnerability-scan-now", "Event": "start", "Unit": unit})
    proc = subprocess.run(["systemctl", "start", "--no-block", unit], text=True, capture_output=True, timeout=timeout)
    succeeded = proc.returncode == 0
    return {
        "Version": VERSION, "GeneratedAt": now_iso(), "Operation": "vulnerability-scan-now", "StartedAt": started, "EndedAt": now_iso(),
        "Succeeded": succeeded, "ExitCode": proc.returncode, "Unit": unit,
        "FriendlyMessage": f"{unit} started." if succeeded else f"{unit} could not be started -- see StderrTail.",
        "StdoutTail": proc.stdout[-4096:], "StderrTail": proc.stderr[-4096:],
    }


def read_request(path: Path) -> Dict[str, Any]:
    st = path.stat()
    if not path.is_file():
        raise ValueError("Request is not a regular file.")
    if path.is_symlink():
        raise ValueError("Request symlinks are not allowed.")
    if st.st_size <= 0 or st.st_size > MAX_REQUEST_BYTES:
        raise ValueError("Request file is empty or too large.")
    age = time.time() - st.st_mtime
    if age > MAX_REQUEST_AGE_SECONDS:
        raise ValueError("Request is stale.")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Request JSON must be an object.")
    schema = str(data.get("SchemaVersion") or "")
    # Accepts the YY.MM.iteration scheme (e.g. 26.09.6) and the older MAJOR.YY.MM.MINOR.PATCH scheme (e.g. 8.26.06.0.1).
    if not re.match(r"^(?:v)?(?:\d{2}\.\d{2}\.\d+|(?:\d+\.)?\d{2}\.\d{2}\.[01]\.\d+)$", schema):
        raise ValueError(f"Unsupported request schema version: {schema or 'missing'}")
    op = str(data.get("Operation") or "dependencies-update")
    if op not in {"dependencies-update", "os-kernel-update", "toolkit-update", "toolkit-git-update", "restore-backup", "acme-renew-now", "restart-broker-service", "agent-update-trust-change", "conform-policy-trust-pin", "agent-fleet-job", "vulnerability-scan-now"}:
        raise ValueError(f"Unsupported request operation: {op}")
    if data.get("Source") != "EndpointOpsWeb":
        raise ValueError("Unsupported request source.")
    return data


def process_queue(
    queue_dir: Path,
    report_path: Path,
    enable_file: Path,
    state_path: Path,
    report_owner: str,
    report_group: str,
    cooldown_seconds: int,
    upload_dir: Path = DEFAULT_UPLOAD_DIR,
    dependency_report_path: Optional[Path] = None,
    signing_secret_file: Path = DEFAULT_SIGNING_SECRET_FILE,
    require_signed_requests: bool = True,
    allowlist_file: Path = DEFAULT_OPERATION_ALLOWLIST_FILE,
    approval_dir: Path = DEFAULT_ROOT_APPROVAL_DIR,
    require_root_approval: bool = True,
    toolkit_trust_file: Path = DEFAULT_TOOLKIT_TRUST_FILE,
    rollout_pause_file: Path = DEFAULT_ROLLOUT_PAUSE_FILE,
    restore_upload_dir: Path = DEFAULT_RESTORE_UPLOAD_DIR,
    restore_backup_dir: Path = DEFAULT_RESTORE_BACKUP_DIR,
    git_config_file: Path = DEFAULT_TOOLKIT_GIT_CONFIG_FILE,
    agent_update_trust_file: Path = DEFAULT_AGENT_UPDATE_TRUST_FILE,
    agent_fleet_job_approved_dir: Path = DEFAULT_AGENT_FLEET_JOB_APPROVED_DIR,
    conform_policy_trust_file: Path = DEFAULT_CONFORM_POLICY_TRUST_FILE,
    conform_signer_fingerprint_file: Path = DEFAULT_CONFORM_SIGNER_FINGERPRINT_FILE,
) -> Dict[str, Any]:
    # No root-owned enable-file gate: web admins only queue requests; this helper is the execution boundary.
    queue_dir.mkdir(parents=True, exist_ok=True)
    cooldown_seconds = max(0, min(86400, int(cooldown_seconds)))
    if rollout_pause_file.exists():
        # Kill switch: touching this file halts all root-privileged processing; queued requests stay in place until it is removed.
        append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {"Operation": "system-maintenance-queue", "Event": "paused", "RolloutPauseFile": str(rollout_pause_file)})
        return {"Version": VERSION, "GeneratedAt": now_iso(), "Operation": "system-maintenance-queue", "Succeeded": True, "Paused": True, "Message": f"Rollout is paused: {rollout_pause_file} exists. No queued requests were processed.", "QueueDir": str(queue_dir), "Processed": 0, "Rejected": 0, "Failed": 0, "Skipped": 0, "Results": []}
    merged_operations = merge_missing_default_operations(allowlist_file)
    allowlist = load_operation_allowlist(allowlist_file)
    append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {"Operation":"system-maintenance-queue", "Event":"start", "QueueDir":str(queue_dir), "ReportPath":str(report_path), "RequireSignedRequests": bool(require_signed_requests), "RequireRootApproval": bool(require_root_approval)})
    report: Dict[str, Any] = {
        "Version": VERSION,
        "GeneratedAt": now_iso(),
        "Operation": "system-maintenance-queue",
        "QueueDir": str(queue_dir),
        "Processed": 0,
        "Rejected": 0,
        "Failed": 0,
        "Skipped": 0,
        "Results": [],
    }
    if merged_operations:
        report["AllowlistOperationsAdded"] = merged_operations
    candidates = sorted(queue_dir.glob("*.json"), key=lambda p: p.stat().st_mtime if p.exists() else 0)
    requests = candidates[:MAX_REQUESTS_PER_RUN]
    deferred = candidates[MAX_REQUESTS_PER_RUN:]
    if deferred:
        report["Deferred"] = len(deferred)

    state = read_state(state_path)
    processed_ids = [str(x) for x in (state.get("ProcessedRequestIds") or [])][-MAX_PROCESSED_IDS:]
    last_success_epoch = float(state.get("LastSuccessEpoch") or 0)
    now_epoch = time.time()

    for req_path in requests:
        result: Dict[str, Any] = {"RequestFile": str(req_path), "StartedAt": now_iso()}
        try:
            req = read_request(req_path)
            request_id = str(req.get("RequestId") or "")
            result["RequestId"] = request_id
            append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {"Operation":str(req.get("Operation") or "dependencies-update"), "Event":"request-read", "RequestId":request_id, "RequestFile":str(req_path), "SchemaVersion":str(req.get("SchemaVersion") or "")})
            verify_request_signature(req, signing_secret_file, bool(require_signed_requests))
            validate_request_policy(req, allowlist)
            if not request_id:
                raise ValueError("Missing RequestId.")
            # The cooldown is decided before an approval is consumed, so a request skipped for it leaves its approval usable for the next try.
            operation_for_cooldown = str(req.get("Operation") or "dependencies-update")
            # Explicit toolkit updates ("toolkit-update" and "toolkit-git-update") are exempt from the cooldown; both Operation names must be listed.
            # Root-approved trust and job operations are exempt too: the approval is the rate limit, and a cooldown skip would consume the request the approver just handed back.
            cooldown_active = bool(
                operation_for_cooldown not in COOLDOWN_EXEMPT_OPERATIONS
                and cooldown_seconds and last_success_epoch and (now_epoch - last_success_epoch) < cooldown_seconds
            )
            if cooldown_active:
                report["Skipped"] += 1
                wait_seconds = int(cooldown_seconds - (now_epoch - last_success_epoch))
                result.update({"Succeeded": True, "Skipped": True, "Reason": "cooldown active", "WaitSeconds": max(0, wait_seconds), "EndedAt": now_iso()})
                skipped = req_path.with_suffix(req_path.suffix + ".skipped")
                try:
                    os.replace(req_path, skipped)
                    result["MovedTo"] = str(skipped)
                except Exception:
                    pass
                append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {"Operation": operation_for_cooldown, "Event": "request-skipped", "RequestId": request_id, "RequestFile": str(req_path), "Reason": "cooldown active", "WaitSeconds": max(0, wait_seconds), "CooldownSeconds": cooldown_seconds, "MovedTo": result.get("MovedTo", "")})
                report["Results"].append(result)
                continue
            # Signature-verified toolkit operations verify their signed manifest / GPG-signed tag downstream (see operation_skips_root_approval),
            # so they skip the root-approval file required of every other operation. StepUpVerified exempts nothing: the web app sets it itself.
            if not operation_skips_root_approval(req.get("Operation")):
                verify_root_approval(req, approval_dir, bool(require_root_approval), queue_dir, conform_policy_trust_file, conform_signer_fingerprint_file)
            if request_id in processed_ids:
                report["Skipped"] += 1
                result.update({"Succeeded": True, "Skipped": True, "Reason": "duplicate RequestId", "EndedAt": now_iso()})
                req_path.unlink(missing_ok=True)
                report["Results"].append(result)
                continue
            operation = str(req.get("Operation") or "dependencies-update")
            if operation == "dependencies-update":
                action_report = run_dependency_update(
                    bool(req.get("IncludeLdapTools")),
                    str(req.get("PackageManager") or "auto"),
                    clamp_timeout(req.get("TimeoutSeconds")),
                )
            elif operation == "os-kernel-update":
                # Effective package set: the explicit request subset, else the whole root-owned allowlist, else empty (blanket).
                _osk_policy = (allowlist.get("Operations") or {}).get("os-kernel-update") or {}
                _allowed_pkgs = [str(x) for x in _osk_policy.get("Packages") or []]
                _req_pkgs = validate_package_names([str(x) for x in (req.get("Packages") or [])])
                _eff_pkgs = _req_pkgs or _allowed_pkgs
                action_report = run_os_kernel_update(
                    str(req.get("PackageManager") or "auto"),
                    clamp_timeout(req.get("TimeoutSeconds")),
                    _eff_pkgs,
                )
            elif operation == "toolkit-update":
                action_report = run_toolkit_update(
                    str(req.get("ZipPath") or ""),
                    str(req.get("Sha256") or ""),
                    str(req.get("UpdateCommand") or "/usr/local/sbin/endpointops-toolkit-update"),
                    clamp_timeout(req.get("TimeoutSeconds")),
                    upload_dir,
                    req.get("InstallPaths") if isinstance(req.get("InstallPaths"), dict) else {},
                    toolkit_trust_file,
                )
            elif operation == "toolkit-git-update":
                action_report = run_toolkit_git_update(
                    str(req.get("UpdateCommand") or "/usr/local/sbin/endpointops-toolkit-update"),
                    clamp_timeout(req.get("TimeoutSeconds")),
                    req.get("InstallPaths") if isinstance(req.get("InstallPaths"), dict) else {},
                    str(req.get("GitRef") or ""),
                    git_config_file,
                    toolkit_trust_file,
                )
            elif operation == "restore-backup":
                action_report = run_restore_backup(
                    str(req.get("ArchivePath") or ""),
                    str(req.get("Sha256") or ""),
                    restore_upload_dir,
                    req.get("InstallPaths") if isinstance(req.get("InstallPaths"), dict) else {},
                    backup_dir=restore_backup_dir,
                )
            elif operation == "acme-renew-now":
                action_report = run_acme_renew_now(clamp_timeout(req.get("TimeoutSeconds")))
            elif operation == "restart-broker-service":
                action_report = run_restart_broker_service(clamp_timeout(req.get("TimeoutSeconds")))
            elif operation == "agent-update-trust-change":
                action_report = run_agent_update_trust_change(req, agent_update_trust_file)
            elif operation == "conform-policy-trust-pin":
                action_report = run_conform_policy_trust_pin(req, conform_policy_trust_file)
            elif operation == "vulnerability-scan-now":
                action_report = run_vulnerability_scan_now(str(req.get("Target") or ""), clamp_timeout(req.get("TimeoutSeconds")))
            elif operation == "agent-fleet-job":
                action_report = run_agent_fleet_job(req.get("Jobs") or [], agent_fleet_job_approved_dir, request_id, report_owner, report_group)
            else:
                raise RuntimeError(f"Unsupported operation: {operation}")
            result.update({"Succeeded": bool(action_report.get("Succeeded")), "ActionReport": action_report, "EndedAt": now_iso()})
            append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {"Operation":operation, "Event":"request-complete", "RequestId":request_id, "Succeeded":bool(action_report.get("Succeeded")), "RequestFile":str(req_path), "ActionSummary":{k: action_report.get(k) for k in ("FriendlyMessage","ExitCode","PreviousVersion","NewVersion","LogPath") if k in action_report}})
            if action_report.get("Succeeded"):
                report["Processed"] += 1
                processed_ids.append(request_id)
                state["ProcessedRequestIds"] = processed_ids[-MAX_PROCESSED_IDS:]
                if operation not in UNIT_START_OPERATIONS:
                    state["LastSuccessEpoch"] = time.time()
                    state["LastSuccessAt"] = now_iso()
                try:
                    req_path.unlink()
                except FileNotFoundError:
                    pass
            else:
                report["Failed"] += 1
                bad = req_path.with_suffix(req_path.suffix + ".failed")
                try:
                    os.replace(req_path, bad)
                    result["MovedTo"] = str(bad)
                except Exception:
                    pass
        except RootApprovalPending as exc:
            # Signature and policy already passed; only the approval is
            # missing. Park the request out of the *.json glob so the root
            # operator can approve it from its file (Create-RootApproval.py
            # --request-file re-arms it). read_request()'s mtime age limit
            # still applies when it is re-armed, and the stale-artifact sweep
            # below removes it once that limit has passed.
            report["AwaitingApproval"] = int(report.get("AwaitingApproval") or 0) + 1
            result.update({"Succeeded": False, "AwaitingRootApproval": True, "Error": str(exc), "EndedAt": now_iso()})
            append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {"Operation":"system-maintenance-queue", "Event":"request-awaiting-root-approval", "RequestFile":str(req_path), "Error":str(exc)})
            parked = req_path.with_suffix(req_path.suffix + AWAITING_ROOT_APPROVAL_SUFFIX)
            try:
                os.replace(req_path, parked)
                result["MovedTo"] = str(parked)
            except Exception:
                pass
        except Exception as exc:
            report["Rejected"] += 1
            result.update({"Succeeded": False, "Error": str(exc), "EndedAt": now_iso()})
            append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {"Operation":"system-maintenance-queue", "Event":"request-rejected", "RequestFile":str(req_path), "Error":str(exc)})
            bad = req_path.with_suffix(req_path.suffix + ".bad")
            try:
                os.replace(req_path, bad)
                result["MovedTo"] = str(bad)
            except Exception:
                pass
        report["Results"].append(result)

    # Cleanup stale failed/bad/skipped artifacts to reduce operational noise.
    cutoff = time.time() - max(MAX_REQUEST_AGE_SECONDS, 3600)
    removed = 0
    for pattern in ("*.json.bad", "*.json.failed", "*.json.skipped", "*.json" + AWAITING_ROOT_APPROVAL_SUFFIX, "*" + CONFORM_SIGNER_APPROVAL_SUFFIX):
        for old in queue_dir.glob(pattern):
            try:
                if old.stat().st_mtime < cutoff:
                    old.unlink()
                    removed += 1
            except FileNotFoundError:
                pass
    if removed:
        report["StaleArtifactsRemoved"] = removed

    # A request parked for its root approval is an expected state, not a
    # broker failure, so it must not turn the oneshot unit's exit code red.
    # A cooldown skip is a normal outcome too: the request was valid and is simply too soon after the last
    # successful run. An all-skipped run therefore succeeds (exit 0), and the skip stays visible in the report.
    report["Succeeded"] = report["Failed"] == 0 and report["Rejected"] == 0 and (report["Processed"] > 0 or bool(report.get("AwaitingApproval")) or report["Skipped"] > 0)
    cooldown_waits = [int(r.get("WaitSeconds") or 0) for r in report["Results"] if isinstance(r, dict) and r.get("Skipped") and r.get("Reason") == "cooldown active"]
    if cooldown_waits and report["Succeeded"]:
        retry_in = max(cooldown_waits)
        report["SkippedForCooldown"] = len(cooldown_waits)
        report["RetryAfterSeconds"] = retry_in
        report["RetryAt"] = datetime.fromtimestamp(time.time() + retry_in).astimezone().isoformat(timespec="seconds")
        report["Message"] = f"{len(cooldown_waits)} request(s) skipped: a maintenance run succeeded less than {cooldown_seconds} seconds ago. Ask again after {report['RetryAt']}."
    problems = [r for r in report["Results"] if isinstance(r, dict) and r.get("Error")]
    if problems and not report["Succeeded"]:
        # A rejected or failed request is what turns the unit red, not a cooldown skip alongside it: say which request and what to do.
        first = problems[0]
        skip_note = f" {report['Skipped']} other request(s) were skipped for the cooldown; that is normal and did not cause this." if report["Skipped"] else ""
        report["Message"] = (
            f"{report['Rejected']} request(s) were rejected and {report['Failed']} failed. First problem: {first.get('Error')}. "
            f"The rejected file was moved aside (*.json.bad) and nothing was run for it. Correct the request in EndpointOps and queue it again.{skip_note}"
        )
    if not requests:
        report["Succeeded"] = True
        report["NoWork"] = True
    if dependency_report_path is not None:
        dependency_action = None
        for item in report.get("Results") or []:
            if not isinstance(item, dict):
                continue
            action = item.get("ActionReport") if isinstance(item.get("ActionReport"), dict) else None
            if isinstance(action, dict) and str(action.get("Operation") or "") == "dependencies-update":
                dependency_action = action
        if dependency_action is not None:
            write_json_atomic(dependency_report_path, dependency_action, mode=0o640, owner=report_owner, group=report_group)
    append_json_log(DEFAULT_SYSTEM_MAINTENANCE_LOG, {"Operation":"system-maintenance-queue", "Event":"end", "Processed":report.get("Processed"), "Rejected":report.get("Rejected"), "Failed":report.get("Failed"), "Skipped":report.get("Skipped"), "ReportPath":str(report_path)})
    write_state(state_path, state, report_owner, report_group)
    write_json_atomic(report_path, report, mode=0o640, owner=report_owner, group=report_group)
    return report


def looks_character_exploded(values: Any) -> bool:
    """True when a list looks like a string that was iterated by mistake.

    Mirrors EndpointOpsServer.looks_character_exploded(). Eight single-character
    entries is well past coincidence for a key id or a certificate, and no real
    value in these lists is one character long.
    """
    items = values if isinstance(values, (list, tuple)) else []
    if len(items) < 8:
        return False
    return all(isinstance(x, str) and len(x) == 1 for x in items)


def rejoin_character_exploded(values: Any) -> str:
    """Put a character-exploded list back together.

    The damage is a string that was iterated into a list, so the characters are
    all still there in order -- what was lost is the whitespace the writer
    dropped on the way in. For a certificate that is only the two spaces in the
    BEGIN/END markers and the line wrapping, and base64 contains neither, so
    the payload itself survives intact. For a key id there was no whitespace to
    lose at all.

    This contradicts what the startup guard used to tell operators -- that the
    value "cannot be recovered" and had to be supplied again. It was rebuilt by
    hand on 2026-10-19 from a live damaged file and openssl verified the result
    (CN=EndpointOps Agent Update Signing, valid to 2036). An operator who
    believed that message would have re-issued a certificate they still had.
    """
    items = values if isinstance(values, (list, tuple)) else []
    return "".join(str(x) for x in items)


def _rewrap_pem(blob: str) -> str:
    """Restore the marker spaces and 64-column wrapping a PEM needs."""
    body = blob
    for marker in ("-----BEGINCERTIFICATE-----", "-----BEGIN CERTIFICATE-----"):
        body = body.replace(marker, "")
    for marker in ("-----ENDCERTIFICATE-----", "-----END CERTIFICATE-----"):
        body = body.replace(marker, "")
    body = "".join(body.split())
    if not body:
        return ""
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


def repair_agent_update_trust_file(path: Path, dry_run: bool = False) -> int:
    """Rejoin any character-exploded list in the agent-update trust file.

    Exists because the guard that detects this damage refuses to start the web
    service, and the remedy it recommended -- re-submit the settings in the UI
    -- needs the service it is refusing to start. On 2026-10-19 that deadlock
    was broken by hand-editing a root-owned file, which is not a procedure
    anyone should have to invent during an outage.

    Writes atomically and preserves the file's owner and mode, so the custody
    model every reader checks is unchanged.
    """
    if not path.is_file() or path.is_symlink():
        print(f"No trust file at {path}; nothing to repair.", file=sys.stderr)
        return 1
    st = path.stat()
    if st.st_uid != 0 or (st.st_mode & 0o022):
        print(
            f"Refusing to repair {path}: it must be root-owned and not group/other-writable. "
            f"Fix custody first -- a file anyone can write is not a trust anchor.",
            file=sys.stderr,
        )
        return 1
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"Could not parse {path}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(data, dict):
        print(f"{path} is not a JSON object; refusing to guess at its shape.", file=sys.stderr)
        return 1

    pem_fields = {"TrustedUpdateSigningCertificates"}
    repaired: List[str] = []
    for field in (
        "TrustedUpdateSigningKeyIds",
        "TrustedUpdateSigningCertificates",
        "TrustedUpdateSigningCertificateFiles",
        "TrustedAuthenticodeThumbprints",
    ):
        if not looks_character_exploded(data.get(field)):
            continue
        joined = rejoin_character_exploded(data.get(field))
        value = _rewrap_pem(joined) if field in pem_fields else joined.strip()
        if not value:
            print(f"{field}: rejoined to nothing; leaving it alone.", file=sys.stderr)
            continue
        data[field] = [value]
        repaired.append(f"{field}: {len(joined)} characters -> 1 entry")

    if not repaired:
        print("Nothing to repair: no trust list is character-exploded.")
        return 0
    for line in repaired:
        print(line)
    if dry_run:
        print("--dry-run: no changes written.")
        return 0

    backup = path.with_suffix(path.suffix + ".pre-repair")
    shutil.copy2(path, backup)
    tmp = path.with_suffix(path.suffix + ".new")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.chown(tmp, 0, st.st_gid)
    os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, path)
    print(f"Repaired {path} (previous contents kept at {backup}).")
    print("Restart endpointops-webapp.service, then re-save the trust settings in the UI so the")
    print("privileged helper owns the file again.")
    return 0
def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description="EndpointOps privileged helper")
    sub = parser.add_subparsers(dest="command", required=True)
    dep = sub.add_parser("dependencies-update", help="Install/update the allowlisted OS dependencies")
    dep.add_argument("--include-ldap", action="store_true")
    dep.add_argument("--package-manager", choices=["auto", "apt", "dnf", "yum", "zypper"], default="auto")
    dep.add_argument("--timeout", type=int, default=900)
    dep.add_argument("--enable-file", default=str(DEFAULT_ENABLE_FILE))
    rb = sub.add_parser("restore-backup", help="Disaster-recovery restore from an encrypted backup archive, run directly as root (no web app / no approval file needed -- root IS the authorization). Works when Core is down.")
    rb.add_argument("--archive", required=True, help="Path to the encrypted .eopsbackup archive to restore.")
    rb.add_argument("--passphrase-file", default="", help="File containing the backup passphrase. If omitted, prompts interactively.")
    rb.add_argument("--restore-upload-dir", default=str(DEFAULT_RESTORE_UPLOAD_DIR))
    rb.add_argument("--restore-backup-dir", default=str(DEFAULT_RESTORE_BACKUP_DIR))
    rb.add_argument("--config-dir", default="/etc/endpointops")
    rb.add_argument("--data-dir", default="/var/lib/endpointops-app")
    rb.add_argument("--log-dir", default=str(DEFAULT_LOG_DIR))
    rb.add_argument("--service", default="endpointops-webapp.service")
    q = sub.add_parser("process-dependency-queue", help="Process queued web dependency-update requests")
    q.add_argument("--queue-dir", default=str(DEFAULT_QUEUE_DIR))
    q.add_argument("--report-path", default=str(DEFAULT_REPORT_PATH))
    q.add_argument("--enable-file", default=str(DEFAULT_ENABLE_FILE))
    q.add_argument("--state-path", default=str(DEFAULT_STATE_PATH))
    q.add_argument("--report-owner", default=DEFAULT_REPORT_OWNER)
    q.add_argument("--report-group", default=DEFAULT_REPORT_GROUP)
    q.add_argument("--cooldown-seconds", type=int, default=DEFAULT_COOLDOWN_SECONDS)
    q.add_argument("--upload-dir", default=str(DEFAULT_UPLOAD_DIR))
    q.add_argument("--dependency-report-path", default="")
    q.add_argument("--signing-secret-file", default=str(DEFAULT_SIGNING_SECRET_FILE))
    q.add_argument("--allow-unsigned-requests", action="store_true")
    q.add_argument("--operation-allowlist-file", default=str(DEFAULT_OPERATION_ALLOWLIST_FILE))
    q.add_argument("--approval-dir", default=str(DEFAULT_ROOT_APPROVAL_DIR))
    q.add_argument("--no-root-approval-required", action="store_true")
    q.add_argument("--lab-mode", action="store_true", help="Explicitly permit security escape hatches (unsigned requests, no root approval, unsigned/rollback toolkit updates). Without this, the broker refuses to process the queue if any such boundary is disabled. Never set against real endpoints.")
    q.add_argument("--toolkit-trust-file", default=str(DEFAULT_TOOLKIT_TRUST_FILE))
    q.add_argument("--rollout-pause-file", default=str(DEFAULT_ROLLOUT_PAUSE_FILE))
    q.add_argument("--restore-upload-dir", default=str(DEFAULT_RESTORE_UPLOAD_DIR))
    q.add_argument("--restore-backup-dir", default=str(DEFAULT_RESTORE_BACKUP_DIR))
    q.add_argument("--git-config-file", default=str(DEFAULT_TOOLKIT_GIT_CONFIG_FILE))
    q.add_argument("--agent-update-trust-file", default=str(DEFAULT_AGENT_UPDATE_TRUST_FILE))
    q.add_argument("--agent-fleet-job-approved-dir", default=str(DEFAULT_AGENT_FLEET_JOB_APPROVED_DIR))
    q.add_argument("--conform-policy-trust-file", default=str(DEFAULT_CONFORM_POLICY_TRUST_FILE))
    q.add_argument("--conform-signer-fingerprint-file", default=str(DEFAULT_CONFORM_SIGNER_FINGERPRINT_FILE))

    # Offline repair for a character-exploded trust file, usable when the guard refuses to start the web service.
    rp = sub.add_parser(
        "repair-agent-update-trust",
        help="Rejoin a character-exploded agent-update trust file so the web service can start again",
    )
    rp.add_argument("--agent-update-trust-file", default=str(DEFAULT_AGENT_UPDATE_TRUST_FILE))
    rp.add_argument("--dry-run", action="store_true", help="Report what would change and write nothing.")

    args = parser.parse_args(argv)
    try:
        # Repair runs first and returns directly; it must work when the rest of the system does not.
        if args.command == "repair-agent-update-trust":
            return repair_agent_update_trust_file(
                Path(args.agent_update_trust_file), dry_run=bool(args.dry_run)
            )
        if args.command == "dependencies-update":
            report = run_dependency_update(bool(args.include_ldap), str(args.package_manager), clamp_timeout(args.timeout))
        elif args.command == "restore-backup":
            report = run_local_restore(
                Path(args.archive),
                Path(args.passphrase_file) if str(args.passphrase_file or "").strip() else None,
                Path(args.restore_upload_dir),
                Path(args.restore_backup_dir),
                {"CONFIG_DIR": args.config_dir, "DATA_DIR": args.data_dir, "LOG_DIR": args.log_dir},
                str(args.service),
            )
        elif args.command == "process-dependency-queue":
            require_signature = not bool(args.allow_unsigned_requests)
            require_root_approval = not bool(args.no_root_approval_required)
            # Fail closed before touching the queue if a single escape hatch has
            # collapsed a crown-jewel boundary (unless --lab-mode is set).
            assert_broker_production_safe(bool(args.lab_mode), require_signature, require_root_approval, Path(args.toolkit_trust_file), Path(args.agent_update_trust_file))
            report = process_queue(
                Path(args.queue_dir),
                Path(args.report_path),
                Path(args.enable_file),
                Path(args.state_path),
                str(args.report_owner),
                str(args.report_group),
                int(args.cooldown_seconds),
                Path(args.upload_dir),
                Path(args.dependency_report_path) if str(args.dependency_report_path or "").strip() else None,
                Path(args.signing_secret_file),
                require_signature,
                Path(args.operation_allowlist_file),
                Path(args.approval_dir),
                require_root_approval,
                Path(args.toolkit_trust_file),
                Path(args.rollout_pause_file),
                Path(args.restore_upload_dir),
                Path(args.restore_backup_dir),
                Path(args.git_config_file),
                Path(args.agent_update_trust_file),
                Path(args.agent_fleet_job_approved_dir),
                conform_policy_trust_file=Path(args.conform_policy_trust_file),
                conform_signer_fingerprint_file=Path(args.conform_signer_fingerprint_file),
            )
        else:
            raise RuntimeError("Unsupported command.")
        print(json.dumps(report, separators=(",", ":")))
        return 0 if report.get("Succeeded") else 2
    except Exception as exc:
        print(json.dumps({"Version": VERSION, "GeneratedAt": now_iso(), "Succeeded": False, "Error": str(exc)}, separators=(",", ":")))
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
