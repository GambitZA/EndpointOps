#!/usr/bin/env python3
"""Agent<->API mutual TLS: a small, self-issuing CA for Standard agent client
certificates.

Purpose: let the server additionally authenticate an agent's TLS connection
via a client certificate, on top of (never instead of) the existing
AgentId/AgentSecret shared-secret check -- defense in depth, opt-in via
AgentApi.RequireClientCertificate (default False). Existing fleets that never
turn this on see zero behavior change.

Design notes
------------
* Additive listener, not a shared-context change: Core/Dashboard
  ports keep their existing no-client-cert SSLContext untouched. A separate
  port (AgentApi.MtlsPort) gets its own SSLContext with
  verify_mode=ssl.CERT_REQUIRED + load_verify_locations(cafile=<this CA>).
  /api/agent/* stays reachable on the old ports unconditionally, forever, so
  an agent with no cert yet is never locked out.
* Online issuing CA, key held in-process at the same stricter custody tier
  already used for the SQLCipher datastore key and secret-store.key
  (/etc/endpointops-privileged/webapp-secrets/, root-owned, webapp-readable) --
  not the fully-root-only tier the queue-signer key uses. Enrollment is frequent and
  self-service, so the CA is online.
* Short-lived leaf certs (AgentApi.ClientCertValidityDays, default 30) +
  reissue-on-checkin (AgentApi.ClientCertReissueThresholdDays, default 10),
  not a real CRL: Python's SSLContext only picks up revocation state at
  construction time, which given the server's single-context-built-in-main()
  structure would need a full listener restart per revocation. The plain
  JSON revoked-serial list here is checked at the application layer, after
  the handshake, and is defense-in-depth only -- authenticate_agent() already
  rejects a retired endpoint's AgentSecret unconditionally, so mTLS being
  additive means a retired endpoint is already fully locked out regardless
  of cert validity.
* The leaf certificate carries the AgentId as a URI SAN
  (urn:endpointops:agent:<uuid>), not a hostname -- hostnames change,
  AgentId does not. The mTLS listener handler is expected to compare this
  against the peer cert's SAN and the authenticated endpoint's AgentId, so a
  currently-valid CA-signed cert for one agent can't be presented on behalf
  of a different one.

This module never imports EndpointOpsServer.py (leaf module, like
endpointops_datastore.py/endpointops_acme.py) -- it takes plain
paths/config dicts, consistent with the rest of this codebase's module
boundaries.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import sys
import threading
import uuid
from pathlib import Path

# Shared create-restricted / claim-once file helpers. sys.path is adjusted so the
# import works both as a direct script run and when loaded by file path.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import endpointops_secure_files as secure_files
from typing import Any, Dict, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

AGENT_CA_COMMON_NAME = "EndpointOps Agent CA"
AGENT_CA_VALIDITY_DAYS = 3650
AGENT_SAN_URI_PREFIX = "urn:endpointops:agent:"


def _agent_api(config: Dict[str, Any]) -> Dict[str, Any]:
    value = config.get("AgentApi")
    return value if isinstance(value, dict) else {}


def ca_cert_path(paths: Dict[str, Path], config: Dict[str, Any]) -> Path:
    configured = str(_agent_api(config).get("ClientCaCertFile") or "").strip()
    return Path(configured).expanduser() if configured else Path(paths["data_dir"]) / "agent-mtls" / "ca.crt"


def ca_key_path(paths: Dict[str, Path], config: Dict[str, Any]) -> Path:
    configured = str(_agent_api(config).get("ClientCaKeyFile") or "").strip()
    return Path(configured).expanduser() if configured else Path("/etc/endpointops-privileged/webapp-secrets/agent-mtls-ca.key")


def revoked_serials_path(paths: Dict[str, Path], config: Dict[str, Any]) -> Path:
    configured = str(_agent_api(config).get("RevokedClientCertSerialsFile") or "").strip()
    return Path(configured).expanduser() if configured else Path(paths["data_dir"]) / "standard" / "revoked-client-cert-serials.json"


# Serializes first-time CA generation and the revoked-serials read-modify-write
# across threads. A thread lock suffices: the only importer is the single-process
# server.
_CA_GENERATION_LOCK = threading.Lock()
_REVOKED_SERIALS_LOCK = threading.Lock()


def _safe_mkdir(path: Path, mode: int = 0o750) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=mode)
    try:
        path.chmod(mode)
    except PermissionError:
        pass


def _write_private_key_bytes_restricted(path: Path, data: bytes) -> None:
    """Publish the CA private key without it ever being readable by anyone
    else, replacing any stale key left by an interrupted previous run.

    Delegates to endpointops_secure_files. Replaces any stale key left by an
    interrupted run rather than first-writer-wins: the caller already holds
    _CA_GENERATION_LOCK and has re-checked inside it, and this only runs when the
    cert+key pair was found incomplete.
    """
    secure_files.publish_replacing(path, data, secure_files.OWNER_ONLY_FILE_MODE)


def ensure_agent_ca(paths: Dict[str, Path], config: Dict[str, Any]) -> "tuple[Path, Path]":
    """Generate the agent-CA cert+key once and reuse it forever, mirroring
    ensure_self_signed_cert()'s "generate on first use, stable across
    restarts" pattern -- but this cert needs its own builder: it is a CA
    (BasicConstraints ca=True, key_cert_sign usage), unlike
    ensure_self_signed_cert's deliberately ca=False server-identity cert."""
    cert_path = ca_cert_path(paths, config)
    key_path = ca_key_path(paths, config)
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path
    # Everything past here is first-run-only and must happen exactly once:
    # concurrent generation would leave a cert and key that do not match.
    with _CA_GENERATION_LOCK:
        # Re-checked inside the lock so a thread that waited returns the generated
        # pair instead of generating another.
        if cert_path.exists() and key_path.exists():
            return cert_path, key_path
        _safe_mkdir(cert_path.parent)
        _safe_mkdir(key_path.parent, 0o750)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, AGENT_CA_COMMON_NAME)])
        now = _dt.datetime.now(_dt.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(minutes=5))
            .not_valid_after(now + _dt.timedelta(days=AGENT_CA_VALIDITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                          data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                          encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA256())
        )
        _write_private_key_bytes_restricted(
            key_path,
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()),
        )
        # Published by rename so "cert_path exists" means the certificate is complete.
        cert_tmp = cert_path.with_name(f"{cert_path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
        cert_tmp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        os.replace(cert_tmp, cert_path)
        return cert_path, key_path


# Longest value cryptography accepts in a CommonName attribute (X.509
# ub-common-name); checked so an over-long AgentId is a clear refusal.
_MAX_AGENT_ID_LEN = 64


def _validated_agent_id(agent_id: str) -> str:
    """The AgentId, or ValueError if it cannot be safely bound into a
    certificate's CommonName and SAN URI.

    In practice the value is always a server-generated uuid4. This rejects what is
    unsafe or unusable: empty, over-long, non-ASCII (cryptography refuses a
    non-A-label URI), and control characters including NUL and newline, which
    cryptography accepts into a CommonName.

    It is not a tight allowlist, so a stored AgentId of another shape still
    reissues.
    """
    value = str(agent_id or "")
    if not value:
        raise ValueError("agent_id must not be empty -- refusing to issue a certificate with no subject")
    if len(value) > _MAX_AGENT_ID_LEN:
        raise ValueError(
            f"agent_id is {len(value)} characters, over the {_MAX_AGENT_ID_LEN}-character "
            "CommonName limit -- refusing to issue"
        )
    if not value.isascii():
        raise ValueError("agent_id must be ASCII -- a non-A-label SAN URI cannot be encoded")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError("agent_id must not contain control characters -- refusing to issue")
    return value


def issue_agent_client_cert(paths: Dict[str, Path], config: Dict[str, Any], agent_id: str) -> Dict[str, Any]:
    """Issue a short-lived leaf certificate for one agent, signed by the
    agent CA. Returns PEM cert + PEM private key (the server never retains
    the private key -- same discipline as AgentSecret, which is returned
    once at enroll/reissue time and never stored, only its hash is)."""
    agent_id = _validated_agent_id(agent_id)
    cert_path, key_path = ensure_agent_ca(paths, config)
    ca_cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    ca_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)

    validity_days = int(_agent_api(config).get("ClientCertValidityDays") or 30)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, str(agent_id))])
    now = _dt.datetime.now(_dt.timezone.utc)
    not_after = now + _dt.timedelta(days=max(1, validity_days))
    serial = x509.random_serial_number()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(serial)
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(AGENT_SAN_URI_PREFIX + str(agent_id))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                                      data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                                      encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode("ascii")
    return {
        "CertificatePem": cert_pem,
        "PrivateKeyPem": key_pem,
        "SerialNumber": format(serial, "x"),
        "NotAfter": not_after.isoformat().replace("+00:00", "Z"),
    }


def canonical_serial(value: Optional[object]) -> str:
    """One canonical text form for a certificate serial: lowercase hex, no
    separators, no leading zeros.

    Serials reach this code from two formatters. Issuance produces
    format(serial, "x") with no padding; the TLS layer's
    getpeercert()["serialNumber"] is uppercase hex padded to an even number of
    digits. Both are normalized here so comparisons and revocation lookups match.
    Everything that compares or records a serial goes through here."""
    text = str(value if value is not None else "").strip().lower().replace(":", "").replace(" ", "")
    if not text:
        return ""
    try:
        return format(int(text, 16), "x")
    except ValueError:
        # Not hex at all -- return the normalized text rather than inventing a
        # value, so a comparison against it fails cleanly instead of matching
        # something it shouldn't.
        return text


def client_cert_needs_reissue(not_after_iso: str, threshold_days: int) -> bool:
    """True if there is no recorded expiry (never issued) or fewer than
    threshold_days remain before it expires."""
    if not str(not_after_iso or "").strip():
        return True
    try:
        not_after = _dt.datetime.fromisoformat(str(not_after_iso).replace("Z", "+00:00"))
    except Exception:
        return True
    remaining = not_after - _dt.datetime.now(_dt.timezone.utc)
    return remaining <= _dt.timedelta(days=max(0, int(threshold_days or 0)))


# Parsed revoked-serials map keyed by file path, so the authentication hot path
# does not re-read the JSON on every request.
#
# Invalidated on the file's identity: st_ino changes because revocation publishes
# by os.replace(), and st_mtime_ns plus st_size catch an in-place edit.
# Guards _REVOKED_CACHE only, not _REVOKED_SERIALS_LOCK: revoke_agent_client_cert()
# holds that lock while calling _read_revoked(), and threading.Lock is not reentrant.
_REVOKED_CACHE_LOCK = threading.Lock()
_REVOKED_CACHE: Dict[str, Any] = {}


def _read_revoked(paths: Dict[str, Path], config: Dict[str, Any]) -> Dict[str, Any]:
    path = revoked_serials_path(paths, config)
    try:
        st = path.stat()
    except FileNotFoundError:
        # Cached as "absent" too, so the common case (no revocations ever)
        # does not stat-then-miss on every request.
        with _REVOKED_CACHE_LOCK:
            _REVOKED_CACHE[str(path)] = (None, {})
        return {}
    except OSError:
        return {}
    identity = (st.st_ino, st.st_mtime_ns, st.st_size)
    with _REVOKED_CACHE_LOCK:
        cached = _REVOKED_CACHE.get(str(path))
        if cached is not None and cached[0] == identity:
            return cached[1]
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw) if raw.strip() else {}
        parsed = data if isinstance(data, dict) else {}
    except Exception:
        # Not cached: an unreadable or malformed file is transient or broken, and
        # caching it would keep answering "nothing is revoked" after repair.
        return {}
    with _REVOKED_CACHE_LOCK:
        _REVOKED_CACHE[str(path)] = (identity, parsed)
    return parsed


def revoke_agent_client_cert(paths: Dict[str, Path], config: Dict[str, Any], serial: Optional[str]) -> None:
    """Defense-in-depth only: authenticate_agent() already rejects a retired
    endpoint's AgentSecret unconditionally, so this is not what makes
    revocation correct, just an extra application-layer check for a
    still-valid-but-should-be-revoked cert between reissue cycles."""
    if not serial:
        return
    path = revoked_serials_path(paths, config)
    # The read-modify-write spans _read_revoked() and os.replace(), so the lock
    # covers the whole sequence; otherwise concurrent revocations could lose one.
    with _REVOKED_SERIALS_LOCK:
        _safe_mkdir(path.parent)
        data = _read_revoked(paths, config)
        # Keyed canonically so a serial recorded from one formatter is found by
        # a lookup that received it from the other (see canonical_serial).
        data[canonical_serial(serial)] = _dt.datetime.now(_dt.timezone.utc).isoformat().replace("+00:00", "Z")
        tmp = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, path)
        try:
            path.chmod(0o600)
        except PermissionError:
            pass


def is_serial_revoked(paths: Dict[str, Path], config: Dict[str, Any], serial: Optional[str]) -> bool:
    wanted = canonical_serial(serial)
    if not wanted:
        return False
    revoked = _read_revoked(paths, config)
    if wanted in revoked:
        return True
    # An older revocation may hold either formatter's serial shape, so it is still
    # honoured. Only reached on a miss.
    return any(canonical_serial(key) == wanted for key in revoked)
