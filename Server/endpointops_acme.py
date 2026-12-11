#!/usr/bin/env python3
"""Self-contained ACME v2 (RFC 8555) client for EndpointOps.

Purpose: let a domain deployment obtain and renew a *CA-trusted* Let's Encrypt
certificate with no shell steps and no third-party ACME tooling. The self-signed
path with agent pinning remains the LAN alternative. An LE cert is validated by
every agent through the normal trust store, so it is deliberately *never* pinned
(it rotates every ~90 days).

Design notes
------------
* Zero non-stdlib dependencies beyond ``cryptography`` (already required by the
  self-signed path). No ``acme``/``certbot`` import, no subprocess.
* Only the **HTTP-01** challenge is implemented -- the right fit for a single
  public web host. The ACME server fetches
  ``http://<domain>/.well-known/acme-challenge/<token>`` over plain HTTP/:80.
* All network I/O funnels through one injectable ``transport`` callable, so the
  whole order flow (JWS signing, nonce handling, key-authorization derivation,
  order polling, cert download) can run against an in-memory fake directory.

The account key is ES256 (P-256); the issued certificate key is RSA-2048 for
the broadest client/agent compatibility. Both are persisted so renewals reuse
the same ACME account and so the served key is stable between restarts.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

# Shared create-restricted / claim-once file helpers.
# The sys.path insert makes the import work both for a direct script run and
# when this module is loaded by file path.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import endpointops_secure_files as secure_files
from typing import Any, Callable, Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils as asym_utils
from cryptography.hazmat.primitives.asymmetric.ec import ECDSA
from cryptography.x509.oid import NameOID

# Let's Encrypt ACME directory endpoints (v2).
LE_DIRECTORY_PROD = "https://acme-v02.api.letsencrypt.org/directory"
LE_DIRECTORY_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"

# RFC 8555 section 8.3: an HTTP-01 token is base64url with no padding. The
# upper bound only keeps a hostile CA from handing over an unbounded file name.
_HTTP01_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{1,255}")

# Renew when fewer than this many days remain -- matches certbot's default and
# leaves ample slack inside LE's 90-day lifetime for retries on failure.
DEFAULT_RENEW_BEFORE_DAYS = 30

# A transport is a callable(method, url, body, headers) -> (status, headers, body).
# body/headers may be None; returned headers keys are lower-cased.
Transport = Callable[[str, str, Optional[bytes], Optional[Dict[str, str]]], Tuple[int, Dict[str, str], bytes]]


# Module logger; with no handler configured these surface on stderr via
# logging's lastResort, i.e. in the unit's journal.
_LOG = logging.getLogger("endpointops-acme")


class AcmeError(RuntimeError):
    """An ACME protocol or transport error with the server's problem detail."""


def _b64u(data: bytes) -> str:
    """base64url without padding -- the JOSE/ACME encoding for every field."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_to_bytes(value: int, length: int) -> bytes:
    return value.to_bytes(length, "big")


# Account key + JWK
def _publish_private_key_restricted(path: Path, pem_bytes: bytes) -> None:
    """Replace the key at `path`, never leaving it readable by anyone else.

    Delegates to endpointops_secure_files, which holds the single implementation
    of this pattern.
    """
    secure_files.publish_replacing(path, pem_bytes, secure_files.OWNER_ONLY_FILE_MODE)


def _publish_private_key_first_writer_wins(path: Path, pem_bytes: bytes) -> bool:
    """Publish `pem_bytes` at `path` only if nothing is there yet. True if we
    published, False if someone else got there first.

    First-writer-wins matters here: the CSR is built from the key the CALLER is
    holding, so losing this race would otherwise yield a certificate bound to a
    private key that is no longer on disk -- a certificate the server cannot serve,
    discovered at the next handshake rather than at issuance.

    See endpointops_secure_files for the shared mechanism.
    """
    return secure_files.publish_first_writer_wins(path, pem_bytes, secure_files.OWNER_ONLY_FILE_MODE)


def _load_account_key_or_none(path: Path):
    """The persisted EC account key, or None if the file is absent. Raises
    AcmeError if it is present but not an EC key -- unlike the certificate
    key, an account key that is not what we expect must not be silently
    replaced, because the ACME registration is bound to it."""
    if not path.exists():
        return None
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise AcmeError(f"account key at {path} is not an EC key")
    return key


def load_or_create_account_key(path: Path) -> ec.EllipticCurvePrivateKey:
    """Load the persisted ES256 account key, or generate+persist one (0600)."""
    path = Path(path)
    existing = _load_account_key_or_none(path)
    if existing is not None:
        return existing
    key = ec.generate_private_key(ec.SECP256R1())
    published = _publish_private_key_first_writer_wins(
        path,
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()),
    )
    if published:
        return key
    # Another writer won. Its key is the one on disk and therefore the one the
    # ACME account will be registered against; ours is discarded.
    winner = _load_account_key_or_none(path)
    if winner is None:
        raise AcmeError(f"account key at {path} vanished immediately after being created")
    _LOG.debug("Another writer created the ACME account key at %s first; using it", path)
    return winner


def account_jwk(key: ec.EllipticCurvePrivateKey) -> Dict[str, str]:
    """The public JWK for an ES256 (P-256) account key."""
    nums = key.public_key().public_numbers()
    return {
        "crv": "P-256",
        "kty": "EC",
        "x": _b64u(_int_to_bytes(nums.x, 32)),
        "y": _b64u(_int_to_bytes(nums.y, 32)),
    }


def jwk_thumbprint(jwk: Dict[str, str]) -> str:
    """RFC 7638 thumbprint: base64url(SHA-256(canonical-JSON of required members))."""
    canonical = json.dumps({k: jwk[k] for k in sorted(("crv", "kty", "x", "y"))},
                           separators=(",", ":"), sort_keys=True)
    return _b64u(hashlib.sha256(canonical.encode("ascii")).digest())


def key_authorization(token: str, jwk: Dict[str, str]) -> str:
    """RFC 8555 §8.1 key authorization = token '.' base64url(thumbprint)."""
    return f"{token}.{jwk_thumbprint(jwk)}"


def _es256_sign(key: ec.EllipticCurvePrivateKey, signing_input: bytes) -> bytes:
    """ES256 JWS signature: raw R||S (each 32 bytes), not the DER cryptography returns."""
    der = key.sign(signing_input, ECDSA(hashes.SHA256()))
    r, s = asym_utils.decode_dss_signature(der)
    return _int_to_bytes(r, 32) + _int_to_bytes(s, 32)


# Default HTTP transport
def _urllib_transport(method: str, url: str, body: Optional[bytes],
                      headers: Optional[Dict[str, str]]) -> Tuple[int, Dict[str, str], bytes]:
    # RFC 8555 section 6.1 requires HTTPS for every ACME request. Checked here
    # rather than only on the configured directory URL, because every later URL
    # (nonce, account, order, certificate) is supplied by the CA, and urllib
    # would otherwise also open file:// and ftp:// URLs.
    if urllib.parse.urlsplit(url).scheme.lower() != "https":
        raise AcmeError(f"refusing non-HTTPS ACME URL {url!r}")
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        # ACME reports 4xx/5xx with a JSON problem document in the body; the
        # nonce we need for a retry rides along in the response headers.
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


# ACME client
class AcmeClient:
    """A minimal ACME v2 client: directory, nonce, account, order, HTTP-01, finalize."""

    def __init__(self, directory_url: str, account_key: ec.EllipticCurvePrivateKey,
                 transport: Optional[Transport] = None, contact: Optional[List[str]] = None):
        self.directory_url = directory_url
        self.account_key = account_key
        self.transport: Transport = transport or _urllib_transport
        self.contact = contact or []
        self._jwk = account_jwk(account_key)
        self._directory: Optional[Dict[str, str]] = None
        self._nonce: Optional[str] = None
        self.kid: Optional[str] = None

    # -- low level
    def directory(self) -> Dict[str, str]:
        if self._directory is None:
            status, _headers, body = self.transport("GET", self.directory_url, None, None)
            if status != 200:
                raise AcmeError(f"ACME directory fetch failed ({status})")
            self._directory = json.loads(body.decode("utf-8"))
        return self._directory

    def _get_nonce(self) -> str:
        if self._nonce:
            nonce, self._nonce = self._nonce, None
            return nonce
        url = self.directory()["newNonce"]
        status, headers, _body = self.transport("HEAD", url, None, None)
        nonce = headers.get("replay-nonce")
        if not nonce:
            raise AcmeError(f"no Replay-Nonce from newNonce ({status})")
        return nonce

    def _post(self, url: str, payload: Optional[Any]) -> Tuple[int, Dict[str, str], bytes]:
        """Signed POST (or POST-as-GET when payload is None). Uses jwk before the
        account exists, kid afterwards, per RFC 8555 §6.2."""
        protected: Dict[str, Any] = {"alg": "ES256", "nonce": self._get_nonce(), "url": url}
        if self.kid:
            protected["kid"] = self.kid
        else:
            protected["jwk"] = self._jwk
        protected_b64 = _b64u(json.dumps(protected, separators=(",", ":")).encode("utf-8"))
        # POST-as-GET carries an *empty string* payload, not "null".
        payload_b64 = "" if payload is None else _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signature = _b64u(_es256_sign(self.account_key, f"{protected_b64}.{payload_b64}".encode("ascii")))
        body = json.dumps({"protected": protected_b64, "payload": payload_b64, "signature": signature}).encode("utf-8")
        status, headers, resp = self.transport("POST", url, body, {"Content-Type": "application/jose+json"})
        # Every ACME response hands back the next nonce; stash it to avoid an
        # extra newNonce round-trip on the following request.
        if headers.get("replay-nonce"):
            self._nonce = headers["replay-nonce"]
        return status, headers, resp

    @staticmethod
    def _json(body: bytes) -> Dict[str, Any]:
        return json.loads(body.decode("utf-8")) if body else {}

    def _check(self, status: int, body: bytes, ok: Tuple[int, ...], what: str) -> Dict[str, Any]:
        if status not in ok:
            detail = ""
            try:
                doc = self._json(body)
                detail = f": {doc.get('type', '')} {doc.get('detail', '')}".rstrip()
            except Exception:
                detail = f": {body[:200]!r}"
            raise AcmeError(f"{what} failed ({status}){detail}")
        return self._json(body)

    # -- account / order
    def new_account(self, agree_tos: bool = True) -> str:
        payload: Dict[str, Any] = {"termsOfServiceAgreed": bool(agree_tos)}
        if self.contact:
            payload["contact"] = self.contact
        status, headers, body = self._post(self.directory()["newAccount"], payload)
        self._check(status, body, (200, 201), "newAccount")
        self.kid = headers.get("location")
        if not self.kid:
            raise AcmeError("newAccount returned no account URL (Location)")
        return self.kid

    def new_order(self, domains: List[str]) -> Tuple[str, Dict[str, Any]]:
        payload = {"identifiers": [{"type": "dns", "value": d} for d in domains]}
        status, headers, body = self._post(self.directory()["newOrder"], payload)
        order = self._check(status, body, (201,), "newOrder")
        order_url = headers.get("location")
        if not order_url:
            raise AcmeError("newOrder returned no order URL (Location)")
        return order_url, order

    def get(self, url: str) -> Dict[str, Any]:
        status, _headers, body = self._post(url, None)  # POST-as-GET
        return self._check(status, body, (200,), f"GET {url}")

    def http01_challenge(self, authz: Dict[str, Any]) -> Dict[str, Any]:
        for ch in authz.get("challenges", []):
            if ch.get("type") == "http-01":
                return ch
        raise AcmeError("authorization offers no http-01 challenge")

    def answer_challenge(self, challenge_url: str) -> Dict[str, Any]:
        status, _headers, body = self._post(challenge_url, {})
        return self._check(status, body, (200,), "answer challenge")

    def poll_until(self, url: str, terminal: Tuple[str, ...], *, attempts: int = 30,
                   delay: float = 2.0, sleep: Callable[[float], None] = time.sleep) -> Dict[str, Any]:
        last: Dict[str, Any] = {}
        for i in range(attempts):
            last = self.get(url)
            st = last.get("status")
            if st in terminal:
                return last
            if st == "invalid":
                raise AcmeError(f"resource {url} became invalid: {json.dumps(last)[:300]}")
            if i < attempts - 1:
                sleep(delay)
        raise AcmeError(f"timed out polling {url}; last status {last.get('status')!r}")

    def finalize(self, finalize_url: str, csr_der: bytes) -> Dict[str, Any]:
        status, _headers, body = self._post(finalize_url, {"csr": _b64u(csr_der)})
        return self._check(status, body, (200,), "finalize")

    def download_certificate(self, cert_url: str) -> bytes:
        status, _headers, body = self._post(cert_url, None)  # POST-as-GET
        # The body is a PEM chain, not JSON, so check the status directly rather than
        # through _check.
        if status != 200:
            raise AcmeError(f"download certificate failed ({status})")
        return body


# Certificate key + CSR
def generate_cert_key(path: Path) -> rsa.RSAPrivateKey:
    """Create+persist (0600) the RSA-2048 key the issued cert will bind to.
    Reused across renewals so the served key is stable.

    First-writer-wins when the file is absent (see
    _publish_private_key_first_writer_wins for why: the CSR is built from the
    key the caller holds, so losing this race could otherwise produce a
    certificate bound to a key that is no longer on disk).

    A file that exists but does not load as an RSA key is still deliberately
    REPLACED, preserving the previous behaviour -- that is the recovery path
    for a truncated or foreign key file, and turning it into a hard failure
    would leave an operator with no way forward short of deleting the file by
    hand.
    """
    path = Path(path)
    # Captured BEFORE generating: re-checking path.exists() afterwards cannot tell
    # "already there and unusable" apart from "another writer created it while we
    # were generating", and treating the second as the first would let a loser
    # overwrite the winner's key.
    existed_before_generating = path.exists()
    existing = _load_cert_key_or_none(path)
    if existing is not None:
        return existing
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption())
    if existed_before_generating:
        # Present but would not load (truncated or foreign key file): replace it.
        _LOG.warning("Replacing unusable certificate key at %s with a freshly generated one", path)
        _publish_private_key_restricted(path, pem)
        return key
    if _publish_private_key_first_writer_wins(path, pem):
        return key
    winner = _load_cert_key_or_none(path)
    if winner is None:
        raise AcmeError(
            f"certificate key at {path} was created by another writer but cannot be loaded as an "
            "RSA key -- refusing to overwrite a key another process may already have built a CSR from"
        )
    _LOG.debug("Another writer created the certificate key at %s first; using it", path)
    return winner


def _load_cert_key_or_none(path: Path):
    """The persisted RSA cert key, or None if absent or not loadable as one."""
    if not path.exists():
        return None
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except Exception as exc:  # noqa: BLE001
        _LOG.warning("Certificate key at %s could not be loaded (%s)", path, exc)
        return None
    return key if isinstance(key, rsa.RSAPrivateKey) else None



def build_csr(key: rsa.RSAPrivateKey, domains: List[str]) -> bytes:
    """DER-encoded CSR: CN = first domain, SAN = every domain."""
    if not domains:
        raise AcmeError("at least one domain is required for a CSR")
    builder = (x509.CertificateSigningRequestBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domains[0])]))
               .add_extension(x509.SubjectAlternativeName([x509.DNSName(d) for d in domains]), critical=False))
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


# HTTP-01 challenge responder
def write_http01_token(challenge_dir: Path, token: str, authorization: str) -> Path:
    """Persist the key authorization so the :80 responder can serve it.

    The token is chosen by the CA and becomes a file name, and the challenge
    directory sits in the data directory, which other code running as the
    same account can write. So the name is checked against the only alphabet
    RFC 8555 section 8.3 allows (base64url), and the file is never opened by
    its final name: an existing entry there -- including a symlink planted to
    point somewhere else -- would otherwise be followed and overwritten. The
    content goes into a fresh, randomly named file created with O_EXCL and
    O_NOFOLLOW, which is then renamed over the final name. rename() replaces a
    symlink itself rather than its target.
    """
    challenge_dir = Path(challenge_dir)
    challenge_dir.mkdir(parents=True, exist_ok=True)
    if not isinstance(token, str) or not _HTTP01_TOKEN_RE.fullmatch(token):
        raise AcmeError(f"refusing to write challenge token that is not base64url: {token!r}")
    final = challenge_dir / token
    # The leading dot and the '.' separators keep the temp name outside the
    # base64url alphabet, so it can never collide with a real token.
    tmp = challenge_dir / f".{token}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(tmp), flags, 0o644)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(authorization.encode("ascii"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp), str(final))
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return final


def make_http01_server(challenge_dir: Path, bind: str = "0.0.0.0", port: int = 80):
    """A tiny HTTP server that answers only /.well-known/acme-challenge/<token>
    from ``challenge_dir`` and 404s everything else. Caller starts it in a thread
    for the duration of provisioning and shuts it down after."""
    import http.server

    challenge_root = Path(challenge_dir).resolve()

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            prefix = "/.well-known/acme-challenge/"
            if not self.path.startswith(prefix):
                self.send_error(404)
                return
            token = self.path[len(prefix):].split("?", 1)[0]
            target = (challenge_root / token).resolve()
            # Path-traversal guard: the resolved file must stay under the root.
            if challenge_root not in target.parents or not target.is_file():
                self.send_error(404)
                return
            data = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args):  # silence default stderr logging
            return

    return http.server.ThreadingHTTPServer((bind, port), _Handler)


def _write_file_atomically(path: Path, data: bytes, mode: int) -> None:
    """Write onto an existing file via a temp-file + fsync + os.replace(),
    never in place. os.replace() is atomic, so a reader only ever sees the
    fully-old or fully-new content; the fsync before the rename guards against
    a crash losing the new file's data before the rename lands.
    """
    path = Path(path)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        fd = os.open(str(tmp), os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        os.replace(str(tmp), str(path))
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    try:
        path.chmod(mode)
    except (PermissionError, NotImplementedError):
        pass


# Cert inspection / renewal decision
def certificate_not_after(cert_path: Path):
    """UTC-aware notAfter of the leaf cert in a PEM (fullchain) file, or None.

    Returns None rather than raising, deliberately and unchanged:
    certificate_needs_renewal() below treats None as "renew", which is the
    fail-safe direction, and three other callers rely on the same contract.

    What changed is that the reason is no longer thrown away. Every failure
    mode collapsed into the same bare None, so "no certificate yet" was
    indistinguishable from "the file is there but unreadable" or "it is
    there and corrupt". An operator saw a status of "None" and a renewal
    loop that kept deciding to renew, with nothing anywhere saying why --
    and a permissions problem would have looked exactly like a first run.
    Logged at WARNING for the same reason f65 took the backup self-exclusion
    failure off the silent path.

    A missing file is logged at DEBUG instead: that is the ordinary
    pre-issuance state, not a problem, and warning about it on every poll
    would train an operator to ignore the warning that matters.
    """
    import datetime as _dt

    path = Path(cert_path)
    try:
        pem = path.read_bytes()
    except FileNotFoundError:
        _LOG.debug("No certificate at %s yet (not issued), treating as renewable", path)
        return None
    except OSError as exc:
        _LOG.warning("Could not read certificate %s (%s) -- treating it as needing renewal", path, exc)
        return None
    try:
        cert = x509.load_pem_x509_certificate(pem)
        return cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else \
            cert.not_valid_after.replace(tzinfo=_dt.timezone.utc)
    except Exception as exc:  # noqa: BLE001 -- any parse failure is still "renew"
        _LOG.warning(
            "Certificate %s could not be parsed (%s: %s) -- treating it as needing renewal",
            path, type(exc).__name__, exc,
        )
        return None


def certificate_needs_renewal(cert_path: Path, renew_before_days: int = DEFAULT_RENEW_BEFORE_DAYS,
                              now=None) -> bool:
    """True if the cert is missing, unreadable, or expires within the window."""
    import datetime as _dt
    now = now or _dt.datetime.now(_dt.timezone.utc)
    na = certificate_not_after(cert_path)
    if na is None:
        return True
    return na - now <= _dt.timedelta(days=renew_before_days)


# High-level orchestration
def obtain_certificate(*, directory_url: str, account_key_path: Path, cert_dir: Path,
                       domains: List[str], contact_email: Optional[str] = None,
                       challenge_dir: Path, agree_tos: bool = True,
                       transport: Optional[Transport] = None,
                       sleep: Callable[[float], None] = time.sleep) -> Dict[str, Any]:
    """Run one full ACME HTTP-01 order and write fullchain.pem + privkey.pem.

    The caller is responsible for serving ``challenge_dir`` on :80 for the
    domain(s) (see ``make_http01_server``); this function writes each token file
    into ``challenge_dir`` before asking the CA to validate. Returns a summary
    dict; raises ``AcmeError`` on any protocol failure.
    """
    if not domains:
        raise AcmeError("obtain_certificate requires at least one domain")
    cert_dir = Path(cert_dir)
    cert_dir.mkdir(parents=True, exist_ok=True)

    account_key = load_or_create_account_key(Path(account_key_path))
    contact = [f"mailto:{contact_email}"] if contact_email else []
    client = AcmeClient(directory_url, account_key, transport=transport, contact=contact)
    client.new_account(agree_tos=agree_tos)

    order_url, order = client.new_order(domains)
    jwk = account_jwk(account_key)

    for authz_url in order.get("authorizations", []):
        authz = client.get(authz_url)
        if authz.get("status") == "valid":
            continue  # already authorized (reused within account validity)
        ch = client.http01_challenge(authz)
        auth_value = key_authorization(ch["token"], jwk)
        write_http01_token(challenge_dir, ch["token"], auth_value)
        client.answer_challenge(ch["url"])
        client.poll_until(authz_url, ("valid",), sleep=sleep)

    cert_key = generate_cert_key(cert_dir / "privkey.pem")
    csr_der = build_csr(cert_key, domains)
    client.finalize(order["finalize"], csr_der)
    final_order = client.poll_until(order_url, ("valid",), sleep=sleep)
    cert_pem = client.download_certificate(final_order["certificate"])

    fullchain = cert_dir / "fullchain.pem"
    _write_file_atomically(fullchain, cert_pem, 0o644)

    return {
        "domains": domains,
        "certificate": str(fullchain),
        "private_key": str(cert_dir / "privkey.pem"),
        "not_after": str(certificate_not_after(fullchain)),
        "account_url": client.kid,
    }
