#!/usr/bin/env python3
"""EndpointOps Standard Agent v19.26.08.1.1 for macOS."""
from __future__ import annotations
import base64, fcntl, hashlib, hmac, http.client, ipaddress, json, os, platform, plistlib, re, secrets, shutil, socket, ssl, subprocess, sys, tempfile, time, urllib.parse, urllib.request, uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

# --- Server-cert pinning ---
# With a PinnedServerCertSha256 (self-signed server) the agent trusts exactly
# that cert instead of skipping TLS validation; with no pin (Let's Encrypt/CA)
# it validates normally.
def _pinned_opener(pin):
    class _Conn(http.client.HTTPSConnection):
        def connect(self):
            sock = socket.create_connection((self.host, self.port), self.timeout)
            self.sock = ssl._create_unverified_context().wrap_socket(sock, server_hostname=self.host)
            der = self.sock.getpeercert(binary_form=True)
            got = hashlib.sha256(der).hexdigest() if der else ''
            if got != pin:
                try: self.sock.close()
                except Exception: pass
                raise ssl.SSLError('EndpointOps: server certificate pin mismatch; refusing to trust this server')
    class _H(urllib.request.HTTPSHandler):
        def https_open(self, r): return self.do_open(_Conn, r)
    return urllib.request.build_opener(_H)

def _agent_open(cfg, req, timeout=90):
    pin = str(cfg.get('PinnedServerCertSha256') or '').strip().lower()
    if pin:
        return _pinned_opener(pin).open(req, timeout=timeout)
    if cfg.get('AllowSelfSignedCertificate'):
        # AllowSelfSignedCertificate without a pin is refused rather than falling
        # back to an unverified context. The enrollment package normally includes
        # the pin, so reaching this usually means it was cleared from local config.
        raise ssl.SSLError(
            'EndpointOps: AllowSelfSignedCertificate is set but no PinnedServerCertSha256 is configured -- '
            'refusing to trust an unverified certificate with no pin. Re-fetch the enrollment package '
            '(it includes the correct pin) or set PinnedServerCertSha256 manually.'
        )
    return urlopen(req, timeout=timeout)

# --- Agent<->API mTLS ---
# Additive, opt-in: only used when the server has issued this agent a client
# certificate (ClientCertificatePem/ClientCertificatePrivateKeyPem, present
# once RequireClientCertificate=true on the server) AND advertised
# AgentMtlsPort. The private key is written to a 0600 temp file only for the
# duration of one connection, never left on disk outside the encrypted
# AgentSecret-style blob in the config file -- see save_agent_config().
def _mtls_opener(cfg):
    cert_pem = str(cfg.get('ClientCertificatePem') or '')
    key_pem = str(cfg.get('ClientCertificatePrivateKeyPem') or '')
    pin = str(cfg.get('PinnedServerCertSha256') or '').strip().lower()
    if not pin and cfg.get('AllowSelfSignedCertificate'):
        # Same refusal as _agent_open(): AllowSelfSignedCertificate without a pin is not trusted.
        raise ssl.SSLError(
            'EndpointOps: AllowSelfSignedCertificate is set but no PinnedServerCertSha256 is configured -- '
            'refusing to trust an unverified certificate with no pin on the mTLS listener. Re-fetch the '
            'enrollment package (it includes the correct pin) or set PinnedServerCertSha256 manually.'
        )
    cert_fd, cert_path = tempfile.mkstemp(prefix='eops-mtls-cert-', suffix='.pem')
    key_fd, key_path = tempfile.mkstemp(prefix='eops-mtls-key-', suffix='.pem')
    try:
        os.write(cert_fd, cert_pem.encode('utf-8')); os.close(cert_fd)
        os.write(key_fd, key_pem.encode('utf-8')); os.close(key_fd)
        os.chmod(key_path, 0o600)
        # A pin is its own trust mechanism (exact-cert match, same as
        # _pinned_opener() above) so an unverified context is fine there; with
        # no pin, only the not-self-signed case reaches this point (the
        # self-signed-without-pin case was already refused above), so fall
        # back to real CA validation instead of silently trusting anything.
        ctx = ssl._create_unverified_context() if pin else ssl.create_default_context()
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)

        class _Conn(http.client.HTTPSConnection):
            def connect(self):
                sock = socket.create_connection((self.host, self.port), self.timeout)
                self.sock = ctx.wrap_socket(sock, server_hostname=self.host)
                if pin:
                    der = self.sock.getpeercert(binary_form=True)
                    got = hashlib.sha256(der).hexdigest() if der else ''
                    if got != pin:
                        try: self.sock.close()
                        except Exception: pass
                        raise ssl.SSLError('EndpointOps: server certificate pin mismatch on mTLS listener; refusing to trust this server')

        class _H(urllib.request.HTTPSHandler):
            def https_open(self, r): return self.do_open(_Conn, r)
        opener = urllib.request.build_opener(_H)
        return opener, cert_path, key_path
    except Exception:
        try: os.unlink(cert_path)
        except Exception: pass
        try: os.unlink(key_path)
        except Exception: pass
        raise

def _mtls_url(cfg, path):
    port = cfg.get('AgentMtlsPort')
    if not port:
        return None
    host = urllib.parse.urlparse(cfg['ServerUrl']).hostname
    if not host:
        return None
    # A server-sent port that is not a plain number falls back to the plain
    # endpoint instead of failing every authenticated call.
    try:
        port_num = int(str(port).strip())
    except (TypeError, ValueError):
        return None
    if not 1 <= port_num <= 65535:
        return None
    return f'https://{host}:{port_num}{path}'

VERSION = '26.12.22'
CONFIG_PATH = Path(sys.argv[1] if len(sys.argv) > 1 else '/Library/Preferences/com.endpointops.standard.agent.json')
# Modes: Checkin (default, the full cycle; a launchd job with no --mode runs
# this), PolicyCheck (frequent, read-only "has anything changed?" probe),
# Telemetry (infrequent hardware/software inventory send). --mode is a flag
# appended after the positional config-path argument and parsed from sys.argv.
def _parse_agent_mode():
    mode = 'checkin'
    args = sys.argv[1:]
    for i, arg in enumerate(args):
        if arg == '--mode' and i + 1 < len(args):
            mode = args[i + 1]
        elif arg.startswith('--mode='):
            mode = arg.split('=', 1)[1]
    return mode if mode in ('checkin', 'policy-check', 'telemetry') else 'checkin'
AGENT_MODE = _parse_agent_mode()
UPDATE_SIGNATURE_ALGORITHM = 'rsa-pkcs1v15-sha256'
UPDATE_SIGNATURE_CANONICALIZATION = 'json-sort-keys-no-whitespace-v1'

def now(): return datetime.now(timezone.utc).isoformat().replace('+00:00','Z')
def read_json(path, default):
    try: return json.loads(path.read_text(encoding='utf-8')) if path.exists() else default
    except Exception: return default

def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2)+'\n', encoding='utf-8')
    try: os.chmod(path, 0o600)
    except Exception: pass

# AgentSecret at-rest encryption: a same-host mitigation for partial
# disclosure of the config file (support bundle, partial backup, stolen
# disk), not a defense against a fully compromised endpoint, since this
# agent runs as a root LaunchDaemon and could decrypt its own key. A random
# key is auto-generated on first use and stored in a separate, more
# restrictive sibling directory from the config file.
#
# AES-256-CBC runs natively via the `cryptography` package rather than the
# openssl CLI, whose -K/-iv options only accept the key as a command-line
# argument and would expose it via `ps` for the process lifetime. The
# ciphertext is byte-for-byte what `openssl enc -aes-256-cbc -nosalt` makes.
#
# `cryptography` is required and there is no openssl fallback, because a
# fallback would put the key back on argv. The installer pip-installs it;
# without it the agent fails with an actionable message.
AGENT_SECRET_KEY_PATH = Path('/Library/Application Support/EndpointOpsStandardPrivileged/agent-secret.key')
# Keyed on AGENT_MODE so the three tiers never serialise behind each other:
# a slow Checkin run must not make the PolicyCheck tier wait.
RUN_LOCK_PATH = Path(f'/Library/Application Support/EndpointOpsStandardPrivileged/agent-run.{AGENT_MODE}.lock')
_RUN_LOCK_HANDLE = None
_RUN_LOCK_HANDLES = []
def acquire_single_instance_lock(mode=None):
    """Refuse to start a second concurrent run: overlapping runs would race in
    self_update() and fight over brew's own locks.

    Returns True when this process holds the lock, False when another run does.
    The handle is kept in a module global on purpose: closing it would release the
    lock, so it has to outlive this function for the process's whole lifetime."""
    global _RUN_LOCK_HANDLE
    lock_path = RUN_LOCK_PATH if mode is None else RUN_LOCK_PATH.with_name(f'agent-run.{mode}.lock')
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        handle = os.fdopen(os.open(str(lock_path), os.O_CREAT | os.O_WRONLY, 0o600), 'w')
    except Exception:
        # If the lock cannot be created at all, run rather than block the agent
        # entirely -- an endpoint that never checks in is worse than one that
        # occasionally overlaps.
        return True
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return False
    # A second lock (PolicyCheck escalating into a Checkin) must not drop the
    # first, so every handle is kept alive for the process's lifetime.
    _RUN_LOCK_HANDLES.append(handle)
    _RUN_LOCK_HANDLE = handle
    return True
# Created with O_CREAT|O_EXCL|O_WRONLY at 0o400 rather than written and then
# chmod'd, so the master key protecting AgentSecret and
# ClientCertificatePrivateKeyPem is never readable at the process umask.
#
# O_EXCL also makes this a first-writer-wins claim: two processes racing here
# would otherwise generate different keys and leave secrets undecryptable. A
# loser reads back the winner's key.
def _agent_secret_key():
    AGENT_SECRET_KEY_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not AGENT_SECRET_KEY_PATH.exists():
        try:
            fd = os.open(str(AGENT_SECRET_KEY_PATH), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o400)
        except FileExistsError:
            pass  # another process won the race; its key is the one on disk
        else:
            try:
                os.write(fd, secrets.token_hex(32).encode('utf-8'))
            finally:
                os.close(fd)
    return bytes.fromhex(AGENT_SECRET_KEY_PATH.read_text(encoding='utf-8').strip())
def _aes_cbc_pkcs7_encrypt_native(aes_key, iv, plaintext_bytes):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding as sym_padding
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext_bytes) + padder.finalize()
    encryptor = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()
def _aes_cbc_pkcs7_decrypt_native(aes_key, iv, ciphertext_bytes):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding as sym_padding
    decryptor = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext_bytes) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()
_CRYPTOGRAPHY_REQUIRED_MESSAGE = (
    "The 'cryptography' package is required to encrypt or decrypt this agent's "
    "at-rest secrets. Install it with: sudo pip3 install cryptography "
    "(the installer does this, so this endpoint was most likely set up before "
    "that became part of it, or had the package removed afterwards)."
)
def _aes_cbc_encrypt(aes_key, iv, plaintext_bytes):
    try:
        return _aes_cbc_pkcs7_encrypt_native(aes_key, iv, plaintext_bytes)
    except ImportError as exc:
        raise RuntimeError(_CRYPTOGRAPHY_REQUIRED_MESSAGE) from exc
def _aes_cbc_decrypt(aes_key, iv, ciphertext_bytes):
    try:
        return _aes_cbc_pkcs7_decrypt_native(aes_key, iv, ciphertext_bytes)
    except ImportError as exc:
        raise RuntimeError(_CRYPTOGRAPHY_REQUIRED_MESSAGE) from exc
def _encrypt_agent_secret(plaintext):
    if not plaintext: return ''
    key = _agent_secret_key()
    aes_key = hmac.new(key, b'aes', hashlib.sha256).digest()
    mac_key = hmac.new(key, b'mac', hashlib.sha256).digest()
    iv = secrets.token_bytes(16)
    ciphertext = base64.b64encode(_aes_cbc_encrypt(aes_key, iv, plaintext.encode('utf-8')))
    tag = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).hexdigest()
    return f'{iv.hex()}:{ciphertext.decode("ascii")}:{tag}'
def _decrypt_agent_secret(blob):
    try:
        iv_hex, ciphertext_b64, tag = blob.split(':', 2)
        key = _agent_secret_key()
        aes_key = hmac.new(key, b'aes', hashlib.sha256).digest()
        mac_key = hmac.new(key, b'mac', hashlib.sha256).digest()
        iv = bytes.fromhex(iv_hex)
        ciphertext = ciphertext_b64.encode('ascii')
        expected_tag = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_tag, tag): return ''
        plaintext = _aes_cbc_decrypt(aes_key, iv, base64.b64decode(ciphertext))
        return plaintext.decode('utf-8')
    except Exception:
        return ''
def load_agent_config():
    cfg = read_json(CONFIG_PATH, {})
    enc = cfg.get('AgentSecretEnc')
    if enc:
        cfg['AgentSecret'] = _decrypt_agent_secret(enc)
    # Else: no AgentSecretEnc yet -- either unenrolled, or a pre-upgrade
    # config still carrying a legacy plaintext AgentSecret, used as-is and
    # encrypted automatically on the next save_agent_config() call.
    key_enc = cfg.get('ClientCertificatePrivateKeyEnc')
    if key_enc:
        # Same custody mechanism as AgentSecret: the private key never sits in
        # the config file in plain text, only decrypted into memory for a run.
        cfg['ClientCertificatePrivateKeyPem'] = _decrypt_agent_secret(key_enc)
    return cfg
def save_agent_config(cfg):
    to_write = dict(cfg)
    secret = to_write.pop('AgentSecret', None)
    if secret:
        to_write['AgentSecretEnc'] = _encrypt_agent_secret(secret)
    key_pem = to_write.pop('ClientCertificatePrivateKeyPem', None)
    if key_pem:
        to_write['ClientCertificatePrivateKeyEnc'] = _encrypt_agent_secret(key_pem)
    write_json(CONFIG_PATH, to_write)

def probe_server_url(cfg, url, timeout=15):
    """Can this endpoint establish a trusted connection to `url` right now?

    A TLS handshake rather than an API call: what breaks is trust, every
    agent-facing route needs
    credentials that must not be replayed onto a host not yet verified, and a
    handshake works against any server version. It applies exactly the policy
    _agent_open() applies to a real connection -- the pin when there is one,
    refusal for AllowSelfSignedCertificate without one, the system trust store
    and hostname check otherwise -- so a URL that passes here is one this
    agent can actually use.

    Returns (ok, reason); reason is '' on success.
    """
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(str(url or '').strip())
        host, port = parts.hostname, parts.port
    except Exception:
        return (False, 'not a valid absolute URL')
    if parts.scheme not in ('https', 'http') or not host:
        return (False, f"not a usable server URL: '{url}'")
    port = port or (443 if parts.scheme == 'https' else 80)
    try:
        sock = socket.create_connection((host, port), timeout)
    except Exception as exc:
        return (False, f'could not connect to {host}:{port} ({exc})')
    try:
        if parts.scheme == 'http':
            return (True, '')
        pin = str(cfg.get('PinnedServerCertSha256') or '').strip().lower()
        if pin:
            tls = ssl._create_unverified_context().wrap_socket(sock, server_hostname=host)
            der = tls.getpeercert(binary_form=True)
            got = hashlib.sha256(der).hexdigest() if der else ''
            if got != pin:
                return (False, 'the server certificate does not match the pinned certificate')
            return (True, '')
        if cfg.get('AllowSelfSignedCertificate'):
            return (False, 'AllowSelfSignedCertificate is set with no pin; refusing an unverified certificate')
        ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        return (True, '')
    except Exception as exc:
        return (False, str(exc))
    finally:
        try:
            sock.close()
        except Exception:
            pass

# How many runs in a row must fail to reach the current server before this
# agent tries going back to the one it used before. Three, so a server that is
# merely restarting -- or down for an hour -- never triggers it.
SERVER_URL_FALLBACK_AFTER = 3


def note_server_url_unreachable(cfg):
    cfg['ServerUrlConsecutiveFailures'] = int(cfg.get('ServerUrlConsecutiveFailures') or 0) + 1


def note_server_url_reached(cfg):
    """Reset the streak. Returns True when there was one, so the caller saves."""
    if int(cfg.get('ServerUrlConsecutiveFailures') or 0):
        cfg['ServerUrlConsecutiveFailures'] = 0
        return True
    return False


def maybe_fall_back_server_url(cfg):
    """Go back to the previous server, but only when it is clearly the right call.

    sync_server_url() proves a new address works before switching to it, but
    cannot foresee the new server failing LATER, which is what PreviousServerUrl is kept for.

    Two conditions, both required. The current server has failed
    SERVER_URL_FALLBACK_AFTER runs in a row, so an ordinary outage or restart
    never moves the fleet. And the previous server passes the same probe a
    migration has to pass, so the agent never trades a server that is down for
    one that is also down. Falling back to plain http from https is refused
    for the same reason sync_server_url() refuses that downgrade.

    The abandoned address becomes PreviousServerUrl, so the decision is
    reversible by the same rule if the outage turns out to be the other way
    round. That cannot flap on a blip: switching either way needs three
    straight failures AND a clean handshake to the alternative.

    Returns (changed, from_url, to_url), the shape sync_server_url() returns,
    so the switch is reported to the server like any other ServerUrl change.
    """
    failures = int(cfg.get('ServerUrlConsecutiveFailures') or 0)
    previous = str(cfg.get('PreviousServerUrl') or '').strip().rstrip('/')
    current = str(cfg.get('ServerUrl') or '').strip().rstrip('/')
    if failures < SERVER_URL_FALLBACK_AFTER or not previous or previous.lower() == current.lower():
        return (False, '', '')
    if current.lower().startswith('https://') and not previous.lower().startswith('https://'):
        print(f"WARNING: not falling back from '{current}' to '{previous}': refusing to downgrade from https.",
              file=sys.stderr)
        return (False, '', '')
    ok, reason = probe_server_url(cfg, previous)
    if not ok:
        print(f"WARNING: '{current}' has failed {failures} runs in a row, but the previous server "
              f"'{previous}' is not reachable either ({reason}). Staying on '{current}'.", file=sys.stderr)
        return (False, '', '')
    print(f"WARNING: '{current}' failed {failures} runs in a row; the previous server '{previous}' "
          f"passed a trusted connection check, so this endpoint is switching back to it.", file=sys.stderr)
    cfg['ServerUrl'] = previous
    cfg['PreviousServerUrl'] = current
    cfg['ServerUrlConsecutiveFailures'] = 0
    return (True, current, previous)


def sync_server_url(cfg, resp):
    # Returns (changed, old_url, new_url) so the caller can report ServerUrlChanged back to the server.
    if not isinstance(resp, dict): return (False, '', '')
    new_url = str(resp.get('ServerUrl') or '').strip().rstrip('/')
    if not new_url: return (False, '', '')
    old_url = str(cfg.get('ServerUrl') or '').rstrip('/')
    if new_url.lower() == old_url.lower(): return (False, '', '')
    if old_url.lower().startswith('https://') and not new_url.lower().startswith('https://'):
        print(f"WARNING: ignoring server-directed ServerUrl change from '{old_url}' to '{new_url}': refusing to downgrade from https to a non-https URL.", file=sys.stderr)
        return (False, '', '')
    # Prove the new URL before committing to it: an unreachable URL would strand
    # the endpoint, whereas staying on the old one keeps it reachable so a
    # corrected value can be delivered later.
    ok, reason = probe_server_url(cfg, new_url)
    if not ok:
        print(f"WARNING: refusing the server-directed ServerUrl change from '{old_url}' to '{new_url}': "
              f"this endpoint cannot establish a trusted connection to it ({reason}). Staying on '{old_url}'.",
              file=sys.stderr)
        return (False, '', '')
    print(f"WARNING: Server URL changed by console instruction: '{old_url}' -> '{new_url}' "
          "(reachability verified before applying)", file=sys.stderr)
    # Last known good server URL.
    if old_url:
        cfg['PreviousServerUrl'] = old_url
    cfg['ServerUrl'] = new_url
    return (True, old_url, new_url)

def sync_policy_snapshot(cfg, family, value):
    # Generalizes sync_server_url()'s change-detection and report-back to the other
    # server-wins policy families (SoftwareInventory/ServiceChecks/ComplianceProducts/
    # TrayCompanion/UpdateProxyCache). The last-applied snapshot is cached in cfg
    # (saved by the caller) purely for change detection.
    if not isinstance(value, dict):
        return (False, None, None)
    cache = cfg.get('LastAppliedPolicy')
    if not isinstance(cache, dict):
        cache = {}
    previous = cache.get(family)
    changed = isinstance(previous, dict) and previous != value
    cache[family] = value
    cfg['LastAppliedPolicy'] = cache
    return (changed, previous, value)

def run(cmd, timeout=20):
    try: return subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True, timeout=timeout).strip()
    except Exception: return ''

class ServerRefused(Exception):
    """The server returned an HTTP error for an agent request. Carries the status
    code and the server's JSON `error` message so callers can distinguish an
    authorization refusal (revoked/retired -> decommissioned) from a transient
    fault, instead of every failure surfacing as an unhandled urllib traceback."""
    def __init__(self, status, message, structured=True):
        super().__init__(f'HTTP {status}: {message}'); self.status = status; self.message = message
        # structured=False means the body was not EndpointOps JSON at all (a
        # Cloudflare block page, a proxy, a firewall), so it says nothing about
        # this endpoint's credentials or enrolment token.
        self.structured = structured

def refusal_from_http_error(e):
    """Build a ServerRefused from an HTTPError, keeping the real reason. A JSON
    body carries the server's own `error` text. Anything else (for example
    Cloudflare's plain "error code: 1010") keeps the status and the body and
    names the likely cause."""
    code = getattr(e, 'code', 0)
    raw = ''
    try: raw = e.read().decode('utf-8', 'replace').strip()
    except Exception: raw = ''
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return ServerRefused(code, str(parsed.get('error') or '') or getattr(e, 'reason', '') or 'request refused', True)
    except Exception:
        pass
    snippet = ' '.join(raw.split())[:200]
    text = f'the reply was not from EndpointOps (it was not JSON): "{snippet}"' if snippet else 'the reply had no body'
    if re.search(r'error code:\s*1010\b', raw, re.I):
        text += (' -- Cloudflare error 1010 (blocked browser signature): Cloudflare in front of the server blocked this '
                 "agent's request before it reached EndpointOps. Add a Cloudflare skip rule for /api/agent/* "
                 '(or allow this agent\'s User-Agent), then run the agent again.')
    elif re.search(r'error code:\s*\d{4}', raw, re.I) or 'cloudflare' in raw.lower():
        text += ' -- this looks like a Cloudflare block page: check the Cloudflare security events for this endpoint\'s address.'
    else:
        text += ' -- a proxy, firewall or load balancer between this endpoint and the server may be answering instead of the server.'
    return ServerRefused(code, text, False)

def exit_if_decommissioned(exc, enrolled=True):
    """A revoked/retired endpoint is an expected terminal state, not a fault: log
    it and exit 0 so launchd/systemd doesn't mark the run failed.

    `enrolled` is what makes that valid. An endpoint that has never
    been issued an AgentId cannot have been decommissioned -- a 401/403 there
    is the enrolment itself being refused (an expired, unknown or used-up
    token), which is a hard install failure and exits non-zero.
    """
    msg = (getattr(exc, 'message', '') or '').lower()
    structured = getattr(exc, 'structured', True)
    if isinstance(exc, ServerRefused) and not structured:
        # Not an answer from EndpointOps, so not a decommission and not a token
        # refusal: say what came back and fail so the run is marked failed.
        what = 'enrolment' if not enrolled else 'check-in'
        raise SystemExit(f'EndpointOps Standard Agent: {what} failed with HTTP {exc.status}: {exc.message}')
    if enrolled and isinstance(exc, ServerRefused) and (exc.status in (401, 403) or 'revok' in msg or 'retire' in msg):
        if 'revok' in msg or 'retire' in msg:
            why = 'An administrator retired this endpoint or revoked its credentials.'
        elif 'invalid agent credentials' in msg:
            why = ("The server does not recognise this endpoint's credentials. Its record was most likely removed from "
                   'inventory (or its secret was replaced). It will not check in again; run a fresh enrolment package '
                   'from Core > Deploy Agents if it should be managed.')
        else:
            why = 'The server refused the request and gave the reason above.'
        print(f'EndpointOps Standard Agent: server refused check-in (HTTP {exc.status}: {exc.message}). {why} Exiting cleanly.', file=sys.stderr)
        raise SystemExit(0)
    if not enrolled and isinstance(exc, ServerRefused):
        if 'token' in msg:
            hint = ('  Generate a fresh enrolment package from Core > Deploy Agents and re-run the installer '
                    '(the reason above says why this token was refused).')
        elif 'retired' in msg:
            hint = ('  This machine is recognised by its machine ID, so a new hostname does not help. '
                    'An administrator must reactivate it in Core before it can enrol again.')
        else:
            hint = '  The server gave the reason above; nothing else about the enrolment token is assumed.'
        raise SystemExit(
            f'EndpointOps Standard Agent: the server refused this endpoint\'s enrolment (HTTP {exc.status}) -- {exc.message}\n' + hint
        )
    raise exc

def post(cfg, path, body, auth=False):
    data = json.dumps(body).encode('utf-8')
    # Explicit User-Agent: urllib's default is blocked by Cloudflare (error 1010).
    headers = {'Content-Type':'application/json', 'User-Agent':'EndpointOps-StandardAgent/' + VERSION}
    if auth:
        headers['X-Endpoint-Agent-Id'] = cfg.get('AgentId','')
        headers['X-Endpoint-Agent-Secret'] = cfg.get('AgentSecret','')
    # mTLS routing: only for authenticated agent calls, and only once the server has
    # issued this agent a client certificate. Everything else (including enroll,
    # which has no AgentId yet) uses the plain ServerUrl.
    mtls_url = _mtls_url(cfg, path) if (auth and cfg.get('ClientCertificatePem') and cfg.get('ClientCertificatePrivateKeyPem')) else None
    if mtls_url:
        cert_path = key_path = None
        try:
            opener, cert_path, key_path = _mtls_opener(cfg)
            with opener.open(Request(mtls_url, data=data, headers=headers, method='POST'), timeout=90) as r:
                return json.loads(r.read().decode('utf-8'))
        except HTTPError as e:
            # Falls back like any other mTLS failure instead of raising here: an HTTP
            # error from the mTLS listener must not reach ServerRefused and retire a
            # healthy endpoint over a transport problem.
            #
            # This does not weaken authorization: the plain endpoint applies the same
            # AgentSecret and Retired checks. Only the choice of transport falls back.
            detail = ''
            try: detail = str((json.loads(e.read().decode('utf-8')) or {}).get('error') or '')
            except Exception: detail = ''
            print(f'EndpointOps: mTLS check-in refused (HTTP {e.code}: {detail or getattr(e, "reason", "") or "request refused"}); falling back to the plain endpoint.', file=sys.stderr)
        except Exception as exc:
            # mTLS listener unreachable/misconfigured -- fall back to the
            # plain port rather than fail the whole check-in over an optional
            # hardening path; the AgentSecret check alone still authenticates.
            print(f'EndpointOps: mTLS check-in attempt failed ({exc}); falling back to the plain endpoint.', file=sys.stderr)
        finally:
            for p in (cert_path, key_path):
                if p:
                    try: os.unlink(p)
                    except Exception: pass
    url = cfg['ServerUrl'].rstrip('/') + path
    try:
        with _agent_open(cfg, Request(url, data=data, headers=headers, method='POST'), timeout=90) as r:
            return json.loads(r.read().decode('utf-8'))
    except HTTPError as e:
        refused = refusal_from_http_error(e)
        # Decommission handling lives here so every authenticated call gets the clean
        # exit instead of a traceback.
        #
        # Only for auth=True: enroll carries no AgentId yet, so a 403 there means a
        # bad or spent enrollment token and must surface as a real failure.
        if auth:
            exit_if_decommissioned(refused)
        raise refused
def get_bytes(cfg, path):
    url = cfg['ServerUrl'].rstrip('/') + path
    with _agent_open(cfg, Request(url, method='GET', headers={'User-Agent':'EndpointOps-StandardAgent/' + VERSION}), timeout=90) as r:
        return r.read()

def os_pretty():
    name = run(['/usr/bin/sw_vers','-productName']) or 'macOS'
    ver = run(['/usr/bin/sw_vers','-productVersion'])
    build = run(['/usr/bin/sw_vers','-buildVersion'])
    return ' '.join(x for x in (name, ver, f'({build})' if build else '') if x)

def machine_id():
    out = run(['/usr/sbin/ioreg','-rd1','-c','IOPlatformExpertDevice'])
    m = re.search(r'IOPlatformUUID"\s=\s"([^"]+)', out)
    return m.group(1) if m else ''

PKG_RECEIPTS_DIR = Path('/var/db/receipts')
def pkg_version(pkgids):
    # Reads the receipt plist in-process before falling back to a subprocess:
    # list_installed_software() calls this once per receipt, routinely hundreds,
    # and pkgutil has no bulk mode.
    for pkgid in pkgids:
        name = str(pkgid or '').strip()
        # Server-pushed policy names reach a root file read and pkgutil's argv.
        # Identifier characters only: no '/' (path escape) and no leading '-'
        # (read as an option).
        if not name or not _SAFE_MAC_IDENTIFIER.match(name):
            continue
        try:
            receipt = PKG_RECEIPTS_DIR / f'{name}.plist'
            if receipt.is_file():
                with receipt.open('rb') as handle:
                    version = str((plistlib.load(handle) or {}).get('PackageVersion') or '').strip()
                if version:
                    return version
        except Exception:
            pass  # unreadable or unexpected receipt -- ask pkgutil instead
        out = run(['/usr/sbin/pkgutil','--pkg-info',name])
        for line in out.splitlines():
            if line.lower().startswith('version:'):
                return line.split(':',1)[1].strip()
    return ''

_SAFE_MAC_IDENTIFIER = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._@:+-]*$')

def launchd_state(label):
    label = str(label or '').strip()
    if not label or not _SAFE_MAC_IDENTIFIER.match(label): return ''
    out = run(['/bin/launchctl','print','system/'+label], timeout=10)
    if out:
        if re.search(r'\bstate\s*=\s*running\b', out, re.I) or re.search(r'\bpid\s*=\s*\d+', out, re.I): return 'running'
        return 'loaded'
    out = run(['/bin/launchctl','list',label], timeout=10)
    return 'loaded' if out else 'not-found'

def safe_text(value, limit=256):
    text = re.sub(r'[\x00-\x1F]', ' ', str(value or '')).strip()
    text = re.sub(r'["\';|&<>`]', '', text)
    text = re.sub(r'\s{2,}', ' ', text)
    return text[:limit].strip()

def software_inventory_settings(cfg, server_settings=None):
    settings = {'Enabled': False, 'MaxItems': 2000, 'IncludePublisher': True}
    for src in (cfg.get('SoftwareInventory') if isinstance(cfg.get('SoftwareInventory'), dict) else None, server_settings if isinstance(server_settings, dict) else None):
        if not src: continue
        if 'Enabled' in src: settings['Enabled'] = bool(src.get('Enabled'))
        if 'CollectInstalledSoftware' in src: settings['Enabled'] = bool(src.get('CollectInstalledSoftware'))
        try: settings['MaxItems'] = int(src.get('MaxItems', settings['MaxItems']))
        except Exception: pass
        if 'IncludePublisher' in src: settings['IncludePublisher'] = bool(src.get('IncludePublisher'))
    settings['MaxItems'] = max(1, min(10000, int(settings.get('MaxItems') or 2000)))
    return settings

def list_installed_software(settings):
    if not settings or not settings.get('Enabled'): return []
    rows=[]; max_items=int(settings.get('MaxItems') or 2000); include_pub=bool(settings.get('IncludePublisher', True))
    out = run(['/usr/sbin/system_profiler','SPApplicationsDataType','-json'], timeout=90)
    try:
        data=json.loads(out or '{}')
        for app in data.get('SPApplicationsDataType') or []:
            name=safe_text(app.get('_name') or app.get('path') or '')
            if not name: continue
            row={'Name':name,'Version':safe_text(app.get('version') or '',128)}
            if include_pub: row['Publisher']=safe_text(app.get('obtained_from') or app.get('signed_by') or '')
            rows.append(row)
            if len(rows)>=max_items: return rows
    except Exception: pass
    out = run(['/usr/sbin/pkgutil','--pkgs'], timeout=30)
    for pkg in out.splitlines():
        pkg=safe_text(pkg)
        if not pkg: continue
        row={'Name':pkg,'Version':pkg_version([pkg])}
        if include_pub: row['Publisher']='pkgutil'
        rows.append(row)
        if len(rows)>=max_items: break
    return rows

# --- Update Proxy / Cache ---
# Self-contained: no sibling-module imports, as this is a single self-updating
# file. Settings arrive via the check-in response's UpdateProxyCache field.
UPDATE_PROXY_SELECTION_SIGNATURE_DOMAIN = "endpointops-proxy-select-v1"


class _ProxyCacheLog:
    """Minimal logger shim -- this file has no logging subsystem; warnings
    print to stderr, info stays silent to avoid noise on a normally-silent
    check-in run."""
    def info(self, msg): pass
    def warn(self, msg): print(f"WARNING: {msg}", file=sys.stderr)


def update_proxy_bool(value, default=False):
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "y", "enabled")


# Python's ip.is_reserved only covers 240.0.0.0/4, so the ranges below (IETF
# protocol assignments, documentation, benchmarking) are rejected explicitly;
# none is ever a legitimate destination.
_PROXY_EXTRA_DISALLOWED_IPV4_NETS = [
    ipaddress.ip_network("192.0.0.0/24"),    # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),    # TEST-NET-1 (documentation-only, never real)
    ipaddress.ip_network("198.18.0.0/15"),   # benchmarking
    ipaddress.ip_network("198.51.100.0/24"), # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
]


def _is_disallowed_proxy_destination_ip(ip_str):
    """A compromised (not merely rogue) trusted route-selection signer could
    otherwise point the fleet at a never-legitimate destination -- cloud
    metadata (link-local), loopback (pivot to a service on the endpoint's own
    box), multicast, or an IANA-reserved/documentation range
    Deliberately narrower than
    endpointops-proxy-cache-server.py's own _is_disallowed_destination_ip
    (which also rejects is_private): a site cache node's whole purpose is
    usually to sit on the local private LAN, so rejecting RFC1918 here would
    break the feature's primary real-world deployment shape, not just an
    attacker's redirect."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # can't parse it -> treat as disallowed, fail closed
    # IPv4-mapped addresses are unwrapped before the generic property checks:
    # every mapped address lives in ::/8, so is_reserved is True for all of them
    # (even ::ffff:8.8.8.8), and is_loopback is False for ::ffff:127.0.0.1, so
    # CPython's own ipv4_mapped delegation cannot be relied on.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        # The extra-ranges check below only applies to IPv4Address, so unwrap and
        # recurse explicitly (as the PowerShell agent's IsIPv4MappedToIPv6 handling
        # does) so the full check applies to the embedded IPv4 address.
        return _is_disallowed_proxy_destination_ip(str(ip.ipv4_mapped))
    # 6to4 (2002::/16) and Teredo (2001::/32) carry an IPv4 address inside an IPv6 one, and a tunnel relay can deliver
    # the connection to that embedded address, which the checks below never see. Nothing legitimate runs a cache node on
    # either range, so they are refused outright rather than unwrapped.
    if isinstance(ip, ipaddress.IPv6Address) and (ip in ipaddress.ip_network("2002::/16") or ip in ipaddress.ip_network("2001::/32")):
        return True
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    if isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in _PROXY_EXTRA_DISALLOWED_IPV4_NETS):
        return True
    return False


def update_proxy_url_allowed_resolved(url, allow_insecure=False):
    """Same validation as update_proxy_url_allowed(), but also returns the
    specific resolved IP that was actually checked.

    A caller that validates a URL here and then connects via a plain urlopen(req)
    lets the HTTP client resolve the hostname again, so a short-TTL DNS record can
    answer differently the second time and bypass the check. Callers that go on to
    connect must use the IP this function returns directly (see
    _ip_pinned_proxy_opener()), not let the HTTP client re-resolve the hostname."""
    if not url:
        return False, "blank URL", None
    try:
        parsed = urllib.parse.urlparse(str(url))
    except Exception as exc:
        return False, str(exc), None
    if not parsed.scheme or not parsed.netloc:
        return False, "not an absolute URL", None
    if parsed.scheme != "https" and not (allow_insecure and parsed.scheme == "http"):
        return False, "URL must be HTTPS unless lab insecure TLS is allowed", None
    hostname = parsed.hostname
    if not hostname:
        return False, "URL has no resolvable host", None
    try:
        addrinfo = socket.getaddrinfo(hostname, None)
    except Exception as exc:
        return False, f"could not resolve host: {exc}", None  # fail closed: can't verify -> reject
    if not addrinfo:
        return False, "host resolved to no addresses", None
    for entry in addrinfo:
        ip_str = entry[4][0]
        if _is_disallowed_proxy_destination_ip(ip_str):
            return False, f"resolved address is not allowed: {ip_str}", None
    return True, "OK", addrinfo[0][4][0]


def update_proxy_url_allowed(url, allow_insecure=False):
    ok, why, _resolved_ip = update_proxy_url_allowed_resolved(url, allow_insecure)
    return ok, why


class _NoRedirectProxyHandler(urllib.request.HTTPRedirectHandler):
    """Disables redirect-following entirely on a pinned-opener request.

    build_opener() only replaces the default handler for the matching scheme, so
    the opener from _ip_pinned_proxy_opener() still carries an unpinned default
    handler for the other scheme plus the normal HTTPRedirectHandler. A redirect
    to the other scheme would be followed through that handler and re-resolve the
    target's hostname independently. These are internal proxy-selection/health/
    mirror requests, so a redirect is never followed."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _normalize_tls_pin(pin):
    return re.sub(r"[^0-9a-f]", "", str(pin or "").lower())


def _registered_proxy_pin(cfg, url):
    """The certificate pin the server registered for the node at `url`'s origin, or ''. Taken from the registered node,
    never from a load-balancer response."""
    try:
        want = _proxy_origin(url)
        for node in ((cfg.get("UpdateProxyCache") or {}).get("ProxyServers") or []):
            if isinstance(node, dict) and str(node.get("Url") or "").strip() and _proxy_origin(node.get("Url")) == want:
                return _normalize_tls_pin(node.get("TlsPinSha256"))
    except Exception:
        pass
    return ""


def _ip_pinned_proxy_opener(hostname, resolved_ip, use_tls, pin_sha256=""):
    """Builds a urllib opener that connects directly to resolved_ip instead
    of letting the HTTP client independently re-resolve `hostname` at
    connect time -- see update_proxy_url_allowed_resolved()'s docstring for
    why. On the HTTPS path, server_hostname is still set to the original
    hostname so SNI and certificate-name validation behave exactly as they
    would for a normal (non-pinned) connection; full CA validation still
    applies (this is not certificate pinning, only destination-IP pinning).
    The Host header, set automatically by urllib from the Request's own URL,
    is unaffected either way. Never follows a redirect -- see
    _NoRedirectProxyHandler."""
    pin = _normalize_tls_pin(pin_sha256)
    if use_tls:
        class _Conn(http.client.HTTPSConnection):
            def connect(self):
                sock = socket.create_connection((resolved_ip, self.port), self.timeout)
                if not pin:
                    self.sock = ssl.create_default_context().wrap_socket(sock, server_hostname=hostname)
                    return
                # A registered node pins its exact certificate (same rule as the Windows agent): the pin replaces CA
                # validation, so a node with a private certificate works and any other certificate is refused.
                self.sock = ssl._create_unverified_context().wrap_socket(sock, server_hostname=hostname)
                der = self.sock.getpeercert(binary_form=True)
                if not der or hashlib.sha256(der).hexdigest() != pin:
                    try:
                        self.sock.close()
                    except Exception:
                        pass
                    raise ssl.SSLError("EndpointOps: proxy certificate does not match its registered pin; refusing the connection")
        class _H(urllib.request.HTTPSHandler):
            def https_open(self, r): return self.do_open(_Conn, r)
    else:
        class _Conn(http.client.HTTPConnection):
            def connect(self):
                self.sock = socket.create_connection((resolved_ip, self.port), self.timeout)
        class _H(urllib.request.HTTPHandler):
            def http_open(self, r): return self.do_open(_Conn, r)
    return urllib.request.build_opener(_H, _NoRedirectProxyHandler)


def update_proxy_join_url(base, path):
    if not path:
        return str(base).rstrip("/")
    return str(base).rstrip("/") + "/" + str(path).lstrip("/")


def update_proxy_endpoint_site(cfg):
    for key in ("Site", "EndpointSite", "Location", "Datacenter"):
        value = str(cfg.get(key) or "").strip()
        if value:
            return value
    return str(os.environ.get("ENDPOINTOPS_SITE") or os.environ.get("ENDPOINT_SITE") or "").strip()


def update_proxy_test_health(proxy, cfg, logger):
    u = cfg.get("UpdateProxyCache", {}) or {}
    sec = u.get("Security", {}) or {}
    allow_insecure = update_proxy_bool(sec.get("AllowInsecureProxyTls"), False)
    lb = u.get("LoadBalancer", {}) or {}
    failover = int(lb.get("FailoverAfterSeconds") or 15)
    url = proxy.get("HealthCheckUrl") or update_proxy_join_url(proxy.get("Url", ""), lb.get("HealthCheckPath") or "/health")
    ok, why, resolved_ip = update_proxy_url_allowed_resolved(url, allow_insecure)
    if not ok:
        return {"Healthy": False, "Reason": why, "LoadPercent": proxy.get("LoadPercent")}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "EndpointOps-StandardAgent/" + VERSION})
        parsed_url = urllib.parse.urlparse(url)
        opener = _ip_pinned_proxy_opener(parsed_url.hostname, resolved_ip, parsed_url.scheme == "https", proxy.get("TlsPinSha256"))
        with opener.open(req, timeout=max(1, min(failover, 60))) as resp:
            body = resp.read(1024 * 256)
            status = getattr(resp, "status", 200)
        data = {}
        try:
            data = json.loads(body.decode("utf-8", "replace"))
        except Exception:
            data = {}
        healthy = 200 <= int(status) < 300 and data.get("ok", True) is not False and str(data.get("status", "Healthy")).lower() not in ("unhealthy", "down", "failed")
        load = data.get("loadPercent", data.get("LoadPercent", proxy.get("LoadPercent")))
        return {"Healthy": healthy, "Reason": "HTTP " + str(status), "LoadPercent": load, "Raw": data}
    except Exception as exc:
        logger.warn(f"Proxy/cache health check failed for {proxy.get('Name') or proxy.get('Url')}: {exc}")
        return {"Healthy": False, "Reason": str(exc), "LoadPercent": proxy.get("LoadPercent")}


def select_static_update_proxy(cfg, logger):
    u = cfg.get("UpdateProxyCache", {}) or {}
    endpoint_site = update_proxy_endpoint_site(cfg)
    lb = u.get("LoadBalancer", {}) or {}
    allow_cross = update_proxy_bool(lb.get("AllowCrossSiteFallback"), True)
    max_global = int(lb.get("MaxProxyLoadPercent") or 85)
    proxies = [p for p in (u.get("ProxyServers") or []) if isinstance(p, dict) and update_proxy_bool(p.get("Enabled"), True)]
    if u.get("PreferredProxyUrl"):
        proxies.insert(0, {"Name": "PreferredProxyUrl", "Url": u.get("PreferredProxyUrl"), "Site": endpoint_site, "Priority": -1, "Enabled": True, "Role": "ProxyCache", "MaxLoadPercent": max_global})
    def score(p):
        site = str(p.get("Site") or "").strip()
        same = bool(endpoint_site and site and site.lower() == endpoint_site.lower())
        cross_penalty = 0 if same or not endpoint_site else 10000
        return (cross_penalty, int(p.get("Priority") or 100), str(p.get("Name") or p.get("Url") or ""))
    for proxy in sorted(proxies, key=score):
        site = str(proxy.get("Site") or "").strip()
        same = bool(endpoint_site and site and site.lower() == endpoint_site.lower())
        if endpoint_site and site and not same and not allow_cross:
            logger.info(f"Skipping proxy/cache {proxy.get('Name')} because cross-site fallback is disabled. EndpointSite={endpoint_site} ProxySite={site}")
            continue
        health = update_proxy_test_health(proxy, cfg, logger)
        threshold = int(proxy.get("MaxLoadPercent") or max_global)
        load = health.get("LoadPercent")
        try:
            overloaded = load is not None and float(load) > threshold
        except Exception:
            overloaded = False
        if health.get("Healthy") and not overloaded:
            reason = "SameSiteHealthyLowestLoad" if same else "CrossSiteHealthyFallback"
            return {"RouteType": "Proxy", "Proxy": proxy, "Reason": reason, "Health": health, "SameSite": same, "CrossSiteFallback": bool(endpoint_site and site and not same)}
        logger.warn(f"Skipping proxy/cache {proxy.get('Name') or proxy.get('Url')}: healthy={health.get('Healthy')} load={load} threshold={threshold} reason={health.get('Reason')}")
    return None


def verify_proxy_selection_signature(response, trusted_certs, trusted_key_ids):
    if not isinstance(response, dict):
        return False
    signature_info = response.get("signature")
    if not isinstance(signature_info, dict):
        return False
    try:
        expires_at_epoch = int(response.get("expiresAtEpoch"))
    except Exception:
        return False
    if expires_at_epoch <= int(time.time()):
        return False
    if not trusted_certs:
        return False
    key_id = str(signature_info.get("keyId") or "")
    if trusted_key_ids and key_id not in trusted_key_ids:
        return False
    try:
        signature = base64.b64decode(str(signature_info.get("value") or ""), validate=True)
    except Exception:
        return False
    selected = response.get("selectedProxy") or {}
    name = str((selected or {}).get("name") or "")
    url = str((selected or {}).get("url") or "")
    site = str((selected or {}).get("site") or "")
    reason = str(response.get("reason") or "")
    payload = "\n".join([UPDATE_PROXY_SELECTION_SIGNATURE_DOMAIN, name, url, site, reason, str(expires_at_epoch)]).encode("utf-8")
    return any(verify_signature_with_certificate(cert_text, payload, signature) for cert_text in trusted_certs)


def _proxy_response_has_case_alias(data):
    """True when a load-balancer response carries a key that differs only by case from one the signature covers.
    The signature is checked over `selectedProxy` and `reason`; reading `SelectedProxy` or `Reason` instead would take
    unsigned data from a signed response."""
    signed = {"selectedproxy", "reason", "signature", "expiresatepoch"}
    exact = {"selectedProxy", "reason", "signature", "expiresAtEpoch"}
    for source in (data, data.get("selectedProxy") if isinstance(data, dict) else None):
        if not isinstance(source, dict):
            continue
        for key in source:
            if source is data and str(key).lower() in signed and key not in exact:
                return True
            if source is not data and str(key).lower() in ("name", "url", "site") and key not in ("name", "url", "site"):
                return True
    return False


def _proxy_origin(url):
    parts = urllib.parse.urlsplit(str(url or "").strip())
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    return (parts.scheme.lower(), (parts.hostname or "").lower(), port)


def _proxy_origin_registered(cfg, url):
    """The selected destination must be one of the nodes the server registered. The signature proves who
    chose the URL, not that it is one of this site's nodes. When no nodes are registered there is nothing to compare."""
    nodes = [p for p in ((cfg.get("UpdateProxyCache") or {}).get("ProxyServers") or []) if isinstance(p, dict) and str(p.get("Url") or "").strip()]
    if not nodes:
        return True
    try:
        want = _proxy_origin(url)
        return any(_proxy_origin(p.get("Url")) == want for p in nodes)
    except Exception:
        return False


def select_load_balancer_update_proxy(cfg, logger):
    u = cfg.get("UpdateProxyCache", {}) or {}
    lb = u.get("LoadBalancer", {}) or {}
    sec = u.get("Security", {}) or {}
    base = str(lb.get("Url") or "").strip()
    allow_insecure = update_proxy_bool(sec.get("AllowInsecureProxyTls"), False)
    ok, why, resolved_ip = update_proxy_url_allowed_resolved(base, allow_insecure)
    if not ok:
        logger.warn(f"Load-balancer URL is not usable: {why}")
        return None
    endpoint_site = update_proxy_endpoint_site(cfg)
    selection_url = update_proxy_join_url(base, lb.get("SelectionPath") or "/api/proxy/select")
    params = {"site": endpoint_site, "allowCrossSiteFallback": str(update_proxy_bool(lb.get("AllowCrossSiteFallback"), True)).lower(), "directFallbackAllowed": str(update_proxy_bool(u.get("DirectInternetFallback"), True)).lower()}
    url = selection_url + ("&" if "?" in selection_url else "?") + urllib.parse.urlencode(params)
    try:
        headers = {"User-Agent": "EndpointOps-StandardAgent/" + VERSION, "Accept": "application/json"}
        auth_token = str(sec.get("AuthToken") or "")
        if auth_token:
            headers["Authorization"] = "Bearer " + auth_token
        req = urllib.request.Request(url, headers=headers)
        # url shares base's host:port (it's base + a path + query string), so
        # the IP already validated+resolved for base is the correct pin here too.
        parsed_base = urllib.parse.urlparse(base)
        opener = _ip_pinned_proxy_opener(parsed_base.hostname, resolved_ip, parsed_base.scheme == "https")
        with opener.open(req, timeout=max(1, min(int(lb.get("FailoverAfterSeconds") or 15), 60))) as resp:
            data = json.loads(resp.read(1024 * 1024).decode("utf-8", "replace"))
        require_signed = update_proxy_bool(sec.get("RequireSignedProxyMetadata"), True)
        if require_signed:
            trusted_certs = [str(c) for c in (sec.get("TrustedProxyMetadataSigningCertificates") or []) if str(c).strip()]
            trusted_key_ids = [str(k) for k in (sec.get("TrustedProxyMetadataSigningKeyIds") or []) if str(k).strip()]
            if not verify_proxy_selection_signature(data, trusted_certs, trusted_key_ids):
                logger.warn("Load-balancer response failed signature verification (missing, invalid, expired, or from an untrusted key) while RequireSignedProxyMetadata=true. Treating as no valid selection.")
                return None
        else:
            logger.warn("UpdateProxyCache.Security.RequireSignedProxyMetadata=false -- trusting the load-balancer response without verifying its signature. Not recommended for production.")
        if _proxy_response_has_case_alias(data):
            logger.warn("Load-balancer response carries keys that differ only by case from signed ones; refusing it.")
            return None
        selected = data.get("selectedProxy")
        if isinstance(selected, dict) and selected.get("url"):
            selected_url = str(selected.get("url") or selected.get("Url") or "")
            # The signature only authenticates who signed the response, not where
            # selectedProxy.url points, so apply the same IP-safety check used on the
            # load-balancer's own URL to the selected destination before using it.
            url_ok, url_why = update_proxy_url_allowed(selected_url, allow_insecure)
            if not url_ok:
                logger.warn(f"Load-balancer selected a destination that fails the IP-safety check ({url_why}); treating as no valid selection. Url={selected_url}")
                return None
            if not _proxy_origin_registered(cfg, selected_url):
                logger.warn(f"Load-balancer selected a destination that is not one of the registered proxy nodes; treating as no valid selection. Url={selected_url}")
                return None
            proxy = {"Name": selected.get("name") or selected.get("Name") or "LoadBalancerSelection", "Url": selected_url, "TlsPinSha256": _registered_proxy_pin(cfg, selected_url), "Site": selected.get("site") or selected.get("Site") or endpoint_site, "Enabled": True, "Role": "ProxyCache", "MaxLoadPercent": lb.get("MaxProxyLoadPercent", 85)}
            return {"RouteType": "Proxy", "Proxy": proxy, "Reason": data.get("reason") or data.get("Reason") or "LoadBalancerSelected", "Health": {"Healthy": True, "Reason": "traffic-controller response"}, "SameSite": bool(endpoint_site and str(proxy.get("Site") or "").lower() == endpoint_site.lower()), "CrossSiteFallback": bool(endpoint_site and str(proxy.get("Site") or "") and str(proxy.get("Site")).lower() != endpoint_site.lower()), "LoadBalancerResponse": data}
        logger.warn("Load-balancer did not return selectedProxy.url; endpoint will evaluate static/fallback policy.")
    except Exception as exc:
        logger.warn(f"Load-balancer selection failed: {exc}")
    return None


def select_update_proxy_route(cfg, logger):
    u = cfg.get("UpdateProxyCache", {}) or {}
    telemetry = {
        "Enabled": update_proxy_bool(u.get("Enabled"), False),
        "Mode": str(u.get("Mode") or "Direct"),
        "SelectionMode": str(u.get("ProxySelectionMode") or "Direct"),
        "SelectedProxyName": "",
        "SelectedProxyUrl": "",
        "SelectedProxySite": "",
        "SelectionReason": "FeatureDisabled",
        "DirectFallbackAllowed": update_proxy_bool(u.get("DirectInternetFallback"), True),
        "DirectFallbackUsed": False,
        "FallbackReason": "",
        "ProxyHealthStatus": "NotChecked",
        "LastProxyError": "",
        "CacheHitMiss": "NotReported",
        "SameSiteMatch": False,
        "CrossSiteFallback": False,
        "AppliedEnvironmentProxy": False,
    }
    if not telemetry["Enabled"] or telemetry["Mode"] == "Direct":
        return {"RouteType": "Direct", "Telemetry": telemetry}
    require_proxy = update_proxy_bool(u.get("RequireProxyWhenEnabled"), False) or telemetry["Mode"] == "ProxyRequiredNoDirectFallback"
    if require_proxy:
        telemetry["DirectFallbackAllowed"] = False
    logger.info(f"Update Proxy / Cache enabled. Mode={telemetry['Mode']} DirectFallbackAllowed={telemetry['DirectFallbackAllowed']} RequireProxy={require_proxy}")
    route = None
    lb = u.get("LoadBalancer", {}) or {}
    if telemetry["Mode"] == "LoadBalancer" or update_proxy_bool(lb.get("Enabled"), False) or telemetry["SelectionMode"] == "LoadBalancer":
        route = select_load_balancer_update_proxy(cfg, logger)
    if route is None and telemetry["Mode"] != "LoadBalancer":
        route = select_static_update_proxy(cfg, logger)
    if route and route.get("RouteType") == "Proxy":
        proxy = route.get("Proxy") or {}
        telemetry.update({
            "SelectionMode": "LoadBalancer" if route.get("LoadBalancerResponse") else "Static",
            "SelectedProxyName": str(proxy.get("Name") or ""),
            "SelectedProxyUrl": str(proxy.get("Url") or ""),
            "SelectedProxySite": str(proxy.get("Site") or ""),
            "SelectionReason": str(route.get("Reason") or "ProxySelected"),
            "ProxyHealthStatus": "Healthy" if (route.get("Health") or {}).get("Healthy", True) else "Unhealthy",
            "SameSiteMatch": bool(route.get("SameSite")),
            "CrossSiteFallback": bool(route.get("CrossSiteFallback")),
        })
        route["Telemetry"] = telemetry
        return route
    if telemetry["DirectFallbackAllowed"]:
        telemetry.update({"SelectionReason": "ProxyUnavailableDirectFallback", "DirectFallbackUsed": True, "FallbackReason": "No healthy proxy/cache route available"})
        return {"RouteType": "Direct", "Telemetry": telemetry}
    telemetry.update({"SelectionReason": "ProxyRequiredNoRoute", "FallbackReason": "Direct fallback disabled and no healthy proxy/cache route available", "LastProxyError": "No healthy proxy/cache route"})
    logger.warn("No usable update proxy/cache route found and direct fallback is disabled. Failing safely.")
    return {"RouteType": "Blocked", "Telemetry": telemetry}


# --- Homebrew bottle pull-through mirror ---
# Resolves the real bottle url/sha256 independently via Homebrew's own manifest
# (never trusting the mirror for the hash), asks the node to mirror+verify that
# same hash, then re-verifies the downloaded bytes here.
#
# Bottle platform-tag resolution is best-effort: if `brew info --json=v2` carries
# no recognizable bottle entry, caching is skipped for that package and brew
# downloads it directly.
def _brew_bottle_platform_tags():
    """Best-effort candidate bottle tags for this machine, newest macOS
    first. Homebrew bottle tags look like 'arm64_sonoma' / 'sonoma' (Intel)
    -- there is no public API to ask Homebrew directly for the current tag
    without triggering a network call, so this is derived from
    platform.mac_ver() against Homebrew's own published codename table."""
    codenames = {
        "15": "sequoia", "14": "sonoma", "13": "ventura",
        "12": "monterey", "11": "big_sur",
    }
    try:
        major = platform.mac_ver()[0].split(".")[0]
    except Exception:
        major = ""
    arch_prefix = "arm64_" if platform.machine() == "arm64" else ""
    tags = []
    if major in codenames:
        tags.append(arch_prefix + codenames[major])
    # Fall back to every known codename (older bottle may still satisfy a
    # newer OS) then the arch-independent 'all' tag Homebrew uses for some
    # formulae.
    tags += [arch_prefix + name for name in codenames.values() if arch_prefix + name not in tags]
    tags.append("all")
    return tags


def _bottle_from_entry(entry):
    files = ((entry.get("bottle") or {}).get("stable") or {}).get("files") or {}
    for tag in _brew_bottle_platform_tags():
        candidate = files.get(tag)
        if isinstance(candidate, dict) and candidate.get("url") and candidate.get("sha256"):
            return str(candidate["url"]), str(candidate["sha256"]).strip().lower()
    return None, None


def resolve_homebrew_bottles(brew_exe, owner, names, logger):
    """Resolve bottle url+sha256 for several names in ONE `brew info --json=v2`
    call, returning {requested_name: (url, sha256)} for those that resolved.

    brew info accepts many names at once. Chunked because argv has a
    length limit, and it falls back to per-name calls when a batch fails: brew
    errors out on the whole invocation if ONE name is unknown, and one unknown
    package must not cost the rest their cache priming."""
    wanted = [str(n or '').strip() for n in names if str(n or '').strip()]
    resolved = {}
    chunk_size = 50
    for start in range(0, len(wanted), chunk_size):
        chunk = wanted[start:start + chunk_size]
        out, code = run_as_brew_owner(owner, [brew_exe, "info", "--json=v2"] + chunk, timeout=max(30, 10 * len(chunk)))
        parsed = None
        if code == 0 and out:
            try:
                parsed = json.loads(out)
            except Exception as exc:
                logger.warn(f"Could not parse the batched Homebrew manifest for {len(chunk)} package(s): {exc}")
                parsed = None
        if parsed is None:
            for name in chunk:
                single, single_code = run_as_brew_owner(owner, [brew_exe, "info", "--json=v2", name], timeout=30)
                if single_code != 0 or not single:
                    continue
                try:
                    data = json.loads(single)
                except Exception as exc:
                    logger.warn(f"Could not resolve Homebrew bottle manifest for '{name}': {exc}")
                    continue
                entries = (data.get("formulae") or []) + (data.get("casks") or [])
                if entries:
                    url, sha256 = _bottle_from_entry(entries[0])
                    if url and sha256:
                        resolved[name] = (url, sha256)
            continue
        # Map each returned entry back to the name that was asked for. Formulae
        # carry name/full_name, casks token/full_token, and either may come back
        # under its fully-qualified tap name.
        #
        # aliases and oldnames matter as much as the canonical name: brew answers an
        # alias request under the canonical name (`brew info python` returns
        # python@3.13 with "python" in aliases), and a rename answers under the new
        # name with the old one in oldnames. The caller treats a miss as "resolve
        # failed, download direct".
        entries_all = [e for e in ((parsed.get("formulae") or []) + (parsed.get("casks") or []))
                       if isinstance(e, dict)]
        by_key = {}
        for entry in entries_all:
            keys = [entry.get("name"), entry.get("full_name"), entry.get("token"), entry.get("full_token")]
            for group in (entry.get("aliases"), entry.get("oldnames")):
                if isinstance(group, list):
                    keys.extend(group)
            for key in keys:
                text = str(key or '').strip().lower()
                if text:
                    by_key.setdefault(text, entry)
        for name in chunk:
            entry = by_key.get(name.strip().lower())
            # One name asked, one entry returned: that entry is the answer, whatever it calls itself.
            if entry is None and len(chunk) == 1 and len(entries_all) == 1:
                entry = entries_all[0]
            if entry is None:
                continue
            url, sha256 = _bottle_from_entry(entry)
            if url and sha256:
                resolved[name] = (url, sha256)
    return resolved


def resolve_homebrew_bottle(brew_exe, owner, name, logger):
    """Independently resolves the real bottle download url + sha256 for
    `name` via `brew info --json=v2` (Homebrew's own manifest, not the
    mirror) -- the trust anchor, same role `winget show` plays for the
    Windows WinGet mirror. Returns (url, sha256) or (None, None) on any
    failure/no-match (caller falls through to the uncached path)."""
    return resolve_homebrew_bottles(brew_exe, owner, [name], logger).get(name, (None, None))


def fetch_homebrew_bottle_via_mirror(proxy_url, auth_token, url, sha256, dest_path, logger, pin_sha256=""):
    """Requests the node's hash-gated Homebrew mirror, then independently
    re-verifies the downloaded bytes' SHA-256 -- never trust the mirror
    blindly, even though the node already checked the same hash before
    caching. Returns True on success (dest_path written and verified).

    The proxy_url hostname is re-resolved and re-validated right before
    connecting, and the connection is pinned to that literal IP (as
    update_proxy_test_health() does), closing the DNS-rebinding window."""
    mirror_uri = proxy_url.rstrip("/") + "/mirror/homebrew?url=" + urllib.parse.quote(url, safe="") + "&sha256=" + sha256
    ok, why, resolved_ip = update_proxy_url_allowed_resolved(mirror_uri)
    if not ok:
        logger.warn(f"Homebrew mirror request for {url} refused: destination fails the IP-safety check ({why})")
        return False
    try:
        req = urllib.request.Request(mirror_uri, headers={"Authorization": f"Bearer {auth_token}", "User-Agent": "EndpointOps-StandardAgent/" + VERSION})
        parsed_mirror = urllib.parse.urlparse(mirror_uri)
        opener = _ip_pinned_proxy_opener(parsed_mirror.hostname, resolved_ip, parsed_mirror.scheme == "https", pin_sha256)
        with opener.open(req, timeout=600) as resp:
            data = resp.read()
    except Exception as exc:
        logger.warn(f"Homebrew mirror request failed for {url}: {exc}")
        return False
    actual = hashlib.sha256(data).hexdigest()
    if actual != sha256:
        logger.warn(f"Homebrew mirror download for {url} failed independent SHA-256 verification (expected {sha256}, got {actual}). Discarding.")
        return False
    try:
        # Root writes here, into a directory a lesser user may control: drop whatever sits at the name (unlink removes a
        # symlink itself, never its target) and create the file fresh, refusing to follow a link raced into place.
        try:
            os.unlink(dest_path)
        except FileNotFoundError:
            pass
        fd = os.open(dest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
    except OSError as exc:
        logger.warn(f"Could not write mirrored Homebrew bottle to {dest_path}: {exc}")
        return False
    return True


def brew_precache_target_contained(cache_root, cache_path):
    """A pre-cache write runs as root into a directory the Homebrew owner controls. Both the target and its download
    temp name must resolve inside the owner's own cache directory, and neither may already be a symlink, or the owner
    could aim root's write and chown at any file on the machine."""
    if not cache_root or not cache_path:
        return False
    root = os.path.realpath(cache_root)
    for candidate in (cache_path, cache_path + ".endpointops-download"):
        if os.path.islink(candidate):
            return False
        real = os.path.realpath(candidate)
        if real == root or os.path.commonpath([root, real]) != root:
            return False
    return True


def precache_homebrew_bottles(brew_exe, owner, names, proxy_url, auth_token, logger, pin_sha256=""):
    """For each pending formula/cask name, resolves its real bottle
    url/sha256, mirrors+verifies it through the selected proxy/cache node,
    and places it at the EXACT path `brew --cache --formula <name>` reports
    -- Homebrew's own reported path, not a guessed naming convention -- so
    the subsequent blanket `brew upgrade` finds it pre-cached and performs
    its OWN (third) independent hash check before use. Best-effort per
    package: any failure just skips that one package, which then downloads
    directly during `brew upgrade` as it always did."""
    cached = 0
    cache_root, root_code = run_as_brew_owner(owner, [brew_exe, "--cache"], timeout=15)
    cache_root = cache_root.strip()
    if root_code != 0 or not cache_root.startswith("/"):
        return 0
    # One manifest call for every pending name, not one per name.
    bottles = resolve_homebrew_bottles(brew_exe, owner, names, logger)
    for name in names:
        try:
            url, sha256 = bottles.get(name, (None, None))
            if not url or not sha256:
                continue
            cache_path, code = run_as_brew_owner(owner, [brew_exe, "--cache", "--formula", name], timeout=15)
            cache_path = cache_path.strip()
            if code != 0 or not cache_path:
                continue
            if Path(cache_path).is_file():
                continue  # already cached locally, nothing to prime
            tmp_path = cache_path + ".endpointops-download"
            if not brew_precache_target_contained(cache_root, cache_path):
                logger.warn(f"Homebrew cache priming skipped for '{name}': its cache path is outside {cache_root} or is a symlink.")
                continue
            if not fetch_homebrew_bottle_via_mirror(proxy_url, auth_token, url, sha256, tmp_path, logger, pin_sha256):
                continue
            if os.path.islink(tmp_path) or not brew_precache_target_contained(cache_root, cache_path):
                os.unlink(tmp_path)
                continue
            os.replace(tmp_path, cache_path)
            run(["chown", "-h", f"{owner}:staff", cache_path])
            cached += 1
        except Exception as exc:
            logger.warn(f"Homebrew cache priming failed for '{name}': {exc}")
    if cached:
        logger.info(f"Pre-cached {cached} Homebrew bottle(s) via the proxy/cache node before running brew upgrade.")
    return cached


USER_PROMPT_SCHEMA_PATTERN = re.compile(r'^(?:v)?(?:\d{2}\.\d{2}\.\d+|(?:\d+\.)?\d{2}\.\d{2}\.[01]\.\d+)$')
USER_PROMPT_STATE_PATH = Path('/Library/Application Support/EndpointOpsStandard/user-prompt-state.json')
DEFAULT_USER_PROMPT_QUEUE_PATH = Path('/Library/Application Support/EndpointOpsStandard/UserPromptRequests')

def user_prompt_queue_path(cfg):
    prompt = cfg.get('UserPrompt') if isinstance(cfg.get('UserPrompt'), dict) else {}
    configured = str(prompt.get('RequestQueuePath') or '').strip()
    return Path(configured) if configured else DEFAULT_USER_PROMPT_QUEUE_PATH

def interactive_session_uids():
    """The uids that have a logged-in session right now, and whether the lookup worked. Used to tell a person at the
    machine from a background account."""
    uids, worked = set(), False
    try:
        if sys.platform == 'darwin':
            uids.add(os.stat('/dev/console').st_uid)
            worked = True
        else:
            p = subprocess.run(['loginctl', 'list-sessions', '--no-legend'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10)
            if p.returncode == 0:
                worked = True
                for line in (p.stdout or '').splitlines():
                    cols = line.split()
                    if len(cols) >= 2 and cols[1].isdigit():
                        uids.add(int(cols[1]))
        p = subprocess.run(['who'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=10)
        if p.returncode == 0:
            worked = True
            import pwd
            for line in (p.stdout or '').splitlines():
                cols = line.split()
                if cols:
                    try:
                        uids.add(pwd.getpwnam(cols[0]).pw_uid)
                    except KeyError:
                        pass
    except Exception:
        pass
    return uids, worked


def assert_prompt_request_authorship(request_file, request, choice, session_lookup=None):
    """Binds a queued prompt request to the account that wrote it. The queue is writable by every local user, and a
    request names its own ComputerName, Source and Choice, so without this any local account (or a service account
    such as the web user) could spend the fleet's postpone budget. The file owner is set by the kernel and cannot be
    chosen by the writer. An HMAC would need a key the prompt reads, and the prompt runs as the user, so it proves
    nothing. A choice that suppresses updates needs an owner with a login session; one that leads to patching is
    allowed from any ordinary account, or when the session lookup fails. Raises ValueError to refuse."""
    st = os.lstat(str(request_file))
    import stat as _stat
    if not _stat.S_ISREG(st.st_mode):
        raise ValueError('Request is not a regular file.')
    owner = st.st_uid
    floor = 500 if sys.platform == 'darwin' else 1000
    if owner < floor:
        raise ValueError(f'Request file is owned by a system account (uid {owner}), not an interactive user.')
    claimed = str(request.get('UserName') or '').strip()
    if claimed:
        try:
            import pwd
            claimed_uid = pwd.getpwnam(claimed).pw_uid
        except KeyError:
            claimed_uid = None
        if claimed_uid is not None and claimed_uid != owner:
            raise ValueError(f'Request claims another user than the one who wrote it (file owner uid {owner}).')
    uids, worked = (session_lookup or interactive_session_uids)()
    suppresses = choice in ('Postpone', 'PickDateTime')
    if not worked:
        if suppresses:
            raise ValueError(f"Cannot verify login sessions, so a '{choice}' request that would suppress updates is refused.")
        return owner
    if owner not in uids and suppresses:
        raise ValueError(f"Request was written by uid {owner}, which has no login session, so a '{choice}' request that would suppress updates is refused.")
    return owner


def process_user_prompt_requests(cfg):
    """Consumes the request queue EndpointOpsUserPrompt.py writes to when a
    user picks Update/Postpone/Pick-a-time on this endpoint. Mirrors the
    Windows agent's Process-UserPromptRequests contract (same SchemaVersion
    pattern, same MaxSkips/MaxRequestAgeMinutes/MaxRequestsPerRun policy
    knobs) but the "run it now vs. later" mechanism is simpler here: rather
    than scheduling a separate elevated one-shot task the way Windows does,
    this agent already applies package updates directly once per check-in
    cycle, so processing the queue just maintains a DeferredUntil gate that
    the check-in's app-update call site below checks before calling
    run_macos_app_updates()."""
    summary = {'Found': 0, 'Processed': 0, 'Rejected': 0, 'Failed': 0, 'StaleRemoved': 0, 'ExcessDropped': 0}
    prompt = cfg.get('UserPrompt') if isinstance(cfg.get('UserPrompt'), dict) else {}
    tray = cfg.get('TrayCompanion') if isinstance(cfg.get('TrayCompanion'), dict) else {}
    state = read_json(USER_PROMPT_STATE_PATH, {})
    deferred_until = str(state.get('DeferredUntil') or '')
    if not bool(prompt.get('Enabled', False)) and not bool(tray.get('Enabled', False)):
        return {'DeferredUntil': deferred_until, **summary}
    queue = user_prompt_queue_path(cfg)
    if not queue.exists():
        return {'DeferredUntil': deferred_until, **summary}

    try:
        max_skips = int(prompt.get('MaxSkips', 2))
    except Exception:
        max_skips = 2
    try:
        max_age_minutes = max(5, int(prompt.get('MaxRequestAgeMinutes', 1440)))
    except Exception:
        max_age_minutes = 1440
    try:
        max_per_run = min(100, max(1, int(prompt.get('MaxRequestsPerRun', 20))))
    except Exception:
        max_per_run = 20
    try:
        postpone_minutes = max(5, min(10080, int(prompt.get('PostponeMinutes', 240))))
    except Exception:
        postpone_minutes = 240

    now_dt = datetime.now(timezone.utc)
    cutoff = now_dt - timedelta(minutes=max_age_minutes)

    try:
        all_files = sorted((p for p in queue.glob('*.json') if p.is_file()), key=lambda p: p.stat().st_mtime)
    except Exception:
        return {'DeferredUntil': deferred_until, **summary}
    summary['Found'] = len(all_files)

    fresh = []
    for f in all_files:
        try:
            mtime = datetime.fromtimestamp(f.stat().st_mtime, tz=timezone.utc)
        except Exception:
            mtime = now_dt
        if mtime < cutoff:
            try: f.unlink()
            except Exception: pass
            summary['StaleRemoved'] += 1
        else:
            fresh.append(f)
    to_process = fresh[:max_per_run]
    for extra in fresh[max_per_run:]:
        try: extra.unlink()
        except Exception: pass
        summary['ExcessDropped'] += 1

    skip_count = int(state.get('SkipCount') or 0)
    host = platform.node()

    for f in to_process:
        try:
            if f.stat().st_size > 8192:
                raise ValueError('Request file is too large.')
            request = json.loads(f.read_text(encoding='utf-8'))
            schema_version = str(request.get('SchemaVersion') or '')
            if not schema_version or not USER_PROMPT_SCHEMA_PATTERN.match(schema_version):
                raise ValueError(f"Unsupported request SchemaVersion '{schema_version}'.")
            source = str(request.get('Source') or '').strip()
            if source != 'EndpointOpsUserPrompt':
                raise ValueError(f"Unsupported request source '{source}'.")
            computer_name = str(request.get('ComputerName') or '')
            if not computer_name:
                raise ValueError('Request missing ComputerName.')
            if computer_name != host:
                try: f.unlink()
                except Exception: pass
                summary['Rejected'] += 1
                continue
            choice = str(request.get('Choice') or '').strip()
            if choice not in ('Update', 'Postpone', 'PickDateTime'):
                raise ValueError(f"Unsupported request Choice '{choice}'.")
            assert_prompt_request_authorship(f, request, choice)

            if choice == 'Update':
                skip_count = 0
                deferred_until = ''
            elif max_skips >= 0 and skip_count >= max_skips:
                # Skip budget already spent: let updates through this cycle
                # instead of deferring again, mirroring the Windows agent's
                # MaxSkipsReached behavior.
                deferred_until = ''
            else:
                skip_count += 1
                if choice == 'PickDateTime':
                    requested = str(request.get('DeferredUntil') or '')
                    if not requested:
                        raise ValueError('PickDateTime request missing DeferredUntil.')
                    try:
                        dt = datetime.fromisoformat(requested.replace('Z', '+00:00'))
                        if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
                    except Exception:
                        raise ValueError('PickDateTime request has an invalid DeferredUntil.')
                else:
                    dt = now_dt + timedelta(minutes=postpone_minutes)
                if dt < now_dt: dt = now_dt + timedelta(minutes=5)
                max_dt = now_dt + timedelta(minutes=10080)
                if dt > max_dt: dt = max_dt
                deferred_until = dt.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')

            state = {
                'ComputerName': host,
                'LastChoice': choice,
                'SelectedAt': now(),
                'DeferredUntil': deferred_until,
                'SkipCount': skip_count,
                'MaxSkips': max_skips,
                'LastPromptRequestFile': f.name,
            }
            write_json(USER_PROMPT_STATE_PATH, state)
            try: f.unlink()
            except Exception: pass
            summary['Processed'] += 1
        except Exception as exc:
            summary['Failed'] += 1
            summary['LastError'] = str(exc)
            try: f.replace(Path(str(f) + '.bad'))
            except Exception: pass

    return {'DeferredUntil': deferred_until, **summary}

def macos_app_updates_settings(cfg, server_settings=None):
    settings = {'Enabled': False, 'DryRun': True, 'Exclusions': [], 'Mode': 'UpdateAll', 'TargetPackages': []}
    for src in (cfg.get('MacOSAppUpdates') if isinstance(cfg.get('MacOSAppUpdates'), dict) else None, server_settings if isinstance(server_settings, dict) else None):
        if not src: continue
        if 'Enabled' in src: settings['Enabled'] = bool(src.get('Enabled'))
        if 'DryRun' in src: settings['DryRun'] = bool(src.get('DryRun'))
        if isinstance(src.get('Exclusions'), list): settings['Exclusions'] = [str(x).strip() for x in src.get('Exclusions') if str(x).strip()]
        if str(src.get('Mode') or '') in ('UpdateAll', 'TargetedPackages'): settings['Mode'] = src.get('Mode')
        if isinstance(src.get('TargetPackages'), list): settings['TargetPackages'] = [str(x).strip() for x in src.get('TargetPackages') if str(x).strip()]
    return settings

def run_long(cmd, timeout=3600):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=timeout)
        return p.stdout or '', p.returncode
    except Exception:
        return '', 1

def find_brew_executable():
    exe = shutil.which('brew')
    if exe: return exe
    for candidate in ('/opt/homebrew/bin/brew', '/usr/local/bin/brew'):
        if Path(candidate).exists(): return candidate
    return ''

def homebrew_owner(brew_exe):
    """Homebrew refuses to run most commands as root -- this agent runs as
    a root LaunchDaemon, so find the non-root owner of the Homebrew prefix
    and run brew as that user (sudo -u) instead of as root."""
    try:
        prefix = Path(brew_exe).resolve().parent.parent
        owner = run(['/usr/bin/stat', '-f', '%Su', str(prefix)])
        return owner if owner and owner != 'root' else ''
    except Exception:
        return ''

def run_as_brew_owner(owner, cmd, timeout=3600):
    return run_long(['/usr/bin/sudo', '-u', owner, '-H'] + cmd, timeout=timeout)

def brew_installed_version(brew_exe, owner, name):
    out, code = run_as_brew_owner(owner, [brew_exe, 'list', '--versions', name], timeout=30)
    parts = out.strip().split()
    return parts[-1] if len(parts) >= 2 else ''

def capture_brew_pending_updates(brew_exe, owner, exclusions):
    """brew outdated --json=v2 reports both the installed and candidate
    version directly, like apt/zypper on Linux -- no separate installed-
    version query needed for the initial snapshot."""
    out, _ = run_as_brew_owner(owner, [brew_exe, 'outdated', '--json=v2'], timeout=120)
    items = []
    try:
        data = json.loads(out or '{}')
        for entry in (data.get('formulae') or []) + (data.get('casks') or []):
            name = str(entry.get('name') or '').strip()
            if not name or name in exclusions: continue
            installed = entry.get('installed_versions') or []
            items.append({'Id': name, 'Name': name, 'FromVersion': installed[-1] if installed else '', 'ToVersion': str(entry.get('current_version') or '')})
    except Exception:
        pass
    return items

def apply_brew_updates(brew_exe, owner, names):
    """names is the exact, pre-computed list of formulae/casks to upgrade --
    never a bare `brew upgrade` with no arguments, so Mode and Exclusions are honoured."""
    if not names:
        return 0
    _, code = run_as_brew_owner(owner, [brew_exe, 'upgrade'] + list(names), timeout=3600)
    return code

def diff_brew_updated_packages(brew_exe, owner, pending):
    events = []
    for item in pending:
        actual = brew_installed_version(brew_exe, owner, item['Name'])
        if actual and actual != item.get('FromVersion'):
            events.append({'Id': item['Id'], 'Name': item['Name'], 'FromVersion': item.get('FromVersion', ''), 'ToVersion': actual, 'Result': 'updated'})
    return events

def run_macos_app_updates(cfg, settings, rollout_paused, proxy_settings):
    started = now()
    base = {'Attempted': False, 'PendingBeforeCount': 0, 'UpdatedCount': 0, 'UpdatedApps': [], 'DryRun': bool(settings.get('DryRun', True)), 'StartedAt': started, 'EndedAt': started}
    if not settings.get('Enabled'):
        return {**base, 'Message': 'MacOSAppUpdates.Enabled=false.'}
    if rollout_paused:
        return {**base, 'Attempted': True, 'Message': 'Fleet rollout is paused by an administrator; no updates performed this check-in.'}
    brew_exe = find_brew_executable()
    if not brew_exe:
        return {**base, 'Attempted': True, 'Message': 'Homebrew is not installed on this endpoint; macOS application updates are Homebrew-only (Apple System updates/softwareupdate are out of scope). Nothing to do.'}
    owner = homebrew_owner(brew_exe)
    if not owner:
        return {**base, 'Attempted': True, 'Message': 'Could not determine a non-root owner of the Homebrew installation; Homebrew refuses to run as root and this agent will not attempt it.'}
    exclusions = set(settings.get('Exclusions') or [])
    pending = capture_brew_pending_updates(brew_exe, owner, exclusions)
    if not pending:
        return {**base, 'Attempted': True, 'EndedAt': now(), 'Message': 'No pending Homebrew updates.'}
    if settings.get('DryRun', True):
        return {**base, 'Attempted': True, 'PendingBeforeCount': len(pending), 'EndedAt': now(), 'Message': f'Dry run: {len(pending)} Homebrew package(s) would be updated. No changes made.'}
    mode = settings.get('Mode', 'UpdateAll')
    pending_names = [p['Name'] for p in pending]
    if mode == 'TargetedPackages':
        target = set(settings.get('TargetPackages') or [])
        names = [n for n in pending_names if n in target]
    else:
        names = pending_names
    if not names:
        return {**base, 'Attempted': True, 'PendingBeforeCount': len(pending), 'EndedAt': now(), 'Mode': mode,
                'Message': 'Mode=TargetedPackages but none of TargetPackages has a pending Homebrew update.' if mode == 'TargetedPackages' else 'Nothing to update.'}
    proxy_log = _ProxyCacheLog()
    proxy_cfg = dict(cfg); proxy_cfg['UpdateProxyCache'] = proxy_settings or {}
    route = select_update_proxy_route(proxy_cfg, proxy_log)
    # 'Blocked' means select_update_proxy_route found no healthy proxy AND direct
    # internet access is disallowed by policy (RequireProxyWhenEnabled/
    # DirectInternetFallback=false). Pre-caching only runs for RouteType=='Proxy',
    # so apply_brew_updates must be skipped explicitly, or a plain `brew upgrade`
    # would fetch over direct access and bypass policy.
    if route and route.get('RouteType') == 'Blocked':
        return {
            **base, 'Attempted': True, 'PendingBeforeCount': len(pending), 'EndedAt': now(),
            'Message': f'Skipped: no healthy proxy/cache route available and direct internet fallback is disallowed by policy (UpdateProxyCache.RequireProxyWhenEnabled/DirectInternetFallback). {len(pending)} Homebrew package(s) left pending.',
            'UpdateProxyCache': route.get('Telemetry', {}),
        }
    if route and route.get('RouteType') == 'Proxy':
        cache_cfg = (proxy_settings or {}).get('Cache', {}) or {}
        if update_proxy_bool(cache_cfg.get('CacheHomebrewDownloadsWherePossible'), True):
            proxy_url = str((route.get('Proxy') or {}).get('Url') or '')
            auth_token = str(((proxy_settings or {}).get('Security') or {}).get('AuthToken') or '')
            if proxy_url and auth_token:
                precache_homebrew_bottles(brew_exe, owner, names, proxy_url, auth_token, proxy_log, str((route.get('Proxy') or {}).get('TlsPinSha256') or ''))
    apply_brew_updates(brew_exe, owner, names)
    events = diff_brew_updated_packages(brew_exe, owner, pending)
    # 'UpdateProxyCache' is lifted to the top level of the /api/agent/report
    # body by the main script below -- copy_agent_update_proxy_metadata()
    # server-side expects it there, the same shape Enterprise-mode agents report.
    return {
        'Attempted': True, 'PendingBeforeCount': len(pending), 'UpdatedCount': len(events), 'UpdatedApps': events,
        'DryRun': False, 'StartedAt': started, 'EndedAt': now(), 'Mode': mode,
        'Message': f'Updated {len(events)} of {len(pending)} pending Homebrew package(s).',
        'UpdateProxyCache': (route or {}).get('Telemetry', {}),
    }

def service_check_settings(cfg, server_settings=None):
    settings={'Enabled':False,'FailWhenMissing':True,'FailWhenNotRunning':True,'Checks':[]}
    for src in (cfg.get('ServiceChecks') if isinstance(cfg.get('ServiceChecks'), dict) else None, server_settings if isinstance(server_settings, dict) else None):
        if not src: continue
        if 'Enabled' in src: settings['Enabled']=bool(src.get('Enabled'))
        if 'FailWhenMissing' in src: settings['FailWhenMissing']=bool(src.get('FailWhenMissing'))
        if 'FailWhenNotRunning' in src: settings['FailWhenNotRunning']=bool(src.get('FailWhenNotRunning'))
        if isinstance(src.get('Checks'), list): settings['Checks']=src.get('Checks')
    return settings

def mac_service_name(row):
    # Only platform-specific fields count as a launchd label; 'ServiceName'/'Name'
    # are generic display fields also read by the Windows and Linux agents, so
    # falling back to them would evaluate Windows-only checks here.
    for key in ('MacOsServiceName','MacOSServiceName','MacServiceName','LaunchDaemonLabel'):
        v=str(row.get(key) or '').strip()
        if v: return v
    return ''

def collect_service_checks(settings):
    if not settings or not settings.get('Enabled'): return [], {'Enabled':False,'Checked':0,'Passed':0,'Failed':0,'OverallCompliant':True,'CollectedAt':now()}
    rows=[]; fail_missing=bool(settings.get('FailWhenMissing', True)); fail_stopped=bool(settings.get('FailWhenNotRunning', True))
    for check in settings.get('Checks') or []:
        if not isinstance(check, dict) or check.get('Enabled') is False: continue
        label=mac_service_name(check)
        if not label: continue  # no macOS-specific field configured -- this check doesn't apply to this platform
        name=safe_text(check.get('Name') or label or 'Unnamed service check')
        expected=str(check.get('ExpectedStatus') or 'Running').strip() or 'Running'
        expected_key=expected.lower()
        state=launchd_state(label) if label else 'not-configured'
        running=(state == 'running'); missing=(state in ('', 'not-found','not-configured'))
        status='PASS'; details=f'launchd label={label} expected={expected} state={state}'
        if expected_key in ('any','report','reportonly','ignore'):
            status='PASS'
        elif missing and fail_missing:
            status='MISSING'
        elif expected_key in ('present','installed','exists','loaded'):
            status='PASS'
        elif (not running) and fail_stopped:
            status='FAIL'
        rows.append({'Check':name,'Category':'Service','ServiceName':label,'PlatformServiceName':label,'ExpectedStatus':expected,'ActualStatus':state,'Running':running,'Status':status,'Details':details,'Time':now()})
    failed=sum(1 for r in rows if r.get('Status') in ('FAIL','MISSING','ERROR','NONCOMPLIANT'))
    return rows, {'Enabled':True,'Checked':len(rows),'Passed':len(rows)-failed,'Failed':failed,'OverallCompliant':failed==0,'CollectedAt':now()}

def add_installed_software(report, settings):
    if settings and settings.get('Enabled'):
        items=list_installed_software(settings)
        report['InstalledSoftware']=items
        report['InstalledSoftwareCount']=len(items)
        report['SoftwareInventoryCollectedAt']=now()
    return report

# --- Hardware inventory ---
# system_profiler is the only supported source for Mac hardware facts; there
# is no SMBIOS/DMI equivalent to read directly. It is queried once for the
# three data types that matter and parsed from JSON, falling back to the XML
# plist on versions where -json is unavailable or malformed.
HARDWARE_STATE_PATH = CONFIG_PATH.parent / 'endpointops-hardware-inventory-state.json'

# Placeholder text Apple and virtualization layers leave in these fields when
# a value was never programmed. Compared lower-case; keep every entry
# lower-case. Shared in spirit with the Windows and Linux agents so one
# normalized fleet inventory comes out the far end.
HARDWARE_PLACEHOLDER_VALUES = {
    'standard', 'default string', 'default', 'none', 'n/a', 'na', 'null',
    'unknown', 'invalid', 'not specified', 'not available', 'no asset tag',
    'to be filled by o.e.m.', 'to be filled by oem', 'filled by oem',
    'system product name', 'system manufacturer', 'system serial number',
    '0123456789', '123456789', 'empty',
}

# Volatile fields, excluded from the change fingerprint -- otherwise every
# check-in looks like a hardware change and nothing is ever suppressed.
HARDWARE_VOLATILE_FIELDS = {
    'CollectedAt', 'BatteryChargeRemainingPercent', 'VisibleMemoryBytes',
}


def hardware_inventory_settings(cfg, server_settings=None):
    settings = {'Enabled': False, 'IncludeIdentifiers': True, 'IncludeMemoryModules': True,
                'IncludeDisks': True, 'CollectEveryNCheckIns': 24, 'MaxItems': 64}
    for src in (cfg.get('HardwareInventory') if isinstance(cfg.get('HardwareInventory'), dict) else None,
                server_settings if isinstance(server_settings, dict) else None):
        if not src: continue
        if 'Enabled' in src: settings['Enabled'] = bool(src.get('Enabled'))
        if 'CollectHardwareInventory' in src: settings['Enabled'] = bool(src.get('CollectHardwareInventory'))
        if 'IncludeIdentifiers' in src: settings['IncludeIdentifiers'] = bool(src.get('IncludeIdentifiers'))
        if 'IncludeMemoryModules' in src: settings['IncludeMemoryModules'] = bool(src.get('IncludeMemoryModules'))
        if 'IncludeDisks' in src: settings['IncludeDisks'] = bool(src.get('IncludeDisks'))
        try: settings['CollectEveryNCheckIns'] = int(src.get('CollectEveryNCheckIns', settings['CollectEveryNCheckIns']))
        except Exception: pass
        try: settings['MaxItems'] = int(src.get('MaxItems', settings['MaxItems']))
        except Exception: pass
    settings['CollectEveryNCheckIns'] = max(1, min(1000, int(settings.get('CollectEveryNCheckIns') or 24)))
    settings['MaxItems'] = max(1, min(512, int(settings.get('MaxItems') or 64)))
    return settings


def safe_hw_text(value, limit=128, identifier=False):
    """Bound one system_profiler string and drop placeholder text.
    `identifier` additionally rejects values carrying no information as an
    identifier (all zeroes, or one repeated character)."""
    text = safe_text(value, limit)
    if not text: return ''
    if text.lower() in HARDWARE_PLACEHOLDER_VALUES: return ''
    if identifier:
        compact = re.sub(r'[\s\-{}]', '', text)
        if not compact: return ''
        if re.fullmatch(r'0+', compact): return ''
        if len(compact) > 1 and len(set(compact)) == 1: return ''
    return text


def system_profiler_data(data_types):
    """system_profiler output as a dict of data-type -> list of entries.
    -json is preferred; the XML plist is the fallback because -json is absent
    on older systems and has been seen to emit malformed output on some
    versions, and a hardware inventory is not worth failing a check-in over."""
    cmd = ['/usr/sbin/system_profiler', '-json'] + list(data_types)
    raw = run(cmd, timeout=60)
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict): return parsed
        except Exception:
            pass
    raw = run(['/usr/sbin/system_profiler', '-xml'] + list(data_types), timeout=60)
    if not raw: return {}
    try:
        plist = plistlib.loads(raw.encode('utf-8'))
    except Exception:
        return {}
    out = {}
    # The XML form is a list of sections, each with _dataType and _items.
    for section in plist if isinstance(plist, list) else []:
        if isinstance(section, dict) and section.get('_dataType'):
            out[str(section['_dataType'])] = section.get('_items') or []
    return out


def _parse_apple_size(value):
    """system_profiler reports sizes as human text ("16 GB", "1,02 TB" in some
    locales) as well as plain byte integers. Returns bytes, or None when the
    value cannot be read as a size -- never a guess."""
    if isinstance(value, (int, float)) and value > 0:
        return int(value)
    text = str(value or '').strip()
    if not text: return None
    match = re.match(r'^([\d.,]+)\s*(KB|MB|GB|TB)$', text, re.I)
    if not match: return None
    number = match.group(1)
    # Locale decimal comma, e.g. "1,02 TB". Thousands separators do not appear
    # in these fields, so a single comma is a decimal point.
    if ',' in number and '.' not in number: number = number.replace(',', '.')
    else: number = number.replace(',', '')
    try: amount = float(number)
    except Exception: return None
    multiplier = {'KB': 1024, 'MB': 1024 ** 2, 'GB': 1024 ** 3, 'TB': 1024 ** 4}[match.group(2).upper()]
    return int(amount * multiplier)


def collect_hardware_inventory(settings):
    """Ordered dict of hardware facts, or None when disabled. Every section is
    independently guarded: a partial hardware block is useful, a thrown one is
    not."""
    if not settings or not settings.get('Enabled'):
        return None
    include_identifiers = bool(settings.get('IncludeIdentifiers'))
    max_items = int(settings.get('MaxItems') or 64)
    data_types = ['SPHardwareDataType']
    if settings.get('IncludeMemoryModules'): data_types.append('SPMemoryDataType')
    if settings.get('IncludeDisks'): data_types.append('SPStorageDataType')
    data_types.append('SPPowerDataType')
    profile = system_profiler_data(data_types)

    inv = {}
    hardware = (profile.get('SPHardwareDataType') or [{}])[0]
    if not isinstance(hardware, dict): hardware = {}
    # Apple is always the manufacturer; machine_model is the marketing name
    # ("MacBook Pro") and machine_identifier/model_number the SKU-like value.
    inv['Manufacturer'] = 'Apple'
    inv['Model'] = safe_hw_text(hardware.get('machine_model'), 128)
    inv['SystemFamily'] = safe_hw_text(hardware.get('machine_name'), 128)
    inv['SystemSku'] = safe_hw_text(hardware.get('model_number') or hardware.get('machine_identifier'), 128)
    # boot_rom_version is the Mac equivalent of a BIOS/UEFI version, and is
    # what a firmware baseline compares against.
    inv['BiosVendor'] = 'Apple'
    inv['BiosVersion'] = safe_hw_text(hardware.get('boot_rom_version'), 128)
    os_loader = safe_hw_text(hardware.get('os_loader_version'), 128)
    if os_loader: inv['BiosBuildIdentifier'] = os_loader
    if include_identifiers:
        inv['SerialNumber'] = safe_hw_text(hardware.get('serial_number'), 128, identifier=True)
        inv['SmbiosUuid'] = safe_hw_text(hardware.get('platform_UUID'), 64, identifier=True)
    # Macs are UEFI-class by definition; there is no legacy-BIOS boot path to
    # distinguish, so this is stated rather than probed.
    inv['FirmwareBootMode'] = 'UEFI'
    inv['ProcessorName'] = safe_hw_text(hardware.get('chip_type') or hardware.get('cpu_type'), 192)
    for key in ('number_processors', 'packages'):
        value = hardware.get(key)
        if value is None: continue
        # Apple Silicon reports number_processors as "proc 10:4:6"
        # (total:performance:efficiency); Intel reports a plain integer.
        text = str(value)
        match = re.match(r'^proc\s+(\d+)', text)
        try:
            inv['ProcessorCores'] = int(match.group(1)) if match else int(text)
        except Exception:
            continue
        break
    memory_bytes = _parse_apple_size(hardware.get('physical_memory'))
    if memory_bytes: inv['InstalledMemoryBytes'] = memory_bytes

    if settings.get('IncludeMemoryModules'):
        rows = []
        for entry in (profile.get('SPMemoryDataType') or []):
            if not isinstance(entry, dict): continue
            # Apple Silicon reports soldered memory as a single entry with no
            # per-slot items; Intel Macs report an _items list of DIMMs.
            for item in (entry.get('_items') or [entry]):
                if not isinstance(item, dict): continue
                size = _parse_apple_size(item.get('dimm_size') or item.get('SPMemoryDataType'))
                if not size: continue
                row = {'CapacityBytes': size}
                slot = safe_hw_text(item.get('_name'), 64)
                if slot: row['Slot'] = slot
                manufacturer = safe_hw_text(item.get('dimm_manufacturer'), 128)
                if manufacturer: row['Manufacturer'] = manufacturer
                part = safe_hw_text(item.get('dimm_part_number'), 128)
                if part: row['PartNumber'] = part
                speed = str(item.get('dimm_speed') or '')
                speed_match = re.match(r'^(\d+)', speed)
                if speed_match: row['SpeedMhz'] = int(speed_match.group(1))
                rows.append(row)
                if len(rows) >= max_items: break
            if len(rows) >= max_items: break
        if rows:
            inv['MemoryModules'] = rows
            inv['MemoryModuleCount'] = len(rows)

    if settings.get('IncludeDisks'):
        disks, physical = [], []
        for entry in (profile.get('SPStorageDataType') or []):
            if not isinstance(entry, dict): continue
            medium = entry.get('physical_drive') if isinstance(entry.get('physical_drive'), dict) else {}
            row = {'Model': safe_hw_text(medium.get('device_name') or entry.get('_name'), 128)}
            protocol = safe_hw_text(medium.get('protocol'), 32)
            if protocol: row['InterfaceType'] = protocol.upper()
            size = _parse_apple_size(entry.get('size_in_bytes') or entry.get('size'))
            if size: row['SizeBytes'] = size
            disks.append(row)
            friendly = safe_hw_text(entry.get('_name'), 128)
            media_type = safe_hw_text(medium.get('medium_type'), 32)
            physical_row = {'FriendlyName': friendly}
            # medium_type is "ssd" or "rotational"; mapped to the same two
            # values the Windows and Linux agents report.
            if media_type.lower() == 'ssd': physical_row['MediaType'] = 'SSD'
            elif media_type.lower().startswith('rotat'): physical_row['MediaType'] = 'HDD'
            # SMART status is the closest analogue to the health value the
            # other two agents report.
            smart = safe_hw_text(medium.get('smart_status'), 32)
            if smart: physical_row['HealthStatus'] = 'Healthy' if smart.lower() == 'verified' else smart
            physical.append(physical_row)
            if len(disks) >= max_items: break
        if disks:
            inv['Disks'] = disks
            inv['DiskCount'] = len(disks)
        if physical:
            inv['PhysicalDisks'] = physical

    # Every Mac with a Secure Enclave has the platform's TPM-equivalent, but
    # it is not a TPM and does not report a TPM spec version. Reporting
    # TpmPresent here would be a false equivalence, so the field is left out
    # entirely rather than guessed.
    battery = profile.get('SPPowerDataType') or []
    charge = None
    for entry in battery:
        if not isinstance(entry, dict): continue
        info = entry.get('sppower_battery_charge_info')
        if isinstance(info, dict) and info.get('sppower_battery_state_of_charge') is not None:
            try: charge = int(info.get('sppower_battery_state_of_charge'))
            except Exception: charge = None
            break
    if charge is not None:
        inv['BatteryPresent'] = True
        inv['BatteryChargeRemainingPercent'] = charge
    elif battery:
        # SPPowerDataType returned something but no battery charge info, which
        # is what a desktop Mac looks like.
        inv['BatteryPresent'] = False

    inv['CollectedAt'] = now()
    return {k: v for k, v in inv.items() if v not in ('', None)}


def hardware_inventory_fingerprint(inventory):
    """SHA-256 over the stable subset so a real hardware change -- a replaced
    disk, a firmware update -- is detected on the next check-in instead of
    waiting out the resend interval."""
    if not inventory:
        return ''
    try:
        stable = {k: v for k, v in inventory.items() if k not in HARDWARE_VOLATILE_FIELDS}
        return hashlib.sha256(json.dumps(stable, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()
    except Exception:
        return ''


# --- Passive neighbour discovery ---
# Reads the kernel's existing ARP/neighbour table so Core can list devices
# that run no agent. It never sends a packet: the table only holds hosts this
# machine has already talked to, which is the whole privacy boundary of the
# feature, so nothing here may ping, probe or resolve anything.
# Everything below the collectors is pure (text/rows in, normalised entries out).
ND_MIN_ENTRIES = 16
ND_MAX_ENTRIES = 512
ND_DEFAULT_ENTRIES = 128
ND_SELF_CAP = 16
# Table text is untrusted input. A long line or a huge table is never real ARP
# output, so both are bounded before any parsing happens.
ND_MAX_LINE = 512
ND_MAX_LINES = 20000
ND_MAX_BYTES = 4 * 1024 * 1024
# macOS prints octets without leading zeros ("0:1a:2b:3c:4d:5e"), so one or two
# hex digits per octet are accepted and normalised. fullmatch, never match: a
# trailing newline would otherwise slip past a `$` anchor.
ND_MAC_RE = re.compile(r'[0-9A-Fa-f]{1,2}(?::[0-9A-Fa-f]{1,2}){5}')
ND_IP_RE = re.compile(r'(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}')
ND_IFACE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,31}')


def neighbour_discovery_settings(server_settings=None):
    """Server-controlled and off by default. Only a literal boolean true turns
    it on: a missing, non-object or oddly typed block must never enable a
    collection the operator did not ask for."""
    settings = {'Enabled': False, 'MaxEntries': ND_DEFAULT_ENTRIES, 'PolicyVersion': ''}
    if not isinstance(server_settings, dict):
        return settings
    settings['Enabled'] = server_settings.get('Enabled') is True
    raw = server_settings.get('MaxEntries')
    if isinstance(raw, (int, float)) and not isinstance(raw, bool) and raw == raw and abs(raw) < 1e9:
        settings['MaxEntries'] = int(raw)
    settings['MaxEntries'] = max(ND_MIN_ENTRIES, min(ND_MAX_ENTRIES, settings['MaxEntries']))
    version = server_settings.get('PolicyVersion')
    if isinstance(version, str):
        settings['PolicyVersion'] = ''.join(ch for ch in version if ch.isprintable())[:64]
    return settings


def nd_normalise_mac(text):
    """Lower-case colon-separated six-octet MAC, or '' when it is not one."""
    if not isinstance(text, str) or not ND_MAC_RE.fullmatch(text):
        return ''
    return ':'.join('%02x' % int(part, 16) for part in text.split(':'))


def nd_mac_usable(mac):
    """False for the all-zero and broadcast placeholders and for any group
    (multicast) address, whose first octet has the low bit set."""
    if not mac or mac in ('00:00:00:00:00:00', 'ff:ff:ff:ff:ff:ff'):
        return False
    return (int(mac[:2], 16) & 1) == 0


def nd_unicast_ip(text):
    """Normalised dotted IPv4 string for a unicast address worth reporting, or
    '' for anything malformed, loopback, link-local, multicast, unspecified or
    the limited broadcast."""
    if not isinstance(text, str) or not ND_IP_RE.fullmatch(text):
        return ''
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        return ''
    if (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
            or ip.packed[0] == 0 or ip == ipaddress.IPv4Address('255.255.255.255')):
        return ''
    return str(ip)


def nd_pair(ip_text, mac_text):
    """(ip, mac) when both validate and the MAC is a usable unicast one."""
    ip = nd_unicast_ip(ip_text)
    mac = nd_normalise_mac(mac_text)
    if not ip or not nd_mac_usable(mac):
        return None
    return (ip, mac)


def _nd_lines(text):
    if not isinstance(text, str):
        return
    for index, line in enumerate(text[:ND_MAX_BYTES].splitlines()):
        if index >= ND_MAX_LINES:
            return
        if len(line) > ND_MAX_LINE:
            continue
        yield line


def parse_proc_net_arp(text):
    """/proc/net/arp rows -> [(ip, mac)]. Columns: IP, HW type, Flags, HW
    address, Mask, Device. Flag bit 0x2 is ATF_COM (a complete entry); a row
    without it is an unanswered request and says nothing about a device."""
    pairs = []
    for line in _nd_lines(text):
        fields = line.split()
        if len(fields) < 4 or fields[0] == 'IP':
            continue
        try:
            flags = int(fields[2], 16)
        except ValueError:
            continue
        if not flags & 0x2:
            continue
        pair = nd_pair(fields[0], fields[3])
        if pair:
            pairs.append(pair)
    return pairs


ND_ARP_AN_RE = re.compile(r'\S+ \(([0-9.]{7,15})\) at (\S+)(?: .*)?')


def parse_arp_an(text):
    """`arp -an` output -> [(ip, mac)]. Rows look like
    `? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]`; an
    unresolved host prints `(incomplete)` where the MAC would be and fails the
    MAC check, which is the intended drop."""
    pairs = []
    for line in _nd_lines(text):
        found = ND_ARP_AN_RE.fullmatch(line.strip())
        if not found or found.group(2) == '(incomplete)':
            continue
        pair = nd_pair(found.group(1), found.group(2))
        if pair:
            pairs.append(pair)
    return pairs


def nd_ip_sort_key(ip):
    return int(ipaddress.IPv4Address(ip))


def select_neighbour_entries(pairs, own_ips, max_entries):
    """De-duplicate by (ip, mac), drop this host's own addresses, sort by IP
    numerically (then MAC) and keep the first max_entries. Sorting before the
    cut makes the truncation deterministic between check-ins, so an
    over-limit network does not report a different subset every time."""
    own = set(own_ips or ())
    try:
        limit = max(ND_MIN_ENTRIES, min(ND_MAX_ENTRIES, int(max_entries)))
    except (TypeError, ValueError):
        limit = ND_DEFAULT_ENTRIES
    unique = {pair for pair in pairs if pair and pair[0] not in own}
    ordered = sorted(unique, key=lambda pair: (nd_ip_sort_key(pair[0]), pair[1]))
    return [{'Ip': ip, 'Mac': mac} for ip, mac in ordered[:limit]]


def build_neighbour_self(ip_texts, mac_texts):
    ips = sorted({nd_unicast_ip(value) for value in ip_texts} - {''}, key=nd_ip_sort_key)
    macs = sorted({mac for mac in (nd_normalise_mac(value) for value in mac_texts) if nd_mac_usable(mac)})
    return {'Macs': macs[:ND_SELF_CAP], 'Ips': ips[:ND_SELF_CAP]}


def build_network_neighbours(pairs, self_info, max_entries):
    return {
        'CollectedAt': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'Self': self_info,
        'Entries': select_neighbour_entries(pairs, self_info.get('Ips'), max_entries),
    }


def add_network_neighbours(report, settings):
    """Adds report['NetworkNeighbours'] only when the policy is on AND the
    table was actually read. A failed read leaves the key out entirely: an
    empty Entries list has to mean "saw nothing", never "could not look", or
    Core would show every device as gone after one transient error. Never
    raises, so discovery cannot fail or delay the check-in."""
    if not isinstance(settings, dict) or settings.get('Enabled') is not True:
        return report
    try:
        data = collect_network_neighbours(settings)
    except Exception as exc:
        print('EndpointOps: neighbour discovery skipped this check-in: %s' % (exc,), file=sys.stderr)
        return report
    if isinstance(data, dict):
        report['NetworkNeighbours'] = data
    return report

ND_IFCONFIG_ETHER_RE = re.compile(r'\s+ether\s+(\S+)(?:\s.*)?')
ND_IFCONFIG_INET_RE = re.compile(r'\s+inet\s+([0-9.]{7,15})(?:\s.*)?')


def parse_ifconfig_self(text):
    """`ifconfig -a` -> (ips, macs): the usable unicast IPv4 addresses and the
    MACs of the interfaces that carry at least one of them."""
    ips, macs = [], []
    blocks = []
    current = None
    for line in _nd_lines(text):
        if line[:1] not in (' ', '\t'):
            current = {'ips': [], 'mac': ''}
            blocks.append(current)
            continue
        if current is None:
            continue
        inet = ND_IFCONFIG_INET_RE.fullmatch(line)
        if inet:
            ip = nd_unicast_ip(inet.group(1))
            if ip:
                current['ips'].append(ip)
            continue
        ether = ND_IFCONFIG_ETHER_RE.fullmatch(line)
        if ether:
            current['mac'] = nd_normalise_mac(ether.group(1))
    for block in blocks:
        if block['ips']:
            ips.extend(block['ips'])
            if nd_mac_usable(block['mac']):
                macs.append(block['mac'])
    return ips, macs


def collect_network_neighbours(settings):
    """Raises on any read failure; add_network_neighbours turns that into an
    omitted key. `arp -an` (numeric, no DNS) and `ifconfig -a` only read state;
    neither can emit traffic."""
    table = subprocess.check_output(['arp', '-an'], stderr=subprocess.DEVNULL, text=True,
                                    errors='replace', timeout=20)
    ifconfig_text = subprocess.check_output(['ifconfig', '-a'], stderr=subprocess.DEVNULL, text=True,
                                            errors='replace', timeout=20)
    ips, macs = parse_ifconfig_self(ifconfig_text)
    return build_network_neighbours(parse_arp_an(table), build_neighbour_self(ips, macs), settings.get('MaxEntries'))


def add_hardware_inventory(report, settings):
    """Collects every run but sends only when the hardware has actually changed
    or the resend interval has elapsed, so a fact that changes once a year does
    not land in every retained report while a real change is still reported on
    the next check-in."""
    if not settings or not settings.get('Enabled'):
        return report
    inventory = collect_hardware_inventory(settings)
    if not inventory:
        return report
    fingerprint = hardware_inventory_fingerprint(inventory)
    previous_fingerprint, checkins_since_send = '', 0
    try:
        state = read_json(HARDWARE_STATE_PATH, {}) or {}
        previous_fingerprint = str(state.get('Fingerprint') or '')
        checkins_since_send = int(state.get('CheckInsSinceSend') or 0)
    except Exception:
        # An unreadable cache falls through to sending, the safe direction, but
        # is reported: a cache that can never be read means hardware is
        # re-sent on every check-in, which is the cost it exists to avoid.
        print('EndpointOps: could not read %s; hardware inventory will be re-sent this check-in.' % HARDWARE_STATE_PATH, file=sys.stderr)
        previous_fingerprint, checkins_since_send = '', 0
    changed = (fingerprint != previous_fingerprint) or not fingerprint
    if changed or checkins_since_send >= int(settings.get('CollectEveryNCheckIns') or 24):
        report['HardwareInventory'] = inventory
        report['HardwareInventoryChanged'] = changed
        report['HardwareInventoryCollectedAt'] = inventory.get('CollectedAt') or now()
        checkins_since_send = 0
    else:
        checkins_since_send += 1
    try:
        # write_json chmods 0o600: this holds the serial number and platform UUID, which are identifying.
        write_json(HARDWARE_STATE_PATH, {'Fingerprint': fingerprint,
                                         'CheckInsSinceSend': checkins_since_send,
                                         'LastEvaluatedAt': now()})
    except Exception as exc:
        print('EndpointOps: could not persist %s (%s); the next check-in will re-send hardware inventory.' % (HARDWARE_STATE_PATH, exc), file=sys.stderr)
    return report


def tool_inventory():
    epp_name=''; epp_ver=''; epp_pattern=''
    mdatp=run(['mdatp','health','--field','app_version']) if shutil.which('mdatp') else ''
    if mdatp:
        epp_name='Microsoft Defender for Endpoint'; epp_ver=mdatp; epp_pattern=run(['mdatp','health','--field','definitions_version'])
    return {
        'EPPInstalled': bool(epp_name), 'EPPName': epp_name, 'EPPVersion': epp_ver, 'EPPPatternVersion': epp_pattern,
    }

def compliance_product_settings(cfg, server_settings=None):
    """Config-driven compliance product list; mirrors service_check_settings()."""
    settings = {'Enabled': True, 'Products': []}
    for src in (cfg.get('ComplianceProducts') if isinstance(cfg.get('ComplianceProducts'), dict) else None, server_settings if isinstance(server_settings, dict) else None):
        if not src: continue
        if 'Enabled' in src: settings['Enabled'] = bool(src.get('Enabled'))
        if isinstance(src.get('Products'), list): settings['Products'] = src.get('Products')
    return settings

def collect_compliance_products(settings):
    """Applies the generic pkg_version()/launchd_state() primitives against each
    configured product's pattern lists. Installed is true when either a package
    version or the launchd state matches, uniformly for every configured product."""
    if not settings or not settings.get('Enabled'):
        return []
    rows = []
    for p in settings.get('Products') or []:
        if not isinstance(p, dict) or p.get('Enabled') is False:
            continue
        name = str(p.get('Name') or '').strip()
        if not name:
            continue
        pkg_ids = [str(x) for x in (p.get('MacOSPackageIds') or []) if str(x).strip()]
        labels = [str(x) for x in (p.get('MacOSLaunchdLabels') or []) if str(x).strip()]
        version = pkg_version(pkg_ids) if pkg_ids else ''
        status = ''
        for label in labels:
            status = launchd_state(label)
            if status in ('running', 'loaded'):
                break
        rows.append({'Name': name, 'Installed': bool(version or status in ('running', 'loaded')), 'Version': version, 'Status': status, 'MatchedDisplayName': ''})
    return rows

def version_parts(v): return [int(x) for x in re.findall(r'\d+', str(v))[:8]] or [0]
def newer(latest,current):
    a,b=version_parts(latest),version_parts(current); width=max(len(a),len(b)); a += [0]*(width-len(a)); b += [0]*(width-len(b)); return a>b
def list_value(value):
    if value is None: return []
    if isinstance(value, list): return value
    return [value]
def canonical_json_bytes(value): return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
def trusted_update_certificates(cfg):
    certs=[]
    for text in list_value(cfg.get('TrustedUpdateSigningCertificates')):
        text=str(text or '').strip()
        if text: certs.append(text)
    for path in list_value(cfg.get('TrustedUpdateSigningCertificateFiles')):
        try:
            text=Path(str(path)).expanduser().read_text(encoding='utf-8').strip()
            if text: certs.append(text)
        except Exception: pass
    return certs
def verify_signature_with_certificate(cert_text, data, signature):
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        cert_bytes=cert_text.encode('utf-8')
        try: cert=x509.load_pem_x509_certificate(cert_bytes)
        except ValueError: cert=x509.load_der_x509_certificate(base64.b64decode(''.join(cert_text.split())))
        cert.public_key().verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        return True
    except ImportError:
        pass
    except Exception:
        return False
    if not Path('/usr/bin/openssl').exists(): return False
    tmpdir=tempfile.mkdtemp(prefix='endpointops-update-trust-')
    try:
        cert_path=Path(tmpdir)/'cert.pem'; data_path=Path(tmpdir)/'manifest.json'; sig_path=Path(tmpdir)/'manifest.sig'; pub_path=Path(tmpdir)/'pubkey.pem'
        cert_path.write_text(cert_text, encoding='utf-8'); data_path.write_bytes(data); sig_path.write_bytes(signature)
        p=subprocess.run(['/usr/bin/openssl','x509','-pubkey','-noout','-in',str(cert_path)], text=True, capture_output=True, timeout=15)
        if p.returncode != 0: return False
        pub_path.write_text(p.stdout, encoding='utf-8')
        p=subprocess.run(['/usr/bin/openssl','dgst','-sha256','-verify',str(pub_path),'-signature',str(sig_path),str(data_path)], text=True, capture_output=True, timeout=15)
        return p.returncode == 0
    except Exception:
        return False
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
def verify_agent_update_trust(cfg, resp, raw, actual_sha, platform_name):
    if not bool(cfg.get('RequireSignedAgentUpdates', True)):
        return 'Signed agent update verification is disabled by endpoint config; lab mode only.'
    trust=resp.get('ArtifactTrust') if isinstance(resp.get('ArtifactTrust'), dict) else {}
    manifest=trust.get('Manifest') if isinstance(trust.get('Manifest'), dict) else None
    if not manifest: raise RuntimeError('Signed agent update required, but ArtifactTrust.Manifest is missing.')
    if str(trust.get('Mode') or '') != 'SignedManifest': raise RuntimeError('Unsupported agent update trust mode.')
    if str(trust.get('SignatureAlgorithm') or '') != UPDATE_SIGNATURE_ALGORITHM: raise RuntimeError('Unsupported agent update signature algorithm.')
    if str(trust.get('Canonicalization') or '') != UPDATE_SIGNATURE_CANONICALIZATION: raise RuntimeError('Unsupported agent update canonicalization.')
    checks={'ArtifactType':'standard-agent','Platform':platform_name,'FileName':str(resp.get('FileName') or ''),'Sha256':actual_sha,'Version':str(resp.get('LatestVersion') or ''),'SignatureAlgorithm':UPDATE_SIGNATURE_ALGORITHM,'Canonicalization':UPDATE_SIGNATURE_CANONICALIZATION}
    for key, expected in checks.items():
        if str(manifest.get(key) or '') != str(expected): raise RuntimeError(f'Agent update manifest {key} mismatch.')
    # Freshness floor (opt-in, 0 = not enforced): a validly-signed manifest for an
    # older-but-still-newer-than-installed release would otherwise stay acceptable
    # indefinitely. CreatedAt is stamped on every manifest.
    max_manifest_age_days = int(cfg.get('MaxManifestAgeDays') or 0)
    if max_manifest_age_days > 0:
        created_at_raw = str(manifest.get('CreatedAt') or '').strip()
        try:
            created_at = datetime.fromisoformat(created_at_raw.replace('Z', '+00:00'))
            if created_at.tzinfo is None: created_at = created_at.replace(tzinfo=timezone.utc)
        except Exception:
            raise RuntimeError('Agent update manifest CreatedAt is missing or unparsable; cannot verify freshness.')
        age_days = (datetime.now(timezone.utc) - created_at).total_seconds() / 86400.0
        if age_days > max_manifest_age_days:
            raise RuntimeError(f'Agent update manifest is too old (signed {age_days:.1f} days ago; MaxManifestAgeDays={max_manifest_age_days}). Update rejected.')
    if not newer(str(manifest.get('Version') or ''), VERSION): raise RuntimeError('Agent update manifest does not advance the installed agent version; rollback refused.')
    floor=str(manifest.get('MinimumAcceptedPreviousVersion') or manifest.get('RollbackFloorVersion') or '').strip()
    if floor and newer(floor, VERSION): raise RuntimeError(f'Installed agent version is below the signed update floor: {floor}')
    key_id=str(manifest.get('KeyId') or '').strip()
    trusted_key_ids=[str(x).strip() for x in list_value(cfg.get('TrustedUpdateSigningKeyIds')) if str(x).strip()]
    if not key_id or not trusted_key_ids or key_id not in trusted_key_ids: raise RuntimeError(f'Agent update signing key is not pinned: {key_id or "missing"}')
    sig_b64=str(trust.get('SignatureBase64') or '').strip()
    if not sig_b64: raise RuntimeError('Signed agent update required, but SignatureBase64 is missing.')
    try: signature=base64.b64decode(sig_b64, validate=True)
    except Exception as exc: raise RuntimeError(f'Agent update signature is not valid base64: {exc}')
    manifest_bytes=canonical_json_bytes(manifest)
    certs=trusted_update_certificates(cfg)
    if not certs: raise RuntimeError('No trusted update signing certificates are pinned on this endpoint.')
    if not any(verify_signature_with_certificate(cert, manifest_bytes, signature) for cert in certs): raise RuntimeError('Agent update signature verification failed.')
    return f'Agent update signature verified with pinned key {key_id}.'

def verify_tray_companion_trust(cfg, resp, actual_sha, platform_name, expected_version):
    """Sibling of verify_agent_update_trust() for the tray-companion payload: same
    manifest+signature scheme and pinned-key trust anchor, but without the
    freshness/rollback-floor checks that only make sense for the self-updating
    agent script -- the companion has no "currently installed version" concept
    client-side; it is re-fetched and reinstalled every check-in.
    """
    if not bool(cfg.get('RequireSignedAgentUpdates', True)):
        return 'Signed tray-companion verification is disabled by endpoint config; lab mode only.'
    trust=resp.get('ArtifactTrust') if isinstance(resp.get('ArtifactTrust'), dict) else {}
    manifest=trust.get('Manifest') if isinstance(trust.get('Manifest'), dict) else None
    if not manifest: raise RuntimeError('Signed tray-companion required, but ArtifactTrust.Manifest is missing.')
    if str(trust.get('Mode') or '') != 'SignedManifest': raise RuntimeError('Unsupported tray-companion trust mode.')
    if str(trust.get('SignatureAlgorithm') or '') != UPDATE_SIGNATURE_ALGORITHM: raise RuntimeError('Unsupported tray-companion signature algorithm.')
    if str(trust.get('Canonicalization') or '') != UPDATE_SIGNATURE_CANONICALIZATION: raise RuntimeError('Unsupported tray-companion canonicalization.')
    checks={'ArtifactType':'tray-companion','Platform':platform_name,'FileName':str(resp.get('FileName') or ''),'Sha256':actual_sha,'Version':str(expected_version),'SignatureAlgorithm':UPDATE_SIGNATURE_ALGORITHM,'Canonicalization':UPDATE_SIGNATURE_CANONICALIZATION}
    for key, expected in checks.items():
        if str(manifest.get(key) or '') != str(expected): raise RuntimeError(f'Tray-companion manifest {key} mismatch.')
    key_id=str(manifest.get('KeyId') or '').strip()
    trusted_key_ids=[str(x).strip() for x in list_value(cfg.get('TrustedUpdateSigningKeyIds')) if str(x).strip()]
    if not key_id or not trusted_key_ids or key_id not in trusted_key_ids: raise RuntimeError(f'Tray-companion signing key is not pinned: {key_id or "missing"}')
    sig_b64=str(trust.get('SignatureBase64') or '').strip()
    if not sig_b64: raise RuntimeError('Signed tray-companion required, but SignatureBase64 is missing.')
    try: signature=base64.b64decode(sig_b64, validate=True)
    except Exception as exc: raise RuntimeError(f'Tray-companion signature is not valid base64: {exc}')
    manifest_bytes=canonical_json_bytes(manifest)
    certs=trusted_update_certificates(cfg)
    if not certs: raise RuntimeError('No trusted update signing certificates are pinned on this endpoint.')
    if not any(verify_signature_with_certificate(cert, manifest_bytes, signature) for cert in certs): raise RuntimeError('Tray-companion signature verification failed.')
    return f'Tray-companion signature verified with pinned key {key_id}.'

def self_update(cfg, force=False):
    result={'Attempted':False,'Updated':False,'Failed':False,'Message':'No update attempted.'}
    try:
        resp=post(cfg,'/api/agent/update',{'AgentVersion':VERSION,'Platform':'macOS','Force':bool(force)},auth=True)
        result.update({'Attempted':True,'LatestVersion':resp.get('LatestVersion','')})
        if not resp.get('UpdateAvailable'):
            result['Message']=resp.get('Reason') or 'Agent is current.'; return result
        raw=base64.b64decode(resp['ContentBase64']); expected=str(resp['Sha256']).lower(); actual=hashlib.sha256(raw).hexdigest()
        if actual != expected: raise RuntimeError(f'Agent update hash mismatch: expected {expected} got {actual}')
        trust_message=verify_agent_update_trust(cfg, resp, raw, actual, 'macos')
        target=Path(__file__).resolve(); backup=target.with_suffix(target.suffix+'.bak')
        backup_ok=False
        try: shutil.copy2(target, backup); backup_ok=True
        except Exception: pass
        # Staged in the TARGET's directory, not the system temp dir, so the rename
        # below is a same-filesystem operation. os.replace across devices raises.
        fd,tmp=tempfile.mkstemp(prefix='.endpointops-agent-',suffix='.py',dir=str(target.parent)); os.close(fd); Path(tmp).write_bytes(raw); os.chmod(tmp,0o755)
        # The installed script may be chflags uchg (immutable) -- clear it
        # just long enough to write the new version and refreshed
        # manifest/sig, then reapply it. Best-effort: older filesystems that
        # never supported the flag just no-op both calls.
        subprocess.run(['/usr/bin/chflags','nouchg',str(target)], capture_output=True)
        try:
            try:
                # os.replace, not copy2: the swap is atomic, so a crash or a concurrent run
                # never observes a half-written agent script at the real path. A process
                # already executing the old script keeps its own inode.
                os.replace(tmp,target)
                artifact_trust=resp.get('ArtifactTrust') if isinstance(resp.get('ArtifactTrust'), dict) else {}
                manifest=artifact_trust.get('Manifest')
                sig_b64=artifact_trust.get('SignatureBase64')
                if manifest:
                    write_json(Path(str(target)+'.manifest.json'), manifest)
                if sig_b64:
                    Path(str(target)+'.manifest.sig').write_text(str(sig_b64), encoding='utf-8')
            except Exception:
                # A partial copy/write here would otherwise leave a broken
                # script on disk that the next scheduled run re-invokes,
                # taking the endpoint permanently offline until an admin
                # manually restores from .bak. Roll back automatically instead.
                if backup_ok:
                    try:
                        shutil.copy2(backup, target)
                        result.setdefault('Warnings', []).append('Self-update failed partway through; rolled back to the previous agent version from .bak.')
                    except Exception as rollback_exc:
                        result.setdefault('Warnings', []).append(f'Self-update failed partway through AND rollback from .bak also failed: {rollback_exc}. Agent script on disk may be corrupt/partial -- manual intervention required.')
                else:
                    result.setdefault('Warnings', []).append('Self-update failed partway through and no .bak was available to roll back to. Agent script on disk may be corrupt/partial -- manual intervention required.')
                raise
        finally:
            reapply=subprocess.run(['/usr/bin/chflags','uchg',str(target)], capture_output=True)
            if reapply.returncode != 0 and reapply.stderr:
                result.setdefault('Warnings', []).append('Could not reapply immutable flag to installed agent script.')
        # os.replace() consumes the staging path, so tmp only exists to be removed
        # when the replace did not happen. Cleanup is best-effort.
        try: os.unlink(tmp)
        except FileNotFoundError: pass
        result.update({'Updated':True,'Sha256':actual,'SignatureVerified':True,'Message':f'Updated agent to {resp.get("LatestVersion")}. {trust_message} New version runs at next check-in.'})
    except Exception as exc:
        result['Message']=str(exc)
        # Reported to the server so a refused update shows up on the endpoint and in the rollout's ring health.
        result['Failed']=True
    return result

def write_public_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2)+'\n', encoding='utf-8')
    try: os.chmod(path, 0o644)
    except Exception: pass

def install_file(path, raw, mode=0o755):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix='endpointops-payload-', dir=str(path.parent)); os.close(fd)
    Path(tmp).write_bytes(raw); os.chmod(tmp, mode); shutil.copy2(tmp, path); os.unlink(tmp)
    try: os.chmod(path, mode)
    except Exception: pass

# --- EndpointOps Conform: capability broker wiring ---
# Direct port of EndpointOpsStandardAgent.ps1's Get-ConformSettings /
# Invoke-ConformCapabilityBroker / Invoke-ConformBrokerSelfUpdate /
# Invoke-ConformReconciliation. This reconciler is deliberately NOT trusted
# by the broker: it fetches /api/agent/reconcile's signed plans and hands
# each one to endpointops-broker unmodified, but the broker independently
# re-verifies every policy's signature itself before acting. A compromised
# copy of this script could refuse to relay a plan, or relay a stale one,
# but it cannot forge one the broker would accept.
#
# Trust model differs from Windows only in HOW the broker binary's own
# identity is verified before each invocation: Windows checks Authenticode
# status plus a pinned thumbprint list (TrustedAuthenticodeThumbprints);
# macOS has no Authenticode equivalent, so this checks `codesign --verify
# --strict` (the binary has a valid signature at all) plus a pinned identity
# list (TrustedCodesignIdentities) matched against the codesign "Authority="
# line -- same explicit-pin-in-config model as Windows, not reliance on a
# system-wide Keychain trust anchor. A self-signed identity has no Team
# Identifier, so the Authority common name is what gets pinned.

def get_conform_settings(cfg, server_settings=None):
    """Enabled follows "server wins, local config is the fallback", like every
    other policy family.

    BrokerPath and TrustFilePath are deliberately never taken from the server:
    they name the executable this agent runs and the trust anchor it verifies
    policy against."""
    conform = cfg.get('Conform') or {}
    enabled = bool(conform.get('Enabled', False))
    if isinstance(server_settings, dict) and 'Enabled' in server_settings:
        enabled = bool(server_settings.get('Enabled'))
    broker_path = str(conform.get('BrokerPath') or Path(__file__).resolve().parent / 'endpointops-broker')
    trust_file_path = str(conform.get('TrustFilePath') or Path(__file__).resolve().parent / 'conform-policy-trust.json')
    return {'Enabled': enabled, 'BrokerPath': broker_path, 'TrustFilePath': trust_file_path}

def verify_broker_codesign_identity(cfg, broker_path):
    """Empty TrustedCodesignIdentities means not enforced yet (rollout-safety
    default, same as Windows' empty thumbprint list) -- any validly
    codesigned binary is accepted. Once an admin populates the pin list,
    only a matching Authority is accepted. Raises on any failure; callers
    treat that as "refuse to invoke the broker," not a soft warning."""
    verify = subprocess.run(['/usr/bin/codesign', '--verify', '--strict', broker_path],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    if verify.returncode != 0:
        raise RuntimeError(f'capability broker binary failed codesign verification (exit {verify.returncode})')
    trusted = [str(x).strip() for x in list_value(cfg.get('TrustedCodesignIdentities')) if str(x).strip()]
    if not trusted:
        return
    info = subprocess.run(['/usr/bin/codesign', '-dv', '--verbose=4', broker_path],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=10)
    authority = ''
    for line in (info.stdout or '').splitlines():
        if line.startswith('Authority='):
            authority = line[len('Authority='):].strip()
            break
    if authority not in trusted:
        raise RuntimeError(f'capability broker binary signed by an untrusted identity (Authority={authority or "none"})')

def log_conform_summary(reconcile_response, results):
    """What Conform did this run, whatever the outcome -- the counterpart of
    the Windows agent's Write-ConformReconcileSummary. Every outcome is logged, so
    a run in which Conform could never act is distinguishable from one with
    nothing to do."""
    if not isinstance(reconcile_response, dict):
        return
    not_serving = str(reconcile_response.get('ServerNotServing') or '').strip()
    if not reconcile_response.get('ConformEnabled'):
        # ConformEnabled=false is also returned for a quarantined endpoint, which
        # is not "Conform is off". The server says which in ServerNotServing.
        if 'switched off' in not_serving.lower():
            print(f'Conform: the server reports Conform is off, so nothing was reconciled. {not_serving}', file=sys.stderr)
        elif not_serving:
            print(f'Conform: the server is not serving Conform to this endpoint, so nothing was reconciled: {not_serving}', file=sys.stderr)
        else:
            print('Conform: the server did not enable Conform for this endpoint, so nothing was reconciled.', file=sys.stderr)
        return
    if not_serving:
        print(f'WARNING: Conform: the server is serving no policies: {not_serving}', file=sys.stderr)
    plans = [p for p in (reconcile_response.get('ReconciliationPlans') or []) if p]
    held = [p for p in (reconcile_response.get('NotServed') or []) if isinstance(p, dict)]
    print(f"Conform: the server sent {len(plans)} plan(s); {len(held)} in-scope polic{'y' if len(held) == 1 else 'ies'} held back.", file=sys.stderr)
    for item in held:
        print(f"WARNING: Conform: policy '{item.get('PolicyId')}' ({item.get('Capability')}) is not being sent to this endpoint: {item.get('Reason')}", file=sys.stderr)
    for result in results or []:
        if not isinstance(result, dict):
            continue
        label = result.get('Capability') or 'plan'
        run = f" (run {result.get('RemediationRunId')})" if result.get('RemediationRunId') else ''
        if result.get('Ok'):
            print(f'Conform: {label}{run} converged.', file=sys.stderr)
        else:
            print(f"WARNING: Conform: {label}{run} did not converge: {result.get('Error')}", file=sys.stderr)


def conform_broker_features(cfg, broker_path):
    """What the capability broker says it can do, for the server to decide what to send.

    The broker is verified exactly as it is before an apply, because this runs it as well; a broker that fails
    verification, predates the report (it prints a usage line and no JSON), or does not answer in time reports
    nothing, which the server reads as "unknown" and serves as it always did. Never raises."""
    try:
        if not Path(broker_path).is_file():
            return None
        verify_broker_codesign_identity(cfg, broker_path)
        proc = subprocess.run([broker_path, 'capabilities'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=20)
        lines = (proc.stdout or '').strip().splitlines()
        report = json.loads(lines[-1]) if lines else None
        if isinstance(report, dict) and report.get('Ok') is True and isinstance(report.get('Features'), list):
            return {'BrokerVersion': str(report.get('BrokerVersion') or '')[:32], 'Features': [str(x) for x in report['Features'][:64]]}
    except Exception:
        pass
    return None

def invoke_conform_capability_broker(cfg, broker_path, trust_file_path, plan):
    run_id = str(plan.get('RemediationRunId') or '')
    if not Path(broker_path).is_file():
        return {'RemediationRunId': run_id, 'Ok': False, 'Error': f'Capability broker binary not found at {broker_path}', 'BeforeState': None, 'AfterState': None, 'VerificationResult': None, 'DesiredArgsMismatch': None}
    try:
        verify_broker_codesign_identity(cfg, broker_path)
    except Exception as exc:
        print(f'EndpointOps: refusing to invoke capability broker at {broker_path} -- {exc}', file=sys.stderr)
        return {'RemediationRunId': run_id, 'Ok': False, 'Error': f'Capability broker binary failed codesign verification: {exc}', 'BeforeState': None, 'AfterState': None, 'VerificationResult': None, 'DesiredArgsMismatch': None}
    if not Path(trust_file_path).is_file():
        return {'RemediationRunId': run_id, 'Ok': False, 'Error': f'Conform policy-trust file not found at {trust_file_path}', 'BeforeState': None, 'AfterState': None, 'VerificationResult': None, 'DesiredArgsMismatch': None}
    # Briefly holds one plan's full signed content (the policy + its
    # signature) on local disk so the broker (a separate process) can read
    # it -- deleted below regardless of outcome. This is a transport detail
    # only: the content is exactly what the server already sent this
    # endpoint over its authenticated channel, not a new secret.
    fd, request_path = tempfile.mkstemp(prefix='endpointops-conform-', suffix='.json')
    os.close(fd)
    try:
        Path(request_path).write_text(json.dumps(plan), encoding='utf-8')
        # --endpoint-identity: this endpoint's OWN locally-known identity
        # (the same `host` value already reported as Hostname at every
        # check-in), never anything read back out of the plan/response Core
        # sent -- must come from state Core cannot control.
        proc = subprocess.run(
            [broker_path, 'apply', '--request-file', request_path, '--trust-file', trust_file_path, '--endpoint-identity', host],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120,
        )
        result_text = (proc.stdout or '').strip()
        result = None
        if result_text:
            try: result = json.loads(result_text.splitlines()[-1])
            except Exception: result = None
        if result is None:
            return {'RemediationRunId': run_id, 'Ok': False, 'Error': f'Broker produced no parseable result (exit code {proc.returncode}): {result_text}', 'BeforeState': None, 'AfterState': None, 'VerificationResult': None, 'DesiredArgsMismatch': None}
        return {
            'RemediationRunId': str(result.get('RemediationRunId') or run_id),
            'Ok': bool(result.get('Ok', False)),
            'Error': result.get('Error'),
            'BeforeState': result.get('BeforeState'),
            'AfterState': result.get('AfterState'),
            'VerificationResult': result.get('VerificationResult'),
            # endpointops-broker's own non-blocking audit signal (main.rs's
            # BrokerResult.DesiredArgsMismatch) -- relayed through to
            # /api/agent/report unchanged, same as every other field here;
            # this function itself never acts on it.
            'DesiredArgsMismatch': result.get('DesiredArgsMismatch'),
        }
    except Exception as exc:
        return {'RemediationRunId': run_id, 'Ok': False, 'Error': f'Failed to invoke capability broker: {exc}', 'BeforeState': None, 'AfterState': None, 'VerificationResult': None, 'DesiredArgsMismatch': None}
    finally:
        try: os.unlink(request_path)
        except Exception: pass

def invoke_conform_broker_self_update(cfg, broker_path):
    """Keeps an already-enrolled endpoint's broker binary current via the
    same trustworthy delivery path agent updates already use (POST
    /api/agent/conform-broker-update), not just at initial enrollment.
    Hash-driven (BrokerSha256), not version-string-driven -- see the
    server's handle_agent_conform_broker_update docstring for why. Verifies
    the downloaded content's SHA-256 AND its codesign identity (same check
    invoke_conform_capability_broker re-runs on every single invocation
    anyway) before ever replacing the installed binary."""
    result = {'Attempted': False, 'Updated': False, 'Message': 'No update attempted.', 'Sha256': ''}
    try:
        current_sha256 = ''
        if Path(broker_path).is_file():
            current_sha256 = hashlib.sha256(Path(broker_path).read_bytes()).hexdigest()
        resp = post(cfg, '/api/agent/conform-broker-update', {'Platform': 'macOS', 'BrokerSha256': current_sha256}, auth=True)
        result['Attempted'] = True
        if not resp.get('UpdateAvailable'):
            result['Message'] = resp.get('Reason') or 'Capability broker is current.'
            return result
        raw = base64.b64decode(resp['ContentBase64'])
        expected = str(resp['Sha256']).lower()
        actual = hashlib.sha256(raw).hexdigest()
        if actual != expected:
            raise RuntimeError(f'Downloaded capability broker hash mismatch. Expected {expected} but got {actual}')
        fd, tmp = tempfile.mkstemp(prefix='endpointops-broker-')
        os.close(fd)
        Path(tmp).write_bytes(raw)
        os.chmod(tmp, 0o755)
        # Re-verify codesign identity HERE too (not just at invocation time
        # in invoke_conform_capability_broker) -- refusing an untrustworthy
        # download before it ever touches the installed path, the same
        # defense-in-depth shape self_update() already applies to the agent
        # script itself.
        try:
            verify_broker_codesign_identity(cfg, tmp)
        except Exception as exc:
            raise RuntimeError(f'Downloaded capability broker failed codesign verification: {exc}') from exc
        install_file(Path(broker_path), raw, mode=0o755)
        os.unlink(tmp)
        result.update({'Updated': True, 'Sha256': actual, 'Message': 'Capability broker updated.'})
        return result
    except Exception as exc:
        result['Message'] = f'Capability broker update failed: {exc}'
        print(f'EndpointOps: {result["Message"]}', file=sys.stderr)
        return result

def invoke_conform_reconciliation(cfg, reconcile_response):
    results = []
    if not reconcile_response.get('ConformEnabled'):
        return results
    settings = get_conform_settings(cfg)
    for plan in (reconcile_response.get('ReconciliationPlans') or []):
        results.append(invoke_conform_capability_broker(cfg, settings['BrokerPath'], settings['TrustFilePath'], plan))
    return results

def kickstart_launch_agent(label, plist_path):
    result={'Attempted':False,'Started':False,'ConsoleUser':'','Message':'No console user session found.'}
    user=run(['/usr/bin/stat','-f','%Su','/dev/console'])
    if not user or user in ('root','loginwindow'):
        return result
    uid=run(['/usr/bin/id','-u',user])
    if not uid:
        return result
    result.update({'Attempted':True,'ConsoleUser':user})
    subprocess.run(['/bin/launchctl','asuser',uid,'/bin/launchctl','bootout',f'gui/{uid}',str(plist_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    boot=subprocess.run(['/bin/launchctl','asuser',uid,'/bin/launchctl','bootstrap',f'gui/{uid}',str(plist_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    kick=subprocess.run(['/bin/launchctl','asuser',uid,'/bin/launchctl','kickstart','-k',f'gui/{uid}/{label}'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    result.update({'Started':boot.returncode == 0 or kick.returncode == 0,'Message':'LaunchAgent bootstrap attempted for current console user.'})
    return result

def deploy_user_companion(cfg, tray_settings):
    result={'Attempted':False,'Installed':False,'Enabled':False,'Message':'TrayCompanion policy not evaluated.'}
    if not isinstance(tray_settings, dict):
        result['Message']='TrayCompanion settings were not supplied by the server.'; return result
    if not tray_settings.get('Enabled'):
        result.update({'Attempted':True,'Enabled':False,'Message':'TrayCompanion.Enabled=false.'}); return result
    result.update({'Attempted':True,'Enabled':True})
    # The tray companion is built on rumps/PyObjC (native AppKit) and requires the
    # rumps package; verify it is present before installing a LaunchAgent that
    # would otherwise fail to start.
    check = subprocess.run(['/usr/bin/python3', '-c', 'import rumps'], capture_output=True, timeout=15)
    if check.returncode != 0:
        result['Message'] = 'rumps is not installed for /usr/bin/python3; skipping tray companion install. Run: sudo pip3 install rumps pyobjc-framework-Cocoa'
        return result
    try:
        root=Path(__file__).resolve().parent
        companion_resp=post(cfg,'/api/agent/tray-companion',{'AgentVersion':VERSION,'Platform':'macOS'},auth=True)
        if not companion_resp.get('Available'):
            result['Message']=companion_resp.get('Reason') or 'Companion payload unavailable.'; return result
        companion_raw=base64.b64decode(companion_resp['ContentBase64'])
        companion_hash=hashlib.sha256(companion_raw).hexdigest()
        # Sha256 is required unconditionally: a blanked or stripped field must fail
        # closed rather than skip the integrity check.
        expected=str(companion_resp.get('Sha256') or '').lower()
        if not expected: raise RuntimeError('Companion payload response is missing Sha256; refusing to install unverified.')
        if companion_hash != expected: raise RuntimeError(f'Companion hash mismatch: expected {expected} got {companion_hash}')
        trust_message=verify_tray_companion_trust(cfg, companion_resp, companion_hash, 'macos', companion_resp.get('Version'))
        companion_path=root / 'endpointops-tray-companion.py'
        install_file(companion_path, companion_raw, 0o755)
        label='com.endpointops.traycompanion'
        legacy_plist=Path('/Library/LaunchAgents/com.endpointops.usercompanion.plist')
        if legacy_plist.exists():
            try: legacy_plist.unlink()
            except Exception: pass
        plist_path=Path(f'/Library/LaunchAgents/{label}.plist')
        plist={
            'Label':label,
            'ProgramArguments':['/usr/bin/python3', str(companion_path)],
            'RunAtLoad':True,
            'KeepAlive':False,
            'StandardOutPath':'/tmp/endpointops-traycompanion.out',
            'StandardErrorPath':'/tmp/endpointops-traycompanion.err'
        }
        plist_path.write_bytes(plistlib.dumps(plist))
        os.chmod(plist_path, 0o644)
        launch_result=kickstart_launch_agent(label, plist_path)
        result.update({
            'Installed':True,'Message':f'macOS tray companion installed as a LaunchAgent. {trust_message}',
            'CompanionScriptPath':str(companion_path),'LaunchAgentPath':str(plist_path),'CompanionSha256':companion_hash,
            'LaunchAgentStart':launch_result,'SignatureVerified':True
        })
    except Exception as exc:
        result['Message']=str(exc)
    return result

TRAY_STATUS_PATH = Path('/Library/Application Support/EndpointOpsStandard/tray-status.json')


# A failed run is remembered here until the server has acknowledged it.
#
# An endpoint that cannot reach the server looks exactly like one that is
# switched off: both stop checking in, and the console says "stale". The agent
# knows which it was, but on the failing run the only place it can say so is
# its own log -- because what it needs to report to is what failed. So the
# failure is kept here, sent with the first check-in that succeeds, and deleted
# only once the server confirms it stored it. A server older than this agent
# ignores the field and does not acknowledge, so the record survives and is
# sent again rather than being discarded unseen.
LAST_FAILURE_PATH = TRAY_STATUS_PATH.parent / 'last-failure.json'


def write_last_failure(message, hint=''):
    try:
        LAST_FAILURE_PATH.parent.mkdir(parents=True, exist_ok=True)
        stamp = now()
        first, count = stamp, 0
        try:
            prev = json.loads(LAST_FAILURE_PATH.read_text(encoding='utf-8'))
            if isinstance(prev, dict):
                first = str(prev.get('FirstFailureAt') or stamp)
                count = int(prev.get('FailureCount') or 0)
        except Exception:
            pass
        record = {
            'FirstFailureAt': first,
            'LastFailureAt': stamp,
            'FailureCount': count + 1,
            'Message': str(message)[:1000],
            'Hint': str(hint)[:1000],
            'ExitCode': 1,
        }
        tmp = LAST_FAILURE_PATH.with_suffix('.json.tmp')
        tmp.write_text(json.dumps(record), encoding='utf-8')
        os.replace(tmp, LAST_FAILURE_PATH)
        mark_tray_failed(message)
    except Exception:
        pass


def read_last_failure():
    try:
        data = json.loads(LAST_FAILURE_PATH.read_text(encoding='utf-8'))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def with_last_failure(body):
    """Attach a pending failure to a check-in body, if there is one."""
    pending = read_last_failure()
    if pending:
        body['LastFailure'] = pending
    return body


def clear_last_failure_if_acknowledged(response):
    if isinstance(response, dict) and response.get('LastFailureAcknowledged'):
        try:
            LAST_FAILURE_PATH.unlink()
        except FileNotFoundError:
            pass
        except Exception:
            pass

# Plain-language causes shown on the tray card. The wording follows the Bridge cause vocabulary; {help} is filled in by
# the tray, which knows whether a service desk is configured.
FAILURE_CAUSES = (
    (re.compile(r'authenticode|not validly .*signed|signature .*(could not|was not|did not)|manifest signature', re.I),
     'A file EndpointOps downloaded did not pass its safety check, so it was not used.',
     'Nothing unsigned was run. Your IT team needs to update the EndpointOps server; {help}.'),
    (re.compile(r'execution ticket has already been used|tickets? (is|are) single-use', re.I),
     'A change was refused because its permission had already been used.',
     'Nothing was changed. This clears by itself at the next check-in. If it keeps happening, {help}.'),
    (re.compile(r'trust relationship|SSL/TLS|SecureChannelFailure|certificate', re.I),
     'This computer does not trust the EndpointOps server\'s certificate.',
     'Your IT team needs to re-enrol this computer; {help}.'),
    (re.compile(r'could not be resolved|no such host|name or service not known|temporary failure in name resolution|nodename nor servname|name resolution', re.I),
     'This computer could not look up the EndpointOps server\'s name.',
     'Check your network or VPN, then use Check in now. If it keeps failing, {help}.'),
    (re.compile(r'unable to connect|actively refused|timed out|timeout|unreachable|connection refused|no route to host', re.I),
     'This computer could not connect to the EndpointOps server.',
     'Check your network, VPN or firewall, then use Check in now. If it keeps failing, {help}.'),
)
GENERIC_FAILURE = ('The last run stopped before it finished.',
                   'EndpointOps will try again at the next scheduled check-in. If it keeps failing, {help}.')


def tray_failure_cause(message):
    text = str(message or '')
    for pattern, cause, next_step in FAILURE_CAUSES:
        if pattern.search(text):
            return cause, next_step
    return GENERIC_FAILURE


def mark_tray_failed(message):
    # A failed run that could not report still tells the tray why: the cause is merged into the status file at once.
    try:
        try:
            current = json.loads(TRAY_STATUS_PATH.read_text(encoding='utf-8'))
        except Exception:
            current = {}
        if not isinstance(current, dict):
            current = {}
        cause, next_step = tray_failure_cause(message)
        current.update({'GeneratedAt': now(), 'LastResult': 'Failed', 'FailureCause': cause, 'FailureNext': next_step})
        TRAY_STATUS_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = TRAY_STATUS_PATH.with_suffix('.tmp')
        tmp.write_text(json.dumps(current, indent=2), encoding='utf-8')
        os.replace(tmp, TRAY_STATUS_PATH)
        os.chmod(TRAY_STATUS_PATH, 0o644)
    except Exception:
        pass


RESTART_PROBE_PATH = TRAY_STATUS_PATH.parent / 'restart-probe.json'
RESTART_PROBE_TTL_SECONDS = 6 * 3600


def mac_restart_pending():
    """True, False or None (unknown), for the tray's restart-needed notice.

    Apple lists updates that need a restart as "Action: restart" in `softwareupdate -l`. The listing is a network
    call, so the answer is kept for six hours. A listing that failed, timed out or could not be read is UNKNOWN,
    and unknown never produces a warning.
    """
    try:
        cached = json.loads(RESTART_PROBE_PATH.read_text(encoding='utf-8'))
        if isinstance(cached, dict) and isinstance(cached.get('Pending'), bool) and time.time() - float(cached.get('At') or 0) < RESTART_PROBE_TTL_SECONDS:
            return cached['Pending']
    except Exception:
        pass
    try:
        proc = subprocess.run(['softwareupdate', '-l'], capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            return None
        listing = (proc.stdout or '') + (proc.stderr or '')
        if not re.search(r'No new software available|Software Update found|Label:', listing, re.I):
            return None
        pending = bool(re.search(r'Action:\s*restart|\[restart\]', listing, re.I))
    except Exception:
        return None
    try:
        RESTART_PROBE_PATH.parent.mkdir(parents=True, exist_ok=True)
        RESTART_PROBE_PATH.write_text(json.dumps({'At': time.time(), 'Pending': pending}), encoding='utf-8')
        os.chmod(RESTART_PROBE_PATH, 0o644)
    except Exception:
        pass
    return pending



def write_tray_status(cfg, report, tray_settings):
    """Best-effort local status file for the native tray companion. Never
    raises: a status-file write failure must not break the check-in."""
    try:
        TRAY_STATUS_PATH.parent.mkdir(parents=True, exist_ok=True)
        status = {
            'SchemaVersion': '1.0',
            'GeneratedAt': now(),
            'AgentVersion': VERSION,
            'ServerUrl': cfg.get('ServerUrl', ''),
            'Hostname': report.get('Hostname', ''),
            'LastCheckInAt': now(),
            'LastResult': 'Success' if int(report.get('ExitCode') or 0) == 0 else 'Failed',
            'ComplianceSummary': report.get('ComplianceSummary') or {},
            'AgentUpdate': report.get('AgentUpdate') or {},
            'TrayCompanion': tray_settings or {},
        }
        status['RebootRequired'] = mac_restart_pending()
        if status['LastResult'] == 'Failed':
            pending = read_last_failure() or {}
            status['FailureCause'], status['FailureNext'] = tray_failure_cause(pending.get('Message') or report.get('Message') or '')
        tmp = TRAY_STATUS_PATH.with_suffix('.tmp')
        tmp.write_text(json.dumps(status, indent=2), encoding='utf-8')
        os.replace(tmp, TRAY_STATUS_PATH)
        os.chmod(TRAY_STATUS_PATH, 0o644)
    except Exception:
        pass

def make_uninstall_plan():
    result={'Attempted':True,'Scheduled':False,'Message':'Remote uninstall plan was not created.','CleanupScript':''}
    try:
        install_root=str(Path(__file__).resolve().parent)
        script=Path(tempfile.gettempdir()) / ('endpointops-standard-uninstall-' + uuid.uuid4().hex + '.sh')
        secret_key_dir=str(AGENT_SECRET_KEY_PATH.parent)
        tray_state_dir=str(TRAY_STATUS_PATH.parent)
        lines=['#!/bin/sh','set +e','sleep 8',
            'launchctl bootout system /Library/LaunchDaemons/com.endpointops.standard.agent.plist >/dev/null 2>&1 || true',
            'rm -f /Library/LaunchDaemons/com.endpointops.standard.agent.plist',
            # Remove the user-session tray companion LaunchAgent (current + legacy).
            'launchctl bootout gui/$(id -u) /Library/LaunchAgents/com.endpointops.traycompanion.plist >/dev/null 2>&1 || true',
            'rm -f /Library/LaunchAgents/com.endpointops.traycompanion.plist /Library/LaunchAgents/com.endpointops.usercompanion.plist',
            # Clean data removal on decommission: install tree, config (holds the
            # AgentSecret), the privileged agent-secret key, and cached tray status.
            'rm -rf '+json.dumps(install_root)+' '+json.dumps(secret_key_dir)+' '+json.dumps(tray_state_dir),
            'rm -f /Library/Preferences/com.endpointops.standard.agent.json',
            'rm -f "$0"','']
        script.write_text('\n'.join(lines), encoding='utf-8'); os.chmod(script,0o700)
        result.update({'Scheduled':True,'CleanupScript':str(script),'Message':'Remote uninstall accepted. Cleanup will run after this report is submitted.'})
    except Exception as exc: result['Message']=str(exc)
    return result

def start_uninstall(plan):
    try:
        if plan and plan.get('Scheduled') and plan.get('CleanupScript'):
            subprocess.Popen(['/bin/sh', plan['CleanupScript']], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    except Exception: pass

def verify_installed_artifact(cfg):
    """Checks the currently-running script file against a manifest+signature
    pair installed alongside it -- distinct from verify_agent_update_trust(),
    which only ever validates bytes just downloaded during self-update. This
    is the defense-in-depth layer behind the chflags uchg immutable flag: it
    reuses the same trusted-certificate infrastructure but checks what's
    already on disk, catching tampering on volumes where the flag isn't
    supported or was cleared."""
    target = Path(__file__).resolve()
    manifest_path = Path(str(target) + '.manifest.json')
    signature_path = Path(str(target) + '.manifest.sig')
    if not manifest_path.exists() or not signature_path.exists():
        print('WARNING: installed-artifact manifest/signature not found; skipping self-check. Deploy via an updated installer/enrollment package to enable.', file=sys.stderr)
        return
    require_strict = bool(cfg.get('RequireInstalledArtifactSignature', False))
    try:
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        signature = base64.b64decode(signature_path.read_text(encoding='utf-8').strip(), validate=True)
        actual_hash = hashlib.sha256(target.read_bytes()).hexdigest()
        checks = {'ArtifactType': 'standard-agent', 'Platform': 'macos', 'FileName': target.name, 'Sha256': actual_hash}
        for key, expected in checks.items():
            if str(manifest.get(key) or '') != str(expected):
                raise RuntimeError(f'installed-artifact manifest {key} mismatch')
        manifest_bytes = canonical_json_bytes(manifest)
        certs = trusted_update_certificates(cfg)
        if not any(verify_signature_with_certificate(cert, manifest_bytes, signature) for cert in certs):
            raise RuntimeError('installed-artifact manifest signature verification failed')
    except Exception as exc:
        print(f'CRITICAL: installed agent script failed its startup integrity self-check ({exc}). The file on disk may have been tampered with.', file=sys.stderr)
        if require_strict:
            raise SystemExit(1)

# ---- tier-cadence-begin ----
# PolicyCheck acts on what it finds, and the server can set each tier's
# interval. Both are bounded here because both are driven by server-supplied
# values: a digest that is not 64 lowercase hex is "no information", and an
# interval that is not a whole number is ignored so the endpoint keeps the one
# it already has. Nothing from the server is ever interpolated as text into a
# unit file, plist or command -- only a clamped integer.
TIER_INTERVAL_FLOOR_SECONDS = 30
TIER_INTERVAL_CEILING_SECONDS = 7 * 24 * 3600
POLICY_ESCALATION_MIN_GAP_SECONDS = 120
_DIGEST_PATTERN = re.compile(r'^[0-9a-f]{64}$')
POLICY_SNAPSHOT = None
def clean_digest(value):
    return value if isinstance(value, str) and _DIGEST_PATTERN.match(value) else ''
def clean_tier_interval(value):
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return max(TIER_INTERVAL_FLOOR_SECONDS, min(TIER_INTERVAL_CEILING_SECONDS, value))
def policy_escalation_decision(resp, state, now_epoch):
    """(escalate, reason). Escalation means "run the full Checkin now", never a
    lighter private path, so every check a Checkin makes still applies.
    Reasons: unchanged / seed (caller records the digests as acted), escalate-policy,
    escalate-jobs, throttled, invalid."""
    if not isinstance(resp, dict) or not isinstance(state, dict):
        return False, 'invalid'
    policy = clean_digest(resp.get('PolicyDigest'))
    if not policy:
        return False, 'invalid'
    jobs = clean_digest(resp.get('JobsDigest'))
    acted_policy = clean_digest(state.get('ActedPolicyDigest'))
    if not acted_policy:
        return False, 'seed'
    acted_jobs = clean_digest(state.get('ActedJobsDigest'))
    if policy != acted_policy:
        reason = 'escalate-policy'
    elif jobs and jobs != acted_jobs:
        reason = 'escalate-jobs'
    else:
        return False, 'unchanged'
    last = state.get('LastEscalationEpoch')
    if isinstance(last, (int, float)) and not isinstance(last, bool) and 0 <= now_epoch - last < POLICY_ESCALATION_MIN_GAP_SECONDS:
        return False, 'throttled'
    return True, reason
def read_policy_state():
    try:
        state = read_json(POLICY_STATE_PATH, {})
    except Exception:
        return {}
    return state if isinstance(state, dict) else {}
def write_policy_state(state):
    try:
        write_json(POLICY_STATE_PATH, state)
    except Exception as exc:
        print(f'EndpointOps: could not save the PolicyCheck state: {exc}', file=sys.stderr)
def record_acted_digests(state, resp):
    policy = clean_digest(resp.get('PolicyDigest')) if isinstance(resp, dict) else ''
    if not policy:
        return
    state['ActedPolicyDigest'] = policy
    state['ActedJobsDigest'] = clean_digest(resp.get('JobsDigest'))
    state['PolicyDigest'] = policy
    state['JobsPending'] = bool(resp.get('JobsPending'))
def fetch_policy_snapshot(cfg):
    if not cfg.get('AgentId') or not cfg.get('AgentSecret'):
        return None
    try:
        snapshot = post(cfg, '/api/agent/policy-check', {'AgentVersion': VERSION, 'Platform': PLATFORM_NAME}, auth=True)
    except Exception:
        return None
    return snapshot if isinstance(snapshot, dict) else None
def finish_policy_state(snapshot, cfg):
    """Called once a Checkin has run to completion. Only now are the digests
    the run started from recorded as acted on, so a run that failed halfway is
    retried by the next PolicyCheck instead of being forgotten."""
    if not isinstance(snapshot, dict):
        return
    try:
        state = read_policy_state()
        record_acted_digests(state, snapshot)
        apply_tier_state(snapshot, state)
        state['LastCheckedAt'] = now()
        write_policy_state(state)
    except Exception as exc:
        print(f'EndpointOps: could not record the policy state after Checkin: {exc}', file=sys.stderr)
PLATFORM_NAME = 'macOS'
TIER_LAUNCHD_JOBS = {
    'PolicyCheckIntervalSeconds': 'com.endpointops.standard.agent.policy-check',
    'CheckInIntervalSeconds': 'com.endpointops.standard.agent',
    'TelemetryIntervalSeconds': 'com.endpointops.standard.agent.telemetry',
}
# Fixed at import: a PolicyCheck that escalates into a Checkin changes
# AGENT_MODE, but this process is still the PolicyCheck launchd job, and
# booting that job out would kill the run asking for it.
OWN_LAUNCHD_LABEL = {'policy-check': TIER_LAUNCHD_JOBS['PolicyCheckIntervalSeconds'], 'telemetry': TIER_LAUNCHD_JOBS['TelemetryIntervalSeconds']}.get(AGENT_MODE, TIER_LAUNCHD_JOBS['CheckInIntervalSeconds'])
LAUNCHD_LABEL_MODES = {TIER_LAUNCHD_JOBS['PolicyCheckIntervalSeconds']: 'policy-check', TIER_LAUNCHD_JOBS['CheckInIntervalSeconds']: 'checkin', TIER_LAUNCHD_JOBS['TelemetryIntervalSeconds']: 'telemetry'}
def tier_job_idle(label):
    """True when no run of that tier holds its lock. A tier mid-run must not be
    booted out from under itself."""
    mode = LAUNCHD_LABEL_MODES.get(label)
    if not mode:
        return False
    try:
        handle = os.fdopen(os.open(str(RUN_LOCK_PATH.with_name(f'agent-run.{mode}.lock')), os.O_CREAT | os.O_WRONLY, 0o600), 'w')
    except Exception:
        return False
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(handle, fcntl.LOCK_UN)
        return True
    except OSError:
        return False
    finally:
        handle.close()
def apply_tier_intervals(resp, applied, plist_dir='/Library/LaunchDaemons', runner=None, pending=None):
    """Rewrites StartInterval in the plist of each tier whose server-delivered
    interval differs from the one last applied, and reloads every job except
    the one currently running: booting out a launchd job terminates the process
    asking for it. The running tier's reload is left to another tier's run via
    the pending list kept in the state file (see reload_pending_launchd_jobs).
    Returns the new applied map."""
    import plistlib
    runner = runner or subprocess.run
    previous = dict(applied) if isinstance(applied, dict) else {}
    result = dict(previous)
    for key, label in TIER_LAUNCHD_JOBS.items():
        seconds = clean_tier_interval(resp.get(key) if isinstance(resp, dict) else None)
        if seconds is None or previous.get(key) == seconds:
            continue
        plist_path = Path(plist_dir) / f'{label}.plist'
        try:
            with open(plist_path, 'rb') as handle:
                document = plistlib.load(handle)
            document['StartInterval'] = int(seconds)
            tmp = plist_path.with_name('.' + plist_path.name + '.tmp')
            with open(tmp, 'wb') as handle:
                plistlib.dump(document, handle)
            os.chmod(tmp, 0o644)
            os.replace(tmp, plist_path)
        except Exception as exc:
            print(f'EndpointOps: could not set the {key} on {label}: {exc}', file=sys.stderr)
            continue
        result[key] = seconds
        if pending is not None and label not in pending:
            pending.append(label)
    return result
def reload_launchd_job(label, plist_path, runner=None):
    runner = runner or subprocess.run
    try:
        runner(['/bin/launchctl', 'bootout', f'system/{label}'], timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        runner(['/bin/launchctl', 'bootstrap', 'system', str(plist_path)], check=True, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception as exc:
        print(f'EndpointOps: could not reload {label}: {exc}', file=sys.stderr)
        return False
def reload_pending_launchd_jobs(state, plist_dir='/Library/LaunchDaemons', runner=None):
    """Reloads the jobs a previous run rewrote but could not reload itself."""
    pending = [label for label in (state.get('PendingLaunchdReload') or []) if isinstance(label, str)]
    remaining = []
    for label in pending:
        if label == OWN_LAUNCHD_LABEL or label not in TIER_LAUNCHD_JOBS.values() or not tier_job_idle(label):
            if label in TIER_LAUNCHD_JOBS.values():
                remaining.append(label)
            continue
        if not reload_launchd_job(label, Path(plist_dir) / f'{label}.plist', runner):
            remaining.append(label)
    state['PendingLaunchdReload'] = remaining
def apply_tier_state(resp, state):
    pending = [label for label in (state.get('PendingLaunchdReload') or []) if isinstance(label, str)]
    state['AppliedIntervals'] = apply_tier_intervals(resp, state.get('AppliedIntervals'), pending=pending)
    state['PendingLaunchdReload'] = pending
    reload_pending_launchd_jobs(state)
# ---- tier-cadence-end ----

# Before anything else with side effects: a second launchd-triggered run must not
# start while a slow one is still going. Exits 0, not 1 -- an overlapping trigger
# is normal operation on a host where a long brew transaction ran over its
# interval, not a failure launchd should report.
if not acquire_single_instance_lock():
    print('EndpointOps Standard Agent: another run is already in progress; exiting without doing anything.', file=sys.stderr)
    raise SystemExit(0)

cfg = load_agent_config()
if not cfg.get('ServerUrl'): raise SystemExit('ServerUrl is not configured.')
verify_installed_artifact(cfg)

POLICY_STATE_PATH = CONFIG_PATH.parent / 'endpointops-policy-check-state.json'
if AGENT_MODE != 'checkin':
    # PolicyCheck and Telemetry only ever run against an already-enrolled
    # endpoint -- enrollment stays the Checkin tier's job alone, so an
    # endpoint that has not completed its first Checkin yet simply has
    # nothing for either of these runs to do.
    if not cfg.get('AgentId') or not cfg.get('AgentSecret'):
        print(f'EndpointOps: no AgentId/AgentSecret configured yet; skipping this {AGENT_MODE} run until the Checkin tier completes enrollment.', file=sys.stderr)
        raise SystemExit(0)
    if AGENT_MODE == 'policy-check':
        # Asks the server whether anything changed. When something did, this
        # run becomes a full Checkin (same lock, same code, same checks) rather
        # than waiting up to an hour for the scheduled one; it never runs jobs
        # or policy through a lighter path of its own.
        try:
            policy_resp = post(cfg, '/api/agent/policy-check', {'AgentVersion': VERSION, 'Platform': PLATFORM_NAME}, auth=True)
        except Exception as exc:
            print(f'EndpointOps: PolicyCheck run failed: {exc}', file=sys.stderr)
            raise SystemExit(0)
        policy_state = read_policy_state()
        escalate, escalate_reason = policy_escalation_decision(policy_resp, policy_state, time.time())
        apply_tier_state(policy_resp, policy_state)
        policy_state['LastCheckedAt'] = now()
        if escalate_reason in ('unchanged', 'seed'):
            record_acted_digests(policy_state, policy_resp)
        elif escalate_reason == 'invalid':
            print('EndpointOps: the server sent no valid policy digest; not acting on this PolicyCheck.', file=sys.stderr)
        if not escalate:
            write_policy_state(policy_state)
            raise SystemExit(0)
        if not acquire_single_instance_lock('checkin'):
            print('EndpointOps: a Checkin run is already in progress; it will pick up the change.', file=sys.stderr)
            write_policy_state(policy_state)
            raise SystemExit(0)
        policy_state['LastEscalationEpoch'] = time.time()
        write_policy_state(policy_state)
        print(f'EndpointOps: {escalate_reason} detected; running a full Checkin now.', file=sys.stderr)
        POLICY_SNAPSHOT = policy_resp
        AGENT_MODE = 'checkin'
    if AGENT_MODE == 'telemetry':
        # Reuses /api/agent/policy-check to learn the current
        # SoftwareInventory/HardwareInventory settings -- this tier has no
        # checkin/jobs call of its own in the same run to learn them from,
        # and those settings are not cached locally between runs.
        try:
            policy_resp = post(cfg, '/api/agent/policy-check', {'AgentVersion': VERSION, 'Platform': 'macOS'}, auth=True)
            software_settings = software_inventory_settings(cfg, policy_resp.get('SoftwareInventory'))
            hardware_settings = hardware_inventory_settings(cfg, policy_resp.get('HardwareInventory'))
            telemetry_body = {'Hostname': platform.node(), 'Platform': 'macOS', 'AgentVersion': VERSION}
            telemetry_body = add_installed_software(telemetry_body, software_settings)
            telemetry_body = add_hardware_inventory(telemetry_body, hardware_settings)
            post(cfg, '/api/agent/telemetry', telemetry_body, auth=True)
        except Exception as exc:
            print(f'EndpointOps: Telemetry run failed: {exc}', file=sys.stderr)
        raise SystemExit(0)

host = platform.node(); inventory=tool_inventory()
server_url_sync = (False, '', '')
if cfg.get('AgentId'):
    _fallback = maybe_fall_back_server_url(cfg)
    if _fallback[0]:
        server_url_sync = _fallback
        save_agent_config(cfg)
was_enrolled = bool(cfg.get('AgentId')) and bool(cfg.get('AgentSecret'))
try:
    if not cfg.get('AgentId') or not cfg.get('AgentSecret'):
        token = cfg.get('EnrollmentToken')
        if not token: raise SystemExit('No AgentId/AgentSecret and no EnrollmentToken configured.')
        body={'EnrollmentToken':token,'Hostname':host,'OS':os_pretty(),'Platform':'macOS','MachineGuid':machine_id(),'AgentVersion':VERSION,'EndpointInventory':inventory, **inventory}
        resp = post(cfg, '/api/agent/enroll', body)
        cfg['AgentId'] = resp['AgentId']; cfg['AgentSecret'] = resp['AgentSecret']; cfg['EnrollmentToken']=''; cfg.setdefault('AutoUpdate', True)
        client_cert = resp.get('ClientCertificate') if isinstance(resp, dict) else None
        if isinstance(client_cert, dict):
            cfg['ClientCertificatePem'] = client_cert.get('CertificatePem', '')
            cfg['ClientCertificatePrivateKeyPem'] = client_cert.get('PrivateKeyPem', '')
        if resp.get('AgentMtlsPort'):
            cfg['AgentMtlsPort'] = resp['AgentMtlsPort']
        server_url_sync = sync_server_url(cfg, resp)
        save_agent_config(cfg)
    if POLICY_SNAPSHOT is None:
        POLICY_SNAPSHOT = fetch_policy_snapshot(cfg)
    checkin_resp = post(cfg, '/api/agent/checkin', with_last_failure({'Hostname':host,'OS':os_pretty(),'Platform':'macOS','MachineGuid':machine_id(),'AgentVersion':VERSION,'LocalTime':now(),'EndpointInventory':inventory, **inventory}), auth=True)
    clear_last_failure_if_acknowledged(checkin_resp)
    if note_server_url_reached(cfg):
        save_agent_config(cfg)
except ServerRefused as exc:
    exit_if_decommissioned(exc, enrolled=was_enrolled)
except (URLError, ssl.SSLError, TimeoutError) as exc:
    # Enrolment and the first check-in are where an install actually fails: the
    # server unreachable, the certificate pin not matching, or TLS refusing the
    # connection. These are reported as a short error rather than a urllib
    # traceback. Exit 1 so launchd records the failure and the installer's
    # post-run check sees it.
    reason = getattr(exc, 'reason', None) or exc
    write_last_failure(f"could not reach {cfg.get('ServerUrl')} -- {reason}",
                       'Check the server URL and port are reachable, the server is running, and '
                       'PinnedServerCertSha256 still matches the server certificate.')
    try:
        note_server_url_unreachable(cfg)
        save_agent_config(cfg)
    except Exception:
        pass
    raise SystemExit(
        f"EndpointOps Standard Agent: could not reach {cfg.get('ServerUrl')} -- {reason}.\n"
        "  Check, in this order: the server URL and port are reachable from this endpoint; "
        "the server is running; and PinnedServerCertSha256 in this endpoint's agent-config.json "
        "still matches the server's current certificate (re-generate the enrolment package from "
        "Core > Deploy Agents if the server's certificate has been replaced)."
    )
if isinstance(checkin_resp, dict) and isinstance(checkin_resp.get('ClientCertificate'), dict):
    # Reissued on the server's "push updated trust every check-in" cadence
    # (AgentApi.ClientCertReissueThresholdDays) -- only present in the
    # response when a reissue was actually due, see handle_agent_checkin().
    cfg['ClientCertificatePem'] = checkin_resp['ClientCertificate'].get('CertificatePem', '')
    cfg['ClientCertificatePrivateKeyPem'] = checkin_resp['ClientCertificate'].get('PrivateKeyPem', '')
    save_agent_config(cfg)
if isinstance(checkin_resp, dict) and checkin_resp.get('AgentMtlsPort') and checkin_resp.get('AgentMtlsPort') != cfg.get('AgentMtlsPort'):
    cfg['AgentMtlsPort'] = checkin_resp['AgentMtlsPort']
    save_agent_config(cfg)
checkin_server_url_sync = sync_server_url(cfg, checkin_resp)
if checkin_server_url_sync[0]:
    server_url_sync = checkin_server_url_sync
    save_agent_config(cfg)
jobs = post(cfg, '/api/agent/jobs', {'AgentVersion':VERSION,'Platform':'macOS'}, auth=True)
# Only attempted when this endpoint's own local config opts in -- avoids an
# extra round-trip for the fleet outside the Conform beta cohort, and
# avoids probing a route an older, not-yet-upgraded server might not have.
# Never lets a hiccup here (broker missing, trust file missing, a bad plan)
# break the rest of check-in/reporting -- invoke_conform_capability_broker
# already turns per-plan failures into a reported result rather than an
# exception, so the only thing guarded here is the reconcile call itself.
conform_results = []
conform_server_settings = checkin_resp.get('Conform') if isinstance(checkin_resp, dict) else None
if isinstance(jobs, dict) and isinstance(jobs.get('Conform'), dict):
    conform_server_settings = jobs.get('Conform')
conform_settings_for_reconcile = get_conform_settings(cfg, conform_server_settings)
if conform_settings_for_reconcile['Enabled']:
    try:
        conform_reconcile_body = {'AgentVersion':VERSION,'Platform':'macOS'}
        conform_features = conform_broker_features(cfg, conform_settings_for_reconcile['BrokerPath'])
        if conform_features:
            conform_reconcile_body['BrokerFeatures'] = conform_features
        conform_reconcile_response = post(cfg, '/api/agent/reconcile', conform_reconcile_body, auth=True)
        conform_results = invoke_conform_reconciliation(cfg, conform_reconcile_response)
        log_conform_summary(conform_reconcile_response, conform_results)
    except Exception as exc:
        print(f'EndpointOps Conform reconciliation attempt failed (non-fatal): {exc}', file=sys.stderr)
elif isinstance(conform_server_settings, dict) and 'Enabled' in conform_server_settings:
    print('Conform: switched off on the server (Conform.Enabled is false in Core), so nothing was reconciled.', file=sys.stderr)
else:
    print('Conform: the server sent no Conform setting and local config does not enable it, so nothing was reconciled.', file=sys.stderr)
software_settings = software_inventory_settings(cfg, checkin_resp.get('SoftwareInventory') if isinstance(checkin_resp, dict) else None)
hardware_settings = hardware_inventory_settings(cfg, checkin_resp.get('HardwareInventory') if isinstance(checkin_resp, dict) else None)
neighbour_settings = neighbour_discovery_settings(checkin_resp.get('NeighbourDiscovery') if isinstance(checkin_resp, dict) else None)
service_settings = service_check_settings(cfg, checkin_resp.get('ServiceChecks') if isinstance(checkin_resp, dict) else None)
if isinstance(jobs, dict):
    if isinstance(jobs.get('SoftwareInventory'), dict): software_settings = software_inventory_settings(cfg, jobs.get('SoftwareInventory'))
    if isinstance(jobs.get('HardwareInventory'), dict): hardware_settings = hardware_inventory_settings(cfg, jobs.get('HardwareInventory'))
    if isinstance(jobs.get('NeighbourDiscovery'), dict): neighbour_settings = neighbour_discovery_settings(jobs.get('NeighbourDiscovery'))
    if isinstance(jobs.get('ServiceChecks'), dict): service_settings = service_check_settings(cfg, jobs.get('ServiceChecks'))
compliance_product_settings_resolved = compliance_product_settings(cfg, checkin_resp.get('ComplianceProducts') if isinstance(checkin_resp, dict) else None)
if isinstance(jobs, dict) and isinstance(jobs.get('ComplianceProducts'), dict):
    compliance_product_settings_resolved = compliance_product_settings(cfg, jobs.get('ComplianceProducts'))
tray_settings = checkin_resp.get('TrayCompanion') if isinstance(checkin_resp, dict) else None
if isinstance(jobs, dict) and isinstance(jobs.get('TrayCompanion'), dict):
    tray_settings = jobs.get('TrayCompanion')
service_rows, service_summary = collect_service_checks(service_settings)
compliance_products_result = collect_compliance_products(compliance_product_settings_resolved)
update_result={'Attempted':False,'Updated':False,'Message':'No update requested.'}
uninstall_result={'Attempted':False,'Scheduled':False,'Message':'No uninstall requested.'}
tray_companion_result=deploy_user_companion(cfg, tray_settings)
pending_uninstall=False
for job in jobs.get('Jobs') or []:
    action=str(job.get('Action') or job.get('Type') or '')
    if action in {'AgentUninstall','UninstallAgent','RemoveAgent'}:
        uninstall_result=make_uninstall_plan(); pending_uninstall=bool(uninstall_result.get('Scheduled'))
if cfg.get('AutoUpdate', True) and not pending_uninstall: update_result=self_update(cfg)
for job in jobs.get('Jobs') or []:
    action=str(job.get('Action') or job.get('Type') or '')
    # Not repeated when the automatic update above already asked the server this run: a second pass re-downloads the same build and, after a
    # successful update, would overwrite the .bak of the previous version with the new one.
    if (not pending_uninstall) and not update_result.get('Attempted') and action in {'AgentUpdate','UpdateAgent','SelfUpdate'}: update_result=self_update(cfg, True)
# Keeps this endpoint's capability broker current via the same trustworthy
# channel the agent script's own self-update just used above. Only
# attempted when Conform itself is enabled locally, same gate the
# reconcile call above uses -- no point checking for a broker update on a
# deployment that never turns Conform on.
conform_broker_update_result = {'Attempted': False, 'Updated': False, 'Message': 'No update attempted.'}
if cfg.get('AutoUpdate', True) and not pending_uninstall and conform_settings_for_reconcile['Enabled']:
    conform_broker_update_result = invoke_conform_broker_self_update(cfg, conform_settings_for_reconcile['BrokerPath'])
app_update_settings = macos_app_updates_settings(cfg, checkin_resp.get('MacOSAppUpdates') if isinstance(checkin_resp, dict) else None)
if isinstance(jobs, dict) and isinstance(jobs.get('MacOSAppUpdates'), dict):
    app_update_settings = macos_app_updates_settings(cfg, jobs.get('MacOSAppUpdates'))
proxy_cache_settings = checkin_resp.get('UpdateProxyCache') if isinstance(checkin_resp, dict) else None
user_prompt_result = process_user_prompt_requests(cfg)
user_prompt_deferred_until = str(user_prompt_result.get('DeferredUntil') or '')
user_prompt_is_deferred = False
if user_prompt_deferred_until:
    try:
        user_prompt_is_deferred = datetime.fromisoformat(user_prompt_deferred_until.replace('Z', '+00:00')) > datetime.now(timezone.utc)
    except Exception:
        user_prompt_is_deferred = False
if pending_uninstall:
    package_update_result = {'Attempted':False,'PendingBeforeCount':0,'UpdatedCount':0,'UpdatedApps':[],'DryRun':True,'Message':'Skipped: agent uninstall is pending.'}
elif user_prompt_is_deferred:
    package_update_result = {'Attempted':False,'PendingBeforeCount':0,'UpdatedCount':0,'UpdatedApps':[],'DryRun':True,'Message':f'Skipped: updates postponed by user until {user_prompt_deferred_until}.'}
else:
    package_update_result = run_macos_app_updates(cfg, app_update_settings, bool(jobs.get('RolloutPaused')) if isinstance(jobs, dict) else False, proxy_cache_settings)
# Generic "policy applied from server" audit trail: every family here is
# server-authoritative and wins over prior state on each check-in, so this
# report tells the fleet which endpoints have applied a change.
policy_changes = []
for _family, _value in (('SoftwareInventory', software_settings), ('HardwareInventory', hardware_settings), ('NeighbourDiscovery', neighbour_settings), ('ServiceChecks', service_settings), ('ComplianceProducts', compliance_product_settings_resolved), ('TrayCompanion', tray_settings), ('UpdateProxyCache', proxy_cache_settings)):
    _changed, _previous, _current = sync_policy_snapshot(cfg, _family, _value)
    if _changed:
        policy_changes.append({'Setting': _family, 'Previous': _previous, 'Current': _current})
# Always persist (not just when something changed): the baseline write on the
# very first run must reach disk too, or later runs would keep comparing against
# an empty cache and never detect a change.
save_agent_config(cfg)
report = {'RunId':str(uuid.uuid4()),'Hostname':host,'Platform':'macOS','OS':os_pretty(),'StartedAt':now(),'EndedAt':now(),'ExitCode':0,'UpdateMode':'StandardAgentCheckIn','AgentVersion':VERSION,'JobsAvailable':len(jobs.get('Jobs') or []),'AgentUpdate':update_result,'AgentUninstall':uninstall_result,'TrayCompanion':tray_companion_result,'PackageUpdate':package_update_result,'UpdateProxyCache':package_update_result.get('UpdateProxyCache', {}),'EndpointInventory':inventory, **inventory, 'ComplianceProducts':compliance_products_result, 'Compliance':service_rows, 'ServiceChecks':service_rows, 'ServiceCheckSummary':service_summary, 'ServiceChecksCollectedAt':service_summary.get('CollectedAt',''), 'ComplianceSummary':{'OverallCompliant':bool(service_summary.get('OverallCompliant', True)),'MissingSoftwareCount':0,'NonCompliantResultCount':int(service_summary.get('Failed') or 0),'ServiceCheckCount':int(service_summary.get('Checked') or 0)}, 'ServerUrlChanged':bool(server_url_sync[0]), 'ServerUrlPrevious':server_url_sync[1], 'ServerUrlCurrent':server_url_sync[2], 'PolicyChanges':policy_changes, 'UserPromptRequests':user_prompt_result, 'ConformResults':conform_results, 'ConformBrokerUpdate':conform_broker_update_result}
report = add_installed_software(report, software_settings)
report = add_hardware_inventory(report, hardware_settings)
report = add_network_neighbours(report, neighbour_settings)
post(cfg, '/api/agent/report', report, auth=True)
write_tray_status(cfg, report, tray_settings)
if pending_uninstall:
    start_uninstall(uninstall_result); print(f'EndpointOps Standard Agent uninstall queued for {host}'); raise SystemExit(0)
finish_policy_state(POLICY_SNAPSHOT, cfg)
print(f'EndpointOps Standard Agent check-in completed for {host}')
