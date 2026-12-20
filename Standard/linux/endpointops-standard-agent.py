#!/usr/bin/env python3
"""EndpointOps Standard Agent v19.26.08.1.1."""
from __future__ import annotations
import base64, fcntl, hashlib, hmac, http.client, ipaddress, json, os, platform, re, secrets, shutil, socket, ssl, subprocess, sys, tempfile, time, urllib.parse, urllib.request, uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
VERSION = '26.12.20'

# --- Server-cert pinning ----------------------------------------------------
# When the enrolment package carries PinnedServerCertSha256 (self-signed server),
# the agent trusts exactly that certificate. Without a pin the agent validates
# through the system trust store.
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
        # A self-signed server without a pin is refused. The enrolment package includes
        # the pin by default, so reaching this usually means it was cleared from local
        # config after enrolment.
        raise ssl.SSLError(
            'EndpointOps: AllowSelfSignedCertificate is set but no PinnedServerCertSha256 is configured -- '
            'refusing to trust an unverified certificate with no pin. Re-fetch the enrollment package '
            '(it includes the correct pin) or set PinnedServerCertSha256 manually.'
        )
    return urlopen(req, timeout=timeout)

# --- Agent<->API mTLS ----------------------------------------
# Opt-in: only used when the server has issued this agent a client
# certificate (ClientCertificatePem/ClientCertificatePrivateKeyPem, present
# once RequireClientCertificate=true on the server) AND advertised
# AgentMtlsPort. The private key is written to a 0600 temp file only for the
# duration of one connection, never left on disk outside the encrypted
# AgentSecret-style blob in agent-config.json -- see save_agent_config().
def _mtls_opener(cfg):
    cert_pem = str(cfg.get('ClientCertificatePem') or '')
    key_pem = str(cfg.get('ClientCertificatePrivateKeyPem') or '')
    pin = str(cfg.get('PinnedServerCertSha256') or '').strip().lower()
    if not pin and cfg.get('AllowSelfSignedCertificate'):
        # Same refusal as _agent_open(): a self-signed server without a pin is not trusted.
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
        # A pin is its own trust mechanism (exact-cert match), so an unverified context
        # is fine there. Without a pin only the not-self-signed case reaches this point,
        # so fall back to CA validation.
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
    try:
        port = int(port)
    except (TypeError, ValueError):
        # A malformed AgentMtlsPort falls back to the plain port like every other
        # mTLS-unavailable case.
        return None
    return f'https://{host}:{port}{path}'
CONFIG_PATH = Path(sys.argv[1] if len(sys.argv) > 1 else '/etc/endpointops-standard/agent-config.json')
# Checkin (default): the full cycle. PolicyCheck: frequent, read-only "has anything
# changed?" probe. Telemetry: infrequent hardware/software inventory send.
# --mode is a flag after the positional config-path argument, read from sys.argv
# by hand like CONFIG_PATH.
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
def read_json(path, default): return json.loads(path.read_text(encoding='utf-8')) if path.exists() else default
def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True); path.write_text(json.dumps(obj, indent=2)+'\n', encoding='utf-8'); os.chmod(path, 0o600)

# AgentSecret at-rest encryption: a same-host mitigation for partial
# disclosure of agent-config.json (support bundle, partial backup, stolen
# disk), not a defense against a fully compromised endpoint. A random key is
# generated on first use and stored in a separate, more restrictive sibling
# directory from the config file.
#
# AES-256-CBC runs natively via the `cryptography` package when available, so
# the key never appears on a command line (`openssl enc -K/-iv` only accept
# their value as an argument). The output is identical to
# `openssl enc -aes-256-cbc -K ... -iv ... -nosalt`, so both paths decrypt each
# other's secrets.
#
# `cryptography` is optional: without it the argv-based openssl invocation is
# used as a fallback.
AGENT_SECRET_KEY_PATH = Path('/etc/endpointops-standard-privileged/agent-secret.key')
# Keyed on AGENT_MODE so the three tiers never serialise behind each other.
RUN_LOCK_PATH = Path(f'/etc/endpointops-standard-privileged/agent-run.{AGENT_MODE}.lock')
_RUN_LOCK_HANDLE = None
_RUN_LOCK_HANDLES = []
def acquire_single_instance_lock(mode=None):
    """Refuse to start a second concurrent run. Nothing stopped the systemd timer
    firing a new run while a slow one was still going -- apply_linux_updates()
    alone allows itself 3600s -- and two runs overlapping meant two self_update()
    calls racing over the same script and two apt/dnf transactions contending for
    the package manager's own lock. f182 raised this for the macOS agent; this
    file had the same gap.

    Returns True when this process holds the lock, False when another run does.
    The handle is kept in a module global on purpose: closing it would release the
    lock, so it has to outlive this function for the process's whole lifetime."""
    global _RUN_LOCK_HANDLE
    lock_path = RUN_LOCK_PATH if mode is None else RUN_LOCK_PATH.with_name(f'agent-run.{mode}.lock')
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        handle = os.fdopen(os.open(str(lock_path), os.O_CREAT | os.O_WRONLY, 0o600), 'w')
    except Exception:
        # If the lock cannot be created at all, run rather than block the agent.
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
# Created with O_CREAT|O_EXCL|O_WRONLY at 0o400 so the key is never readable at
# the process umask. O_EXCL also makes this a first-writer-wins claim: two
# processes racing on first use would otherwise generate different keys, leaving
# secrets encrypted under the loser's key undecryptable. A loser reads back the
# winner's key.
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
def _aes_cbc_encrypt(aes_key, iv, plaintext_bytes):
    try:
        return _aes_cbc_pkcs7_encrypt_native(aes_key, iv, plaintext_bytes)
    except ImportError:
        return subprocess.check_output(
            ['/usr/bin/openssl', 'enc', '-aes-256-cbc', '-K', aes_key.hex(), '-iv', iv.hex(), '-nosalt'],
            input=plaintext_bytes, stderr=subprocess.DEVNULL, timeout=10)
def _aes_cbc_decrypt(aes_key, iv, ciphertext_bytes):
    try:
        return _aes_cbc_pkcs7_decrypt_native(aes_key, iv, ciphertext_bytes)
    except ImportError:
        return subprocess.check_output(
            ['/usr/bin/openssl', 'enc', '-d', '-aes-256-cbc', '-K', aes_key.hex(), '-iv', iv.hex(), '-nosalt'],
            input=ciphertext_bytes, stderr=subprocess.DEVNULL, timeout=10)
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
    # Else: no AgentSecretEnc yet -- either unenrolled, or a legacy plaintext
    # AgentSecret, used as-is and encrypted on the next save_agent_config() call.
    key_enc = cfg.get('ClientCertificatePrivateKeyEnc')
    if key_enc:
        # Same custody as AgentSecret: the private key never sits in agent-config.json
        # in plain text, only decrypted into memory for the duration of a run.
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

    Ported from the Windows agent's Test-AgentServerUrlTrusted, which only the
    Windows agent ever had. Without it this agent accepted any server-directed
    ServerUrl and wrote it straight to config. The failure that guards against
    is not hypothetical: on 2026-10-10 an endpoint was redirected to a host
    serving a certificate it could not trust, never checked in again, and
    could not be told to come back -- because telling it required reaching the
    URL it could no longer reach. One wrong value in Core would do that to
    every Linux and macOS endpoint at once.

    A TLS handshake rather than an API call, for the same reasons the Windows
    probe gives: what breaks is trust, every agent-facing route needs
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

# Consecutive failed runs before this agent goes back to the previous server
# URL. Three, so a server that is merely restarting never triggers it.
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

    sync_server_url() proves a new address works before switching to it, so an
    endpoint can no longer be moved somewhere it cannot reach. What it cannot
    foresee is the new server failing LATER. PreviousServerUrl was recorded for
    exactly that and, until now, nothing ever read it back.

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
    # Returns (changed, old_url, new_url) so the caller can report ServerUrlChanged
    # back to the server.
    if not isinstance(resp, dict): return (False, '', '')
    new_url = str(resp.get('ServerUrl') or '').strip().rstrip('/')
    if not new_url: return (False, '', '')
    old_url = str(cfg.get('ServerUrl') or '').rstrip('/')
    if new_url.lower() == old_url.lower(): return (False, '', '')
    if old_url.lower().startswith('https://') and not new_url.lower().startswith('https://'):
        print(f"WARNING: ignoring server-directed ServerUrl change from '{old_url}' to '{new_url}': refusing to downgrade from https to a non-https URL.", file=sys.stderr)
        return (False, '', '')
    # Prove the new URL before committing to it: the old URL still works, and staying
    # on it keeps the endpoint reachable so a corrected value can be delivered later.
    ok, reason = probe_server_url(cfg, new_url)
    if not ok:
        print(f"WARNING: refusing the server-directed ServerUrl change from '{old_url}' to '{new_url}': "
              f"this endpoint cannot establish a trusted connection to it ({reason}). Staying on '{old_url}'.",
              file=sys.stderr)
        return (False, '', '')
    print(f"WARNING: Server URL changed by console instruction: '{old_url}' -> '{new_url}' "
          "(reachability verified before applying)", file=sys.stderr)
    # Last known good URL.
    if old_url:
        cfg['PreviousServerUrl'] = old_url
    cfg['ServerUrl'] = new_url
    return (True, old_url, new_url)
def sync_policy_snapshot(cfg, family, value):
    # Change detection + report-back for the server-authoritative policy families
    # (SoftwareInventory/ServiceChecks/ComplianceProducts/TrayCompanion/
    # UpdateProxyCache), which are not persisted to local config. The last-applied
    # snapshot is cached here (in cfg, saved by the caller) for change detection.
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
def os_release_dict():
    try:
        data={}
        for line in Path('/etc/os-release').read_text().splitlines():
            if '=' in line:
                k,v=line.split('=',1); data[k]=v.strip().strip('"')
        return data
    except Exception: return {}
def os_pretty():
    data = os_release_dict()
    return data.get('PRETTY_NAME') or data.get('NAME') or platform.platform()
def machine_id():
    for p in ('/etc/machine-id','/var/lib/dbus/machine-id'):
        try:
            v=Path(p).read_text().strip()
            if v: return v
        except Exception: pass
    return ''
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
    Cloudflare's plain "error code: 1010") used to be flattened to the HTTP
    reason and then reported as a token or credential refusal; it now keeps the
    status and the body and names the likely cause."""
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
    it and exit 0 so systemd doesn't mark the unit failed and the agent doesn't
    spew a traceback on every hourly run after it has been decommissioned.

    `enrolled` is what makes that reasoning valid. An endpoint that has never
    been issued an AgentId cannot have been decommissioned -- a 401/403 there
    is the enrolment itself being refused (an expired, unknown or used-up
    token), which is a hard install failure. Treating it as a decommission
    reported "this endpoint appears to be retired/revoked" for a brand-new
    install AND exited 0, so systemd recorded the unit as successful and the
    installer had nothing to detect. Confirmed by running a real install
    against a token the server did not recognise.
    """
    msg = (getattr(exc, 'message', '') or '').lower()
    structured = getattr(exc, 'structured', True)
    if isinstance(exc, ServerRefused) and not structured:
        # Not an answer from EndpointOps, so not a decommission and not a token
        # refusal: say what came back and fail so the unit is marked failed.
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
    # An explicit User-Agent on every request: urllib's default "Python-urllib/3.x"
    # is blocked by Cloudflare (error 1010).
    data = json.dumps(body).encode('utf-8'); headers = {'Content-Type':'application/json', 'User-Agent':'EndpointOps-StandardAgent/' + VERSION}
    if auth:
        headers['X-Endpoint-Agent-Id'] = cfg.get('AgentId',''); headers['X-Endpoint-Agent-Secret'] = cfg.get('AgentSecret','')
    # mTLS routing applies only to authenticated agent calls, and only once the
    # server has issued this agent a client certificate. Everything else (including
    # enroll, which has no AgentId yet) uses the plain ServerUrl.
    mtls_url = _mtls_url(cfg, path) if (auth and cfg.get('ClientCertificatePem') and cfg.get('ClientCertificatePrivateKeyPem')) else None
    if mtls_url:
        cert_path = key_path = None
        try:
            opener, cert_path, key_path = _mtls_opener(cfg)
            with opener.open(Request(mtls_url, data=data, headers=headers, method='POST'), timeout=90) as r:
                return json.loads(r.read().decode('utf-8'))
        except HTTPError as e:
            # An HTTP error from the mTLS listener falls back like any other mTLS failure
            # instead of raising. This does not weaken authorization: the plain endpoint
            # applies the same AgentSecret and Retired checks, so a revoked or retired
            # endpoint still raises ServerRefused from that attempt. Only the transport
            # falls back.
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
        # Handled here rather than at each call site, so every authenticated call is covered.
        #
        # Only for auth=True: enroll carries no AgentId yet, so a 403 there means a
        # bad or spent enrollment token and must surface as a real failure. The
        # enroll call site keeps its own handler for that reason.
        if auth:
            exit_if_decommissioned(refused)
        raise refused
def get_bytes(cfg, path):
    url = cfg['ServerUrl'].rstrip('/') + path
    with _agent_open(cfg, Request(url, method='GET', headers={'User-Agent':'EndpointOps-StandardAgent/' + VERSION}), timeout=90) as r:
        return r.read()
def run(cmd):
    try: return subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True, timeout=10).strip()
    except Exception: return ''
# Package and systemd-unit identifiers arrive from server-pushed policy
# (LinuxPackageNames / LinuxServiceName / SystemdUnit) and go straight into argv.
# No shell is involved, but a name like '--version' or '-o=x' would be read as an
# option. Restricted to the characters these identifiers use, which rejects a
# leading '-', and every call also passes the name after '--'.
# The backslash is allowed because systemd escapes characters in instance names,
# e.g. systemd-cryptsetup@luks\x2d<uuid>.service.
_SAFE_PKG_OR_UNIT = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._@:+\\-]*$')
def safe_pkg_or_unit(name):
    text = str(name or '').strip()
    return text if _SAFE_PKG_OR_UNIT.match(text) else ''
def pkg_version(names):
    safe = [s for s in (safe_pkg_or_unit(n) for n in names) if s]
    if shutil.which('dpkg-query'):
        for n in safe:
            out=run(['dpkg-query','-W','-f=${Version}','--',n])
            if out: return out
    if shutil.which('rpm'):
        for n in safe:
            out=run(['rpm','-q','--qf','%{VERSION}-%{RELEASE}','--',n])
            if out and 'not installed' not in out.lower(): return out
    return ''
def _systemctl_stdout(args):
    # systemctl is-active exits non-zero for every state except 'active' but
    # still prints the state; run() discards output on a non-zero exit, so the
    # exit status is ignored here.
    try:
        cp=subprocess.run(['systemctl']+list(args), capture_output=True, text=True, timeout=10)
    except Exception:
        return ''
    return (cp.stdout or '').strip()
def service_active(names):
    if not shutil.which('systemctl'): return ''
    for n in (s for s in (safe_pkg_or_unit(x) for x in names) if s):
        # is-active prints 'inactive' for a unit that does not exist, so
        # existence comes from LoadState.
        if _systemctl_stdout(['show','--property=LoadState','--value','--',n]) == 'not-found': continue
        state=_systemctl_stdout(['is-active','--',n])
        if state and state != 'unknown': return state
    return ''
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

def safe_inv_text(value, limit=256):
    text = re.sub(r'[\x00-\x1F]', ' ', str(value or '')).strip()
    text = re.sub(r'["\';|&<>`]', '', text)
    text = re.sub(r'\s{2,}', ' ', text)
    return text[:limit].strip()

def list_installed_packages(settings):
    if not settings or not settings.get('Enabled'):
        return []
    max_items = int(settings.get('MaxItems') or 2000)
    include_publisher = bool(settings.get('IncludePublisher', True))
    rows=[]
    if shutil.which('dpkg-query'):
        out=run(['dpkg-query','-W','-f=${binary:Package}\t${Version}\t${Maintainer}\n'])
        for line in out.splitlines():
            parts=line.split('\t')
            if not parts or not parts[0]: continue
            row={'Name':safe_inv_text(parts[0]),'Version':safe_inv_text(parts[1] if len(parts)>1 else '',128)}
            if include_publisher: row['Publisher']=safe_inv_text(parts[2] if len(parts)>2 else '')
            rows.append(row)
            if len(rows) >= max_items: break
    elif shutil.which('rpm'):
        out=run(['rpm','-qa','--qf','%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n'])
        for line in out.splitlines():
            parts=line.split('\t')
            if not parts or not parts[0]: continue
            row={'Name':safe_inv_text(parts[0]),'Version':safe_inv_text(parts[1] if len(parts)>1 else '',128)}
            if include_publisher: row['Publisher']=safe_inv_text(parts[2] if len(parts)>2 else '')
            rows.append(row)
            if len(rows) >= max_items: break
    return rows

def add_installed_software(report, settings):
    if settings and settings.get('Enabled'):
        items=list_installed_packages(settings)
        report['InstalledSoftware']=items
        report['InstalledSoftwareCount']=len(items)
        report['SoftwareInventoryCollectedAt']=now()
    return report

# --- Hardware inventory -------------------------------------------------
# Dependency-free: /sys/class/dmi/id and /proc give every field
# that matters without dmidecode, which is not installed by default on a
# minimal server image. dmidecode is used only for per-DIMM detail, which has
# no sysfs equivalent, and its absence degrades that one section rather than
# the block.
HARDWARE_STATE_PATH = CONFIG_PATH.parent / 'hardware-inventory-state.json'
DMI_PATH = Path('/sys/class/dmi/id')

# DMI strings OEMs and hypervisors leave as placeholder text when a value was
# never programmed. Stored verbatim these produce a fleet of identically-
# serialled endpoints and make any dynamic tag keyed on serial collide, so they
# are normalized to empty. Compared lower-case; keep every entry lower-case.
HARDWARE_PLACEHOLDER_VALUES = {
    'standard', 'default string', 'default', 'none', 'n/a', 'na', 'null',
    'unknown', 'invalid', 'not specified', 'not available', 'no asset tag',
    'no asset information', 'to be filled by o.e.m.', 'to be filled by oem',
    'filled by oem', 'o.e.m.', 'oem', 'system product name',
    'system manufacturer', 'system serial number', 'system version',
    'chassis manufacture', 'chassis serial number', 'chassis version',
    'base board version', 'asset tag', '0123456789', '123456789', 'x.x.x',
    'empty',
}

# SMBIOS 7.4.1 chassis types, the same table Windows reports through
# Win32_SystemEnclosure, so both platforms produce comparable values.
HARDWARE_CHASSIS_TYPE_NAMES = {
    1: 'Other', 2: 'Unknown', 3: 'Desktop', 4: 'Low Profile Desktop',
    5: 'Pizza Box', 6: 'Mini Tower', 7: 'Tower', 8: 'Portable', 9: 'Laptop',
    10: 'Notebook', 11: 'Hand Held', 12: 'Docking Station', 13: 'All in One',
    14: 'Sub Notebook', 15: 'Space-saving', 16: 'Lunch Box',
    17: 'Main System Chassis', 18: 'Expansion Chassis', 19: 'Sub Chassis',
    20: 'Bus Expansion Chassis', 21: 'Peripheral Chassis',
    22: 'Storage Chassis', 23: 'Rack Mount Chassis', 24: 'Sealed-case PC',
    30: 'Tablet', 31: 'Convertible', 32: 'Detachable', 35: 'Mini PC',
    36: 'Stick PC',
}

# Volatile fields, excluded from the change fingerprint so that a check-in
# does not look like a hardware change.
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
    """Bound one DMI/sysfs string and drop placeholder text. `identifier`
    additionally rejects values carrying no information as an identifier (all
    zeroes, or one repeated character), which is how unprogrammed serials and
    UUIDs actually present."""
    text = safe_inv_text(value, limit)
    if not text: return ''
    if text.lower() in HARDWARE_PLACEHOLDER_VALUES: return ''
    if identifier:
        compact = re.sub(r'[\s\-{}]', '', text)
        if not compact: return ''
        if re.fullmatch(r'0+', compact): return ''
        if len(compact) > 1 and len(set(compact)) == 1: return ''
    return text


def read_dmi(name):
    """One DMI attribute, or '' when absent or unreadable. product_serial and
    product_uuid are mode 0400 root-only; this agent runs as root, so they
    normally read, and an unreadable one is reported as not present rather
    than guessed at."""
    try:
        return (DMI_PATH / name).read_text(encoding='utf-8', errors='replace').strip()
    except Exception:
        return ''


def read_hardware_cpu():
    out = {}
    try:
        model, physical_ids, core_counts, logical = '', set(), set(), 0
        for line in Path('/proc/cpuinfo').read_text(encoding='utf-8', errors='replace').splitlines():
            if ':' not in line: continue
            key, _, value = line.partition(':')
            key, value = key.strip(), value.strip()
            if key == 'model name':
                logical += 1
                if not model: model = value
            elif key == 'physical id':
                physical_ids.add(value)
            elif key == 'cpu cores':
                core_counts.add(value)
        if model: out['ProcessorName'] = safe_hw_text(model, 192)
        if logical: out['LogicalProcessors'] = logical
        # cpu cores is per-socket, so the fleet-comparable total is
        # cores-per-socket times sockets, not the raw value.
        if core_counts:
            try:
                out['ProcessorCores'] = int(sorted(core_counts)[0]) * max(1, len(physical_ids))
            except Exception:
                pass
    except Exception:
        pass
    # ARM and some virtual CPUs have no "model name" line at all.
    if not out.get('ProcessorName'):
        for attr in ('Hardware', 'Model', 'cpu model'):
            value = run(['sh', '-c', "grep -m1 -i '^%s' /proc/cpuinfo | cut -d: -f2" % attr])
            if value:
                out['ProcessorName'] = safe_hw_text(value, 192)
                break
    return out


def read_hardware_memory(settings):
    out = {}
    try:
        for line in Path('/proc/meminfo').read_text(encoding='utf-8', errors='replace').splitlines():
            if line.startswith('MemTotal:'):
                out['VisibleMemoryBytes'] = int(line.split()[1]) * 1024
                break
    except Exception:
        pass
    if not settings.get('IncludeMemoryModules'):
        return out
    # Per-DIMM detail has no sysfs equivalent, so this is the one place
    # dmidecode earns its keep. Absent, the visible total above still stands.
    if not shutil.which('dmidecode'):
        return out
    raw = run(['dmidecode', '--type', 'memory'])
    if not raw:
        return out
    rows, installed, current = [], 0, {}
    max_items = int(settings.get('MaxItems') or 64)

    def flush(entry):
        nonlocal installed
        if not entry or not entry.get('_size_bytes'):
            return
        installed += entry['_size_bytes']
        if len(rows) >= max_items:
            return
        row = {'CapacityBytes': entry['_size_bytes']}
        for key in ('Slot', 'Manufacturer', 'PartNumber'):
            if entry.get(key): row[key] = entry[key]
        if entry.get('SpeedMhz'): row['SpeedMhz'] = entry['SpeedMhz']
        rows.append(row)

    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith('Memory Device'):
            flush(current)
            current = {}
            continue
        if ':' not in stripped: continue
        key, _, value = stripped.partition(':')
        key, value = key.strip(), value.strip()
        if key == 'Size':
            # "No Module Installed" for an empty slot, otherwise "16 GB"/"8192 MB".
            parts = value.split()
            if len(parts) == 2 and parts[0].isdigit():
                multiplier = {'KB': 1024, 'MB': 1024 ** 2, 'GB': 1024 ** 3, 'TB': 1024 ** 4}.get(parts[1].upper())
                if multiplier: current['_size_bytes'] = int(parts[0]) * multiplier
        elif key == 'Locator':
            current['Slot'] = safe_hw_text(value, 64)
        elif key == 'Manufacturer':
            current['Manufacturer'] = safe_hw_text(value, 128)
        elif key == 'Part Number':
            current['PartNumber'] = safe_hw_text(value, 128)
        elif key in ('Speed', 'Configured Memory Speed'):
            parts = value.split()
            if parts and parts[0].isdigit() and not current.get('SpeedMhz'):
                current['SpeedMhz'] = int(parts[0])
    flush(current)
    if rows:
        out['MemoryModules'] = rows
        out['MemoryModuleCount'] = len(rows)
    if installed:
        out['InstalledMemoryBytes'] = installed
    return out


def read_hardware_disks(settings):
    out = {}
    if not settings.get('IncludeDisks') or not shutil.which('lsblk'):
        return out
    include_identifiers = bool(settings.get('IncludeIdentifiers'))
    max_items = int(settings.get('MaxItems') or 64)
    raw = run(['lsblk', '-J', '-d', '-b', '-o', 'NAME,MODEL,SIZE,ROTA,TYPE,SERIAL,TRAN'])
    if not raw:
        return out
    try:
        devices = json.loads(raw).get('blockdevices') or []
    except Exception:
        return out
    disks, physical = [], []
    for device in devices:
        if not isinstance(device, dict) or device.get('type') != 'disk':
            continue
        row = {'Model': safe_hw_text(device.get('model'), 128)}
        transport = safe_hw_text(device.get('tran'), 32)
        if transport: row['InterfaceType'] = transport.upper()
        try:
            if device.get('size') is not None: row['SizeBytes'] = int(device.get('size'))
        except Exception:
            pass
        if include_identifiers:
            serial = safe_hw_text(device.get('serial'), 128, identifier=True)
            if serial: row['SerialNumber'] = serial
        disks.append(row)
        # ROTA is the only media-type signal available without vendor tooling:
        # 1 means rotational, 0 means not. "Not rotational" is reported as SSD
        # because that is what it means on every disk this agent will meet,
        # while an unreadable value is left unreported rather than assumed.
        rota = device.get('rota')
        media = ''
        if rota in (0, False, '0'): media = 'SSD'
        elif rota in (1, True, '1'): media = 'HDD'
        entry = {'FriendlyName': safe_hw_text(device.get('name') or device.get('model'), 128)}
        if media: entry['MediaType'] = media
        physical.append(entry)
    if disks:
        out['Disks'] = disks[:max_items]
        out['DiskCount'] = len(disks)
    if physical:
        out['PhysicalDisks'] = physical[:max_items]
    return out


def read_hardware_tpm():
    """TPM presence and spec version from sysfs. Reported absent only when the
    sysfs class exists and holds no device -- an unreadable class leaves
    TpmPresent out entirely, because "no TPM fitted" and "could not read the
    TPM" decide different things about whether disk encryption is possible."""
    out = {}
    tpm_class = Path('/sys/class/tpm')
    try:
        if not tpm_class.is_dir():
            return out
        devices = sorted(p for p in tpm_class.iterdir() if p.name.startswith('tpm'))
    except Exception:
        return out
    if not devices:
        out['TpmPresent'] = False
        return out
    out['TpmPresent'] = True
    device = devices[0]
    try:
        major = (device / 'tpm_version_major').read_text(encoding='utf-8').strip()
        if major == '2': out['TpmSpecVersion'] = '2.0'
        elif major == '1': out['TpmSpecVersion'] = '1.2'
    except Exception:
        # Pre-4.17 kernels expose no tpm_version_major; a TPM reachable through
        # the 1.2-only sysfs interface is a 1.2 device.
        if (device / 'pcrs').exists(): out['TpmSpecVersion'] = '1.2'
    try:
        description = (device / 'description').read_text(encoding='utf-8').strip()
        if description: out['TpmManufacturer'] = safe_hw_text(description, 64)
    except Exception:
        pass
    return out


def read_hardware_battery():
    """Battery charge, used by firmware-update preconditions as well as
    inventory. A machine with no power_supply battery is reported as having
    none; an unreadable sysfs tree reports nothing at all."""
    power_supply = Path('/sys/class/power_supply')
    try:
        if not power_supply.is_dir():
            return {}
        batteries = sorted(p for p in power_supply.iterdir() if p.name.upper().startswith('BAT'))
    except Exception:
        return {}
    if not batteries:
        return {'BatteryPresent': False}
    out = {'BatteryPresent': True}
    try:
        capacity = (batteries[0] / 'capacity').read_text(encoding='utf-8').strip()
        if capacity: out['BatteryChargeRemainingPercent'] = int(capacity)
    except Exception:
        pass
    return out


def collect_hardware_inventory(settings):
    """Ordered dict of hardware facts, or None when disabled. Every section is
    independently guarded: a partial hardware block is useful, a thrown one is
    not."""
    if not settings or not settings.get('Enabled'):
        return None
    include_identifiers = bool(settings.get('IncludeIdentifiers'))
    inv = {}
    inv['Manufacturer'] = safe_hw_text(read_dmi('sys_vendor'))
    inv['Model'] = safe_hw_text(read_dmi('product_name'))
    inv['SystemFamily'] = safe_hw_text(read_dmi('product_family'))
    inv['SystemSku'] = safe_hw_text(read_dmi('product_sku'))
    inv['BiosVendor'] = safe_hw_text(read_dmi('bios_vendor'))
    inv['BiosVersion'] = safe_hw_text(read_dmi('bios_version'))
    bios_date = safe_hw_text(read_dmi('bios_date'), 32)
    if bios_date:
        # DMI writes bios_date as MM/DD/YYYY; normalized so Linux and Windows
        # report the same shape and a date comparison works across platforms.
        try:
            month, day, year = bios_date.split('/')
            inv['BiosReleaseDate'] = '%04d-%02d-%02d' % (int(year), int(month), int(day))
        except Exception:
            inv['BiosReleaseDate'] = bios_date
    chassis = safe_hw_text(read_dmi('chassis_type'), 16)
    if chassis:
        try:
            inv['ChassisType'] = HARDWARE_CHASSIS_TYPE_NAMES.get(int(chassis), 'Type %d' % int(chassis))
        except Exception:
            pass
    if include_identifiers:
        inv['SerialNumber'] = (safe_hw_text(read_dmi('product_serial'), 128, identifier=True)
                               or safe_hw_text(read_dmi('chassis_serial'), 128, identifier=True))
        inv['AssetTag'] = safe_hw_text(read_dmi('chassis_asset_tag'), 128, identifier=True)
        inv['SmbiosUuid'] = safe_hw_text(read_dmi('product_uuid'), 64, identifier=True)
    # /sys/firmware/efi exists only when the kernel booted via UEFI, which is
    # what Secure Boot and disk-encryption posture actually depend on.
    inv['FirmwareBootMode'] = 'UEFI' if Path('/sys/firmware/efi').exists() else 'BIOS'
    inv.update(read_hardware_cpu())
    inv.update(read_hardware_memory(settings))
    inv.update(read_hardware_disks(settings))
    inv.update(read_hardware_tpm())
    inv.update(read_hardware_battery())
    inv['CollectedAt'] = now()
    return {k: v for k, v in inv.items() if v not in ('', None)}


def hardware_inventory_fingerprint(inventory):
    """SHA-256 over the stable subset so an actual hardware change -- a
    replaced disk, added memory, a flashed BIOS -- is detected on the very next
    check-in rather than waiting out the resend interval."""
    if not inventory:
        return ''
    try:
        stable = {k: v for k, v in inventory.items() if k not in HARDWARE_VOLATILE_FIELDS}
        return hashlib.sha256(json.dumps(stable, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()
    except Exception:
        return ''


# --- Passive neighbour discovery -------------------------------------------
# Reads the kernel's existing ARP/neighbour table so Core can list devices
# that run no agent. It never sends a packet: the table only holds hosts this
# machine has already talked to, so nothing here may ping, probe or resolve
# anything. Everything below the collectors is pure (text/rows in, normalised
# entries out).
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

ND_IP_ADDR_RE = re.compile(r'[0-9]+:\s+([^\s@]+)(?:@\S+)?\s+inet\s+([0-9.]{7,15})(?:/[0-9]{1,2})?(?:\s.*)?')


def parse_ip_addr_oneline(text):
    """`ip -4 -o addr show` -> [(interface, ip)] for usable unicast addresses."""
    rows = []
    for line in _nd_lines(text):
        found = ND_IP_ADDR_RE.fullmatch(line.strip())
        if not found or not ND_IFACE_RE.fullmatch(found.group(1)):
            continue
        ip = nd_unicast_ip(found.group(2))
        if ip:
            rows.append((found.group(1), ip))
    return rows


def collect_network_neighbours(settings):
    """Raises on any read failure; add_network_neighbours turns that into an
    omitted key. Only the neighbour table, the address list and sysfs MACs are
    read -- no command here can emit traffic."""
    with open('/proc/net/arp', 'r', encoding='utf-8', errors='replace') as handle:
        table = handle.read(ND_MAX_BYTES)
    addr_text = subprocess.check_output(['ip', '-4', '-o', 'addr', 'show'], stderr=subprocess.DEVNULL,
                                        text=True, errors='replace', timeout=10)
    rows = parse_ip_addr_oneline(addr_text)
    macs = []
    for iface in sorted({name for name, _ip in rows}):
        try:
            macs.append(Path('/sys/class/net/%s/address' % iface).read_text(encoding='utf-8').strip())
        except OSError:
            pass
    self_info = build_neighbour_self([ip for _name, ip in rows], macs)
    return build_network_neighbours(parse_proc_net_arp(table), self_info, settings.get('MaxEntries'))


def add_hardware_inventory(report, settings):
    """Collects every run (a handful of sysfs reads) but sends only when the
    hardware has actually changed or the resend interval has elapsed.
    Collecting cheaply and sending rarely keeps a fact that changes once a year
    out of every retained report without delaying detection of a real change."""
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
        # An unreadable or corrupt cache falls through to sending, the safe direction.
        # Logged because a cache that can never be read means hardware is re-sent on
        # every check-in.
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
        # write_json chmods 0o600: this file holds the serial number and SMBIOS UUID.
        write_json(HARDWARE_STATE_PATH, {'Fingerprint': fingerprint,
                                         'CheckInsSinceSend': checkins_since_send,
                                         'LastEvaluatedAt': now()})
    except Exception as exc:
        print('EndpointOps: could not persist %s (%s); the next check-in will re-send hardware inventory.' % (HARDWARE_STATE_PATH, exc), file=sys.stderr)
    return report



# --- Update Proxy / Cache ---
# Duplicated from the Enterprise-mode agent rather than imported, since this
# script is deployed as a single self-updating file. Settings arrive in the
# check-in response's UpdateProxyCache field rather than local agent config.
UPDATE_PROXY_SELECTION_SIGNATURE_DOMAIN = "endpointops-proxy-select-v1"


class _ProxyCacheLog:
    """Minimal logger shim -- this file has no logging subsystem (see its
    existing sparse print(..., file=sys.stderr) diagnostics); warnings are
    surfaced the same way, info stays silent to avoid noise on a normally-
    silent check-in run."""
    def info(self, msg): pass
    def warn(self, msg): print(f"WARNING: {msg}", file=sys.stderr)


def update_proxy_bool(value, default=False):
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "y", "enabled")


# ip.is_reserved only covers 240.0.0.0/4, so IETF protocol assignments and the
# documentation/benchmarking ranges below are rejected explicitly. None of these
# are legitimate destinations.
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
    (SECURITY-REVIEW-2026-08-16.md item 11). Deliberately narrower than
    endpointops-proxy-cache-server.py's own _is_disallowed_destination_ip
    (which also rejects is_private): a site cache node's whole purpose is
    usually to sit on the local private LAN, so rejecting RFC1918 here would
    break the feature's primary real-world deployment shape, not just an
    attacker's redirect."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # can't parse it -> treat as disallowed, fail closed
    # IPv4-mapped addresses are unwrapped before the generic property checks.
    # Every mapped address lives in ::/8, so ipaddress reports is_reserved=True for
    # all of them (::ffff:8.8.8.8 included), and is_loopback is False for
    # ::ffff:127.0.0.1; the explicit unwrap checks the embedded IPv4 instead.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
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

    SECURITY-REVIEW-2026-08-17.md finding (confirmed by direct test): a
    caller that validates a URL here and then makes a real connection to it
    via a plain urlopen(req) lets the HTTP client resolve the hostname AGAIN,
    completely independently -- an attacker controlling DNS for the hostname
    (a short/zero-TTL record) can answer THIS check with a benign IP and the
    later, separate resolution with a disallowed one, bypassing the check
    entirely. Callers that go on to make a real connection must connect to
    the IP this function returns directly (see _ip_pinned_proxy_opener()),
    not let the HTTP client re-resolve the hostname."""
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

    SECURITY-REVIEW-2026-09-11.md finding #3: build_opener() only replaces
    the default handler for the *matching* scheme -- the opener returned by
    _ip_pinned_proxy_opener() still carries urllib's normal, unpinned
    default handler for the *other* scheme (HTTPHandler when use_tls=True,
    HTTPSHandler when False), plus the normal HTTPRedirectHandler. A
    same-scheme response is still pinned, but a compromised-but-trusted
    node answering the pinned request with a redirect to the other scheme
    gets followed through that untouched, unpinned handler, which then
    re-resolves the redirect target's hostname independently -- the exact
    TOCTOU this whole mechanism exists to close, reopened via one HTTP
    redirect. These are internal proxy-selection/health/mirror requests;
    following a redirect buys nothing real, so the fix is to never follow
    one rather than to also pin the other scheme's handler."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _normalize_tls_pin(pin):
    return re.sub(r"[^0-9a-f]", "", str(pin or "").lower())


def _registered_proxy_pin(cfg, url):
    """The certificate pin the server registered for the node at `url`'s origin, or ''. Taken from the registered node,
    never from a load-balancer response (S134-R412)."""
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
    unsigned data from a signed response (S134-R405)."""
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
    """The selected destination must be one of the nodes the server registered (S134-R404). The signature proves who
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
            # selectedProxy.url points. Apply the same IP-safety check used on the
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


# --- Linux package pull-through mirror (apt sources.list rewrite) ----------
# Rewrites classic one-line deb/deb-src sources.list(.d) entries only. DEB822
# .sources stanza files and dnf/RPM baseurl rewriting are not handled; a warning
# is logged instead.
APT_MIRROR_MANAGED_FILE = "/etc/apt/sources.list.d/99-endpointops-cache-mirror.list"
APT_MIRROR_MARKER_TAG = "# EndpointOps-cache-mirror-original:"
APT_MIRROR_HEADER = (
    "# Managed by EndpointOps -- pull-through Linux package mirror.\n"
    "# Do not hand-edit; regenerated every run and removed automatically when\n"
    "# Cache.CacheLinuxPackagesWherePossible is disabled or no proxy/cache node is selected.\n"
)


def _apt_source_files():
    files = []
    main = "/etc/apt/sources.list"
    if os.path.isfile(main):
        files.append(main)
    d = "/etc/apt/sources.list.d"
    if os.path.isdir(d):
        for name in sorted(os.listdir(d)):
            full = os.path.join(d, name)
            if name.endswith(".list") and full != APT_MIRROR_MANAGED_FILE:
                files.append(full)
    return files


def _rewrite_apt_line(line, node_base_url):
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    m = re.match(r'^(deb|deb-src)(\s+\[[^\]]*\])?\s+(\S+)\s+(.*)$', stripped)
    if not m:
        return None
    kind, opts, uri, rest = m.group(1), m.group(2) or "", m.group(3), m.group(4)
    if uri.startswith(node_base_url.rstrip("/")):
        return None
    parsed = urllib.parse.urlparse(uri)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname + (f":{parsed.port}" if parsed.port else "")
    path = parsed.path or "/"
    mirror_uri = node_base_url.rstrip("/") + f"/mirror/apt/{parsed.scheme}/{host}{path}"
    return f"{kind}{opts} {mirror_uri} {rest}"


# Pins apt/dnf's own fetch traffic, not just this agent's health/selection
# requests: a run-scoped /etc/hosts entry makes apt/dnf use the address that
# passed the IP-safety check instead of resolving the node's name again. This is
# process-global, so anything else resolving the name during the run gets the
# pinned answer too; the window is one update pass.
#
# A leaked entry would redirect that name for every future process, so removal is
# idempotent, runs in the same finally that restores the sources, and is retried
# by the self-heal below on the next run if this one is killed before its finally.
HOSTS_PATH = '/etc/hosts'
APT_MIRROR_HOSTS_BEGIN = '# EndpointOps-cache-mirror-pin-begin'
APT_MIRROR_HOSTS_END = '# EndpointOps-cache-mirror-pin-end'


def _write_hosts_without_pin_block(lines):
    """Return `lines` with any EndpointOps pin block removed. Tolerates a block
    whose end marker is missing (a kill mid-write), in which case everything from
    the begin marker on is dropped -- our own lines, and nothing else, because the
    block is only ever appended at the end of the file."""
    out = []
    inside = False
    for line in lines:
        if line.strip() == APT_MIRROR_HOSTS_BEGIN:
            inside = True
            continue
        if inside:
            if line.strip() == APT_MIRROR_HOSTS_END:
                inside = False
            continue
        out.append(line)
    return out


def _unpin_mirror_host(logger=None):
    """Remove the pin block if present. Idempotent: safe to call when nothing was
    ever pinned, which is what makes it usable both as the restore step and as the
    self-heal for a previous run that died before restoring. Returns True if a block
    was actually removed."""
    try:
        with open(HOSTS_PATH, 'r', encoding='utf-8') as f:
            lines = f.readlines()
    except OSError:
        return False
    if not any(l.strip() == APT_MIRROR_HOSTS_BEGIN for l in lines):
        return False
    cleaned = _write_hosts_without_pin_block(lines)
    try:
        # Written through a temp file in the same directory and renamed: /etc/hosts
        # is consulted by every resolution on the box, so it must never be observed
        # truncated mid-write.
        fd, tmp = tempfile.mkstemp(prefix='.endpointops-hosts-', dir=os.path.dirname(HOSTS_PATH))
        os.close(fd)
        with open(tmp, 'w', encoding='utf-8') as f:
            f.writelines(cleaned)
        os.chmod(tmp, 0o644)
        os.replace(tmp, HOSTS_PATH)
        return True
    except OSError as e:
        if logger:
            logger.warn(f'Could not remove the cache-mirror /etc/hosts pin: {e}. The entry may still be present -- check {HOSTS_PATH}.')
        try:
            os.unlink(tmp)
        except Exception:
            pass
        return False


def _pin_mirror_host(hostname, resolved_ip, logger=None):
    """Pin `hostname` to `resolved_ip` for the duration of this run. Returns True
    on success. Any pre-existing block is removed first, so a pin never stacks."""
    if not hostname or not resolved_ip:
        return False
    # An IP literal needs no pinning and must not be written as a hosts name.
    try:
        ipaddress.ip_address(hostname)
        return False
    except ValueError:
        pass
    _unpin_mirror_host(logger)
    try:
        with open(HOSTS_PATH, 'r', encoding='utf-8') as f:
            lines = f.readlines()
    except OSError as e:
        if logger:
            logger.warn(f'Could not read {HOSTS_PATH} to pin the cache mirror: {e}. Proceeding without pinning apt/dnf fetch traffic.')
        return False
    if lines and not lines[-1].endswith('\n'):
        lines[-1] = lines[-1] + '\n'
    lines.append(APT_MIRROR_HOSTS_BEGIN + '\n')
    lines.append(f'{resolved_ip}\t{hostname}\n')
    lines.append(APT_MIRROR_HOSTS_END + '\n')
    try:
        fd, tmp = tempfile.mkstemp(prefix='.endpointops-hosts-', dir=os.path.dirname(HOSTS_PATH))
        os.close(fd)
        with open(tmp, 'w', encoding='utf-8') as f:
            f.writelines(lines)
        os.chmod(tmp, 0o644)
        os.replace(tmp, HOSTS_PATH)
    except OSError as e:
        if logger:
            logger.warn(f'Could not pin {hostname} to {resolved_ip} in {HOSTS_PATH}: {e}. Proceeding without pinning apt/dnf fetch traffic.')
        try:
            os.unlink(tmp)
        except Exception:
            pass
        return False
    if logger:
        logger.info(f'Pinned {hostname} to {resolved_ip} for this update run so apt/dnf cannot re-resolve it.')
    return True


def _self_heal_stale_apt_mirror_rewrite(logger):
    healed_any = False
    for path in _apt_source_files():
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except OSError:
            continue
        if not any(l.startswith(APT_MIRROR_MARKER_TAG) for l in lines):
            continue
        restored = []
        for line in lines:
            if line.startswith(APT_MIRROR_MARKER_TAG):
                original = line[len(APT_MIRROR_MARKER_TAG):]
                if original.startswith(" "):
                    original = original[1:]
                restored.append(original)
            else:
                restored.append(line)
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(restored)
            healed_any = True
        except OSError as e:
            if logger:
                logger.warn(f"Could not self-heal stale cache-mirror rewrite in {path}: {e}")
    if os.path.isfile(APT_MIRROR_MANAGED_FILE):
        try:
            os.remove(APT_MIRROR_MANAGED_FILE)
            healed_any = True
        except OSError:
            pass
    # A leaked /etc/hosts pin redirects that name for every process on the box, so
    # it is cleared here as well as in the restore path.
    if _unpin_mirror_host(logger):
        healed_any = True
        if logger:
            logger.warn('Removed a stale cache-mirror /etc/hosts pin left behind by a previous run that did not exit cleanly.')
    if healed_any and logger:
        logger.warn("Found and reverted a stale apt cache-mirror rewrite left behind by a previous run that did not exit cleanly (crash/kill). Original sources.list entries have been restored.")


_SAFE_MIRROR_URL = re.compile(r"^https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+\Z")

def configure_apt_dnf_mirror(cfg, route, logger):
    _self_heal_stale_apt_mirror_rewrite(logger)
    state = {"Applied": False, "CommentedFiles": {}, "ManagedFileWritten": False, "HostPinned": False}
    cache_cfg = (cfg.get("UpdateProxyCache", {}) or {}).get("Cache", {}) or {}
    if not update_proxy_bool(cache_cfg.get("CacheLinuxPackagesWherePossible"), True):
        return state
    if route.get("RouteType") != "Proxy":
        return state
    node_url = str((route.get("Proxy") or {}).get("Url") or "").strip()
    if not node_url:
        return state
    if not os.path.isdir("/etc/apt"):
        return state
    # The URL is written verbatim into a root-owned apt sources file, one entry
    # per line. urlparse() silently drops embedded newlines, so the IP-safety
    # check below would pass a value that still carries an extra
    # 'deb [trusted=yes] ...' line. Only printable URL characters are accepted.
    if not _SAFE_MIRROR_URL.match(node_url):
        if logger:
            logger.warn("Not rewriting apt sources: the proxy URL contains characters that are not valid in a URL (whitespace or control characters).")
        return state

    # Re-validate and resolve the node's name here, immediately before the rewrite,
    # and pin apt/dnf to that answer: apt would otherwise look the name up again
    # itself at fetch time.
    allow_insecure_pin = update_proxy_bool(((cfg.get("UpdateProxyCache", {}) or {}).get("Security", {}) or {}).get("AllowInsecureProxyTls"), False)
    pin_ok, pin_why, pin_ip = update_proxy_url_allowed_resolved(node_url, allow_insecure_pin)
    if not pin_ok:
        # The destination the operator selected no longer passes the IP-safety
        # check. Refusing here is the point: rewriting sources to it anyway would
        # send root package traffic somewhere this agent has just rejected.
        if logger:
            logger.warn(f"Not rewriting apt/dnf sources to {node_url}: it no longer passes the destination IP-safety check ({pin_why}).")
        return state
    state["HostPinned"] = _pin_mirror_host(urllib.parse.urlparse(node_url).hostname, pin_ip, logger)

    rewritten_count = 0
    any_deb822 = False
    mirror_lines = []
    for path in _apt_source_files():
        try:
            with open(path, "r", encoding="utf-8") as f:
                original_lines = f.readlines()
        except OSError as e:
            logger.warn(f"Could not read {path} for cache-mirror rewrite: {e}")
            continue
        if any(l.strip().startswith("Types:") for l in original_lines):
            any_deb822 = True
            continue
        new_lines = []
        changed = False
        file_rewrites = []
        for line in original_lines:
            rewritten = _rewrite_apt_line(line, node_url)
            if rewritten is None:
                new_lines.append(line)
                continue
            rewritten_count += 1
            # Kept from this pass so the managed-file block below does not reopen and
            # re-parse every file just written.
            file_rewrites.append(rewritten if rewritten.endswith("\n") else rewritten + "\n")
            newline = "\n" if line.endswith("\n") else ""
            new_lines.append(f"{APT_MIRROR_MARKER_TAG} {line.rstrip(chr(10))}{newline}")
            changed = True
        if changed:
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.writelines(new_lines)
                # Recorded only once the commenting-out actually succeeded, so a
                # file that failed to write cannot contribute lines to the managed
                # file and have apt fetch through the mirror for a source still
                # pointing at the vendor.
                state["CommentedFiles"][path] = True
                mirror_lines.extend(file_rewrites)
            except OSError as e:
                logger.warn(f"Could not update {path} for cache-mirror rewrite: {e}")
    if any_deb822:
        logger.warn("One or more apt sources use the DEB822 .sources format; the pull-through Linux package mirror does not yet rewrite those (only classic one-line deb/deb-src entries). They will continue to fetch directly from the vendor.")
    if rewritten_count and mirror_lines:
        try:
            lines_out = [APT_MIRROR_HEADER] + mirror_lines
            with open(APT_MIRROR_MANAGED_FILE, "w", encoding="utf-8") as f:
                f.writelines(lines_out)
            state["ManagedFileWritten"] = True
            state["Applied"] = True
            logger.info(f"Rewrote {rewritten_count} apt source(s) to pull through cache node at {node_url}.")
        except OSError as e:
            logger.warn(f"Could not write {APT_MIRROR_MANAGED_FILE}: {e}")
    return state


def restore_apt_dnf_mirror(state, logger=None):
    # Removed before the Applied early-return and without consulting `state`:
    # configure_apt_dnf_mirror can pin the host and then rewrite no source file, or
    # raise after pinning while the caller's `mirror_state` is still None. The
    # function is idempotent, so calling it when nothing was pinned costs one read.
    if _unpin_mirror_host(logger) and logger:
        logger.info("Removed the cache-mirror /etc/hosts pin.")
    if not state or not state.get("Applied"):
        return
    for path in (state.get("CommentedFiles") or {}):
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.readlines()
            restored = []
            for line in lines:
                if line.startswith(APT_MIRROR_MARKER_TAG):
                    original = line[len(APT_MIRROR_MARKER_TAG):]
                    if original.startswith(" "):
                        original = original[1:]
                    restored.append(original)
                else:
                    restored.append(line)
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(restored)
        except OSError as e:
            if logger:
                logger.warn(f"Could not restore {path} after cache-mirror rewrite: {e}")
    if state.get("ManagedFileWritten"):
        try:
            os.remove(APT_MIRROR_MANAGED_FILE)
        except OSError:
            pass
    if logger:
        logger.info("Restored original apt sources after cache-mirror run.")


USER_PROMPT_SCHEMA_PATTERN = re.compile(r'^(?:v)?(?:\d{2}\.\d{2}\.\d+|(?:\d+\.)?\d{2}\.\d{2}\.[01]\.\d+)$')
USER_PROMPT_STATE_PATH = CONFIG_PATH.parent / 'user-prompt-state.json'
DEFAULT_USER_PROMPT_QUEUE_PATH = Path('/var/lib/endpointops-standard/UserPromptRequests')

def user_prompt_queue_path(cfg):
    prompt = cfg.get('UserPrompt') if isinstance(cfg.get('UserPrompt'), dict) else {}
    configured = str(prompt.get('RequestQueuePath') or '').strip()
    return Path(configured) if configured else DEFAULT_USER_PROMPT_QUEUE_PATH

def interactive_session_uids():
    """The uids that have a logged-in session right now, and whether the lookup worked. Used to tell a person at the
    machine from a background account (S134-R408)."""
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
    run_linux_app_updates()."""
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
                # Skip budget spent: let updates through this cycle instead of deferring again.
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

DEFAULT_LINUX_REBOOT_ARGV = ('/sbin/shutdown', '-r', '+1', 'Endpoint updates require reboot')

def linux_app_updates_settings(cfg, server_settings=None):
    # The server block may only choose policy (toggles, mode, package names).
    # It never chooses a command line: the reboot argv is resolved separately
    # by local_reboot_argv() from this endpoint's own config, so a value the
    # server sends under any key cannot reach a root exec. Package names from
    # either source go through safe_pkg_or_unit() because they become
    # package-manager operands, and a leading '-' would be read as an option.
    settings = {
        'Enabled': False, 'DryRun': True, 'Exclusions': [], 'Mode': 'UpdateAll', 'TargetPackages': [],
        'AllowKernelUpdates': False, 'KernelPackages': [], 'AutoReboot': False,
    }
    for src in (cfg.get('LinuxAppUpdates') if isinstance(cfg.get('LinuxAppUpdates'), dict) else None, server_settings if isinstance(server_settings, dict) else None):
        if not src: continue
        if 'Enabled' in src: settings['Enabled'] = bool(src.get('Enabled'))
        if 'DryRun' in src: settings['DryRun'] = bool(src.get('DryRun'))
        if isinstance(src.get('Exclusions'), list): settings['Exclusions'] = [str(x).strip() for x in src.get('Exclusions') if str(x).strip()]
        if str(src.get('Mode') or '') in ('UpdateAll', 'TargetedPackages', 'SecurityOnly', 'KernelOnly'): settings['Mode'] = src.get('Mode')
        if isinstance(src.get('TargetPackages'), list): settings['TargetPackages'] = [s for s in (safe_pkg_or_unit(x) for x in src.get('TargetPackages')) if s]
        if 'AllowKernelUpdates' in src: settings['AllowKernelUpdates'] = bool(src.get('AllowKernelUpdates'))
        if isinstance(src.get('KernelPackages'), list): settings['KernelPackages'] = [s for s in (safe_pkg_or_unit(x) for x in src.get('KernelPackages')) if s]
        if 'AutoReboot' in src: settings['AutoReboot'] = bool(src.get('AutoReboot'))
    return settings

def local_reboot_argv(cfg, config_path=None):
    """The argv run as root when an update leaves a reboot pending.

    Only this endpoint's own config can override the fixed default, and only
    while that file is owned by root and not writable by group or others --
    the same custody the agent's pins rely on. The override must be a non-empty
    list whose first element is an absolute path; anything else falls back to
    the default rather than to no reboot, because AutoReboot was explicitly
    asked for and the default is a delayed, cancellable shutdown."""
    default = list(DEFAULT_LINUX_REBOOT_ARGV)
    local = cfg.get('LinuxAppUpdates') if isinstance(cfg, dict) and isinstance(cfg.get('LinuxAppUpdates'), dict) else {}
    override = local.get('RebootCommand')
    if not (isinstance(override, list) and override and all(isinstance(x, str) and x for x in override)):
        return default
    if not override[0].startswith('/'):
        return default
    try:
        st = os.stat(str(config_path or CONFIG_PATH))
    except OSError:
        return default
    if st.st_uid != 0 or (st.st_mode & 0o022):
        return default
    return [str(x) for x in override]

def detect_linux_update_backend():
    for exe in ('apt', 'dnf', 'yum', 'zypper'):
        if shutil.which(exe): return exe
    return ''

def run_long(cmd, timeout=3600):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=timeout)
        return p.stdout or '', p.returncode
    except Exception:
        return '', 1

def rpm_installed_version(name):
    out = run(['rpm', '-q', '--qf', '%{VERSION}-%{RELEASE}', name])
    return out if out and 'not installed' not in out.lower() else ''

def linux_update_installed_version(backend, name):
    return run(['dpkg-query', '-W', '-f=${Version}', name]) if backend == 'apt' else rpm_installed_version(name)

def capture_linux_pending_updates(backend, exclusions):
    """Snapshot candidate packages before a mutating update, the same
    before/after-diff approach Linux/LinuxEndpointOps.py's Enterprise-mode
    backends and EndpointOps.ps1's WinGet path both use -- Windows and
    Linux Enterprise-mode intentionally do NOT share code with this agent
    (this script is deployed as a single self-updating file with no
    sibling-module import, so a small amount of duplication here is
    consistent with the rest of the file, e.g. pkg_version() above)."""
    items = []
    if backend == 'apt':
        out, _ = run_long(['apt', 'list', '--upgradable'], timeout=120)
        for line in out.splitlines():
            m = re.match(r'^([^/\s]+)/\S+\s+(\S+)\s+\S+\s+\[upgradable from:\s*([^\]]+)\]', line.strip())
            if m and m.group(1) not in exclusions:
                items.append({'Id': m.group(1), 'Name': m.group(1), 'FromVersion': m.group(3).strip(), 'ToVersion': m.group(2).strip()})
    elif backend in ('dnf', 'yum'):
        out, _ = run_long([backend, 'check-update'], timeout=180)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 2 or '.' not in parts[0]: continue
            name_arch, ver = parts[0], parts[1]; name = name_arch.rsplit('.', 1)[0]
            if name in exclusions: continue
            items.append({'Id': name_arch, 'Name': name, 'FromVersion': rpm_installed_version(name), 'ToVersion': ver})
    elif backend == 'zypper':
        out, _ = run_long(['zypper', '--non-interactive', 'list-updates'], timeout=180)
        for line in out.splitlines():
            if '|' not in line: continue
            cols = [c.strip() for c in line.split('|')]
            if len(cols) < 6: continue
            name, cur, avail = cols[2], cols[3], cols[4]
            if not name or name.lower() == 'name' or name in exclusions: continue
            items.append({'Id': name, 'Name': name, 'FromVersion': cur, 'ToVersion': avail})
    return items

def collect_pending_linux_updates(enabled):
    """Read-only candidate-version snapshot for vulnerability remediation
    guidance -- deliberately independent of LinuxAppUpdates.Enabled/
    run_linux_app_updates() above: a package manager's real candidate
    version is useful remediation context even on endpoints that don't
    have auto-patching turned on. Gated on VulnerabilityScanning.Enabled
    instead (server's checkin response), per explicit design choice --
    reusing LinuxAppUpdates.Enabled would mean this produces nothing on an
    endpoint where auto-patch detection is off but vulnerability scanning
    is on."""
    if not enabled:
        return []
    backend = detect_linux_update_backend()
    if not backend:
        return []
    return capture_linux_pending_updates(backend, set())

_APT_KERNEL_PREFIXES = ('linux-image', 'linux-headers', 'linux-modules', 'linux-generic', 'linux-virtual', 'linux-azure', 'linux-aws', 'linux-gcp', 'linux-oem', 'linux-hwe')
_DNF_KERNEL_PREFIXES = ('kernel', 'kernel-core', 'kernel-modules', 'kernel-modules-extra', 'kernel-devel', 'kernel-headers')
_ZYPPER_KERNEL_PREFIXES = ('kernel', 'kernel-default', 'kernel-default-base', 'kernel-default-devel', 'kernel-devel', 'kernel-firmware', 'kernel-source', 'kernel-syms')

def detect_installed_kernel_packages(backend):
    """Mirrors Linux/LinuxEndpointOps.py's PackageBackend.detect_installed_
    kernel_packages() per backend, so AllowKernelUpdates=false blocks the
    same packages here that it blocks in Enterprise mode."""
    if backend == 'apt':
        out, _ = run_long(['dpkg-query', '-W', '-f=${binary:Package}\n'], timeout=60)
        prefixes = _APT_KERNEL_PREFIXES
    elif backend in ('dnf', 'yum', 'zypper'):
        out, _ = run_long(['rpm', '-qa', '--qf', '%{NAME}\n'], timeout=60)
        prefixes = _ZYPPER_KERNEL_PREFIXES if backend == 'zypper' else _DNF_KERNEL_PREFIXES
    else:
        return []
    return sorted({n.strip() for n in out.splitlines() if n.strip() and n.strip().startswith(prefixes)})

def blocked_packages(settings, backend):
    """Exclusions plus kernel packages (explicit KernelPackages and anything
    currently installed that matches a kernel-package prefix), unless
    AllowKernelUpdates is true. Mirrors PackageBackend.blocked_packages()
    in Linux/LinuxEndpointOps.py."""
    blocked = set(settings.get('Exclusions') or [])
    if not settings.get('AllowKernelUpdates'):
        blocked |= set(settings.get('KernelPackages') or [])
        try:
            blocked |= set(detect_installed_kernel_packages(backend))
        except Exception:
            pass
    return blocked

def linux_reboot_required(backend):
    """Mirrors Linux/LinuxEndpointOps.py's reboot_required() exactly:
    /var/run/reboot-required, then needs-restarting -r, then zypper ps -s
    for zypper hosts that have neither."""
    if Path('/var/run/reboot-required').exists():
        return True, '/var/run/reboot-required exists'
    if shutil.which('needs-restarting'):
        _, code = run_long(['needs-restarting', '-r'], timeout=60)
        return code != 0, f'needs-restarting exit code {code}'
    if backend == 'zypper' and shutil.which('zypper'):
        out, _ = run_long(['zypper', 'ps', '-s'], timeout=60)
        return ('reboot' in out.lower()), 'zypper ps -s inspected'
    return None, 'No supported reboot-required detector found'

def apply_linux_updates(backend, names=None, security_only=False):
    """names is the exact, pre-computed list of packages to upgrade -- never
    a bare whole-system upgrade with no arguments, which used to run
    regardless of Mode/Exclusions/kernel-blocking and meant those settings
    only trimmed the *reported* pending list, never the real upgrade. An
    empty names list (nothing left after filtering) is a no-op, not an
    error. Returns a dict so SecurityOnly can report apt's Unsupported case
    (matches AptBackend.security_only in Linux/LinuxEndpointOps.py) without
    a separate return shape."""
    if security_only:
        if backend == 'apt':
            if shutil.which('unattended-upgrade'):
                _, code = run_long(['unattended-upgrade', '-v'], timeout=3600)
                return {'ExitCode': code}
            return {'ExitCode': 0, 'Unsupported': True}
        if backend in ('dnf', 'yum'):
            _, code = run_long([backend, 'upgrade', '--security', '-y'], timeout=3600); return {'ExitCode': code}
        if backend == 'zypper':
            _, code = run_long(['zypper', '--non-interactive', 'patch', '--category', 'security'], timeout=3600); return {'ExitCode': code}
        return {'ExitCode': 1}
    # Last gate before these become package-manager operands as root: a
    # name that is not a plain package identifier is dropped, never passed.
    names = [s for s in (safe_pkg_or_unit(n) for n in (names or [])) if s]
    if not names:
        return {'ExitCode': 0}
    if backend == 'apt':
        env = os.environ.copy(); env['DEBIAN_FRONTEND'] = 'noninteractive'
        try:
            p = subprocess.run(['apt-get', 'install', '--only-upgrade', '-y'] + list(names), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=3600, env=env)
            return {'ExitCode': p.returncode}
        except Exception:
            return {'ExitCode': 1}
    if backend in ('dnf', 'yum'):
        _, code = run_long([backend, 'upgrade', '-y'] + list(names), timeout=3600); return {'ExitCode': code}
    if backend == 'zypper':
        _, code = run_long(['zypper', '--non-interactive', 'update'] + list(names), timeout=3600); return {'ExitCode': code}
    return {'ExitCode': 1}

def diff_linux_updated_packages(backend, pending):
    events = []
    for item in pending:
        actual = linux_update_installed_version(backend, item['Name'])
        if actual and actual != item.get('FromVersion'):
            events.append({'Id': item['Id'], 'Name': item['Name'], 'FromVersion': item.get('FromVersion', ''), 'ToVersion': actual, 'Result': 'updated'})
    return events

def run_linux_app_updates(cfg, settings, rollout_paused, proxy_settings):
    started = now()
    base = {'Attempted': False, 'PendingBeforeCount': 0, 'UpdatedCount': 0, 'UpdatedApps': [], 'DryRun': bool(settings.get('DryRun', True)), 'StartedAt': started, 'EndedAt': started}
    if not settings.get('Enabled'):
        return {**base, 'Message': 'LinuxAppUpdates.Enabled=false.'}
    if rollout_paused:
        return {**base, 'Attempted': True, 'Message': 'Fleet rollout is paused by an administrator; no updates performed this check-in.'}
    backend = detect_linux_update_backend()
    if not backend:
        return {**base, 'Attempted': True, 'Message': 'No supported package manager (apt/dnf/yum/zypper) found.'}
    blocked = blocked_packages(settings, backend)
    pending = capture_linux_pending_updates(backend, blocked)
    if not pending:
        return {**base, 'Attempted': True, 'EndedAt': now(), 'Message': 'No pending updates.'}
    if settings.get('DryRun', True):
        return {**base, 'Attempted': True, 'PendingBeforeCount': len(pending), 'EndedAt': now(), 'Message': f'Dry run: {len(pending)} package(s) would be updated. No changes made.'}
    mode = settings.get('Mode', 'UpdateAll')
    security_only = mode == 'SecurityOnly'
    names = []
    if mode == 'KernelOnly':
        if not settings.get('AllowKernelUpdates'):
            return {**base, 'Attempted': True, 'PendingBeforeCount': len(pending), 'EndedAt': now(), 'Mode': mode, 'Message': 'Mode=KernelOnly but AllowKernelUpdates is false. Skipping.'}
        names = [n for n in (settings.get('KernelPackages') or []) if n not in blocked]
        if not names:
            return {**base, 'Attempted': True, 'PendingBeforeCount': len(pending), 'EndedAt': now(), 'Mode': mode, 'Message': 'Mode=KernelOnly but KernelPackages is empty. Skipping.'}
    elif mode == 'TargetedPackages':
        names = [n for n in (settings.get('TargetPackages') or []) if n not in blocked]
        if not names:
            return {**base, 'Attempted': True, 'PendingBeforeCount': len(pending), 'EndedAt': now(), 'Mode': mode, 'Message': 'Mode=TargetedPackages but TargetPackages is empty (or every entry is excluded/kernel-blocked). Skipping.'}
    elif not security_only:
        names = [p['Name'] for p in pending]
        if not names:
            return {**base, 'Attempted': True, 'PendingBeforeCount': len(pending), 'EndedAt': now(), 'Mode': mode, 'Message': 'Nothing left to update after Exclusions/kernel blocking.'}
    proxy_log = _ProxyCacheLog()
    proxy_cfg = dict(cfg); proxy_cfg['UpdateProxyCache'] = proxy_settings or {}
    route = select_update_proxy_route(proxy_cfg, proxy_log)
    # 'Blocked' means select_update_proxy_route found no healthy proxy AND direct
    # internet access is disallowed by policy
    # (RequireProxyWhenEnabled/DirectInternetFallback=false). Updates are skipped
    # for the whole run rather than fetched directly from the vendor.
    if route and route.get('RouteType') == 'Blocked':
        return {
            **base, 'Attempted': True, 'PendingBeforeCount': len(pending), 'EndedAt': now(),
            'Message': f'Skipped: no healthy proxy/cache route available and direct internet fallback is disallowed by policy (UpdateProxyCache.RequireProxyWhenEnabled/DirectInternetFallback). {len(pending)} package(s) left pending.',
            'UpdateProxyCache': route.get('Telemetry', {}),
        }
    mirror_state = None
    apply_result = {}
    try:
        mirror_state = configure_apt_dnf_mirror(proxy_cfg, route, proxy_log)
        apply_result = apply_linux_updates(backend, names, security_only=security_only)
    finally:
        restore_apt_dnf_mirror(mirror_state, proxy_log)
    events = diff_linux_updated_packages(backend, pending)
    reboot_required, reboot_reason = (None, '')
    rebooted = False
    try:
        reboot_required, reboot_reason = linux_reboot_required(backend)
    except Exception:
        pass
    if reboot_required and settings.get('AutoReboot'):
        try:
            run_long(local_reboot_argv(cfg), timeout=30)
            rebooted = True
        except Exception:
            pass
    message = f'Updated {len(events)} of {len(pending)} pending package(s).'
    if apply_result.get('Unsupported'):
        message = 'Mode=SecurityOnly requires unattended-upgrade on apt, which is not installed. Logged unsupported; nothing was changed.'
    # 'UpdateProxyCache' here is lifted to the top level of the /api/agent/report
    # body by the main script below, where the server's
    # copy_agent_update_proxy_metadata() expects it.
    return {
        'Attempted': True, 'PendingBeforeCount': len(pending), 'UpdatedCount': len(events), 'UpdatedApps': events,
        'DryRun': False, 'StartedAt': started, 'EndedAt': now(), 'Mode': mode, 'Message': message,
        'RebootRequired': reboot_required, 'RebootReason': reboot_reason, 'Rebooted': rebooted,
        'UpdateProxyCache': (route or {}).get('Telemetry', {}),
    }

def service_check_settings(cfg, server_settings=None):
    settings = {'Enabled': False, 'FailWhenMissing': True, 'FailWhenNotRunning': True, 'Checks': []}
    for src in (cfg.get('ServiceChecks') if isinstance(cfg.get('ServiceChecks'), dict) else None, server_settings if isinstance(server_settings, dict) else None):
        if not src: continue
        if 'Enabled' in src: settings['Enabled'] = bool(src.get('Enabled'))
        if 'FailWhenMissing' in src: settings['FailWhenMissing'] = bool(src.get('FailWhenMissing'))
        if 'FailWhenNotRunning' in src: settings['FailWhenNotRunning'] = bool(src.get('FailWhenNotRunning'))
        if isinstance(src.get('Checks'), list): settings['Checks'] = src.get('Checks')
    return settings

def linux_service_name(row):
    # Only platform-specific fields count as a Linux systemd unit: 'ServiceName'/'Name'
    # are generic/display fields also read by the Windows and macOS agents.
    for key in ('LinuxServiceName','SystemdUnit'):
        value = str(row.get(key) or '').strip()
        if value: return value
    return ''

def collect_service_checks(settings):
    if not settings or not settings.get('Enabled'):
        return [], {'Enabled': False, 'Checked': 0, 'Passed': 0, 'Failed': 0, 'OverallCompliant': True, 'CollectedAt': now()}
    rows=[]; fail_missing=bool(settings.get('FailWhenMissing', True)); fail_stopped=bool(settings.get('FailWhenNotRunning', True))
    for check in settings.get('Checks') or []:
        if not isinstance(check, dict) or check.get('Enabled') is False: continue
        svc=linux_service_name(check)
        if not svc: continue  # no Linux-specific field configured -- this check doesn't apply to this platform
        name=safe_inv_text(check.get('Name') or svc or 'Unnamed service check')
        expected=str(check.get('ExpectedStatus') or 'Running').strip() or 'Running'
        expected_key=expected.lower()
        state=service_active([svc]) if svc else ''
        exists=bool(state)
        running=(state == 'active')
        status='PASS'
        if expected_key in ('any','report','reportonly','ignore'):
            status='PASS'
        elif not exists and fail_missing:
            status='MISSING'
        elif expected_key in ('present','installed','exists'):
            status='PASS'
        elif exists and (not running) and fail_stopped:
            status='FAIL'
        rows.append({'Check':name,'Category':'Service','ServiceName':svc,'PlatformServiceName':svc,'ExpectedStatus':expected,'ActualStatus':state or 'not-found','Running':running,'Status':status,'Details':f'systemd service={svc} expected={expected} state={state or "not-found"}','Time':now()})
    failed=sum(1 for r in rows if r.get('Status') in ('FAIL','MISSING','ERROR','NONCOMPLIANT'))
    return rows, {'Enabled': True, 'Checked': len(rows), 'Passed': len(rows)-failed, 'Failed': failed, 'OverallCompliant': failed==0, 'CollectedAt': now()}

def tool_inventory():
    epp_candidates=[('falcon-sensor',['falcon-sensor']),('Sophos Linux Agent',['sophos-spl','sav-protect']),('Microsoft Defender for Endpoint',['mdatp']),('SentinelOne Agent',['sentinelagent']),('Cortex XDR Agent',['cortex-agent'])]
    epp_name=''; epp_ver=''; epp_pattern=''
    for label, pkgs in epp_candidates:
        ver=pkg_version(pkgs)
        if ver:
            epp_name=label; epp_ver=ver; break
    if shutil.which('mdatp'):
        epp_name=epp_name or 'Microsoft Defender for Endpoint'
        out=run(['mdatp','health','--field','app_version']); epp_ver=epp_ver or out
        epp_pattern=run(['mdatp','health','--field','definitions_version'])
    return {
        'EPPInstalled': bool(epp_name), 'EPPName': epp_name, 'EPPVersion': epp_ver, 'EPPPatternVersion': epp_pattern,
    }

def compliance_product_settings(cfg, server_settings=None):
    """Config-driven replacement for what used to be hardcoded Wazuh/Tenable/
    Commvault detection below -- mirrors service_check_settings() exactly."""
    settings = {'Enabled': True, 'Products': []}
    for src in (cfg.get('ComplianceProducts') if isinstance(cfg.get('ComplianceProducts'), dict) else None, server_settings if isinstance(server_settings, dict) else None):
        if not src: continue
        if 'Enabled' in src: settings['Enabled'] = bool(src.get('Enabled'))
        if isinstance(src.get('Products'), list): settings['Products'] = src.get('Products')
    return settings

def collect_compliance_products(settings):
    """Applies the already-generic pkg_version()/service_active() primitives
    against each configured product's pattern lists, instead of hardcoding
    Wazuh/Tenable/Commvault package/service names directly in this function
    the way tool_inventory() used to."""
    if not settings or not settings.get('Enabled'):
        return []
    rows = []
    for p in settings.get('Products') or []:
        if not isinstance(p, dict) or p.get('Enabled') is False:
            continue
        name = str(p.get('Name') or '').strip()
        if not name:
            continue
        pkgs = [str(x) for x in (p.get('LinuxPackageNames') or []) if str(x).strip()]
        svc_names = [str(x) for x in (p.get('LinuxServiceNames') or []) if str(x).strip()]
        version = pkg_version(pkgs) if pkgs else ''
        status = service_active(svc_names) if svc_names else ''
        rows.append({'Name': name, 'Installed': bool(version or status), 'Version': version, 'Status': status, 'MatchedDisplayName': ''})
    return rows
def version_parts(v): return [int(x) for x in ''.join(ch if ch.isdigit() else ' ' for ch in str(v)).split()[:8]] or [0]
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
        from cryptography.hazmat.primitives import hashes, serialization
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
    if not shutil.which('openssl'): return False
    tmpdir=tempfile.mkdtemp(prefix='endpointops-update-trust-')
    try:
        cert_path=Path(tmpdir)/'cert.pem'; data_path=Path(tmpdir)/'manifest.json'; sig_path=Path(tmpdir)/'manifest.sig'; pub_path=Path(tmpdir)/'pubkey.pem'
        cert_path.write_text(cert_text, encoding='utf-8'); data_path.write_bytes(data); sig_path.write_bytes(signature)
        p=subprocess.run(['openssl','x509','-pubkey','-noout','-in',str(cert_path)], text=True, capture_output=True, timeout=15)
        if p.returncode != 0: return False
        pub_path.write_text(p.stdout, encoding='utf-8')
        p=subprocess.run(['openssl','dgst','-sha256','-verify',str(pub_path),'-signature',str(sig_path),str(data_path)], text=True, capture_output=True, timeout=15)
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
    # Freshness floor (opt-in, 0 = not enforced): without it, a validly-signed
    # manifest for an older-but-still-newer-than-installed release would stay
    # acceptable indefinitely. Uses the CreatedAt stamped on every manifest.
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
    """Sibling of verify_agent_update_trust() for the tray-companion payload
    (BETA-READINESS-REVIEW-2026-09-27.md f41): same manifest+signature
    scheme, same pinned-key trust anchor, but deliberately without the
    freshness/rollback-floor checks that only make sense for the
    self-updating agent script itself -- the companion has no "currently
    installed version" concept client-side; it's just re-fetched and
    reinstalled every check-in. Kept as its own function (not folded into
    verify_agent_update_trust via more parameters) to avoid touching that
    already-critical, already-well-tested self-update path.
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
        resp=post(cfg,'/api/agent/update',{'AgentVersion':VERSION,'Platform':'Linux','Force':bool(force)},auth=True)
        result.update({'Attempted':True,'LatestVersion':resp.get('LatestVersion','')})
        if not resp.get('UpdateAvailable'):
            result['Message']=resp.get('Reason') or 'Agent is current.'; return result
        raw=base64.b64decode(resp['ContentBase64']); expected=str(resp['Sha256']).lower(); actual=hashlib.sha256(raw).hexdigest()
        if actual != expected: raise RuntimeError(f'Agent update hash mismatch: expected {expected} got {actual}')
        trust_message=verify_agent_update_trust(cfg, resp, raw, actual, 'linux')
        target=Path(__file__).resolve(); backup=target.with_suffix(target.suffix+'.bak')
        backup_ok=False
        try: shutil.copy2(target, backup); backup_ok=True
        except Exception: pass
        # Staged in the TARGET's directory, not the system temp dir, so the rename
        # below is a same-filesystem operation. os.replace across devices raises.
        fd,tmp=tempfile.mkstemp(prefix='.endpointops-agent-',suffix='.py',dir=str(target.parent)); os.close(fd); Path(tmp).write_bytes(raw); os.chmod(tmp,0o755)
        # The installed script may be chattr +i (immutable) -- clear it just
        # long enough to write the new version and refreshed manifest/sig,
        # then reapply it. Best-effort: a filesystem that never supported the
        # attribute in the first place just no-ops both calls.
        subprocess.run(['chattr','-i',str(target)], capture_output=True)
        try:
            try:
                # os.replace, not copy2: the swap is atomic, so neither a crash nor a
                # concurrent run can observe a half-written agent script at the real path. A
                # process already executing the old script keeps its own inode.
                os.replace(tmp,target)
                artifact_trust=resp.get('ArtifactTrust') if isinstance(resp.get('ArtifactTrust'), dict) else {}
                manifest=artifact_trust.get('Manifest')
                sig_b64=artifact_trust.get('SignatureBase64')
                if manifest:
                    write_json(Path(str(target)+'.manifest.json'), manifest)
                if sig_b64:
                    Path(str(target)+'.manifest.sig').write_text(str(sig_b64), encoding='utf-8')
            except Exception:
                # A partial copy/write would leave a broken script on disk that the next
                # scheduled run re-invokes, so roll back automatically.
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
            reapply=subprocess.run(['chattr','+i',str(target)], capture_output=True)
            if reapply.returncode != 0 and reapply.stderr:
                result.setdefault('Warnings', []).append('Could not reapply immutable flag to installed agent script.')
        # os.replace() consumes the staging path, so cleanup is best-effort and only
        # has anything to remove when the replace did not happen.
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

def deploy_user_companion(cfg, tray_settings):
    result={'Attempted':False,'Installed':False,'Enabled':False,'Message':'TrayCompanion policy not evaluated.'}
    if not isinstance(tray_settings, dict):
        result['Message']='TrayCompanion settings were not supplied by the server.'; return result
    if not tray_settings.get('Enabled'):
        result.update({'Attempted':True,'Enabled':False,'Message':'TrayCompanion.Enabled=false.'}); return result
    result.update({'Attempted':True,'Enabled':True})
    try:
        root=Path(__file__).resolve().parent
        companion_resp=post(cfg,'/api/agent/tray-companion',{'AgentVersion':VERSION,'Platform':'Linux'},auth=True)
        if not companion_resp.get('Available'):
            result['Message']=companion_resp.get('Reason') or 'Companion payload unavailable.'; return result
        companion_raw=base64.b64decode(companion_resp['ContentBase64'])
        companion_hash=hashlib.sha256(companion_raw).hexdigest()
        # Sha256 is required unconditionally: a blanked or missing field fails closed
        # instead of skipping the integrity check.
        expected=str(companion_resp.get('Sha256') or '').lower()
        if not expected: raise RuntimeError('Companion payload response is missing Sha256; refusing to install unverified.')
        if companion_hash != expected: raise RuntimeError(f'Companion hash mismatch: expected {expected} got {companion_hash}')
        trust_message=verify_tray_companion_trust(cfg, companion_resp, companion_hash, 'linux', companion_resp.get('Version'))
        companion_path=root / 'endpointops-tray-companion.py'
        install_file(companion_path, companion_raw, 0o755)
        desktop_dir=Path('/etc/xdg/autostart'); desktop_dir.mkdir(parents=True, exist_ok=True)
        # Remove a legacy tkinter-based autostart entry if one is left behind.
        legacy_desktop=desktop_dir / 'endpointops-user-companion.desktop'
        if legacy_desktop.exists():
            try: legacy_desktop.unlink()
            except Exception: pass
        desktop_path=desktop_dir / 'endpointops-tray-companion.desktop'
        desktop_path.write_text(
            '[Desktop Entry]\n'
            'Type=Application\n'
            'Name=EndpointOps\n'
            'Comment=EndpointOps tray companion\n'
            f'Exec=/usr/bin/python3 {companion_path}\n'
            'Terminal=false\n'
            'X-GNOME-Autostart-enabled=true\n',
            encoding='utf-8'
        )
        os.chmod(desktop_path, 0o644)
        result.update({
            'Installed':True,'Message':f'Linux tray companion installed. It starts at the next graphical user login. {trust_message}',
            'CompanionScriptPath':str(companion_path),'AutostartPath':str(desktop_path),'CompanionSha256':companion_hash,'SignatureVerified':True
        })
    except Exception as exc:
        result['Message']=str(exc)
    return result

TRAY_STATUS_PATH = Path('/var/lib/endpointops-standard/tray-status.json')


# A failed run is remembered here until the server has acknowledged it.
#
# An endpoint that cannot reach the server looks exactly like one that is
# switched off, and the failing run can only say so in its own log. The failure
# is kept, sent with the first check-in that succeeds, and deleted only once the
# server confirms it stored it. A server that ignores the field does not
# acknowledge, so the record is sent again.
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

def tray_reboot_pending():
    """True, False or None (unknown), for the tray's restart-needed notice.

    Deliberately stricter than linux_reboot_required(): that one is allowed to
    read "the tool failed" as "reboot required" because its only consumer acts
    on an opt-in AutoReboot. The tray warns a person, so a detector that did not
    run, timed out or returned an exit status it does not define is UNKNOWN,
    and unknown never produces a warning.
    """
    try:
        if Path('/var/run/reboot-required').exists():
            return True
        if shutil.which('needs-restarting'):
            code = subprocess.run(['needs-restarting', '-r'], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=30).returncode
            return {0: False, 1: True}.get(code)
        if shutil.which('zypper'):
            proc = subprocess.run(['zypper', 'ps', '-s'], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True, timeout=30)
            if proc.returncode != 0:
                return None
            return 'reboot' in (proc.stdout or '').lower()
        if shutil.which('dpkg'):
            return False
    except Exception:
        return None
    return None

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
            'RebootRequired': tray_reboot_pending(),
        }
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
        config_dir=str(CONFIG_PATH.resolve().parent)
        script=Path(tempfile.gettempdir()) / ('endpointops-standard-uninstall-' + uuid.uuid4().hex + '.sh')
        secret_key_dir=str(AGENT_SECRET_KEY_PATH.parent)
        tray_state_dir=str(TRAY_STATUS_PATH.parent)
        lines=[
            '#!/usr/bin/env bash',
            'set +e',
            'sleep 8',
            'systemctl disable --now endpointops-standard-agent.timer >/dev/null 2>&1 || true',
            'systemctl stop endpointops-standard-agent.service >/dev/null 2>&1 || true',
            'rm -f /etc/systemd/system/endpointops-standard-agent.timer /etc/systemd/system/endpointops-standard-agent.service',
            'systemctl daemon-reload >/dev/null 2>&1 || true',
            # Remove the user-session tray companion autostart (current + legacy names).
            'rm -f /etc/xdg/autostart/endpointops-tray-companion.desktop /etc/xdg/autostart/endpointops-user-companion.desktop',
            # Clean data removal on decommission: install tree, config (holds the
            # AgentSecret), the privileged agent-secret key, and cached tray
            # status -- so no EndpointOps identity or telemetry lingers afterwards.
            'rm -rf ' + json.dumps(install_root) + ' ' + json.dumps(config_dir) + ' ' + json.dumps(secret_key_dir) + ' ' + json.dumps(tray_state_dir),
            'rm -f "$0"',
            ''
        ]
        script.write_text('\n'.join(lines), encoding='utf-8')
        os.chmod(script,0o700)
        result.update({'Scheduled':True,'CleanupScript':str(script),'Message':'Remote uninstall accepted. Cleanup will run after this report is submitted.'})
    except Exception as exc:
        result['Message']=str(exc)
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
    is the defense-in-depth layer behind the chattr +i immutable flag: it
    reuses the same trusted-certificate infrastructure but checks what's
    already on disk, catching tampering on filesystems where the immutable
    attribute isn't supported or was cleared."""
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
        checks = {'ArtifactType': 'standard-agent', 'Platform': 'linux', 'FileName': target.name, 'Sha256': actual_hash}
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

# --- EndpointOps Conform: capability broker wiring ---
# This reconciler is not trusted by the broker: it fetches
# /api/agent/reconcile's signed plans and hands each one to endpointops-broker
# unmodified, and the broker independently re-verifies every policy signature
# and Licensing Authority ticket itself before acting. A compromised copy of
# this script can refuse to relay a plan, or relay a stale one, but it cannot
# forge one the broker would accept.
#
# The broker binary's own identity is checked before each invocation against
# the detached RSA manifest signed beside the binary -- the same
# endpointops-agent-signing-v1 key, canonicalization and manifest shape this
# agent verifies for its own self-update, with ArtifactType conform-broker.
#
# There is no config switch to turn this off: the manifest is the only check
# on Linux, so an off switch would leave the most privileged binary on the
# endpoint unverified.
def get_conform_settings(cfg, server_settings=None):
    """Enabled follows "server wins, local config is the fallback", like every
    other policy family. It was local-config-only here: no enrollment package
    writes Conform.Enabled and nothing else did, so on Linux and macOS
    Conform could only ever run on an endpoint someone had hand-edited.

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

def log_conform_summary(reconcile_response, results):
    """What Conform did this run, whatever the outcome -- the counterpart of
    the Windows agent's Write-ConformReconcileSummary. Every outcome short of a
    broker failure used to be silent, so a run in which Conform could never act
    looked exactly like one with nothing to do."""
    if not isinstance(reconcile_response, dict):
        return
    not_serving = str(reconcile_response.get('ServerNotServing') or '').strip()
    if not reconcile_response.get('ConformEnabled'):
        # ConformEnabled=false is also returned for a quarantined endpoint, which is
        # not "Conform is off". The server says which in ServerNotServing, so report
        # that reason rather than assuming the switch.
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


def verify_broker_manifest(cfg, broker_path, manifest_text='', signature_text=''):
    """Verify a broker binary against its detached RSA manifest.

    Raises on any failure; callers treat that as "refuse to invoke the broker",
    never as a soft warning. Called in two places on purpose: before every
    invocation, and again on a freshly downloaded binary before it is allowed to
    replace the installed one -- the same defence in depth self_update() already
    applies to this script itself.

    manifest_text/signature_text let a download be checked before it is written
    anywhere; left empty, the manifest and signature are read from beside the
    binary."""
    raw = Path(broker_path).read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if not manifest_text:
        manifest_path = Path(str(broker_path) + '.manifest.json')
        signature_path = Path(str(broker_path) + '.manifest.sig')
        if not manifest_path.is_file() or not signature_path.is_file():
            raise RuntimeError('capability broker has no signed manifest beside it (expected endpointops-broker.manifest.json and .manifest.sig)')
        manifest_text = manifest_path.read_text(encoding='utf-8')
        signature_text = signature_path.read_text(encoding='utf-8')
    try:
        manifest = json.loads(manifest_text)
    except Exception as exc:
        raise RuntimeError(f'capability broker manifest is not valid JSON: {exc}')
    if not isinstance(manifest, dict):
        raise RuntimeError('capability broker manifest is not a JSON object')
    expected = {'ArtifactType': 'conform-broker', 'Platform': 'linux',
                'SignatureAlgorithm': UPDATE_SIGNATURE_ALGORITHM,
                'Canonicalization': UPDATE_SIGNATURE_CANONICALIZATION}
    for key, want in expected.items():
        if str(manifest.get(key) or '') != want:
            raise RuntimeError(f'capability broker manifest {key} is {manifest.get(key)!r}, expected {want!r}')
    # The hash is what binds the manifest to THIS binary. Everything else above
    # only proves the manifest is the right KIND of manifest.
    if str(manifest.get('Sha256') or '').lower() != actual_sha:
        raise RuntimeError(f'capability broker manifest describes a different binary (manifest {manifest.get("Sha256")}, file {actual_sha})')
    key_id = str(manifest.get('KeyId') or '').strip()
    trusted_key_ids = [str(x).strip() for x in list_value(cfg.get('TrustedUpdateSigningKeyIds')) if str(x).strip()]
    if not key_id or not trusted_key_ids or key_id not in trusted_key_ids:
        raise RuntimeError(f'capability broker signing key is not pinned on this endpoint: {key_id or "missing"}')
    try:
        signature = base64.b64decode(''.join(str(signature_text).split()), validate=True)
    except Exception as exc:
        raise RuntimeError(f'capability broker manifest signature is not valid base64: {exc}')
    certs = trusted_update_certificates(cfg)
    if not certs:
        raise RuntimeError('no trusted update signing certificates are pinned on this endpoint, so the capability broker cannot be verified')
    if not any(verify_signature_with_certificate(cert, canonical_json_bytes(manifest), signature) for cert in certs):
        raise RuntimeError('capability broker manifest signature verification failed')
    return f'Capability broker verified with pinned key {key_id}.'

def conform_broker_features(cfg, broker_path):
    """What the capability broker says it can do for the server to decide what to send.

    The broker is verified exactly as it is before an apply, because this runs it as well; a broker that fails
    verification, predates the report (it prints a usage line and no JSON), or does not answer in time reports
    nothing, which the server reads as "unknown" and serves as it always did. Never raises."""
    try:
        if not Path(broker_path).is_file():
            return None
        verify_broker_manifest(cfg, broker_path)
        proc = subprocess.run([broker_path, 'capabilities'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=20)
        lines = (proc.stdout or '').strip().splitlines()
        report = json.loads(lines[-1]) if lines else None
        if isinstance(report, dict) and report.get('Ok') is True and isinstance(report.get('Features'), list):
            return {'BrokerVersion': str(report.get('BrokerVersion') or '')[:32], 'Features': [str(x) for x in report['Features'][:64]]}
    except Exception:
        pass
    return None

def conform_broker_failure(run_id, error):
    return {'RemediationRunId': run_id, 'Ok': False, 'Error': error, 'BeforeState': None, 'AfterState': None, 'VerificationResult': None, 'DesiredArgsMismatch': None}

def invoke_conform_capability_broker(cfg, broker_path, trust_file_path, plan):
    run_id = str(plan.get('RemediationRunId') or '')
    if not Path(broker_path).is_file():
        return conform_broker_failure(run_id, f'Capability broker binary not found at {broker_path}')
    try:
        verify_broker_manifest(cfg, broker_path)
    except Exception as exc:
        print(f'EndpointOps: refusing to invoke capability broker at {broker_path} -- {exc}', file=sys.stderr)
        return conform_broker_failure(run_id, f'Capability broker binary failed signature verification: {exc}')
    if not Path(trust_file_path).is_file():
        return conform_broker_failure(run_id, f'Conform policy-trust file not found at {trust_file_path}')
    # Briefly holds one plan's full signed content on local disk so the broker (a
    # separate process) can read it -- deleted below regardless of outcome. A
    # transport detail only: the content is exactly what the server already sent
    # this endpoint over its authenticated channel, not a new secret.
    fd, request_path = tempfile.mkstemp(prefix='endpointops-conform-', suffix='.json')
    os.close(fd)
    try:
        Path(request_path).write_text(json.dumps(plan), encoding='utf-8')
        # --endpoint-identity: this endpoint's OWN locally-known identity (the
        # same `host` already reported as Hostname at every check-in), never
        # anything read back out of what Core sent -- it must come from state
        # Core cannot control.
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
            return conform_broker_failure(run_id, f'Broker produced no parseable result (exit code {proc.returncode}): {result_text}')
        return {
            'RemediationRunId': str(result.get('RemediationRunId') or run_id),
            'Ok': bool(result.get('Ok', False)),
            'Error': result.get('Error'),
            'BeforeState': result.get('BeforeState'),
            'AfterState': result.get('AfterState'),
            'VerificationResult': result.get('VerificationResult'),
            # The broker's own non-blocking audit signal, relayed to
            # /api/agent/report unchanged; this function never acts on it.
            'DesiredArgsMismatch': result.get('DesiredArgsMismatch'),
        }
    except Exception as exc:
        return conform_broker_failure(run_id, f'Failed to invoke capability broker: {exc}')
    finally:
        try: os.unlink(request_path)
        except Exception: pass

def refuse_broker_downgrade(broker_path, new_manifest_text):
    """A validly signed older broker must not replace a newer installed one (DIFF-M1). Replaying an old signed broker
    would bring back whatever it lacked, such as the execution-ticket check. The installed manifest's Version is the
    floor; a new manifest with no Version, or a lower one, is refused. With no installed manifest there is nothing to
    compare and the install goes ahead, as on a first install."""
    installed_path = Path(str(broker_path) + '.manifest.json')
    if not installed_path.is_file():
        return
    try:
        installed = json.loads(installed_path.read_text(encoding='utf-8'))
    except Exception:
        return
    have = str(installed.get('Version') or '').strip() if isinstance(installed, dict) else ''
    if not have:
        return
    new = str(json.loads(new_manifest_text).get('Version') or '').strip()
    if not new:
        raise RuntimeError(f'the new capability broker manifest has no Version, and version {have} is installed')
    if version_parts(new) < version_parts(have):
        raise RuntimeError(f'refusing to replace capability broker {have} with the older {new}')

def invoke_conform_broker_self_update(cfg, broker_path):
    """Keep an enrolled endpoint's broker current over the same delivery path
    agent updates use. Hash-driven rather than version-driven: a compiled binary
    has no embedded version to compare, and any content change is by definition
    the thing that matters.

    Unlike Windows and macOS, the server must also send the manifest and its
    signature here. Those two platforms can verify a downloaded binary from its
    own embedded OS signature; a Linux binary carries nothing, so a download
    without its manifest is unverifiable and is refused rather than installed."""
    result = {'Attempted': False, 'Updated': False, 'Message': 'No update attempted.', 'Sha256': ''}
    try:
        current_sha256 = ''
        if Path(broker_path).is_file():
            current_sha256 = hashlib.sha256(Path(broker_path).read_bytes()).hexdigest()
        resp = post(cfg, '/api/agent/conform-broker-update', {'Platform': 'Linux', 'BrokerSha256': current_sha256}, auth=True)
        result['Attempted'] = True
        if not resp.get('UpdateAvailable'):
            result['Message'] = resp.get('Reason') or 'Capability broker is current.'
            return result
        raw = base64.b64decode(resp['ContentBase64'])
        expected = str(resp['Sha256']).lower()
        actual = hashlib.sha256(raw).hexdigest()
        if actual != expected:
            raise RuntimeError(f'Downloaded capability broker hash mismatch. Expected {expected} but got {actual}')
        manifest_text = ''
        signature_text = ''
        if resp.get('ManifestBase64'):
            manifest_text = base64.b64decode(resp['ManifestBase64']).decode('utf-8')
        if resp.get('ManifestSignatureBase64'):
            signature_text = base64.b64decode(resp['ManifestSignatureBase64']).decode('utf-8')
        if not manifest_text or not signature_text:
            raise RuntimeError('server did not send a signed manifest with the capability broker, so the download cannot be verified on this platform')
        fd, tmp = tempfile.mkstemp(prefix='endpointops-broker-')
        os.close(fd)
        try:
            Path(tmp).write_bytes(raw)
            os.chmod(tmp, 0o755)
            # Verified here as well as at invocation time: an untrustworthy
            # download is refused before it ever touches the installed path.
            verify_broker_manifest(cfg, tmp, manifest_text, signature_text)
            refuse_broker_downgrade(broker_path, manifest_text)
            install_file(Path(broker_path), raw, mode=0o755)
            # The manifest travels with the binary. Installing one without the other
            # would leave a broker that verifies against its predecessor's manifest.
            install_file(Path(str(broker_path) + '.manifest.json'), manifest_text.encode('utf-8'), mode=0o644)
            install_file(Path(str(broker_path) + '.manifest.sig'), signature_text.encode('utf-8'), mode=0o644)
        finally:
            try: os.unlink(tmp)
            except Exception: pass
        result.update({'Updated': True, 'Sha256': actual, 'Message': 'Capability broker updated.'})
        return result
    except Exception as exc:
        result['Message'] = f'Capability broker update failed: {exc}'
        print(f'EndpointOps: {result["Message"]}', file=sys.stderr)
        return result

def invoke_conform_reconciliation(cfg, reconcile_response, proxy_settings=None):
    """Run every plan the server sent, bracketed by the same LAN pull-through
    mirror the agent's own update run uses.

    This is the half of F6 that Linux can actually close. The broker shells
    apt/dnf directly and deliberately has no HTTP client, no mirror
    negotiation and no trust list of its own -- it is the single
    most-privileged component in the product and its dependency set is kept
    minimal on purpose. But it does not need any of that here: on Linux the
    mirror is applied by rewriting the system's own package sources, so a
    configure -> act -> restore bracket around the invocation puts the broker
    on the LAN cache without the broker knowing the cache exists.

    Windows has no equivalent, and that is worth stating rather than leaving
    as an apparent oversight: there, the cache is a PER-PACKAGE pull-through
    (resolve the installer URL and hash with `winget show`, ask the node to
    mirror that exact URL, verify the bytes, install the local file). There is
    no environment to configure and restore around a generic `winget install`,
    so the same bracket there would do nothing at all.

    restore is in a finally, and restore_apt_dnf_mirror is idempotent and does
    not consult its own state before un-pinning -- a leaked /etc/hosts entry
    would redirect that name for every process on the box, not just apt.
    """
    results = []
    if not reconcile_response.get('ConformEnabled'):
        return results
    settings = get_conform_settings(cfg)
    plans = list(reconcile_response.get('ReconciliationPlans') or [])
    if not plans:
        return results
    proxy_log = _ProxyCacheLog()
    proxy_cfg = dict(cfg); proxy_cfg['UpdateProxyCache'] = proxy_settings or {}
    mirror_state = None
    try:
        try:
            route = select_update_proxy_route(proxy_cfg, proxy_log)
            # A Blocked route means policy forbids the direct fallback. The plans are
            # still run: the broker re-observes state and reports a non-convergence with
            # the package manager's own words, which name an unreachable source as the
            # cause.
            if route and route.get('RouteType') != 'Blocked':
                mirror_state = configure_apt_dnf_mirror(proxy_cfg, route, proxy_log)
        except Exception as exc:
            # The mirror is an optimisation; failing to configure it must not
            # stop a remediation that may well work over the direct route.
            print(f'EndpointOps Conform: could not apply the package mirror, continuing without it: {exc}', file=sys.stderr)
        for plan in plans:
            results.append(invoke_conform_capability_broker(cfg, settings['BrokerPath'], settings['TrustFilePath'], plan))
    finally:
        try:
            restore_apt_dnf_mirror(mirror_state, proxy_log)
        except Exception as exc:
            print(f'EndpointOps Conform: failed to restore package sources after remediation: {exc}', file=sys.stderr)
    return results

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
PLATFORM_NAME = 'Linux'
# (timer unit, the RandomizedDelaySec the installer gave it). The delay is
# capped to a quarter of the new interval so a 30 s poll is not smeared across
# two minutes.
TIER_TIMER_UNITS = {
    'PolicyCheckIntervalSeconds': ('endpointops-standard-agent-policy-check.timer', 120),
    'CheckInIntervalSeconds': ('endpointops-standard-agent.timer', 600),
    'TelemetryIntervalSeconds': ('endpointops-standard-agent-telemetry.timer', 600),
}
def apply_tier_intervals(resp, applied, unit_dir='/etc/systemd/system', runner=None):
    """Writes a systemd drop-in per tier whose server-delivered interval differs
    from the one last applied, then reloads. Returns the new applied map; an
    interval that could not be applied stays out of it so it is retried."""
    runner = runner or subprocess.run
    previous = dict(applied) if isinstance(applied, dict) else {}
    result = dict(previous)
    changed = []
    for key, (unit, original_delay) in TIER_TIMER_UNITS.items():
        seconds = clean_tier_interval(resp.get(key) if isinstance(resp, dict) else None)
        if seconds is None or previous.get(key) == seconds:
            continue
        dropin_dir = Path(unit_dir) / (unit + '.d')
        try:
            dropin_dir.mkdir(parents=True, exist_ok=True)
            body = f'[Timer]\nOnUnitActiveSec=\nOnUnitActiveSec={seconds}s\nRandomizedDelaySec={min(original_delay, seconds // 4)}s\n'
            tmp = dropin_dir / '.10-endpointops-interval.conf.tmp'
            tmp.write_text(body, encoding='utf-8')
            os.chmod(tmp, 0o644)
            os.replace(tmp, dropin_dir / '10-endpointops-interval.conf')
        except Exception as exc:
            print(f'EndpointOps: could not set the {key} on {unit}: {exc}', file=sys.stderr)
            continue
        result[key] = seconds
        changed.append((key, unit))
    if changed:
        try:
            runner(['systemctl', 'daemon-reload'], check=True, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _key, unit in changed:
                runner(['systemctl', 'restart', '--no-block', unit], check=True, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as exc:
            print(f'EndpointOps: could not reload the timers after changing intervals: {exc}', file=sys.stderr)
            for key, _unit in changed:
                if key in previous:
                    result[key] = previous[key]
                else:
                    result.pop(key, None)
    return result
def apply_tier_state(resp, state):
    state['AppliedIntervals'] = apply_tier_intervals(resp, state.get('AppliedIntervals'))
# ---- tier-cadence-end ----

# Before anything else with side effects: a second timer-triggered run must not
# start while a slow one is still going. Exits 0, not 1 -- an overlapping trigger
# is normal on a host where a long apt transaction ran over its interval, not a
# failure systemd should mark the unit for.
if not acquire_single_instance_lock():
    print('EndpointOps Standard Agent: another run is already in progress; exiting without doing anything.', file=sys.stderr)
    raise SystemExit(0)

cfg = load_agent_config()
if not cfg.get('ServerUrl'): raise SystemExit('ServerUrl is not configured.')
verify_installed_artifact(cfg)

POLICY_STATE_PATH = CONFIG_PATH.parent / 'policy-check-state.json'
if AGENT_MODE != 'checkin':
    # PolicyCheck and Telemetry only run against an already-enrolled endpoint;
    # enrollment is the Checkin tier's job alone.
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
            policy_resp = post(cfg, '/api/agent/policy-check', {'AgentVersion': VERSION, 'Platform': 'Linux'}, auth=True)
            software_settings = software_inventory_settings(cfg, policy_resp.get('SoftwareInventory'))
            hardware_settings = hardware_inventory_settings(cfg, policy_resp.get('HardwareInventory'))
            telemetry_body = {'Hostname': platform.node(), 'Platform': 'Linux', 'AgentVersion': VERSION}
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
        body={'EnrollmentToken':token,'Hostname':host,'OS':os_pretty(),'Platform':'Linux','MachineGuid':machine_id(),'AgentVersion':VERSION,'EndpointInventory':inventory, **inventory}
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
    checkin_resp = post(cfg, '/api/agent/checkin', with_last_failure({'Hostname':host,'OS':os_pretty(),'Platform':'Linux','MachineGuid':machine_id(),'AgentVersion':VERSION,'LocalTime':now(),'EndpointInventory':inventory, **inventory}), auth=True)
    clear_last_failure_if_acknowledged(checkin_resp)
    if note_server_url_reached(cfg):
        save_agent_config(cfg)
except ServerRefused as exc:
    exit_if_decommissioned(exc, enrolled=was_enrolled)
except (URLError, ssl.SSLError, TimeoutError) as exc:
    # Enrolment and the first check-in are where an install actually fails: the
    # server unreachable, the certificate pin not matching, or TLS refusing the
    # connection. Each is reported as a one-line diagnosis rather than a urllib
    # traceback. Exit 1 so systemd marks the unit failed and the installer's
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
    # Reissued on the server's cadence (AgentApi.ClientCertReissueThresholdDays);
    # only present in the response when a reissue was actually due.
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
jobs = post(cfg, '/api/agent/jobs', {'AgentVersion':VERSION,'Platform':'Linux'}, auth=True)
# Only attempted when this endpoint's own local config opts in -- avoids an
# extra round trip for the fleet outside the Conform cohort, and avoids
# probing a route an older, not-yet-upgraded server might not have. A hiccup
# here (broker missing, trust file missing, a bad plan) must never break the
# rest of check-in and reporting: invoke_conform_capability_broker already
# turns per-plan failures into a reported result rather than an exception, so
# the only thing guarded here is the reconcile call itself.
conform_results = []
conform_server_settings = checkin_resp.get('Conform') if isinstance(checkin_resp, dict) else None
if isinstance(jobs, dict) and isinstance(jobs.get('Conform'), dict):
    conform_server_settings = jobs.get('Conform')
conform_settings_for_reconcile = get_conform_settings(cfg, conform_server_settings)
if conform_settings_for_reconcile['Enabled']:
    try:
        conform_reconcile_body = {'AgentVersion':VERSION,'Platform':'Linux'}
        conform_features = conform_broker_features(cfg, conform_settings_for_reconcile['BrokerPath'])
        if conform_features:
            conform_reconcile_body['BrokerFeatures'] = conform_features
        conform_reconcile_response = post(cfg, '/api/agent/reconcile', conform_reconcile_body, auth=True)
        conform_results = invoke_conform_reconciliation(cfg, conform_reconcile_response, checkin_resp.get('UpdateProxyCache') if isinstance(checkin_resp, dict) else None)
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
if isinstance(jobs, dict) and isinstance(jobs.get('SoftwareInventory'), dict):
    software_settings = software_inventory_settings(cfg, jobs.get('SoftwareInventory'))
if isinstance(jobs, dict) and isinstance(jobs.get('HardwareInventory'), dict):
    hardware_settings = hardware_inventory_settings(cfg, jobs.get('HardwareInventory'))
if isinstance(jobs, dict) and isinstance(jobs.get('NeighbourDiscovery'), dict):
    neighbour_settings = neighbour_discovery_settings(jobs.get('NeighbourDiscovery'))
if isinstance(jobs, dict) and isinstance(jobs.get('ServiceChecks'), dict):
    service_settings = service_check_settings(cfg, jobs.get('ServiceChecks'))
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
# Gated on Conform being enabled locally as well as on AutoUpdate: an
# endpoint that never turns Conform on has no reason to fetch a broker, and
# no reason to probe the route either.
conform_broker_update_result = {'Attempted': False, 'Updated': False, 'Message': 'No update attempted.'}
if cfg.get('AutoUpdate', True) and not pending_uninstall and conform_settings_for_reconcile['Enabled']:
    conform_broker_update_result = invoke_conform_broker_self_update(cfg, conform_settings_for_reconcile['BrokerPath'])
for job in jobs.get('Jobs') or []:
    action=str(job.get('Action') or job.get('Type') or '')
    # Not repeated when the automatic update above already asked the server this run: a second pass re-downloads the same build and, after a
    # successful update, would overwrite the .bak of the previous version with the new one.
    if (not pending_uninstall) and not update_result.get('Attempted') and action in {'AgentUpdate','UpdateAgent','SelfUpdate'}: update_result=self_update(cfg, True)
app_update_settings = linux_app_updates_settings(cfg, checkin_resp.get('LinuxAppUpdates') if isinstance(checkin_resp, dict) else None)
if isinstance(jobs, dict) and isinstance(jobs.get('LinuxAppUpdates'), dict):
    app_update_settings = linux_app_updates_settings(cfg, jobs.get('LinuxAppUpdates'))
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
    package_update_result = run_linux_app_updates(cfg, app_update_settings, bool(jobs.get('RolloutPaused')) if isinstance(jobs, dict) else False, proxy_cache_settings)
vuln_scan_enabled = bool((checkin_resp.get('VulnerabilityScanning') or {}).get('Enabled')) if isinstance(checkin_resp, dict) else False
vulnerability_remediation_result = {'PendingPackages': collect_pending_linux_updates(vuln_scan_enabled) if not pending_uninstall else []}
osrel = os_release_dict()
# Generic "policy applied from server" audit trail: every family here is
# server-authoritative and wins on each check-in, so changes are reported back
# to give a fleet-wide view of which endpoints have applied them.
policy_changes = []
for _family, _value in (('SoftwareInventory', software_settings), ('HardwareInventory', hardware_settings), ('NeighbourDiscovery', neighbour_settings), ('ServiceChecks', service_settings), ('ComplianceProducts', compliance_product_settings_resolved), ('TrayCompanion', tray_settings), ('UpdateProxyCache', proxy_cache_settings)):
    _changed, _previous, _current = sync_policy_snapshot(cfg, _family, _value)
    if _changed:
        policy_changes.append({'Setting': _family, 'Previous': _previous, 'Current': _current})
# Always persist (not just when something changed), so the baseline written on
# the first run reaches disk and later runs can detect a real change.
save_agent_config(cfg)
# ID/VERSION_ID (e.g. 'ubuntu'/'22.04') alongside the free-text PRETTY_NAME,
# used to build a precise OSV.dev ecosystem string (e.g. 'Ubuntu:22.04:LTS').
report = {'RunId':str(uuid.uuid4()),'Hostname':host,'Platform':'Linux','OS':{'PRETTY_NAME':os_pretty(),'ID':osrel.get('ID',''),'VERSION_ID':osrel.get('VERSION_ID',''),'VERSION_CODENAME':osrel.get('VERSION_CODENAME',''),'VERSION':osrel.get('VERSION','')},'StartedAt':now(),'EndedAt':now(),'ExitCode':0,'UpdateMode':'StandardAgentCheckIn','AgentVersion':VERSION,'JobsAvailable':len(jobs.get('Jobs') or []),'AgentUpdate':update_result,'AgentUninstall':uninstall_result,'TrayCompanion':tray_companion_result,'PackageUpdate':package_update_result,'UpdateProxyCache':package_update_result.get('UpdateProxyCache', {}),'VulnerabilityRemediation':vulnerability_remediation_result,'EndpointInventory':inventory, **inventory, 'ComplianceProducts':compliance_products_result, 'Compliance':service_rows, 'ServiceChecks':service_rows, 'ServiceCheckSummary':service_summary, 'ServiceChecksCollectedAt':service_summary.get('CollectedAt',''), 'ComplianceSummary':{'OverallCompliant':bool(service_summary.get('OverallCompliant', True)),'MissingSoftwareCount':0,'NonCompliantResultCount':int(service_summary.get('Failed') or 0),'ServiceCheckCount':int(service_summary.get('Checked') or 0)}, 'ServerUrlChanged':bool(server_url_sync[0]), 'ServerUrlPrevious':server_url_sync[1], 'ServerUrlCurrent':server_url_sync[2], 'PolicyChanges':policy_changes, 'UserPromptRequests':user_prompt_result, 'ConformResults':conform_results, 'ConformBrokerUpdate':conform_broker_update_result}
report = add_installed_software(report, software_settings)
report = add_hardware_inventory(report, hardware_settings)
report = add_network_neighbours(report, neighbour_settings)
post(cfg, '/api/agent/report', report, auth=True)
write_tray_status(cfg, report, tray_settings)
if pending_uninstall:
    start_uninstall(uninstall_result); print(f'EndpointOps Standard Agent uninstall queued for {host}'); raise SystemExit(0)
finish_policy_state(POLICY_SNAPSHOT, cfg)
print(f'EndpointOps Standard Agent check-in completed for {host}')
