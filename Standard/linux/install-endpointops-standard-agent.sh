#!/usr/bin/env bash
set -Eeuo pipefail
SERVER_URL="${SERVER_URL:-}"
ENROLLMENT_TOKEN="${ENROLLMENT_TOKEN:-}"
INSTALL_ROOT="${INSTALL_ROOT:-/opt/endpointops-standard-agent}"
CONFIG_DIR="${CONFIG_DIR:-/etc/endpointops-standard}"
ALLOW_SELF_SIGNED="${ALLOW_SELF_SIGNED:-0}"
AUTO_UPDATE="${AUTO_UPDATE:-1}"
FORCE_REENROLL="${FORCE_REENROLL:-0}"
if [[ $EUID -ne 0 ]]; then echo "Run as root." >&2; exit 1; fi
command -v python3 >/dev/null 2>&1 || { echo "python3 is required." >&2; exit 1; }

# Move an install from the legacy Workgroup paths to the Standard paths. The config holds the endpoint's
# identity and the privileged dir holds the key its AgentSecretEnc is encrypted under; both are moved, never
# recreated, because starting fresh would be a re-enrolment. Runs before the enrolled-check below so that
# check finds the moved identity. A no-op once moved.
migrate_pre_rename_path() {
  local old="$1" new="$2"
  [[ -e "$old" ]] || return 0
  if [[ -e "$new" ]]; then
    echo "WARNING: both $old and $new exist; leaving $old untouched." >&2
    return 0
  fi
  install -d -m 0755 "$(dirname "$new")"
  mv "$old" "$new"
  echo "Migrated $old -> $new"
}
if [[ -e /etc/systemd/system/endpointops-workgroup-agent.service || -e /etc/systemd/system/endpointops-workgroup-agent.timer ]]; then
  systemctl disable --now endpointops-workgroup-agent.timer >/dev/null 2>&1 || true
  systemctl stop endpointops-workgroup-agent.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/endpointops-workgroup-agent.service /etc/systemd/system/endpointops-workgroup-agent.timer
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
migrate_pre_rename_path /etc/endpointops-workgroup "$CONFIG_DIR"
migrate_pre_rename_path /etc/endpointops-workgroup-privileged /etc/endpointops-standard-privileged
migrate_pre_rename_path /var/lib/endpointops-workgroup /var/lib/endpointops-standard
if [[ -d /opt/endpointops-workgroup-agent ]]; then
  # Moved whole, not deleted: besides the scripts (re-laid below) it can hold the broker's locally
  # provisioned conform-policy-trust.json. The installed agent is chattr +i, which blocks the move until
  # cleared; it is reapplied below once the new script is in place.
  chattr -R -i /opt/endpointops-workgroup-agent 2>/dev/null || true
  migrate_pre_rename_path /opt/endpointops-workgroup-agent "$INSTALL_ROOT"
fi

# Is this endpoint already enrolled? That decides whether a token is needed at all: re-running the installer
# to upgrade an endpoint must not demand a fresh enrolment token or consume a use of one. Without a token
# and without a tty, the `read` below would hit EOF and set -e would exit silently.
ALREADY_ENROLLED=0
if [[ "$FORCE_REENROLL" != "1" && -f "$CONFIG_DIR/agent-config.json" ]]; then
  if python3 - "$CONFIG_DIR/agent-config.json" >/dev/null 2>&1 <<'PYENROLLED'
import json, sys
with open(sys.argv[1], 'r', encoding='utf-8') as fh: cfg = json.load(fh)
raise SystemExit(0 if (str(cfg.get('AgentId') or '').strip() and str(cfg.get('AgentSecretEnc') or cfg.get('AgentSecret') or '').strip()) else 1)
PYENROLLED
  then
    ALREADY_ENROLLED=1
    echo "This endpoint is already enrolled; keeping its existing identity (set FORCE_REENROLL=1 to discard it and enrol again)."
  fi
fi

# Prompt only when a value is actually needed AND there is a terminal to prompt
# on. `read` at EOF returns non-zero, so an unattended run must never reach it.
if [[ -z "$SERVER_URL" && "$ALREADY_ENROLLED" -ne 1 ]]; then
  if [[ -t 0 ]]; then read -r -p "EndpointOps server URL, for example https://server:4431: " SERVER_URL
  else echo "SERVER_URL is required (set the SERVER_URL environment variable; there is no terminal to prompt on)." >&2; exit 1; fi
fi
if [[ -z "$ENROLLMENT_TOKEN" && "$ALREADY_ENROLLED" -ne 1 ]]; then
  if [[ -t 0 ]]; then read -r -s -p "Enrollment token: " ENROLLMENT_TOKEN; echo
  else echo "ENROLLMENT_TOKEN is required for a new enrollment (set the ENROLLMENT_TOKEN environment variable; there is no terminal to prompt on). This endpoint has no existing AgentId/AgentSecret to keep." >&2; exit 1; fi
fi
# Best-effort: the native tray companion needs GTK3 + AppIndicator3 GI
# bindings. Not fatal if this fails/isn't applicable (e.g. non-Debian
# distros, headless servers) -- the agent's check-in and update flow does
# not depend on it, only the optional tray icon does.
TRAY_DEPS_STATUS="not applicable on this distro"
if command -v apt-get >/dev/null 2>&1; then
  if apt-get install -y python3-gi gir1.2-gtk-3.0 gir1.2-ayatanaappindicator3-0.1 >/dev/null 2>&1 || \
     apt-get install -y python3-gi gir1.2-gtk-3.0 gir1.2-appindicator3-0.1 >/dev/null 2>&1; then
    TRAY_DEPS_STATUS="installed"
  else
    # Reported, not silent. The companion is fetched from the server on check-in and will fail to start
    # without these bindings. Usual causes are a stale package index (apt-get update) or a distro that
    # names the AppIndicator binding differently.
    TRAY_DEPS_STATUS="NOT installed -- the optional tray icon will not start until python3-gi, gir1.2-gtk-3.0 and an AppIndicator3 binding are present"
  fi
fi
install -d -m 0755 "$INSTALL_ROOT"; install -d -m 0700 "$CONFIG_DIR"
# The installed agent script may be immutable (chattr +i, below), so an in-place upgrade clears that flag
# first or `install` fails with "Operation not permitted" and set -e aborts. Best-effort:
# unprivileged containers lack CAP_LINUX_IMMUTABLE (nothing to clear because nothing could be set there)
# and some filesystems don't support the attribute.
chattr -i "$INSTALL_ROOT/endpointops-standard-agent.py" 2>/dev/null || true
install -m 0755 "$(dirname "$0")/endpointops-standard-agent.py" "$INSTALL_ROOT/endpointops-standard-agent.py"
# Deploy the release's manifest+signature pair (if the package includes one)
# alongside the installed script, so the agent's own startup self-check has
# something to verify its installed file against from the very first run.
for ext in .manifest.json .manifest.sig; do
  src="$(dirname "$0")/endpointops-standard-agent.py$ext"
  if [[ -f "$src" ]]; then install -m 0644 "$src" "$INSTALL_ROOT/endpointops-standard-agent.py$ext"; fi
done
# Make the installed script immutable: even root cannot overwrite it without
# first explicitly clearing this flag (chattr -i), turning a silent one-line
# edit into a distinct, separately-auditable action. Non-fatal -- not every
# filesystem (network/overlay mounts) supports the extended attribute.
chattr +i "$INSTALL_ROOT/endpointops-standard-agent.py" 2>/dev/null || true
if [[ -f "$(dirname "$0")/endpointops-tray-companion.py" ]]; then install -m 0755 "$(dirname "$0")/endpointops-tray-companion.py" "$INSTALL_ROOT/endpointops-tray-companion.py"; fi
# The Conform broker's policy trust anchor, when the package carries one. Public
# keys only, but root-owned and not writable by anyone else: whoever can edit it
# chooses which signed policies this endpoint obeys.
if [[ -f "$(dirname "$0")/conform-policy-trust.json" ]]; then install -o root -g root -m 0644 "$(dirname "$0")/conform-policy-trust.json" "$INSTALL_ROOT/conform-policy-trust.json"; fi
if [[ -f "$(dirname "$0")/EndpointOpsUserCompanion.py" ]]; then install -m 0755 "$(dirname "$0")/EndpointOpsUserCompanion.py" "$INSTALL_ROOT/EndpointOpsUserCompanion.py"; fi
if [[ -f "$(dirname "$0")/EndpointOpsUserPrompt.py" ]]; then install -m 0755 "$(dirname "$0")/EndpointOpsUserPrompt.py" "$INSTALL_ROOT/EndpointOpsUserPrompt.py"; fi
# The enrollment token is handed to the helper below through the environment, not argv. argv is
# world-readable on both platforms (ps auxww, /proc/<pid>/cmdline), so any other local user could capture
# the token during an install; a variable scoped to this single command is readable only by the same user
# or root. stdin is not available for this -- the helper's own source is on it.
# Stop any running agent before its config is rewritten.
#
# The agent keeps agent-config.json in memory for the whole run and saves it at the end, so a run still in
# flight would write a stale copy over the installer's, discarding a new ServerUrl, certificate pin or
# trust, or (with FORCE_REENROLL=1) restoring the identity the admin asked to discard.
# Best-effort: on a first install there is nothing to stop.
systemctl stop endpointops-standard-agent.timer >/dev/null 2>&1 || true
systemctl stop endpointops-standard-agent.service >/dev/null 2>&1 || true

EO_ENROLLMENT_TOKEN="$ENROLLMENT_TOKEN" python3 - "$CONFIG_DIR/agent-config.json" "$SERVER_URL" "$ALLOW_SELF_SIGNED" "$AUTO_UPDATE" "$FORCE_REENROLL" "$(dirname "$0")/agent-config.json" <<'PYAGENTCFG'
import base64, hashlib, hmac, json, os, secrets, subprocess, sys
path, server, allow, auto, force, package_path = sys.argv[1:7]
token = os.environ.get('EO_ENROLLMENT_TOKEN', '')
# AgentSecret at-rest encryption, same scheme as endpointops-standard-agent.py (duplicated here since this
# installer reads and writes agent-config.json directly, independent of the installed agent script).
#
# AES-256-CBC uses the `cryptography` package when present rather than the openssl CLI, because
# `openssl enc` only accepts -K/-iv as literal command-line arguments, which would expose the AES key via
# `ps` and /proc/<pid>/cmdline to any local user. Both paths produce identical ciphertext. `cryptography`
# stays optional (the openssl CLI is the fallback) so a missing pip package does not abort the install.
AGENT_SECRET_KEY_PATH = '/etc/endpointops-standard-privileged/agent-secret.key'
def _agent_secret_key():
    os.makedirs(os.path.dirname(AGENT_SECRET_KEY_PATH), exist_ok=True, mode=0o700)
    if not os.path.exists(AGENT_SECRET_KEY_PATH):
        with open(AGENT_SECRET_KEY_PATH, 'w', encoding='utf-8') as fh: fh.write(secrets.token_hex(32))
        try: os.chmod(AGENT_SECRET_KEY_PATH, 0o400)
        except Exception: pass
    with open(AGENT_SECRET_KEY_PATH, 'r', encoding='utf-8') as fh: return bytes.fromhex(fh.read().strip())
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
        return subprocess.check_output(['/usr/bin/openssl','enc','-aes-256-cbc','-K',aes_key.hex(),'-iv',iv.hex(),'-nosalt'], input=plaintext_bytes, stderr=subprocess.DEVNULL, timeout=10)
def _aes_cbc_decrypt(aes_key, iv, ciphertext_bytes):
    try:
        return _aes_cbc_pkcs7_decrypt_native(aes_key, iv, ciphertext_bytes)
    except ImportError:
        return subprocess.check_output(['/usr/bin/openssl','enc','-d','-aes-256-cbc','-K',aes_key.hex(),'-iv',iv.hex(),'-nosalt'], input=ciphertext_bytes, stderr=subprocess.DEVNULL, timeout=10)
def _encrypt_agent_secret(plaintext):
    if not plaintext: return ''
    key = _agent_secret_key()
    aes_key = hmac.new(key, b'aes', hashlib.sha256).digest(); mac_key = hmac.new(key, b'mac', hashlib.sha256).digest()
    iv = secrets.token_bytes(16)
    ciphertext = base64.b64encode(_aes_cbc_encrypt(aes_key, iv, plaintext.encode('utf-8')))
    tag = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).hexdigest()
    return f'{iv.hex()}:{ciphertext.decode("ascii")}:{tag}'
def _decrypt_agent_secret(blob):
    try:
        iv_hex, ciphertext_b64, tag = blob.split(':', 2)
        key = _agent_secret_key()
        aes_key = hmac.new(key, b'aes', hashlib.sha256).digest(); mac_key = hmac.new(key, b'mac', hashlib.sha256).digest()
        iv = bytes.fromhex(iv_hex); ciphertext = ciphertext_b64.encode('ascii')
        if not hmac.compare_digest(hmac.new(mac_key, iv + ciphertext, hashlib.sha256).hexdigest(), tag): return ''
        return _aes_cbc_decrypt(aes_key, iv, base64.b64decode(ciphertext)).decode('utf-8')
    except Exception:
        return ''
existing={}
try:
    with open(path, 'r', encoding='utf-8') as fh: existing=json.load(fh)
except Exception:
    existing={}
package={}
try:
    with open(package_path, 'r', encoding='utf-8') as fh: package=json.load(fh)
except Exception:
    package={}
force_reenroll = force.lower() in ('1','true','yes','y')
agent_id = '' if force_reenroll else str(existing.get('AgentId') or '')
if force_reenroll:
    agent_secret = ''
elif existing.get('AgentSecretEnc'):
    agent_secret = _decrypt_agent_secret(existing['AgentSecretEnc'])
else:
    # Legacy pre-upgrade config: plaintext AgentSecret, no AgentSecretEnc yet.
    agent_secret = str(existing.get('AgentSecret') or '')
def cfg_value(name, default=None):
    return existing.get(name, package.get(name, default))
data={
  'ServerUrl':(server or existing.get('ServerUrl') or package.get('ServerUrl') or '').rstrip('/'),
  'EnrollmentToken':'' if agent_id and agent_secret else (token or package.get('EnrollmentToken') or ''),
  'AgentId':agent_id,
  'AgentSecretEnc':_encrypt_agent_secret(agent_secret) if agent_secret else '',
  'AllowSelfSignedCertificate':allow.lower() in ('1','true','yes','y') or bool(cfg_value('AllowSelfSignedCertificate', False)),
  # The PACKAGE wins for the pin, unlike the trust fields below. A package is minted from the server's live
  # certificate when it is generated, so re-running the installer with a fresh package after the server's
  # certificate was replaced must not keep the stale stored pin. The trust fields are the other way round
  # because the check-in trust sync refreshes those every check-in.
  'PinnedServerCertSha256':str(package.get('PinnedServerCertSha256') or existing.get('PinnedServerCertSha256') or ''),
  'CheckInIntervalMinutes':int(existing.get('CheckInIntervalMinutes') or 60),
  'PolicyCheckIntervalMinutes':int(existing.get('PolicyCheckIntervalMinutes') or 10),
  'TelemetryIntervalMinutes':int(existing.get('TelemetryIntervalMinutes') or 1440),
  'AutoUpdate':auto.lower() in ('1','true','yes','y'),
  'SoftwareInventory': {'Enabled': False, 'MaxItems': 2000, 'IncludePublisher': True},
  'AgentPackageVersion':'26.12.21','ServiceChecks':{'Enabled':False,'FailWhenMissing':True,'FailWhenNotRunning':True,'Checks':[]},
  'RequireSignedAgentUpdates':bool(cfg_value('RequireSignedAgentUpdates', True)),
  'TrustedUpdateSigningKeyIds':cfg_value('TrustedUpdateSigningKeyIds', []),
  'TrustedUpdateSigningCertificates':cfg_value('TrustedUpdateSigningCertificates', []),
  'TrustedUpdateSigningCertificateFiles':cfg_value('TrustedUpdateSigningCertificateFiles', []),
  'UpdateSignatureAlgorithm':str(cfg_value('UpdateSignatureAlgorithm', 'rsa-pkcs1v15-sha256')),
  'UpdateSignatureCanonicalization':str(cfg_value('UpdateSignatureCanonicalization', 'json-sort-keys-no-whitespace-v1')),
  'RequireInstalledArtifactSignature':bool(cfg_value('RequireInstalledArtifactSignature', False)),
  # Carried over at install so the first self-update already enforces the manifest freshness floor.
  'MaxManifestAgeDays':int(cfg_value('MaxManifestAgeDays', 0) or 0)
}
# Carried through untouched: the mTLS client certificate, its encrypted private key, the negotiated mTLS
# port and the last applied policy. The key these blobs are sealed with lives at a fixed path this
# installer never touches, so the stored ciphertext stays valid.
# Skipped entirely on a forced re-enrolment: a client certificate is bound to the AgentId being
# discarded, so carrying it would hand the server a certificate for an identity this endpoint no longer
# claims.
if not force_reenroll:
    for _carry in ('ClientCertificatePem','ClientCertificatePrivateKeyEnc','AgentMtlsPort','LastAppliedPolicy'):
        if _carry in existing: data[_carry]=existing[_carry]
if not data['ServerUrl']:
    raise SystemExit('ServerUrl is required.')
if not data['EnrollmentToken'] and not (data['AgentId'] and agent_secret):
    raise SystemExit('EnrollmentToken is required for new enrollment. Existing AgentId/AgentSecret were not found.')
# Created 0600 rather than written at the umask default and chmod'ed after, so the file never holds the
# enrolment token (and, on a re-install, the identity) at 0644.
fd=os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
try:
    os.write(fd, (json.dumps(data, indent=2)+'\n').encode('utf-8'))
finally:
    os.close(fd)
os.chmod(path,0o600)
PYAGENTCFG
# Three independent units, one per tier (checkin/policy-check/telemetry): each is a short-lived invocation of
# the same script with a different --mode, so a slow Checkin run never makes the PolicyCheck tier wait.
# The Checkin unit keeps its original name, which the enrolment-proof check and error messages below use.
cat > /etc/systemd/system/endpointops-standard-agent.service <<EOF
[Unit]
Description=EndpointOps Standard Agent (Checkin)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
# The agent runs as root and installs software, so the unit stays broad. What it does not need is user-site Python
# packages (which a user-writable home could plant), a personality change, or the clock and kernel log.
Environment=PYTHONNOUSERSITE=1
LockPersonality=yes
ProtectClock=yes
ProtectKernelLogs=yes
ExecStart=/usr/bin/python3 $INSTALL_ROOT/endpointops-standard-agent.py $CONFIG_DIR/agent-config.json --mode checkin
EOF
cat > /etc/systemd/system/endpointops-standard-agent.timer <<EOF
[Unit]
Description=Run EndpointOps Standard Agent hourly (Checkin)
[Timer]
OnBootSec=2min
OnUnitActiveSec=60min
RandomizedDelaySec=10min
Persistent=true
[Install]
WantedBy=timers.target
EOF
cat > /etc/systemd/system/endpointops-standard-agent-policy-check.service <<EOF
[Unit]
Description=EndpointOps Standard Agent (PolicyCheck)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
# The agent runs as root and installs software, so the unit stays broad. What it does not need is user-site Python
# packages (which a user-writable home could plant), a personality change, or the clock and kernel log.
Environment=PYTHONNOUSERSITE=1
LockPersonality=yes
ProtectClock=yes
ProtectKernelLogs=yes
ExecStart=/usr/bin/python3 $INSTALL_ROOT/endpointops-standard-agent.py $CONFIG_DIR/agent-config.json --mode policy-check
EOF
cat > /etc/systemd/system/endpointops-standard-agent-policy-check.timer <<EOF
[Unit]
Description=Run EndpointOps Standard Agent's frequent policy-check tier
[Timer]
OnBootSec=1min
OnUnitActiveSec=10min
RandomizedDelaySec=2min
Persistent=true
[Install]
WantedBy=timers.target
EOF
cat > /etc/systemd/system/endpointops-standard-agent-telemetry.service <<EOF
[Unit]
Description=EndpointOps Standard Agent (Telemetry)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
# The agent runs as root and installs software, so the unit stays broad. What it does not need is user-site Python
# packages (which a user-writable home could plant), a personality change, or the clock and kernel log.
Environment=PYTHONNOUSERSITE=1
LockPersonality=yes
ProtectClock=yes
ProtectKernelLogs=yes
ExecStart=/usr/bin/python3 $INSTALL_ROOT/endpointops-standard-agent.py $CONFIG_DIR/agent-config.json --mode telemetry
EOF
cat > /etc/systemd/system/endpointops-standard-agent-telemetry.timer <<EOF
[Unit]
Description=Run EndpointOps Standard Agent's infrequent telemetry tier
[Timer]
OnBootSec=3min
OnUnitActiveSec=1440min
RandomizedDelaySec=10min
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
# An upgrade from an install that only had the Checkin unit has that unit's .service file rewritten in place
# above with --mode checkin, so only the two other units need enabling.
systemctl enable --now endpointops-standard-agent.timer
systemctl enable --now endpointops-standard-agent-policy-check.timer
systemctl enable --now endpointops-standard-agent-telemetry.timer

# The first run is what proves the install: it enrols this endpoint with the server and performs the first
# check-in. Its failure (an unreachable server, an expired token, a stale certificate pin) must fail the
# install rather than be reported as success.
FIRST_RUN_RC=0
systemctl start endpointops-standard-agent.service || FIRST_RUN_RC=$?

# Exit status alone is not sufficient evidence. Enrolment state lives in exactly one file, and an install
# that started cleanly but did not persist an identity is still a failed install, so the end state is
# asserted: a config with an empty AgentId/AgentSecretEnc and EnrollmentToken still populated is the
# pre-enrolment state.
ENROL_RC=0
ENROL_DETAIL="$(python3 - "$CONFIG_DIR/agent-config.json" 2>&1 <<'PYENROLCHECK'
import json, sys
try:
    with open(sys.argv[1], 'r', encoding='utf-8') as fh: cfg = json.load(fh)
except Exception as exc:
    raise SystemExit(f'{sys.argv[1]} could not be read or parsed after install: {exc}')
if not str(cfg.get('AgentId') or '').strip():
    raise SystemExit('no AgentId was written, so the server never issued this endpoint an identity')
if not str(cfg.get('AgentSecretEnc') or '').strip():
    raise SystemExit('no encrypted AgentSecret was written, so the endpoint cannot authenticate its next check-in')
if str(cfg.get('EnrollmentToken') or '').strip():
    raise SystemExit('the one-time EnrollmentToken was not cleared, so enrolment did not complete')
print(json.dumps({'AgentId': cfg.get('AgentId'), 'ServerUrl': cfg.get('ServerUrl'), 'Version': cfg.get('AgentPackageVersion')}))
PYENROLCHECK
)" || ENROL_RC=$?

if [[ $FIRST_RUN_RC -ne 0 || $ENROL_RC -ne 0 ]]; then
  {
    echo ""
    echo "EndpointOps: INSTALL INCOMPLETE -- the agent is installed but this endpoint is not enrolled."
    if [[ $ENROL_RC -ne 0 ]]; then echo "  Reason: $ENROL_DETAIL"; fi
    echo ""
    echo "  Files are in place ($INSTALL_ROOT, $CONFIG_DIR) and the hourly timer is armed, so a"
    echo "  transient failure will retry on its own -- but nothing has checked in yet."
    echo ""
    echo "  The agent's own last output:"
    journalctl -u endpointops-standard-agent.service -n 25 --no-pager 2>/dev/null | sed 's/^/    /' || true
    echo ""
    echo "  Most likely causes, in the order worth checking:"
    echo "    1. $SERVER_URL is not reachable from this endpoint (firewall, wrong port, server down)."
    echo "    2. The enrollment token has expired or is already used up -- generate a fresh"
    echo "       package from Core > Deploy Agents."
    echo "    3. The server's certificate has changed since the package was generated, so the"
    echo "       pinned fingerprint no longer matches. A fresh package carries the current pin."
    echo ""
    echo "  Retry after fixing: systemctl start endpointops-standard-agent.service"
  } >&2
  exit 1
fi

echo "EndpointOps Standard Agent installed and enrolled."
echo "  Agent script:  $INSTALL_ROOT/endpointops-standard-agent.py"
echo "  Config:        $CONFIG_DIR/agent-config.json (0600)"
echo "  Enrolled as:   $(printf '%s' "$ENROL_DETAIL" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["AgentId"])')"
echo "  Server:        $(printf '%s' "$ENROL_DETAIL" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["ServerUrl"])')"
echo "  Agent version: $(printf '%s' "$ENROL_DETAIL" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["Version"])')"
echo "  Tray deps:     $TRAY_DEPS_STATUS"
# A monotonic timer (OnUnitActiveSec) has no realtime next-elapse value, so
# reading NextElapseUSecRealtime prints an empty string rather than a time.
# Report the state that is actually defined instead of a blank field.
echo "  Schedule:      endpointops-standard-agent.timer is $(systemctl is-active endpointops-standard-agent.timer 2>/dev/null || echo unknown) -- runs hourly, 2min after boot, with up to 10min of jitter"
echo "First check-in completed. This endpoint should now be visible in Core > Endpoints."
