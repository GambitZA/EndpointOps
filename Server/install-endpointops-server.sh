#!/usr/bin/env bash
set -euo pipefail

VERSION="12.26.07.0.7"

APP_ROOT="${APP_ROOT:-/opt/endpointops-app}"
CONFIG_DIR="${CONFIG_DIR:-/etc/endpointops}"
DATA_DIR="${DATA_DIR:-/var/lib/endpointops-app}"
LOG_DIR="${LOG_DIR:-/var/log/endpointops-app}"
SERVICE_USER="${SERVICE_USER:-endpointops}"
SERVICE_GROUP="${SERVICE_GROUP:-endpointops}"
SIGNER_USER="${SIGNER_USER:-endpointops-signer}"
SIGNER_GROUP="${SIGNER_GROUP:-endpointops-signer}"
WEB_BIND_ADDRESS="${WEB_BIND_ADDRESS:-127.0.0.1}"
TLS_CERT_FILE="${TLS_CERT_FILE:-$CONFIG_DIR/secrets/webapp.crt}"
TLS_KEY_FILE="${TLS_KEY_FILE:-$CONFIG_DIR/secrets/webapp.key}"
HELPER_PATH="${HELPER_PATH:-/usr/local/sbin/endpointops-privileged-helper}"
PRIVILEGED_CONFIG_DIR="${PRIVILEGED_CONFIG_DIR:-/etc/endpointops-privileged}"
DEPENDENCY_ENABLE_FILE="${DEPENDENCY_ENABLE_FILE:-$PRIVILEGED_CONFIG_DIR/dependency-update.enabled}"
SYSTEM_ENABLE_FILE="${SYSTEM_ENABLE_FILE:-$DEPENDENCY_ENABLE_FILE}"
unit_enabled_state() {
  if systemctl is-enabled "$1" >/dev/null 2>&1; then echo 1; else echo 0; fi
}
ENABLE_DEPENDENCY_BROKER="${ENABLE_DEPENDENCY_BROKER:-$(unit_enabled_state endpointops-dependency-update.path)}"
ENABLE_SYSTEM_MAINTENANCE="${ENABLE_SYSTEM_MAINTENANCE:-0}"
ENABLE_SCHEDULED_BACKUP="${ENABLE_SCHEDULED_BACKUP:-$(unit_enabled_state endpointops-scheduled-backup.timer)}"
ENABLE_VULNERABILITY_SCAN="${ENABLE_VULNERABILITY_SCAN:-$(unit_enabled_state endpointops-vulnerability-scan.timer)}"
ENABLE_THIRD_PARTY_APP_DISCOVERY="${ENABLE_THIRD_PARTY_APP_DISCOVERY:-$(unit_enabled_state endpointops-third-party-app-discovery.timer)}"
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

ensure_tls_certificate() {
  local bind="${1:-127.0.0.1}"
  local cert="${2:-$TLS_CERT_FILE}"
  local key="${3:-$TLS_KEY_FILE}"
  local cert_dir san host_name ip_san
  cert_dir="$(dirname "$cert")"
  # 0770 to match the secrets directory created by the main installer: the web
  # app writes new secret files here at runtime.
  install -d -o root -g "$SERVICE_GROUP" -m 0770 "$cert_dir"
  if [[ ! -s "$cert" || ! -s "$key" ]]; then
    command -v openssl >/dev/null 2>&1 || { echo "openssl is required to generate the HTTPS certificate." >&2; exit 1; }
    host_name="$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo endpointops)"
    san="DNS:localhost,DNS:${host_name},IP:127.0.0.1"
    if [[ "$bind" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && "$bind" != "0.0.0.0" ]]; then
      san="${san},IP:${bind}"
    fi
    openssl req -x509 -nodes -newkey rsa:3072 -sha256 -days 825 \
      -subj "/CN=${host_name}" \
      -addext "subjectAltName = ${san}" \
      -keyout "$key" -out "$cert" >/dev/null 2>&1
  fi
  chown root:"$SERVICE_GROUP" "$cert_dir" "$cert" "$key"
  chmod 0770 "$cert_dir"
  chmod 0644 "$cert"
  chmod 0640 "$key"
}

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root." >&2
  exit 1
fi

# sqlcipher3-binary ships as a self-contained PyPI wheel because no native package
# is available consistently across the supported package managers. It is a hard
# prerequisite, so a failed install fails the whole install.
echo "Ensuring the SQLCipher Python binding (sqlcipher3-binary) is installed."
PIP_PM=""
if command -v apt-get >/dev/null 2>&1; then PIP_PM="apt"; fi
if [[ -z "$PIP_PM" ]] && command -v dnf >/dev/null 2>&1; then PIP_PM="dnf"; fi
if [[ -z "$PIP_PM" ]] && command -v yum >/dev/null 2>&1; then PIP_PM="yum"; fi
if [[ -z "$PIP_PM" ]] && command -v zypper >/dev/null 2>&1; then PIP_PM="zypper"; fi
if ! command -v pip3 >/dev/null 2>&1; then
  case "$PIP_PM" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y python3-pip ;;
    dnf) dnf install -y python3-pip ;;
    yum) yum install -y python3-pip ;;
    zypper) zypper --non-interactive install python3-pip ;;
    *) echo "WARNING: no supported package manager found to install python3-pip." >&2 ;;
  esac
fi
if ! command -v pip3 >/dev/null 2>&1; then
  echo "pip3 is not available and could not be installed. The webapp cannot start without sqlcipher3-binary -- install python3-pip manually and re-run." >&2
  exit 1
fi
# git backs the --git-ref update path ("Update to latest (verified)"). Not fatal to
# this install, but warn loudly when it is missing.
if ! command -v git >/dev/null 2>&1; then
  case "$PIP_PM" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y git ;;
    dnf) dnf install -y git ;;
    yum) yum install -y git ;;
    zypper) zypper --non-interactive install git ;;
    *) : ;;
  esac
fi
if ! command -v git >/dev/null 2>&1; then
  echo "WARNING: git is not installed and could not be installed automatically. 'Update to latest (verified)' (System Maintenance) will fail until git is installed -- ZIP-based toolkit updates are unaffected." >&2
fi
# gpg verifies the signed release tag before any git-ref update is applied.
# Missing gpg only warns.
if ! command -v gpg >/dev/null 2>&1; then
  case "$PIP_PM" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y gnupg ;;
    dnf) dnf install -y gnupg2 ;;
    yum) yum install -y gnupg2 ;;
    zypper) zypper --non-interactive install gpg2 ;;
    *) : ;;
  esac
fi
if ! command -v gpg >/dev/null 2>&1; then
  echo "WARNING: gpg is not installed and could not be installed automatically. 'Update to latest (verified)' (System Maintenance) will fail until gpg is installed -- ZIP-based toolkit updates are unaffected." >&2
fi
# Versions are pinned for supply-chain control; keep in sync with the same pins in
# install-endpointops-server-helper.sh, endpointops-toolkit-update.sh and
# endpointops-privileged-helper.py's PIP_DEPENDENCY_PACKAGES.
#
# Preferred path: the hash-locked set, which verifies every artifact's SHA-256.
# --require-hashes is all-or-nothing, so the fallback below handles per-package
# severity (sqlcipher3 fatal, the rest degrading) and hosts outside the lock's
# coverage, and says out loud that it installed unverified.
LOCKED_REQUIREMENTS="$SOURCE_DIR/Server/requirements-locked.txt"
PIP_HASHED_OK=0
if [[ -f "$LOCKED_REQUIREMENTS" ]]; then
  echo "Installing Python dependencies from the hash-locked set."
  if pip3 install --break-system-packages --quiet --require-hashes -r "$LOCKED_REQUIREMENTS" \
    || pip3 install --quiet --require-hashes -r "$LOCKED_REQUIREMENTS"; then
    PIP_HASHED_OK=1
    echo "Python dependencies installed with SHA-256 verification."
  else
    echo "WARNING: the hash-locked install failed. This is expected on a CPython version or CPU architecture the lock does not cover (see the coverage note in $LOCKED_REQUIREMENTS); it is NOT expected otherwise, and a hash mismatch specifically means an artifact did not match what was published. Falling back to pinned-but-unverified installs." >&2
  fi
else
  echo "WARNING: $LOCKED_REQUIREMENTS is missing, so Python dependencies cannot be hash-verified and will be installed with version pins only. This file ships with the toolkit; its absence means an incomplete extraction." >&2
fi

if [[ "$PIP_HASHED_OK" -eq 0 ]]; then
pip3 install --break-system-packages --quiet sqlcipher3-binary==0.6.0 \
  || pip3 install --quiet sqlcipher3-binary==0.6.0 \
  || { echo "pip3 install sqlcipher3-binary failed. The webapp cannot start without it -- check pip/internet connectivity and re-run." >&2; exit 1; }
# CVSS v2/v3/v4 vector parsing for vulnerability severity labels. Optional:
# severity degrades to "Unknown" if missing, so a failed install only warns.
echo "Ensuring the CVSS vector parsing library (cvss) is installed."
pip3 install --break-system-packages --quiet cvss==3.6 \
  || pip3 install --quiet cvss==3.6 \
  || echo "WARNING: pip3 install cvss failed -- vulnerability scan severity labels will show as 'Unknown' until this is resolved." >&2
# SSH/SFTP client for cache-node provisioning and the first-run wizard's
# local-proxy-cache step. A failed install only warns.
echo "Ensuring the SSH/SFTP client library (paramiko) is installed."
pip3 install --break-system-packages --quiet paramiko==5.0.0 \
  || pip3 install --quiet paramiko==5.0.0 \
  || echo "WARNING: pip3 install paramiko failed -- the zero-CLI cache-node SSH provisioning action will be unavailable until this is resolved." >&2
# Used directly by endpointops_agent_ca.py (mTLS CA issuance), endpointops_acme.py
# (Let's Encrypt) and endpointops_policy_signing.py (Conform policy signing).
# Pinned explicitly rather than relying on paramiko's dependency. A failed
# install only warns: none of these features is on by default.
echo "Ensuring the cryptography library is installed (mTLS CA, ACME, Conform policy signing)."
pip3 install --break-system-packages --quiet cryptography==49.0.0 \
  || pip3 install --quiet cryptography==49.0.0 \
  || echo "WARNING: pip3 install cryptography failed -- mTLS client-certificate issuance, ACME/Let's Encrypt renewal, and EndpointOps Conform policy verification will be unavailable until this is resolved." >&2
# Only the installer-candidates route needs this; without it that route answers 501.
pip3 install --break-system-packages --quiet PyYAML==6.0.3 \
  || pip3 install --quiet PyYAML==6.0.3 \
  || echo "WARNING: pip3 install PyYAML failed -- the WinGet installer-candidates lookup will answer 501 until this is resolved." >&2
fi

if ! getent group "$SERVICE_GROUP" >/dev/null 2>&1; then
  groupadd --system "$SERVICE_GROUP"
fi
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --gid "$SERVICE_GROUP" --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi

# Separate, unprivileged account for endpointops-queue-signer.service. It is
# the ONLY process that may read the queue-signing secret; the web app
# (SERVICE_USER/SERVICE_GROUP) must never share it. SERVICE_USER is added as
# a supplementary member of this group solely so it can open the signer's
# unix socket under /run/endpointops-privileged -- that grants no read access
# to the secret key file itself, which is chmod 0600 and owned by SIGNER_USER.
if ! getent group "$SIGNER_GROUP" >/dev/null 2>&1; then
  groupadd --system "$SIGNER_GROUP"
fi
if ! id -u "$SIGNER_USER" >/dev/null 2>&1; then
  useradd --system --gid "$SIGNER_GROUP" --no-create-home --shell /usr/sbin/nologin "$SIGNER_USER"
fi
usermod -aG "$SIGNER_GROUP" "$SERVICE_USER"

install -d -o root -g root -m 0755 "$APP_ROOT"
install -d -o root -g "$SERVICE_GROUP" -m 0770 "$CONFIG_DIR"
# 0770: the web app writes new secret files here at runtime (Wazuh API token, NVD
# API key) via write_secret_file_encrypted(). Group needs write, matching
# $CONFIG_DIR's mode; others have no access.
install -d -o root -g "$SERVICE_GROUP" -m 0770 "$CONFIG_DIR/secrets"
install -d -o root -g "$SIGNER_GROUP" -m 0750 "$PRIVILEGED_CONFIG_DIR"
ensure_tls_certificate "$WEB_BIND_ADDRESS" "$TLS_CERT_FILE" "$TLS_KEY_FILE"
install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0750 "$DATA_DIR" "$DATA_DIR/assets" "$DATA_DIR/auth" "$DATA_DIR/endpoint-status" "$DATA_DIR/endpoint-status/standard" "$DATA_DIR/reports" "$DATA_DIR/standard" "$DATA_DIR/repository" "$DATA_DIR/enrollment-packages" "$DATA_DIR/system-update-uploads" "$LOG_DIR"
for log_name in endpointops-webapp.log endpointops-audit.log toolkit-update.log system-maintenance.log toolkit-update-bootstrap.log; do
  touch "$LOG_DIR/$log_name" 2>/dev/null || true
  chown "$SERVICE_USER:$SERVICE_GROUP" "$LOG_DIR/$log_name" 2>/dev/null || true
  chmod 0640 "$LOG_DIR/$log_name" 2>/dev/null || true
done
chown "$SERVICE_USER:$SERVICE_GROUP" "$LOG_DIR" 2>/dev/null || true
chmod 0750 "$LOG_DIR" 2>/dev/null || true

rsync -a --delete --exclude '__pycache__' --exclude '*.pyc' --exclude '.git' "$SOURCE_DIR/" "$APP_ROOT/"
chown -R root:root "$APP_ROOT"
chmod -R go-w "$APP_ROOT"

if [[ -f "$APP_ROOT/Server/endpointops-privileged-helper.py" ]]; then
  install -o root -g root -m 0750 "$APP_ROOT/Server/endpointops-privileged-helper.py" "$HELPER_PATH"
fi
if [[ -f "$APP_ROOT/Server/endpointops-resolve-bind-ip.py" ]]; then
  install -o root -g root -m 0755 "$APP_ROOT/Server/endpointops-resolve-bind-ip.py" /usr/local/sbin/endpointops-resolve-bind-ip
fi
if [[ -f "$APP_ROOT/Server/endpointops-toolkit-update.sh" ]]; then
  install -o root -g root -m 0750 "$APP_ROOT/Server/endpointops-toolkit-update.sh" /usr/local/sbin/endpointops-toolkit-update
fi
if [[ -f "$APP_ROOT/Server/endpointops-set-deployment-mode.py" ]]; then
  install -o root -g root -m 0750 "$APP_ROOT/Server/endpointops-set-deployment-mode.py" /usr/local/sbin/endpointops-set-deployment-mode
fi

# Web-triggered dependency updates use a root-owned systemd broker/path unit.
# The web service never receives sudo rights.
rm -f /etc/sudoers.d/endpointops-webapp
install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0730 "$DATA_DIR/dependency-requests"
install -d -o root -g "$SIGNER_GROUP" -m 0750 /etc/endpointops-privileged
install -d -o root -g root -m 0700 /etc/endpointops-privileged/approved-requests
# Owned by the web app's account, which needs read/write/create for its at-rest
# encryption keys (datastore.key, secret-store.key). Kept outside
# $CONFIG_DIR/secrets so backup archives do not contain the keys.
install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0700 /etc/endpointops-privileged/webapp-secrets
if [[ ! -s /etc/endpointops-privileged/request-signing.key ]]; then
  umask 077
  python3 - <<'PYQUEUESECRET'
import secrets
from pathlib import Path
p = Path('/etc/endpointops-privileged/request-signing.key')
p.write_text(secrets.token_urlsafe(48) + '\n', encoding='utf-8')
PYQUEUESECRET
fi
# Owned exclusively by the signer account, mode 0600: no group bits at all,
# so SERVICE_GROUP (the web app) cannot read this file even though it is a
# supplementary member of SIGNER_GROUP for socket access (see above).
chown "$SIGNER_USER":"$SIGNER_GROUP" /etc/endpointops-privileged/request-signing.key
chmod 0600 /etc/endpointops-privileged/request-signing.key
# Pin the release signing key that ships with this version so agent updates work from
# the first start. Only seeds a MISSING file, writes it root-owned and not writable
# by the web app, and takes the certificate from this release only after checking it
# is exactly one public certificate. Set PIN_RELEASE_SIGNING_KEY=0 to skip and pin
# your own key.
if [[ "${PIN_RELEASE_SIGNING_KEY:-1}" != "0" && ! -e "$PRIVILEGED_CONFIG_DIR/agent-update-trust.json" ]]; then
  SOURCE_DIR="$SOURCE_DIR" PRIVILEGED_CONFIG_DIR="$PRIVILEGED_CONFIG_DIR" python3 - <<'PYPINKEY' || echo "Note: the release signing key was not pinned (see the console's Agent updates and signing)." >&2
import hashlib, json, os, ssl, tempfile
from pathlib import Path
src = Path(os.environ["SOURCE_DIR"])
pem = (src / "Server" / "agent-update-signing.cert.pem").read_text(encoding="ascii").strip()
if pem.count("-----BEGIN ") != 1 or not pem.startswith("-----BEGIN CERTIFICATE-----") or "PRIVATE KEY" in pem:
    raise SystemExit("the shipped signing certificate is not a single public certificate")
der = ssl.PEM_cert_to_DER_cert(pem)
key_id = ""
for rel in (("Standard", "windows", "EndpointOpsStandardAgent.ps1.manifest.json"), ("Standard", "linux", "endpointops-standard-agent.py.manifest.json")):
    try:
        key_id = str(json.loads(src.joinpath(*rel).read_text(encoding="utf-8")).get("KeyId") or "").strip()
    except (OSError, ValueError):
        continue
    if key_id:
        break
if not key_id:
    raise SystemExit("no signing key id found in the shipped agent manifests")
trust = {
    "RequireSignedAgentUpdates": True,
    "TrustedUpdateSigningKeyIds": [key_id],
    "TrustedUpdateSigningCertificates": [pem + chr(10)],
    "TrustedUpdateSigningCertificateFiles": [],
    "RequireInstalledArtifactSignature": False,
    "TrustedAuthenticodeThumbprints": [],
    "MaxManifestAgeDays": 0,
}
target = Path(os.environ["PRIVILEGED_CONFIG_DIR"]) / "agent-update-trust.json"
fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".trust-")
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(trust, fh, indent=2)
    fh.write(chr(10))
os.chmod(tmp, 0o644)
os.replace(tmp, target)
print("Pinned release signing key " + key_id + " (SHA-256 " + hashlib.sha256(der).hexdigest().upper() + ").")
PYPINKEY
  chown root:root "$PRIVILEGED_CONFIG_DIR/agent-update-trust.json" 2>/dev/null || true
fi
if [[ "${PIN_TOOLKIT_UPDATE_SOURCE:-1}" != "0" && -f "$SOURCE_DIR/Server/pin-toolkit-update-source.sh" ]]; then
  PRIVILEGED_CONFIG_DIR="$PRIVILEGED_CONFIG_DIR" RELEASE_KEY_FILE="$SOURCE_DIR/Server/release-signing-key.asc" bash "$SOURCE_DIR/Server/pin-toolkit-update-source.sh" \
    || echo "Note: the update source was not set. Run: sudo bash $APP_ROOT/Server/pin-toolkit-update-source.sh" >&2
fi
if [[ "${PIN_CONFORM_SIGNER_FINGERPRINT:-1}" != "0" && -f "$SOURCE_DIR/Server/pin-conform-signer-fingerprint.sh" ]]; then
  PRIVILEGED_CONFIG_DIR="$PRIVILEGED_CONFIG_DIR" bash "$SOURCE_DIR/Server/pin-conform-signer-fingerprint.sh" \
    || echo "Note: the Conform Signer fingerprint was not recorded. The first signing key will need a console approval. To record it later: sudo bash $APP_ROOT/Server/pin-conform-signer-fingerprint.sh <fingerprint>" >&2
fi
if [[ -f /etc/endpointops-privileged/operation-allowlist.json ]]; then
  # An existing list is kept as the owner left it; only operations this release added are merged in.
  APP_ROOT="$APP_ROOT" CONFIG_DIR="$CONFIG_DIR" DATA_DIR="$DATA_DIR" LOG_DIR="$LOG_DIR" bash "$APP_ROOT/Server/merge-operation-allowlist.sh" \
    || echo "Note: the operation allowlist was not updated. Run: sudo bash $APP_ROOT/Server/merge-operation-allowlist.sh" >&2
else
APP_ROOT="$APP_ROOT" CONFIG_DIR="$CONFIG_DIR" DATA_DIR="$DATA_DIR" LOG_DIR="$LOG_DIR" python3 - <<'PYALLOWLIST'
# Keep in sync with DEFAULT_OPERATION_ALLOWLIST in Server/endpointops-privileged-helper.py
# and Server/endpointops-queue-signer.py. Once this file exists it takes priority over
# both in-code defaults, and the queue signer re-validates against it, so an
# operation missing here is rejected.
import json, os
from pathlib import Path
allowlist = {
    "Operations": {
        "dependencies-update": {"PackageManagers": ["auto", "apt", "dnf", "yum", "zypper"]},
        "os-kernel-update": {"PackageManagers": ["auto", "apt", "dnf", "yum", "zypper"], "Packages": []},
        "toolkit-update": {
            "UpdateCommands": ["/usr/local/sbin/endpointops-toolkit-update"],
            "InstallPaths": {
                "APP_ROOT": [os.environ["APP_ROOT"]],
                "CONFIG_DIR": [os.environ["CONFIG_DIR"]],
                "DATA_DIR": [os.environ["DATA_DIR"]],
                "LOG_DIR": [os.environ["LOG_DIR"]],
            },
        },
        "toolkit-git-update": {
            "UpdateCommands": ["/usr/local/sbin/endpointops-toolkit-update"],
            "InstallPaths": {
                "APP_ROOT": [os.environ["APP_ROOT"]],
                "CONFIG_DIR": [os.environ["CONFIG_DIR"]],
                "DATA_DIR": [os.environ["DATA_DIR"]],
                "LOG_DIR": [os.environ["LOG_DIR"]],
            },
        },
        "restore-backup": {
            "UploadDirs": [os.environ["DATA_DIR"] + "/system-restore-uploads"],
            "InstallPaths": {
                "CONFIG_DIR": [os.environ["CONFIG_DIR"]],
                "DATA_DIR": [os.environ["DATA_DIR"]],
                "LOG_DIR": [os.environ["LOG_DIR"]],
            },
        },
        # Parameterless operations (gated by root approval, not by this list).
        "acme-renew-now": {"Enabled": True},
        "restart-broker-service": {"Enabled": True},
        "agent-update-trust-change": {"Enabled": True},
        "conform-policy-trust-pin": {"Enabled": True},
        "agent-fleet-job": {"Enabled": True},
        "vulnerability-scan-now": {"Enabled": True, "Targets": ["scan", "kb-sync", "kev-refresh"]},
    }
}
Path('/etc/endpointops-privileged/operation-allowlist.json').write_text(json.dumps(allowlist, indent=2) + '\n', encoding='utf-8')
PYALLOWLIST
fi
chown root:root /etc/endpointops-privileged/operation-allowlist.json
chmod 0644 /etc/endpointops-privileged/operation-allowlist.json
# The Licensing Authority's entitlement-signing certificate is the same for every
# deployment, so it ships bundled. Never overwrites an existing file, so a private
# Licensing Authority deployment can trust a different certificate.
if [[ -f "$APP_ROOT/Server/licensing-authority-trust.default.json" && ! -f /etc/endpointops-privileged/licensing-authority-trust.json ]]; then
  install -o root -g root -m 0644 "$APP_ROOT/Server/licensing-authority-trust.default.json" /etc/endpointops-privileged/licensing-authority-trust.json
fi
for status_file in "$DATA_DIR/dependency-update-last.json" "$DATA_DIR/system-update-last.json"; do
  if [[ ! -s "$status_file" ]]; then
    printf '{
  "Version": "%s",
  "GeneratedAt": null,
  "Succeeded": true,
  "NoWork": true
}
' "$VERSION" > "$status_file"
  fi
  chown "$SERVICE_USER":"$SERVICE_GROUP" "$status_file"
  chmod 0640 "$status_file"
done
for state_file in "$DATA_DIR/dependency-update-state.json" "$DATA_DIR/system-update-state.json"; do
  if [[ ! -s "$state_file" ]]; then
    printf '{}
' > "$state_file"
  fi
  chown "$SERVICE_USER":"$SERVICE_GROUP" "$state_file"
  chmod 0640 "$state_file"
done
install -m 0644 "$APP_ROOT/Server/endpointops-dependency-update.service" /etc/systemd/system/endpointops-dependency-update.service
install -m 0644 "$APP_ROOT/Server/endpointops-dependency-update.path" /etc/systemd/system/endpointops-dependency-update.path
install -m 0644 "$APP_ROOT/Server/endpointops-queue-signer.service" /etc/systemd/system/endpointops-queue-signer.service
DATA_DIR="$DATA_DIR" SERVICE_USER="$SERVICE_USER" SERVICE_GROUP="$SERVICE_GROUP" python3 - <<'INSTALLSERVICEPY'
from pathlib import Path
import os, re
service = Path('/etc/systemd/system/endpointops-dependency-update.service')
text = service.read_text(encoding='utf-8')
data_dir = os.environ['DATA_DIR']
service_user = os.environ['SERVICE_USER']
service_group = os.environ['SERVICE_GROUP']
text = re.sub(r'--queue-dir\s+\S+', f'--queue-dir {data_dir}/dependency-requests', text)
text = re.sub(r'--report-path\s+\S+', f'--report-path {data_dir}/system-update-last.json', text)
text = re.sub(r'--state-path\s+\S+', f'--state-path {data_dir}/system-update-state.json', text)
text = re.sub(r'--upload-dir\s+\S+', f'--upload-dir {data_dir}/system-update-uploads', text)
if '--dependency-report-path' not in text:
    text = re.sub(r'(process-dependency-queue[^\n]*)', r'\1 --dependency-report-path ' + f'{data_dir}/dependency-update-last.json', text)
if '--signing-secret-file' not in text:
    text = re.sub(r'(process-dependency-queue[^\n]*)', r'\1 --signing-secret-file /etc/endpointops-privileged/request-signing.key', text)
if '--operation-allowlist-file' not in text:
    text = re.sub(r'(process-dependency-queue[^\n]*)', r'\1 --operation-allowlist-file /etc/endpointops-privileged/operation-allowlist.json', text)
if '--approval-dir' not in text:
    text = re.sub(r'(process-dependency-queue[^\n]*)', r'\1 --approval-dir /etc/endpointops-privileged/approved-requests', text)
text = re.sub(r'--report-owner\s+\S+', f'--report-owner {service_user}', text)
text = re.sub(r'--report-group\s+\S+', f'--report-group {service_group}', text)
service.write_text(text, encoding='utf-8')
path_unit = Path('/etc/systemd/system/endpointops-dependency-update.path')
path_text = path_unit.read_text(encoding='utf-8')
path_text = re.sub(r'^PathExistsGlob=.*$', f'PathExistsGlob={data_dir}/dependency-requests/*.json', path_text, flags=re.MULTILINE)
path_unit.write_text(path_text, encoding='utf-8')
INSTALLSERVICEPY
# System maintenance requests are queued by authenticated admins; the root-owned
# broker performs the actual work.
rm -f "$SYSTEM_ENABLE_FILE" 2>/dev/null || true

if [[ ! -f "$CONFIG_DIR/EndpointOps.config.json" ]]; then
  install -o root -g "$SERVICE_GROUP" -m 0660 "$APP_ROOT/EndpointOps.config.template.json" "$CONFIG_DIR/EndpointOps.config.json"
  CONFIG_DIR="$CONFIG_DIR" WEB_BIND_ADDRESS="$WEB_BIND_ADDRESS" DATA_DIR="$DATA_DIR" LOG_DIR="$LOG_DIR" \
  TLS_CERT_FILE="$TLS_CERT_FILE" TLS_KEY_FILE="$TLS_KEY_FILE" ENABLE_SYSTEM_MAINTENANCE="$ENABLE_SYSTEM_MAINTENANCE" \
  HELPER_PATH="$HELPER_PATH" SERVICE_USER="$SERVICE_USER" SERVICE_GROUP="$SERVICE_GROUP" APP_ROOT="$APP_ROOT" \
  DEPENDENCY_ENABLE_FILE="$DEPENDENCY_ENABLE_FILE" python3 - <<'PYCONFIGINIT'
import json, os, pathlib
config_dir = os.environ['CONFIG_DIR']
web_bind_address = os.environ['WEB_BIND_ADDRESS']
data_dir = os.environ['DATA_DIR']
log_dir = os.environ['LOG_DIR']
tls_cert_file = os.environ['TLS_CERT_FILE']
tls_key_file = os.environ['TLS_KEY_FILE']
enable_system_maintenance = os.environ['ENABLE_SYSTEM_MAINTENANCE']
helper_path = os.environ['HELPER_PATH']
service_user = os.environ['SERVICE_USER']
service_group = os.environ['SERVICE_GROUP']
app_root = os.environ['APP_ROOT']
dependency_enable_file = os.environ['DEPENDENCY_ENABLE_FILE']
p=pathlib.Path(f'{config_dir}/EndpointOps.config.json')
c=json.loads(p.read_text())
c['SchemaVersion']='12.26.07.0.7'
c.setdefault('WebServer',{})['Enabled']=True
c['WebServer']['BindAddressMode']='static'
# WEB_BIND_ADDRESS is written to WebServer.BindAddress as well as feeding the TLS cert's SAN.
c['WebServer']['BindAddress']=web_bind_address
c['WebServer']['ConfigPath']=str(p)
c['WebServer']['DataDir']=data_dir
c['WebServer']['LogDir']=log_dir
c['WebServer']['AssetDir']=f'{data_dir}/assets'
c['WebServer']['TlsEnabled']=True
c['WebServer']['TlsCertFile']=tls_cert_file
c['WebServer']['TlsKeyFile']=tls_key_file
c['WebServer']['TlsManagedSelfSigned']=True
c.setdefault('Dashboard',{})['EndpointStatusDirs']=[f'{data_dir}/endpoint-status','/var/lib/endpointops/logs']
c['Dashboard']['ReportOutputDir']=f'{data_dir}/reports'
c.setdefault('Branding',{})['Enabled']=False
c.setdefault('Authentication',{})['Enabled']=True
c['Authentication']['SessionSecretFile']=f'{data_dir}/auth/session-secret.key'
c['Authentication']['CookieSecure']=True
c.setdefault('LogForwarding',{}).setdefault('Enabled',False)
w=c['LogForwarding'].setdefault('Wazuh',{})
w.setdefault('Enabled',False)
w.setdefault('EndpointUrl','')
w.setdefault('ApiTokenFile','/etc/endpointops/secrets/wazuh-api-token')
w.setdefault('VerifyTls',True)
w.setdefault('TimeoutSeconds',10)
w.setdefault('BatchSize',50)
w.setdefault('EventTypes',['Audit','Security','System','Standard','Config','ToolkitUpdate'])
w.setdefault('SpoolFile',f'{data_dir}/log-forwarding/wazuh-spool.jsonl')
w.setdefault('SpoolMaxEvents',10000)
w.setdefault('SpoolMaxBytes',10485760)
w.setdefault('SpoolMaxAgeDays',14)
w.setdefault('IncludeAuditLog',True)
w.setdefault('IncludeWebAppLog',False)
c.setdefault('LocalAccounts',{})['UsersFile']=f'{data_dir}/auth/users.json'
c.setdefault('Dependencies',{})['LastReportPath']=f'{data_dir}/dependency-update-last.json'
c['Dependencies'].setdefault('PrivilegedHelper',helper_path)
c['Dependencies']['AllowWebUpdate'] = (enable_system_maintenance == '1')
c['Dependencies'].setdefault('RequireWebUpdateConfirmation', False)
c['Dependencies'].setdefault('RequestQueueDir',f'{data_dir}/dependency-requests')
c['Dependencies'].setdefault('EnableFile',dependency_enable_file)
c['Dependencies'].setdefault('StatePath',f'{data_dir}/dependency-update-state.json')
c['Dependencies'].setdefault('RequireSignedQueueRequests', True)
c['Dependencies'].setdefault('QueueSigningSecretFile', '/etc/endpointops-privileged/request-signing.key')
c['Dependencies'].setdefault('QueueSigningKeyId', 'endpointops-privileged-queue-v1')
c['Dependencies'].setdefault('RequireRootApproval', True)
c['Dependencies'].setdefault('RootApprovalDir', '/etc/endpointops-privileged/approved-requests')
c['Dependencies'].setdefault('OperationAllowlistFile', '/etc/endpointops-privileged/operation-allowlist.json')
c.setdefault('SystemUpdate',{}).update({'Enabled': True, 'AllowWebUpdate': (enable_system_maintenance == '1'), 'PackageManager':'auto', 'TimeoutSeconds':1800, 'MaxTimeoutSeconds':7200, 'CooldownSeconds':900, 'RequestQueueDir':f'{data_dir}/dependency-requests', 'UploadDir':f'{data_dir}/system-update-uploads', 'LastReportPath':f'{data_dir}/system-update-last.json', 'StatePath':f'{data_dir}/system-update-state.json', 'RequireSignedQueueRequests': True, 'QueueSigningSecretFile': '/etc/endpointops-privileged/request-signing.key', 'QueueSigningKeyId': 'endpointops-privileged-queue-v1', 'RequireRootApproval': True, 'RootApprovalDir': '/etc/endpointops-privileged/approved-requests', 'OperationAllowlistFile': '/etc/endpointops-privileged/operation-allowlist.json', 'TryStartBrokerService':True, 'RebootPolicy':'ReportOnly'})
c['Dependencies'].setdefault('MaxTimeoutSeconds', 1800)
c['Dependencies'].setdefault('CooldownSeconds', 900)
c['Dependencies'].setdefault('ReportOwner',service_user)
c['Dependencies'].setdefault('ReportGroup',service_group)
c['Dependencies'].setdefault('TryStartBrokerService', True)
c.setdefault('Deployment',{}).update({'Mode':'Enterprise','AllowedModes':['Enterprise','Standard'],'EnableStandardFeatures':False,'DefaultEndpointGroup':'Default Standard'})
c.setdefault('AgentApi',{}).update({'Enabled':False,'BasePath':'/api/agent','RequireHttps':True,'CheckInIntervalMinutes':60,'EnrollmentTokenHours':24,'DefaultMaxUses':10,'TokensFile':f'{data_dir}/standard/enrollment-tokens.json','EndpointsFile':f'{data_dir}/standard/endpoints.json','JobsFile':f'{data_dir}/standard/jobs.json','ReportsDir':f'{data_dir}/endpoint-status/standard','MaxReportBytes':16777216})
c.setdefault('Repository',{}).update({'Enabled':False,'Path':f'{data_dir}/repository','AllowPackageDownload':False,'WindowsPath':f'{data_dir}/repository/windows','LinuxPath':f'{data_dir}/repository/linux','ManifestPath':f'{data_dir}/repository/repository-manifest.json'})
c.setdefault('StandardDeployment',{}).update({'Enabled':False,'PreferredMode':'PullAgent','AllowPushWizard':False,'StorePushCredentials':False,'EnrollmentPackageOutputDir':f'{data_dir}/enrollment-packages','WindowsAgentInstallRoot':'C:\\ProgramData\\EndpointOpsStandard','LinuxAgentInstallRoot':'/opt/endpointops-standard-agent','MacOSAgentInstallRoot':'/Library/Application Support/EndpointOpsStandard'})
c.setdefault('SoftwareInventory',{}).update({'Enabled':False,'MaxItems':2000,'IncludePublisher':True,'Notes':'When enabled, agents and updater summary JSON include a sanitized installed software name/version inventory. Uninstall strings and install paths are not collected.'})
c.setdefault('AgentUpdate',{}).update({'Enabled':False,'AutoEnableInStandard':True,'AllowAgentSelfUpdate':False,'AllowServerDirectedUpdate':False,'AgentPackageVersion':'12.26.07.0.7','BundledWindowsAgentVersion':'12.26.07.0.7','BundledLinuxAgentVersion':'12.26.07.0.7','BundledMacOSAgentVersion':'12.26.07.0.7','LatestWindowsAgentVersion':'12.26.07.0.7','LatestLinuxAgentVersion':'12.26.07.0.7','LatestMacOSAgentVersion':'12.26.07.0.7','WindowsAgentPath':f'{app_root}/Standard/windows/EndpointOpsStandardAgent.ps1','LinuxAgentPath':f'{app_root}/Standard/linux/endpointops-standard-agent.py','MacOSAgentPath':f'{app_root}/Standard/macos/endpointops-standard-agent.py','WindowsBrokerPath':f'{app_root}/Standard/windows/dist/endpointops-broker.exe','RequireSignedAgentUpdates':True,'TrustedUpdateSigningKeyIds':[],'TrustedUpdateSigningCertificates':[],'TrustedUpdateSigningCertificateFiles':[],'SignatureAlgorithm':'rsa-pkcs1v15-sha256','SignatureCanonicalization':'json-sort-keys-no-whitespace-v1','WindowsAgentManifestPath':f'{app_root}/Standard/windows/EndpointOpsStandardAgent.ps1.manifest.json','WindowsAgentSignaturePath':f'{app_root}/Standard/windows/EndpointOpsStandardAgent.ps1.manifest.sig','LinuxAgentManifestPath':f'{app_root}/Standard/linux/endpointops-standard-agent.py.manifest.json','LinuxAgentSignaturePath':f'{app_root}/Standard/linux/endpointops-standard-agent.py.manifest.sig','MacOSAgentManifestPath':f'{app_root}/Standard/macos/endpointops-standard-agent.py.manifest.json','MacOSAgentSignaturePath':f'{app_root}/Standard/macos/endpointops-standard-agent.py.manifest.sig','Notes':'Agents check for updates during normal check-in and pull the latest advertised agent package from the server. Production self-update requires a signed manifest and endpoint-pinned public signing certificate. The server, Core, and all Standard agents share one version number and ship together.'})
c.setdefault('ToolkitUpdate',{}).update({'Enabled':True,'InstalledVersion':'12.26.07.0.7','UpdateCommand':'/usr/local/sbin/endpointops-toolkit-update','BackupDir':'/var/backups/endpointops-app','Mode':'SystemMenuQueued','AllowWebUpdate': (enable_system_maintenance == '1'), 'UploadDir':f'{data_dir}/system-update-uploads'})
p.write_text(json.dumps(c, indent=2) + '\n')
PYCONFIGINIT
fi
chown root:"$SERVICE_GROUP" "$CONFIG_DIR/EndpointOps.config.json"
chmod 0660 "$CONFIG_DIR/EndpointOps.config.json"
chown -R "$SERVICE_USER":"$SERVICE_GROUP" "$DATA_DIR" "$LOG_DIR"
find "$DATA_DIR" "$LOG_DIR" -type d -exec chmod 0750 {} \;
find "$DATA_DIR" "$LOG_DIR" -type f -exec chmod 0640 {} \; 2>/dev/null || true

install -m 0644 "$APP_ROOT/Server/endpointops-webapp.service" /etc/systemd/system/endpointops-webapp.service
install -m 0644 "$APP_ROOT/Server/endpointops-scheduled-backup.service" /etc/systemd/system/endpointops-scheduled-backup.service
install -m 0644 "$APP_ROOT/Server/endpointops-scheduled-backup.timer" /etc/systemd/system/endpointops-scheduled-backup.timer
install -m 0644 "$APP_ROOT/Server/endpointops-vulnerability-scan.service" /etc/systemd/system/endpointops-vulnerability-scan.service
install -m 0644 "$APP_ROOT/Server/endpointops-vulnerability-scan.timer" /etc/systemd/system/endpointops-vulnerability-scan.timer
install -m 0644 "$APP_ROOT/Server/endpointops-third-party-app-discovery.service" /etc/systemd/system/endpointops-third-party-app-discovery.service
install -m 0644 "$APP_ROOT/Server/endpointops-third-party-app-discovery.timer" /etc/systemd/system/endpointops-third-party-app-discovery.timer
install -m 0644 "$APP_ROOT/Server/endpointops-vuln-kb-sync.service" /etc/systemd/system/endpointops-vuln-kb-sync.service
install -m 0644 "$APP_ROOT/Server/endpointops-vuln-kb-sync.timer" /etc/systemd/system/endpointops-vuln-kb-sync.timer
install -m 0644 "$APP_ROOT/Server/endpointops-acme-renew.service" /etc/systemd/system/endpointops-acme-renew.service
install -m 0644 "$APP_ROOT/Server/endpointops-acme-renew.timer" /etc/systemd/system/endpointops-acme-renew.timer
install -m 0644 "$APP_ROOT/Server/endpointops-conform-license-poll.service" /etc/systemd/system/endpointops-conform-license-poll.service
install -m 0644 "$APP_ROOT/Server/endpointops-conform-license-poll.timer" /etc/systemd/system/endpointops-conform-license-poll.timer
install -m 0644 "$APP_ROOT/Server/endpointops-conform-ticket-refresh.service" /etc/systemd/system/endpointops-conform-ticket-refresh.service
install -m 0644 "$APP_ROOT/Server/endpointops-conform-ticket-refresh.timer" /etc/systemd/system/endpointops-conform-ticket-refresh.timer
install -m 0644 "$APP_ROOT/Server/endpointops-packagecatalog-refresh.service" /etc/systemd/system/endpointops-packagecatalog-refresh.service
install -m 0644 "$APP_ROOT/Server/endpointops-packagecatalog-refresh.timer" /etc/systemd/system/endpointops-packagecatalog-refresh.timer
install -m 0644 "$APP_ROOT/Server/endpointops-kev-refresh.service" /etc/systemd/system/endpointops-kev-refresh.service
install -m 0644 "$APP_ROOT/Server/endpointops-kev-refresh.timer" /etc/systemd/system/endpointops-kev-refresh.timer
install -m 0644 "$APP_ROOT/Server/endpointops-metrics-sample.service" /etc/systemd/system/endpointops-metrics-sample.service
install -m 0644 "$APP_ROOT/Server/endpointops-metrics-sample.timer" /etc/systemd/system/endpointops-metrics-sample.timer
systemctl daemon-reload
systemctl enable --now endpointops-queue-signer.service
systemctl enable endpointops-webapp.service
# On a re-run, SERVICE_USER's new SIGNER_GROUP membership only applies to processes
# started afterwards, so restart the web app to let it reach the signer socket.
systemctl try-restart endpointops-webapp.service >/dev/null 2>&1 || true
if [[ "$ENABLE_DEPENDENCY_BROKER" == "1" ]]; then
  systemctl enable --now endpointops-dependency-update.path >/dev/null 2>&1 || true
else
  systemctl disable --now endpointops-dependency-update.path >/dev/null 2>&1 || true
fi
if [[ "$ENABLE_SCHEDULED_BACKUP" == "1" ]]; then
  systemctl enable --now endpointops-scheduled-backup.timer >/dev/null 2>&1 || true
else
  systemctl disable --now endpointops-scheduled-backup.timer >/dev/null 2>&1 || true
fi
# Always enabled: the scan is a no-op while every VulnerabilityScanning switch is off, and an install where the switches were turned on
# after setup (the usual order) must not sit with a disabled timer and never produce results.
systemctl enable --now endpointops-vulnerability-scan.timer >/dev/null 2>&1 || true
if [[ "$ENABLE_THIRD_PARTY_APP_DISCOVERY" == "1" ]]; then
  systemctl enable --now endpointops-third-party-app-discovery.timer >/dev/null 2>&1 || true
else
  systemctl disable --now endpointops-third-party-app-discovery.timer >/dev/null 2>&1 || true
fi
# Always enabled: a no-op unless ThirdPartyWindowsApps.Enabled is true and
# ThirdPartyWindowsApps.Engine is not "legacy".
systemctl enable --now endpointops-vuln-kb-sync.timer >/dev/null 2>&1 || true
# The ACME renewal timer is always enabled: a no-op unless
# WebServer.TlsMode=letsencrypt with LetsEncrypt.Enabled=true.
systemctl enable --now endpointops-acme-renew.timer >/dev/null 2>&1 || true
# The Conform license poll timer is always enabled: a no-op until
# Conform.LicensingAuthority.LicenseId/ApiKeyFile are configured.
systemctl enable --now endpointops-conform-license-poll.timer >/dev/null 2>&1 || true
# Always enabled: a no-op until Conform's Licensing Authority is configured.
systemctl enable --now endpointops-conform-ticket-refresh.timer >/dev/null 2>&1 || true
# Always enabled: the package-catalogue refresh exits 0 immediately unless
# PackageCatalog.Enabled=true.
systemctl enable --now endpointops-packagecatalog-refresh.timer >/dev/null 2>&1 || true
# Enabled by default: it only adds a flag and a sort order to findings the
# vulnerability scanner already produces.
systemctl enable --now endpointops-kev-refresh.timer >/dev/null 2>&1 || true
systemctl enable --now endpointops-metrics-sample.timer >/dev/null 2>&1 || true

echo "Installed EndpointOps web app to $APP_ROOT"
echo "Service user: $SERVICE_USER"
echo "Config: $CONFIG_DIR/EndpointOps.config.json"
echo "Start with: systemctl start endpointops-webapp.service"
echo "Core default:         https://127.0.0.1:4431/"
if [[ "$ENABLE_SCHEDULED_BACKUP" == "1" ]]; then
  echo "Scheduled backups: enabled (endpointops-scheduled-backup.timer, daily). Set Backup.ScheduledBackup* in the config and provide a passphrase file before the first run."
else
  echo "Scheduled backups: disabled. Re-run with ENABLE_SCHEDULED_BACKUP=1 to enable endpointops-scheduled-backup.timer."
fi
echo "Vulnerability scanning: the endpointops-vulnerability-scan.timer runs daily and does nothing until a VulnerabilityScanning switch is turned on in the config."
if [[ "$ENABLE_THIRD_PARTY_APP_DISCOVERY" == "1" ]]; then
  echo "Third-party app discovery: enabled (endpointops-third-party-app-discovery.timer, daily). Set VulnerabilityScanning.ThirdPartyWindowsApps.Enabled=true in the config before the first run."
else
  echo "Third-party app discovery: disabled. Re-run with ENABLE_THIRD_PARTY_APP_DISCOVERY=1 to enable endpointops-third-party-app-discovery.timer."
fi
echo "Package catalogue: timer enabled (endpointops-packagecatalog-refresh.timer, daily; no-op until enabled). Set PackageCatalog.Enabled=true to let Core's policy wizard search the WinGet package index by name, then run: systemctl start endpointops-packagecatalog-refresh.service"
echo "Known exploited vulnerabilities: timer enabled (endpointops-kev-refresh.timer, daily). Flags which of your findings appear in CISA's KEV catalogue and sorts those first. To ingest it now rather than waiting for the timer: systemctl start endpointops-kev-refresh.service. To turn it off, set VulnerabilityScanning.KevCatalog.Enabled=false."
echo "Let's Encrypt renewal: timer enabled (endpointops-acme-renew.timer, twice daily; no-op until enabled). For a public-domain deployment set WebServer.TlsMode=letsencrypt and WebServer.LetsEncrypt.{Enabled=true,Domains,AccountEmail,AgreeTos=true}, ensure port 80 reaches this host, then run: systemctl start endpointops-acme-renew.service"
echo "Conform license poll: timer enabled (endpointops-conform-license-poll.timer, every 20 minutes; no-op until configured). To unlock Conform, enter your License ID and API key under Conform in the Core, then run: systemctl start endpointops-conform-license-poll.service"
echo "Conform execution ticket refresh: timer enabled (endpointops-conform-ticket-refresh.timer, every 30 minutes; no-op until configured). Keeps Conform capability policies backed by a currently-valid Licensing Authority ticket without a live call on every agent check-in."

