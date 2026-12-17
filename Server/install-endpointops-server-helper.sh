#!/usr/bin/env bash
set -Eeuo pipefail

TOOLKIT_VERSION="$(python3 -c 'import json,sys;print(str(json.load(open(sys.argv[1])).get("Version","")).lstrip("v"))' "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../EndpointOps.manifest.json" 2>/dev/null || true)"
[[ -n "$TOOLKIT_VERSION" ]] || TOOLKIT_VERSION="unknown"
APP_NAME="EndpointOps Server"
DEFAULT_APP_ROOT="/opt/endpointops-app"
DEFAULT_CONFIG_DIR="/etc/endpointops"
DEFAULT_DATA_DIR="/var/lib/endpointops-app"
DEFAULT_LOG_DIR="/var/log/endpointops-app"
DEFAULT_BIND_ADDRESS="127.0.0.1"
DEFAULT_CONFIGURATOR_PORT="4431"
# DEPRECATED: no listener is started on this port. It is still written to the
# generated config because the key remains in the config template as an ignored no-op.
DEFAULT_DASHBOARD_PORT="4432"
LOG_FILE="/tmp/endpointops-server-helper-$(date +%Y%m%d-%H%M%S).log"
TMP_DIR=""

exec > >(tee -a "$LOG_FILE") 2>&1

if [[ -t 1 ]]; then
  C_RESET='\033[0m'; C_BOLD='\033[1m'; C_GREEN='\033[32m'; C_YELLOW='\033[33m'; C_RED='\033[31m'; C_BLUE='\033[34m'
else
  C_RESET=''; C_BOLD=''; C_GREEN=''; C_YELLOW=''; C_RED=''; C_BLUE=''
fi

cleanup() {
  if [[ -n "${TMP_DIR:-}" && -d "$TMP_DIR" ]]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT
trap 'echo -e "${C_RED}ERROR:${C_RESET} setup failed at line $LINENO. Log: $LOG_FILE" >&2' ERR

info() { echo -e "${C_BLUE}INFO:${C_RESET} $*" >&2; }
success() { echo -e "${C_GREEN}OK:${C_RESET} $*" >&2; }
warn() { echo -e "${C_YELLOW}WARN:${C_RESET} $*" >&2; }
fatal() { echo -e "${C_RED}ERROR:${C_RESET} $*" >&2; exit 1; }

ask() {
  local prompt="$1" default="${2:-}" answer
  if [[ -n "$default" ]]; then
    read -r -p "$prompt [$default]: " answer || true
    echo "${answer:-$default}"
  else
    read -r -p "$prompt: " answer || true
    echo "$answer"
  fi
}

ask_secret() {
  local prompt="$1" answer
  read -r -s -p "$prompt: " answer || true
  printf '\n' >&2
  printf '%s\n' "$answer"
}

yes_no() {
  local prompt="$1" default="${2:-Y}" answer suffix
  case "${default^^}" in
    Y|YES) suffix="Y/n" ;;
    *) suffix="y/N" ;;
  esac
  while true; do
    read -r -p "$prompt [$suffix]: " answer || true
    answer="${answer:-$default}"
    case "${answer^^}" in
      Y|YES) return 0 ;;
      N|NO) return 1 ;;
      *) echo "Please answer yes or no." ;;
    esac
  done
}

validate_abs_path() {
  local value="$1" name="$2"
  [[ "$value" == /* ]] || fatal "$name must be an absolute path. Value: $value"
  [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || fatal "$name contains newline characters."
  [[ "$value" != *".."* ]] || fatal "$name must not contain '..'. Value: $value"
  [[ "$value" != *" "* ]] || fatal "$name must not contain spaces for this helper script. Value: $value"
}

validate_port() {
  local value="$1" name="$2"
  [[ "$value" =~ ^[0-9]+$ ]] || fatal "$name must be numeric. Value: $value"
  (( value >= 1 && value <= 65535 )) || fatal "$name must be between 1 and 65535. Value: $value"
}

print_banner() {
  cat <<EOF
${C_BOLD}${APP_NAME} helper installer v${TOOLKIT_VERSION}${C_RESET}

This script installs the v4 Linux-contained web application, including:
  - Python runtime dependencies from the distro package manager
  - Core web UI
  - Dashboard web UI
  - Local config, data, asset, report, and log directories
  - systemd service endpointops-webapp.service

The default deployment binds to 127.0.0.1 and should be accessed by SSH tunnel
or placed behind a reverse proxy with TLS and authentication.

Log file: $LOG_FILE
EOF
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    fatal "Run this script as root, for example: sudo bash $0"
  fi
}

require_systemd() {
  if ! command -v systemctl >/dev/null 2>&1; then
    fatal "systemctl was not found. This helper currently requires a systemd-based Linux server."
  fi
}

detect_package_manager() {
  if command -v apt-get >/dev/null 2>&1; then echo "apt"; return; fi
  if command -v dnf >/dev/null 2>&1; then echo "dnf"; return; fi
  if command -v yum >/dev/null 2>&1; then echo "yum"; return; fi
  if command -v zypper >/dev/null 2>&1; then echo "zypper"; return; fi
  fatal "Could not find apt-get, dnf, yum, or zypper. Install python3, unzip, rsync, curl, and ca-certificates manually."
}

install_dependencies() {
  local pm="$1"
  info "Installing required packages using $pm."
  case "$pm" in
    apt)
      export DEBIAN_FRONTEND=noninteractive
      apt-get update
      apt-get install -y python3 python3-pip unzip rsync curl ca-certificates openssl iproute2
      ;;
    dnf)
      dnf install -y python3 python3-pip unzip rsync curl ca-certificates openssl iproute
      ;;
    yum)
      yum install -y python3 python3-pip unzip rsync curl ca-certificates openssl iproute
      ;;
    zypper)
      zypper --non-interactive refresh
      zypper --non-interactive install python3 python3-pip unzip rsync curl ca-certificates openssl iproute2
      ;;
  esac
  # SQLite datastore encryption (SQLCipher) ships as a self-contained PyPI wheel,
  # since no native package provides a consistent Python binding across package managers.
  # Versions are pinned; keep in sync with install-endpointops-server.sh,
  # endpointops-toolkit-update.sh and endpointops-privileged-helper.py's PIP_DEPENDENCY_PACKAGES.
  # Preferred path: the hash-locked set, which verifies every artifact's SHA-256.
  # --require-hashes is all-or-nothing and cannot express the per-package severity below
  # (sqlcipher3 fatal, the rest degrading), so the unverified fallback remains for that
  # and for interpreters or architectures the lock does not cover; it announces itself.
  locked_requirements="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/requirements-locked.txt"
  pip_hashed_ok=0
  if [[ -f "$locked_requirements" ]]; then
    info "Installing Python dependencies from the hash-locked set."
    if pip3 install --break-system-packages --quiet --require-hashes -r "$locked_requirements" \
      || pip3 install --quiet --require-hashes -r "$locked_requirements"; then
      pip_hashed_ok=1
      info "Python dependencies installed with SHA-256 verification."
    else
      echo "WARNING: the hash-locked install failed -- expected on a CPython version or architecture the lock does not cover, not otherwise. Falling back to pinned-but-unverified installs." >&2
    fi
  else
    echo "WARNING: $locked_requirements is missing, so Python dependencies cannot be hash-verified and will be installed with version pins only." >&2
  fi

  if [[ "$pip_hashed_ok" -eq 0 ]]; then
  info "Installing SQLCipher Python binding (sqlcipher3-binary) via pip."
  pip3 install --break-system-packages --quiet sqlcipher3-binary==0.6.0 \
    || pip3 install --quiet sqlcipher3-binary==0.6.0 \
    || fatal "pip3 install sqlcipher3-binary failed. The webapp cannot start without it -- check pip/internet connectivity and re-run."
  # CVSS v2/v3/v4 vector parsing for vulnerability-scan severity labels (pure Python).
  # Optional: without it severity labels degrade to "Unknown", so a failed install is a warning.
  info "Installing CVSS vector parsing library (cvss) via pip."
  pip3 install --break-system-packages --quiet cvss==3.6 \
    || pip3 install --quiet cvss==3.6 \
    || echo "WARNING: pip3 install cvss failed -- vulnerability scan severity labels will show as 'Unknown' until this is resolved." >&2
  # SSH/SFTP client for the cache-node provisioning action. Optional for the rest of the
  # webapp, so a failed install is a warning.
  info "Installing SSH/SFTP client library (paramiko) via pip."
  pip3 install --break-system-packages --quiet paramiko==5.0.0 \
    || pip3 install --quiet paramiko==5.0.0 \
    || echo "WARNING: pip3 install paramiko failed -- the zero-CLI cache-node SSH provisioning action will be unavailable until this is resolved." >&2
  # Used by endpointops_agent_ca.py (mTLS CA issuance), endpointops_acme.py (Let's Encrypt)
  # and endpointops_policy_signing.py (Conform policy signing). Pinned explicitly; failure is
  # a warning because none of these features are on by default.
  info "Installing cryptography library via pip (mTLS CA, ACME, Conform policy signing)."
  pip3 install --break-system-packages --quiet cryptography==49.0.0 \
    || pip3 install --quiet cryptography==49.0.0 \
    || echo "WARNING: pip3 install cryptography failed -- mTLS client-certificate issuance, ACME/Let's Encrypt renewal, and EndpointOps Conform policy verification will be unavailable until this is resolved." >&2
  # Only the installer-candidates route needs this; without it that route answers 501.
  pip3 install --break-system-packages --quiet PyYAML==6.0.3 \
    || pip3 install --quiet PyYAML==6.0.3 \
    || echo "WARNING: pip3 install PyYAML failed -- the WinGet installer-candidates lookup will answer 501 until this is resolved." >&2
  fi
}

install_ldap_dependencies() {
  local pm="$1"
  info "Installing LDAP client tools using $pm."
  case "$pm" in
    apt)
      export DEBIAN_FRONTEND=noninteractive
      apt-get update
      apt-get install -y ldap-utils
      ;;
    dnf)
      dnf install -y openldap-clients
      ;;
    yum)
      yum install -y openldap-clients
      ;;
    zypper)
      zypper --non-interactive refresh
      zypper --non-interactive install openldap2-client
      ;;
  esac
}

validate_toolkit_zip() {
  local archive="$1"
  python3 - "$archive" <<'PY'
import pathlib, stat, sys, zipfile
archive = sys.argv[1]
with zipfile.ZipFile(archive) as zf:
    for info in zf.infolist():
        name = info.filename.replace('\\', '/')
        p = pathlib.PurePosixPath(name)
        if not name or name.startswith('/') or name.startswith('~') or ':' in p.parts[0]:
            raise SystemExit(f'Unsafe ZIP entry path: {info.filename}')
        if '..' in p.parts:
            raise SystemExit(f'ZIP entry uses parent traversal: {info.filename}')
        mode = (info.external_attr >> 16) & 0o177777
        if mode:
            kind = stat.S_IFMT(mode)
            if kind in (stat.S_IFLNK, stat.S_IFCHR, stat.S_IFBLK, stat.S_IFIFO, stat.S_IFSOCK):
                raise SystemExit(f'ZIP entry is a symlink/device/special file: {info.filename}')
            if mode & (stat.S_ISUID | stat.S_ISGID):
                raise SystemExit(f'ZIP entry has setuid/setgid bits: {info.filename}')
print('ZIP entry validation passed', file=sys.stderr)
PY
}

assert_toolkit_version() {
  local candidate="$1"
  python3 - "$candidate" "$TOOLKIT_VERSION" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
expected = sys.argv[2]
manifest = root / 'EndpointOps.manifest.json'
if not manifest.exists():
    raise SystemExit(f'Missing EndpointOps.manifest.json in {root}')
data = json.loads(manifest.read_text(encoding='utf-8'))
actual = str(data.get('Version') or data.get('SchemaVersion') or '').lstrip('v')
if actual != expected:
    raise SystemExit(f'Toolkit version mismatch. Helper expects {expected}, but archive contains {actual or "unknown"}.')
PY
}

verify_sha256_if_provided() {
  local file="$1" expected="${2:-}"
  if [[ -z "$expected" ]]; then return 0; fi
  local actual
  actual="$(sha256sum "$file" | awk '{print $1}')"
  [[ "${actual,,}" == "${expected,,}" ]] || fatal "SHA256 mismatch for $file. Expected $expected but got $actual"
}

# Verifies the signed artifact pair produced by the release signing process (<zip>.manifest.json +
# <zip>.sig: an RSA-PKCS1v15-SHA256 signature over the canonical JSON of the manifest,
# carrying the ZIP's SHA256 and a KeyId).
#
# The trust root must come from outside the archive: the pinned key id(s) and certificate
# come from the environment or an interactive prompt, never from the extracted tree.
#
# Runs before the pip dependency install, so it uses openssl plus stdlib json rather than
# `cryptography`.
verify_toolkit_zip_signature() {
  local archive="$1"
  local require="${TOOLKIT_ZIP_REQUIRE_SIGNATURE:-1}"

  if [[ "$require" == "0" ]]; then
    warn "TOOLKIT_ZIP_REQUIRE_SIGNATURE=0 -- skipping signature verification of $archive. This archive becomes the whole server and will be installed as root; only do this with an archive you built yourself."
    return 0
  fi

  local manifest="$archive.manifest.json"
  local signature="$archive.sig"
  for f in "$manifest" "$signature"; do
    if [[ ! -f "$f" || -L "$f" ]]; then
      fatal "Signed toolkit package required, but $(basename "$f") is missing next to $archive. A release ZIP is published with a signed manifest and signature beside it; download them too, or set TOOLKIT_ZIP_REQUIRE_SIGNATURE=0 to install an unverified archive deliberately."
    fi
  done

  local cert_file="${TOOLKIT_TRUSTED_SIGNING_CERT_FILE:-}"
  local key_ids="${TOOLKIT_TRUSTED_SIGNING_KEY_IDS:-}"
  if [[ -z "$cert_file" ]]; then
    cert_file="$(ask "Path to the trusted toolkit signing certificate (PEM). This must come from outside the archive -- a certificate inside it would verify nothing")"
  fi
  [[ -n "$cert_file" && -f "$cert_file" ]] || fatal "A trusted signing certificate is required to verify $archive. Got: ${cert_file:-<empty>}"
  if [[ -z "$key_ids" ]]; then
    key_ids="$(ask "Trusted signing KeyId(s), comma-separated, as published with the release")"
  fi
  [[ -n "$key_ids" ]] || fatal "At least one trusted signing KeyId is required to verify $archive."

  local actual_sha
  actual_sha="$(sha256sum "$archive" | awk '{print $1}')"

  info "Verifying the toolkit package signature before extracting it."
  python3 - "$archive" "$manifest" "$signature" "$cert_file" "$key_ids" "$actual_sha" <<'PY'
import hashlib, json, pathlib, shutil, subprocess, sys, tempfile

archive, manifest_path, sig_path, cert_path, key_ids_raw, actual_sha = sys.argv[1:7]

# Must match the canonical JSON form used for release manifests: json-sort-keys-no-whitespace-v1.
ARTIFACT_TYPE = "toolkit-update-package"
ALGORITHM = "rsa-pkcs1v15-sha256"
CANONICALIZATION = "json-sort-keys-no-whitespace-v1"

def die(msg):
    raise SystemExit(f"Toolkit package signature verification failed: {msg}")

try:
    manifest = json.loads(pathlib.Path(manifest_path).read_text(encoding="utf-8"))
except Exception as exc:
    die(f"manifest is not readable JSON ({exc})")
if not isinstance(manifest, dict):
    die("manifest is not a JSON object")

for key, expected in (
    ("ArtifactType", ARTIFACT_TYPE),
    ("SignatureAlgorithm", ALGORITHM),
    ("Canonicalization", CANONICALIZATION),
):
    if str(manifest.get(key) or "") != expected:
        die(f"manifest {key} is {manifest.get(key)!r}, expected {expected!r}")

# The hash binds the signature to these exact bytes.
if str(manifest.get("Sha256") or "").lower() != actual_sha.lower():
    die("manifest Sha256 does not match the archive's actual bytes -- the archive has been modified or the manifest belongs to a different build")

key_id = str(manifest.get("KeyId") or "").strip()
trusted = [k.strip() for k in key_ids_raw.split(",") if k.strip()]
if not key_id or key_id not in trusted:
    die(f"signing KeyId {key_id or '<missing>'} is not in the trusted list")

try:
    signature = __import__("base64").b64decode(
        pathlib.Path(sig_path).read_text(encoding="utf-8").strip(), validate=True)
except Exception as exc:
    die(f"signature is not valid base64 ({exc})")

canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

if not shutil.which("openssl"):
    die("openssl is required to verify the signature at this stage (the cryptography wheel is not installed yet) and was not found")

tmp = tempfile.mkdtemp(prefix="endpointops-zip-verify-")
try:
    d = pathlib.Path(tmp)
    (d / "manifest.canonical").write_bytes(canonical)
    (d / "package.sig").write_bytes(signature)
    p = subprocess.run(["openssl", "x509", "-pubkey", "-noout", "-in", cert_path],
                       text=True, capture_output=True, timeout=30)
    if p.returncode != 0:
        die(f"could not read a public key from {cert_path}: {p.stderr.strip()[:300]}")
    (d / "pubkey.pem").write_text(p.stdout, encoding="utf-8")
    p = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(d / "pubkey.pem"),
                        "-signature", str(d / "package.sig"), str(d / "manifest.canonical")],
                       text=True, capture_output=True, timeout=30)
    if p.returncode != 0:
        die("the signature does not verify against the pinned certificate -- refusing to extract this archive")
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"Toolkit package signature verified: version {manifest.get('Version')!r}, pinned key {key_id}", file=sys.stderr)
PY
}

find_source_dir() {
  local script_dir candidate source_input archive
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

  for candidate in "$script_dir" "$script_dir/.." "$(pwd)"; do
    if [[ -f "$candidate/Server/EndpointOpsServer.py" && -f "$candidate/EndpointOps.config.template.json" ]]; then
      candidate="$(cd "$candidate" && pwd)"
      assert_toolkit_version "$candidate"
      echo "$candidate"
      return
    fi
  done

  warn "The helper was not started from an extracted toolkit folder."
  source_input="$(ask "Enter local toolkit directory, local ZIP path, or HTTPS ZIP URL")"
  [[ -n "$source_input" ]] || fatal "A toolkit directory, ZIP path, or URL is required."
  TMP_DIR="$(mktemp -d /tmp/endpointops-helper.XXXXXX)"

  if [[ "$source_input" =~ ^https:// ]]; then
    archive="$TMP_DIR/toolkit.zip"
    expected_sha="$(ask "Expected SHA256 for downloaded ZIP (strongly recommended; blank requires acknowledgement)" "")"
    if [[ -z "$expected_sha" ]]; then
      yes_no "Continue downloading/extracting without SHA256 verification" "N" || fatal "SHA256 verification is required unless explicitly acknowledged."
    fi
    info "Downloading toolkit ZIP from $source_input"
    curl -fL --proto '=https' --tlsv1.2 -o "$archive" "$source_input"
    # The signed manifest/signature pair is fetched from alongside the archive and verified
    # below. The SHA256 prompt above is a separate, admin-supplied cross-check.
    for suffix in manifest.json sig; do
      curl -fL --proto '=https' --tlsv1.2 -o "$archive.$suffix" "$source_input.$suffix" \
        || warn "Could not download $source_input.$suffix -- signature verification will fail unless TOOLKIT_ZIP_REQUIRE_SIGNATURE=0."
    done
    verify_sha256_if_provided "$archive" "$expected_sha"
    verify_toolkit_zip_signature "$archive"
  elif [[ -d "$source_input" ]]; then
    if [[ -f "$source_input/Server/EndpointOpsServer.py" && -f "$source_input/EndpointOps.config.template.json" ]]; then
      assert_toolkit_version "$source_input"
      echo "$(cd "$source_input" && pwd)"
      return
    fi
    fatal "Directory does not look like an EndpointOps Platform root: $source_input"
  elif [[ -f "$source_input" ]]; then
    archive="$source_input"
    expected_sha="$(ask "Expected SHA256 for local ZIP, blank to skip verification" "")"
    verify_sha256_if_provided "$archive" "$expected_sha"
    verify_toolkit_zip_signature "$archive"
  else
    fatal "Source was not found: $source_input"
  fi

  validate_toolkit_zip "$archive"
  unzip -q "$archive" -d "$TMP_DIR/extracted"
  candidate="$(find "$TMP_DIR/extracted" -maxdepth 2 -type f -path '*/Server/EndpointOpsServer.py' -printf '%h\n' | sed 's#/Server$##' | head -n 1)"
  [[ -n "$candidate" && -f "$candidate/EndpointOps.config.template.json" ]] || fatal "Could not locate toolkit root in ZIP."
  assert_toolkit_version "$candidate"
  echo "$candidate"
}

check_port_available() {
  local bind="$1" port="$2" label="$3"
  python3 - "$bind" "$port" "$label" <<'PY'
import socket, sys
bind, port, label = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind((bind, port))
except OSError as exc:
    print(f"{label} port {port} on {bind} is not available: {exc}")
    sys.exit(1)
finally:
    s.close()
PY
}

write_service_file() {
  local app_root="$1" config_dir="$2" data_dir="$3" log_dir="$4"
  info "Writing systemd service file for unprivileged endpointops account."
  cat > /etc/systemd/system/endpointops-webapp.service <<EOF
[Unit]
Description=EndpointOps Server
Documentation=file:${app_root}/Server/README-Server.md
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=endpointops
Group=endpointops
ExecStartPre=+/usr/local/sbin/endpointops-resolve-bind-ip ${config_dir}/EndpointOps.config.json
ExecStartPre=+-/usr/bin/systemd-run --no-block --quiet --on-active=20 --unit=endpointops-post-upgrade-heal /bin/bash /opt/endpointops-app/Server/endpointops-post-upgrade-heal.sh
ExecStart=/usr/bin/python3 ${app_root}/Server/EndpointOpsServer.py --config ${config_dir}/EndpointOps.config.json
Restart=on-failure
RestartSec=10
WorkingDirectory=${app_root}
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
ReadWritePaths=${config_dir} ${data_dir} ${log_dir} /etc/endpointops-privileged/webapp-secrets

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 /etc/systemd/system/endpointops-webapp.service
  systemctl daemon-reload
}

configure_json() {
  local config_file="$1" bind_address="$2" configurator_port="$3" dashboard_port="$4" data_dir="$5" log_dir="$6" client_name="$7" logo_path="$8" embed_logo="$9" enable_auth="${10}" admin_user="${11}" admin_pw_file="${12}" enable_ldap="${13}" allow_web_deps="${14}" deployment_mode="${15}"
  export EU_CONFIG_FILE="$config_file"
  export EU_BIND_ADDRESS="$bind_address"
  export EU_CONFIGURATOR_PORT="$configurator_port"
  export EU_DASHBOARD_PORT="$dashboard_port"
  export EU_DATA_DIR="$data_dir"
  export EU_APP_ROOT="$app_root"
  export EU_LOG_DIR="$log_dir"
  export EU_CLIENT_NAME="$client_name"
  export EU_LOGO_PATH="$logo_path"
  export EU_EMBED_LOGO="$embed_logo"
  export EU_ENABLE_AUTH="$enable_auth"
  export EU_ADMIN_USER="$admin_user"
  export EU_ADMIN_PASSWORD_FILE="$admin_pw_file"
  export EU_ENABLE_LDAP="$enable_ldap"
  export EU_ALLOW_WEB_DEPS="$allow_web_deps"
  export EU_DEPLOYMENT_MODE="$deployment_mode" EU_VERSION="$TOOLKIT_VERSION"

  python3 <<'PY'
import base64, json, mimetypes, os, re, shutil, pwd, grp, subprocess, socket, ipaddress
from pathlib import Path

config_file = Path(os.environ["EU_CONFIG_FILE"])
app_root = Path(os.environ["EU_APP_ROOT"])
data_dir = Path(os.environ["EU_DATA_DIR"])
log_dir = Path(os.environ["EU_LOG_DIR"])
asset_dir = data_dir / "assets"
status_dir = data_dir / "endpoint-status"
report_dir = data_dir / "reports"
cert_dir = Path("/etc/endpointops/secrets")
cert_file = cert_dir / "webapp.crt"
key_file = cert_dir / "webapp.key"
for d in (data_dir, log_dir, asset_dir, status_dir, report_dir, cert_dir, data_dir / "standard", data_dir / "endpoint-status" / "standard", data_dir / "repository", data_dir / "repository" / "windows", data_dir / "repository" / "linux", data_dir / "enrollment-packages") :
    d.mkdir(parents=True, exist_ok=True)

def ensure_tls_certificate(bind_address: str):
    cert_dir.mkdir(parents=True, exist_ok=True)
    # Only generate the certificate and key when absent, so re-running this helper does not
    # rotate the TLS key and invalidate clients that pinned the certificate fingerprint.
    cert_exists = cert_file.exists() and cert_file.stat().st_size > 0
    key_exists = key_file.exists() and key_file.stat().st_size > 0
    if not (cert_exists and key_exists):
        host_name = socket.getfqdn() or socket.gethostname() or "endpointops"
        sans = ["DNS:localhost", f"DNS:{host_name}", "IP:127.0.0.1"]
        try:
            ip = ipaddress.ip_address(bind_address)
            if not ip.is_unspecified and str(ip) != "127.0.0.1":
                sans.append(f"IP:{ip}")
        except ValueError:
            if bind_address and bind_address not in {"localhost", "0.0.0.0"}:
                sans.append(f"DNS:{bind_address}")
        # Pre-create the key at 0o600 so openssl writes into an already owner-only file.
        key_file.touch(mode=0o600, exist_ok=True)
        key_file.chmod(0o600)
        subprocess.run([
            "openssl", "req", "-x509", "-nodes", "-newkey", "rsa:3072", "-sha256", "-days", "825",
            "-subj", f"/CN={host_name}",
            "-addext", "subjectAltName = " + ",".join(sans),
            "-keyout", str(key_file), "-out", str(cert_file)
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        gid=grp.getgrnam('endpointops').gr_gid
        os.chown(cert_dir, 0, gid); os.chown(cert_file, 0, gid); os.chown(key_file, 0, gid)
    except Exception:
        pass
    cert_dir.chmod(0o770); cert_file.chmod(0o644); key_file.chmod(0o640)

cfg = json.loads(config_file.read_text(encoding="utf-8"))
ensure_tls_certificate(os.environ["EU_BIND_ADDRESS"])
cfg["SchemaVersion"] = os.environ.get("EU_VERSION", "")
web = cfg.setdefault("WebServer", {})
web.update({
    "Enabled": True,
    "BindAddress": os.environ["EU_BIND_ADDRESS"],
    "BindAddressMode": "static",
    "ConfiguratorPort": int(os.environ["EU_CONFIGURATOR_PORT"]),
    "DashboardPort": int(os.environ["EU_DASHBOARD_PORT"]),
    "ConfigPath": str(config_file),
    "DataDir": str(data_dir),
    "LogDir": str(log_dir),
    "AssetDir": str(asset_dir),
    "RequireLocalhostByDefault": os.environ["EU_BIND_ADDRESS"].startswith("127.") or os.environ["EU_BIND_ADDRESS"] == "localhost",
    "TlsEnabled": True,
    "TlsCertFile": str(cert_file),
    "TlsKeyFile": str(key_file),
    "TlsManagedSelfSigned": True,
    "TlsSelfSignedDays": 825,
})

dash = cfg.setdefault("Dashboard", {})
dash.update({
    "Enabled": True,
    "EndpointStatusDirs": [str(status_dir), "/var/lib/endpointops/logs"],
    "ReportOutputDir": str(report_dir),
    "AllowCsvExport": True,
    "AllowPdfExport": True,
})

branding = cfg.setdefault("Branding", {})
client_name = os.environ.get("EU_CLIENT_NAME", "").strip()
if client_name:
    branding["ClientName"] = client_name

logo_path = os.environ.get("EU_LOGO_PATH", "").strip()
if logo_path:
    src = Path(logo_path).expanduser()
    if not src.is_file():
        raise SystemExit(f"Logo file was not found: {src}")
    if src.stat().st_size > int(branding.get("MaxLogoBytes") or 262144):
        raise SystemExit(f"Logo file is larger than MaxLogoBytes: {src}")
    suffix = src.suffix.lower()
    mime = mimetypes.guess_type(str(src))[0] or "application/octet-stream"
    allowed = set(branding.get("AllowedLogoTypes") or ["image/png", "image/jpeg", "image/gif"])
    if mime not in allowed or suffix not in {".png", ".jpg", ".jpeg", ".gif"}:
        raise SystemExit(f"Unsupported logo type: {mime} / {suffix}")
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", src.name)
    dest = asset_dir / safe_name
    shutil.copy2(src, dest)
    dest.chmod(0o640)
    branding.update({
        "Enabled": True,
        "LogoPath": str(dest),
        "LogoFileName": safe_name,
        "LogoAltText": f"{branding.get('ClientName') or 'Client'} logo",
        "ConfiguratorLogoEnabled": True,
        "UserPromptLogoEnabled": True,
        "DashboardLogoEnabled": True,
    })
    if os.environ.get("EU_EMBED_LOGO") == "1":
        b64 = base64.b64encode(dest.read_bytes()).decode("ascii")
        branding["LogoDataUri"] = f"{mime};base64,{b64}" if mime.startswith("data:") else f"data:{mime};base64,{b64}"
else:
    branding.setdefault("Enabled", False)

auth = cfg.setdefault("Authentication", {})
local = cfg.setdefault("LocalAccounts", {})
ldap = cfg.setdefault("Ldap", {})
deps = cfg.setdefault("Dependencies", {})
auth_dir = data_dir / "auth"
auth_dir.mkdir(parents=True, exist_ok=True)
auth_dir.chmod(0o750)
auth["Enabled"] = os.environ.get("EU_ENABLE_AUTH") == "1"
auth["SessionSecretFile"] = str(auth_dir / "session-secret.key")
auth.setdefault("SessionCookieName", "EndpointOpsSession")
auth.setdefault("SessionHours", 8)
auth["CookieSecure"] = True

log_forwarding = cfg.setdefault("LogForwarding", {})
log_forwarding.setdefault("Enabled", False)
wazuh = log_forwarding.setdefault("Wazuh", {})
wazuh.setdefault("Enabled", False)
wazuh.setdefault("EndpointUrl", "")
wazuh.setdefault("ApiTokenFile", "/etc/endpointops/secrets/wazuh-api-token")
wazuh.setdefault("VerifyTls", True)
wazuh.setdefault("TimeoutSeconds", 10)
wazuh.setdefault("BatchSize", 50)
wazuh.setdefault("EventTypes", ["Audit", "Security", "System", "Standard", "Config", "ToolkitUpdate"])
wazuh.setdefault("SpoolFile", str(data_dir / "log-forwarding" / "wazuh-spool.jsonl"))
wazuh.setdefault("SpoolMaxEvents", 10000)
wazuh.setdefault("SpoolMaxBytes", 10485760)
wazuh.setdefault("SpoolMaxAgeDays", 14)
wazuh.setdefault("IncludeAuditLog", True)
wazuh.setdefault("IncludeWebAppLog", False)
local["Enabled"] = True
local["UsersFile"] = str(auth_dir / "users.json")
local.setdefault("MinimumPasswordLength", 12)
deployment_mode = os.environ.get("EU_DEPLOYMENT_MODE", "Enterprise").strip().lower()
if deployment_mode not in {"enterprise", "standard"}:
    raise SystemExit("Deployment mode must be Enterprise or Standard.")
is_standard = deployment_mode == "standard"
ldap["Enabled"] = (not is_standard) and os.environ.get("EU_ENABLE_LDAP") == "1"
cfg.setdefault("Sso", {})["Enabled"] = False if is_standard else cfg.setdefault("Sso", {}).get("Enabled", False)
deps.setdefault("PackageManager", "auto")
deps["InstallLdapTools"] = (not is_standard) and os.environ.get("EU_ENABLE_LDAP") == "1"
deps["AllowWebUpdate"] = os.environ.get("EU_ALLOW_WEB_DEPS") == "1"
deps.setdefault("TimeoutSeconds", 900)
deps.setdefault("PrivilegedHelper", "/usr/local/sbin/endpointops-privileged-helper")
deps.setdefault("RequireWebUpdateConfirmation", False)
deps["LastReportPath"] = str(data_dir / "dependency-update-last.json")
deps["RequestQueueDir"] = str(data_dir / "dependency-requests")
deps["EnableFile"] = "/etc/endpointops-privileged/dependency-update.enabled"
deps["StatePath"] = str(data_dir / "dependency-update-state.json")
deps.setdefault("MaxTimeoutSeconds", 1800)
deps.setdefault("CooldownSeconds", 900)
deps.setdefault("ReportOwner", "endpointops")
deps.setdefault("ReportGroup", "endpointops")
deps.setdefault("TryStartBrokerService", True)

enable_standard = is_standard
cfg.setdefault("Deployment", {})
cfg["Deployment"].update({"Mode": "Standard" if enable_standard else "Enterprise", "AllowedModes": ["Enterprise", "Standard"], "EnableStandardFeatures": enable_standard})
cfg["Deployment"].setdefault("DefaultEndpointGroup", "Default Standard")
cfg.setdefault("AgentApi", {})
cfg["AgentApi"].update({"Enabled": enable_standard, "BasePath": "/api/agent", "RequireHttps": True, "CheckInIntervalMinutes": 60, "EnrollmentTokenHours": 24, "DefaultMaxUses": 10, "TokensFile": str(data_dir / "standard" / "enrollment-tokens.json"), "EndpointsFile": str(data_dir / "standard" / "endpoints.json"), "JobsFile": str(data_dir / "standard" / "jobs.json"), "ReportsDir": str(data_dir / "endpoint-status" / "standard"), "MaxReportBytes": 16777216})
cfg.setdefault("Repository", {})
cfg["Repository"].update({"Enabled": enable_standard, "Path": str(data_dir / "repository"), "AllowPackageDownload": enable_standard, "WindowsPath": str(data_dir / "repository" / "windows"), "LinuxPath": str(data_dir / "repository" / "linux"), "ManifestPath": str(data_dir / "repository" / "repository-manifest.json")})
cfg.setdefault("StandardDeployment", {})
cfg["StandardDeployment"].update({"Enabled": enable_standard, "PreferredMode": "PullAgent", "AllowPushWizard": False, "StorePushCredentials": False, "EnrollmentPackageOutputDir": str(data_dir / "enrollment-packages"), "WindowsAgentInstallRoot": "C:\\ProgramData\\EndpointOpsStandard", "LinuxAgentInstallRoot": "/opt/endpointops-standard-agent", "MacOSAgentInstallRoot": "/Library/Application Support/EndpointOpsStandard"})

cfg.setdefault("SoftwareInventory", {})
cfg["SoftwareInventory"].update({"Enabled": False, "MaxItems": 2000, "IncludePublisher": True, "Notes": "When enabled, agents and updater summary JSON include a sanitized installed software name/version inventory. Uninstall strings and install paths are not collected."})
cfg.setdefault("AgentUpdate", {})
cfg["AgentUpdate"].update({"Enabled": enable_standard, "AutoEnableInStandard": True, "AllowAgentSelfUpdate": enable_standard, "AllowServerDirectedUpdate": enable_standard, "AgentPackageVersion": os.environ.get("EU_VERSION", ""), "BundledWindowsAgentVersion": "12.26.07.0.7", "BundledLinuxAgentVersion": "12.26.07.0.7", "BundledMacOSAgentVersion": "12.26.07.0.7", "LatestWindowsAgentVersion": "12.26.07.0.7", "LatestLinuxAgentVersion": "12.26.07.0.7", "LatestMacOSAgentVersion": "12.26.07.0.7", "WindowsAgentPath": str(app_root / "Standard" / "windows" / "EndpointOpsStandardAgent.ps1"), "MacOSAgentPath": str(app_root / "Standard" / "macos" / "endpointops-standard-agent.py"), "LinuxAgentPath": str(app_root / "Standard" / "linux" / "endpointops-standard-agent.py"), "RequireSignedAgentUpdates": True, "TrustedUpdateSigningKeyIds": [], "TrustedUpdateSigningCertificates": [], "TrustedUpdateSigningCertificateFiles": [], "SignatureAlgorithm": "rsa-pkcs1v15-sha256", "SignatureCanonicalization": "json-sort-keys-no-whitespace-v1", "WindowsAgentManifestPath": str(app_root / "Standard" / "windows" / "EndpointOpsStandardAgent.ps1.manifest.json"), "WindowsAgentSignaturePath": str(app_root / "Standard" / "windows" / "EndpointOpsStandardAgent.ps1.manifest.sig"), "LinuxAgentManifestPath": str(app_root / "Standard" / "linux" / "endpointops-standard-agent.py.manifest.json"), "LinuxAgentSignaturePath": str(app_root / "Standard" / "linux" / "endpointops-standard-agent.py.manifest.sig"), "MacOSAgentManifestPath": str(app_root / "Standard" / "macos" / "endpointops-standard-agent.py.manifest.json"), "MacOSAgentSignaturePath": str(app_root / "Standard" / "macos" / "endpointops-standard-agent.py.manifest.sig"), "Notes": "Agents check for updates during normal check-in and pull the latest advertised agent package from the server. Production self-update requires a signed manifest and endpoint-pinned public signing certificate. The server, Core, and all Standard agents share one version number and ship together."})
system_maintenance_enabled = os.environ.get("EU_ALLOW_WEB_DEPS") == "1"
cfg.setdefault("SystemUpdate", {}).update({"Enabled": True, "AllowWebUpdate": system_maintenance_enabled, "PackageManager": "auto", "TimeoutSeconds": 1800, "MaxTimeoutSeconds": 7200, "CooldownSeconds": 900, "RequestQueueDir": str(data_dir / "dependency-requests"), "UploadDir": str(data_dir / "system-update-uploads"), "LastReportPath": str(data_dir / "system-update-last.json"), "StatePath": str(data_dir / "system-update-state.json"), "TryStartBrokerService": True, "RebootPolicy": "ReportOnly"})
cfg.setdefault("ToolkitUpdate", {}).update({"Enabled": True, "InstalledVersion": os.environ.get("EU_VERSION", ""), "UpdateCommand": "/usr/local/sbin/endpointops-toolkit-update", "BackupDir": "/var/backups/endpointops-app", "Mode": "RootCliOnly", "AllowWebUpdate": system_maintenance_enabled, "UploadDir": str(data_dir / "system-update-uploads")})

admin_user = os.environ.get("EU_ADMIN_USER", "").strip()
admin_password_file = os.environ.get("EU_ADMIN_PASSWORD_FILE", "")
admin_password = Path(admin_password_file).read_text(encoding="utf-8").strip() if admin_password_file else ""
if admin_user and admin_password:
    import hashlib, secrets, base64, hmac
    def b64u(data): return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")
    salt = secrets.token_bytes(16)
    iterations = 260000
    digest = hashlib.pbkdf2_hmac("sha256", admin_password.encode("utf-8"), salt, iterations)
    user_record = {"Username": admin_user, "PasswordHash": f"pbkdf2_sha256${iterations}${b64u(salt)}${b64u(digest)}", "Roles": ["admin"], "UpdatedAt": "helper-install"}
    users_file = Path(local["UsersFile"])
    users_file.parent.mkdir(parents=True, exist_ok=True)
    users_file.write_text(json.dumps({"Users": [user_record]}, indent=2) + "\n", encoding="utf-8")
    users_file.chmod(0o600)
    try:
        uid=pwd.getpwnam('endpointops').pw_uid; gid=grp.getgrnam('endpointops').gr_gid
        os.chown(users_file, uid, gid)
    except Exception:
        pass

config_file.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
config_file.chmod(0o660)
try:
    gid=grp.getgrnam('endpointops').gr_gid
    os.chown(config_file, 0, gid)
except Exception:
    pass
PY
}

configure_firewall() {
  local configurator_port="$1"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
    ufw allow "${configurator_port}/tcp"
    success "Opened ports using ufw."
    return
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
    firewall-cmd --permanent --add-port="${configurator_port}/tcp"
    firewall-cmd --reload
    success "Opened ports using firewalld."
    return
  fi
  warn "No active ufw/firewalld detected. Open TCP port $configurator_port manually if remote access is required."
}

main() {
  print_banner
  require_root
  require_systemd

  local pm source_dir mode app_root config_dir data_dir log_dir bind_address configurator_port dashboard_port
  local client_name logo_path embed_logo install_agent start_service open_fw config_file deployment_mode enable_auth admin_user admin_password admin_password2 enable_ldap allow_web_deps

  pm="$(detect_package_manager)"
  if yes_no "Install/fix required OS packages now using $pm" "Y"; then
    install_dependencies "$pm"
  else
    for cmd in python3 unzip rsync curl openssl; do
      command -v "$cmd" >/dev/null 2>&1 || fatal "$cmd is required. Re-run and allow dependency installation."
    done
  fi

  source_dir="$(find_source_dir)"
  info "Using toolkit source: $source_dir"

  mode="$(ask "Install mode: default or advanced" "default")"
  case "${mode,,}" in
    default|d)
      app_root="$DEFAULT_APP_ROOT"
      config_dir="$DEFAULT_CONFIG_DIR"
      data_dir="$DEFAULT_DATA_DIR"
      log_dir="$DEFAULT_LOG_DIR"
      bind_address="$DEFAULT_BIND_ADDRESS"
      configurator_port="$DEFAULT_CONFIGURATOR_PORT"
      dashboard_port="$DEFAULT_DASHBOARD_PORT"
      ;;
    advanced|a)
      app_root="$(ask "Application root" "$DEFAULT_APP_ROOT")"
      config_dir="$(ask "Config directory" "$DEFAULT_CONFIG_DIR")"
      data_dir="$(ask "Data directory" "$DEFAULT_DATA_DIR")"
      log_dir="$(ask "Log directory" "$DEFAULT_LOG_DIR")"
      bind_address="$(ask "Bind address" "$DEFAULT_BIND_ADDRESS")"
      configurator_port="$(ask "Core port" "$DEFAULT_CONFIGURATOR_PORT")"
      dashboard_port="$DEFAULT_DASHBOARD_PORT"
      ;;
    *) fatal "Unknown install mode: $mode" ;;
  esac

  validate_abs_path "$app_root" "Application root"
  validate_abs_path "$config_dir" "Config directory"
  validate_abs_path "$data_dir" "Data directory"
  validate_abs_path "$log_dir" "Log directory"
  validate_port "$configurator_port" "Core port"

  client_name="$(ask "Client/organization display name" "Your Organization")"
  logo_path=""
  embed_logo="0"
  if yes_no "Configure a client logo now" "N"; then
    logo_path="$(ask "Path to PNG/JPEG/GIF logo on this Linux server")"
    [[ -n "$logo_path" ]] || fatal "Logo path cannot be blank when logo setup is enabled."
    if yes_no "Embed logo as a data URI for endpoint/user-prompt portability" "Y"; then
      embed_logo="1"
    fi
  fi


  deployment_mode=""
  while true; do
    deployment_mode="$(ask "Deployment mode: enterprise or standard" "enterprise")"
    case "${deployment_mode,,}" in
      enterprise|e) deployment_mode="Enterprise"; break ;;
      standard|s) deployment_mode="Standard"; break ;;
      *) warn "Choose either enterprise or standard. These modes cannot co-exist." ;;
    esac
  done
  if [[ "$deployment_mode" == "Standard" ]]; then
    warn "Standard mode is agent-first. LDAP/OIDC/domain features will be disabled."
  else
    warn "Enterprise mode disables Standard Agent API/enrollment features."
  fi

  enable_auth="0"
  admin_user=""
  admin_password=""
  admin_password2=""
  admin_pw_file=""
  if yes_no "Enable built-in GUI/web login and create a local admin account now" "Y"; then
    enable_auth="1"
    admin_user="$(ask "Initial GUI/web admin username" "admin")"
    while true; do
      admin_password="$(ask_secret "Initial GUI/web admin password")"
      admin_password2="$(ask_secret "Confirm initial GUI/web admin password")"
      [[ "$admin_password" == "$admin_password2" ]] || { warn "Passwords did not match."; continue; }
      [[ "${#admin_password}" -ge 12 ]] || { warn "Password must be at least 12 characters."; continue; }
      admin_pw_file="$(mktemp /tmp/endpointops-admin-password.XXXXXX)"
      chmod 0600 "$admin_pw_file"
      printf '%s' "$admin_password" > "$admin_pw_file"
      admin_password=""
      admin_password2=""
      break
    done
  else
    warn "Authentication will remain disabled. Keep the app bound to localhost or behind external authentication."
  fi

  enable_ldap="0"
  if [[ "$deployment_mode" == "Enterprise" ]]; then
    if yes_no "Install LDAP client tools and enable the LDAP connector scaffold" "N"; then
      enable_ldap="1"
      install_ldap_dependencies "$pm"
    fi
  else
    warn "Skipping LDAP setup because Standard mode was selected."
  fi

  allow_web_deps="0"
  if yes_no "Enable Core System menu privileged maintenance actions" "N"; then
    allow_web_deps="1"
    warn "This enables a separate root-owned systemd broker for dependency, OS/kernel, and toolkit update actions. Leave disabled unless operationally required."
  fi

  echo
  cat <<EOF
${C_BOLD}Planned install${C_RESET}
  Source:             $source_dir
  App root:           $app_root
  Config directory:   $config_dir
  Data directory:     $data_dir
  Log directory:      $log_dir
  Bind address:       $bind_address
  Core URL:   https://${bind_address}:${configurator_port}/
  Client name:        $client_name
  Logo file:          ${logo_path:-not configured}
  Deployment mode:    $deployment_mode
  Authentication:     $([[ "$enable_auth" == "1" ]] && echo "enabled" || echo "disabled")
  LDAP tools:         $([[ "$enable_ldap" == "1" ]] && echo "install/config scaffold" || echo "not installed")
  Web dependency UI:  $([[ "$allow_web_deps" == "1" ]] && echo "enabled" || echo "disabled")
  Standard Agent API:$([[ "$deployment_mode" == "Standard" ]] && echo "enabled" || echo "disabled")
  Toolkit update cmd: /usr/local/sbin/endpointops-toolkit-update
EOF
  echo
  yes_no "Proceed with installation" "Y" || fatal "Installation cancelled."

  check_port_available "$bind_address" "$configurator_port" "Core"

  if [[ -f "$config_dir/EndpointOps.config.json" ]]; then
    cp -a "$config_dir/EndpointOps.config.json" "$config_dir/EndpointOps.config.json.bak.$(date +%Y%m%d-%H%M%S)"
    info "Backed up existing config."
  fi

  info "Running packaged server installer."
  APP_ROOT="$app_root" CONFIG_DIR="$config_dir" DATA_DIR="$data_dir" LOG_DIR="$log_dir" ENABLE_DEPENDENCY_BROKER="$allow_web_deps" ENABLE_SYSTEM_MAINTENANCE="$allow_web_deps" bash "$source_dir/Server/install-endpointops-server.sh"

  install -d -o endpointops -g endpointops -m 0750 "$log_dir" 2>/dev/null || mkdir -p "$log_dir"
  for log_name in endpointops-webapp.log endpointops-audit.log toolkit-update.log system-maintenance.log toolkit-update-bootstrap.log; do
    touch "$log_dir/$log_name" 2>/dev/null || true
    chown endpointops:endpointops "$log_dir/$log_name" 2>/dev/null || true
    chmod 0640 "$log_dir/$log_name" 2>/dev/null || true
  done

  config_file="$config_dir/EndpointOps.config.json"
  configure_json "$config_file" "$bind_address" "$configurator_port" "$dashboard_port" "$data_dir" "$log_dir" "$client_name" "$logo_path" "$embed_logo" "$enable_auth" "$admin_user" "$admin_pw_file" "$enable_ldap" "$allow_web_deps" "$deployment_mode"
  [[ -n "$admin_pw_file" ]] && rm -f "$admin_pw_file"
  if [[ -f "$app_root/Server/endpointops-resolve-bind-ip.py" ]]; then
    install -o root -g root -m 0755 "$app_root/Server/endpointops-resolve-bind-ip.py" /usr/local/sbin/endpointops-resolve-bind-ip
  fi
  if [[ -f "$app_root/Server/endpointops-toolkit-update.sh" ]]; then
    install -o root -g root -m 0750 "$app_root/Server/endpointops-toolkit-update.sh" /usr/local/sbin/endpointops-toolkit-update
  fi
  write_service_file "$app_root" "$config_dir" "$data_dir" "$log_dir"

  if [[ "$bind_address" != "127."* && "$bind_address" != "localhost" ]]; then
    warn "The web app is not bound to localhost. Do not expose it without authentication and a trusted certificate/reverse proxy in front of it."
    if yes_no "Open firewall port $configurator_port if ufw/firewalld is active" "N"; then
      configure_firewall "$configurator_port"
    fi
  fi

  install_agent="N"
  # Standard mode enrols agents with a pinned-certificate package, which the server itself cannot use; only Enterprise offers this.
  if [[ "$deployment_mode" == "Enterprise" ]] && yes_no "Also install the Linux EndpointOps agent/timer on this server" "N"; then
    install_agent="Y"
    bash "$app_root/Linux/install-linux-endpointops.sh"
    if yes_no "Start the Linux EndpointOps timer now" "N"; then
      systemctl start endpointops.timer
    fi
  fi

  start_service="Y"
  if yes_no "Enable and start the web app service now" "Y"; then
    systemctl enable --now endpointops-webapp.service
    if [[ "$allow_web_deps" == "1" ]]; then systemctl enable --now endpointops-dependency-update.path >/dev/null 2>&1 || true; fi
  else
    start_service="N"
    systemctl enable endpointops-webapp.service
  fi

  echo
  success "EndpointOps Server setup complete."
  echo "Config: $config_file"
  echo "Service: endpointops-webapp.service"
  echo "Log file: $LOG_FILE"
  echo
  if [[ "$bind_address" == "127."* || "$bind_address" == "localhost" ]]; then
    cat <<EOF
Access using an SSH tunnel from your workstation:

  ssh -L ${configurator_port}:127.0.0.1:${configurator_port} <user>@<server>

Then open:
  Core:         https://127.0.0.1:${configurator_port}/
EOF
  else
    cat <<EOF
Open from an allowed admin network:
  Core:         https://${bind_address}:${configurator_port}/

For production-style access, replace the installer-generated self-signed certificate or put this behind a reverse proxy with a trusted HTTPS certificate and authentication.
EOF
  fi
  echo
  echo "Useful commands:"
  echo "  systemctl status endpointops-webapp.service --no-pager"
  echo "  journalctl -u endpointops-webapp.service -f"
  echo "  systemctl restart endpointops-webapp.service"
  if [[ "$install_agent" == "Y" ]]; then
    echo "  systemctl status endpointops.timer --no-pager"
  fi
  if [[ "$start_service" == "Y" ]]; then
    curl -kfsS "https://${bind_address}:${configurator_port}/api/health" || true
    echo
  fi
}

main "$@"

