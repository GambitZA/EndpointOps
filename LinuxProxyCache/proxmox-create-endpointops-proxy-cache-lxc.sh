#!/usr/bin/env bash
set -Eeuo pipefail

# EndpointOps proxy/cache control-plane -- Proxmox LXC helper.
#
# Mirrors Server/proxmox-create-endpointops-lxc.sh, but stands up the
# traffic-controller/cache control plane (LinuxProxyCache/) instead of the web
# app. On top of the base installer it also does the two things the plain
# installer deliberately leaves to the operator, because endpoints fail closed
# without them:
#   1. Generates a TLS cert/key for the control plane (self-signed, SAN-aware).
#   2. Generates the RSA selection-signing key + a pinnable public certificate
#      and wires SigningKeyFile/SigningKeyId, so /api/proxy/select responses are
#      signed. With RequireSignedProxyMetadata=true (the endpoint default) an
#      unsigned control plane is rejected by every endpoint -- so a signed one
#      is the only useful one.
# It then prints (and pct-pulls to the Proxmox host) a "pinning bundle": the
# AuthToken, the SigningKeyId, and the public signing certificate, plus the
# exact endpoint config keys to paste them into.

TOOLKIT_VERSION="13.26.07.0.4"
APP_NAME="EndpointOps Proxy/Cache LXC"
DEFAULT_HOSTNAME="endpointops-proxy-cache"
DEFAULT_TEMPLATE_STORAGE="local"
DEFAULT_ROOTFS_STORAGE="local-lvm"
DEFAULT_MEMORY_MB="1024"
DEFAULT_SWAP_MB="512"
DEFAULT_CORES="2"
DEFAULT_DISK_SIZE="32"        # cache node wants headroom for the data plane
DEFAULT_MAX_SIZE_GB="20"      # control-plane cache accounting cap; must be < disk
DEFAULT_RETENTION_DAYS="30"
DEFAULT_BRIDGE="vmbr0"
DEFAULT_BIND_ADDRESS="auto-lan"
DEFAULT_PORT="8443"
DEFAULT_SITE="Default"
DEFAULT_REQUESTED_TEMPLATE_REGEX='debian-[0-9]+-standard_.*_amd64\.tar\.(zst|gz)$'
LOG_FILE="/tmp/endpointops-proxy-cache-lxc-$(date +%Y%m%d-%H%M%S).log"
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

validate_hostname() {
  local value="$1"
  [[ "$value" =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,62}$ ]] || fatal "Hostname must be 1-63 characters using letters, numbers, and hyphen; it cannot start with hyphen."
}

validate_ctid() {
  local value="$1"
  [[ "$value" =~ ^[0-9]+$ ]] || fatal "Container ID must be numeric."
  (( value >= 100 && value <= 999999999 )) || fatal "Container ID must be between 100 and 999999999."
  if pct status "$value" >/dev/null 2>&1; then
    fatal "Container ID $value already exists."
  fi
}

validate_port() {
  local value="$1" name="$2"
  [[ "$value" =~ ^[0-9]+$ ]] || fatal "$name must be numeric. Value: $value"
  (( value >= 1 && value <= 65535 )) || fatal "$name must be between 1 and 65535. Value: $value"
}

validate_int_range() {
  local value="$1" name="$2" min="$3" max="$4"
  [[ "$value" =~ ^[0-9]+$ ]] || fatal "$name must be numeric. Value: $value"
  (( value >= min && value <= max )) || fatal "$name must be between $min and $max. Value: $value"
}

validate_ip() {
  local value="$1" name="${2:-IP address}"
  python3 - "$value" "$name" <<'IPVALIDATE' || fatal "Invalid ${name}: ${value}"
import ipaddress, sys
ipaddress.ip_address(sys.argv[1])
IPVALIDATE
}

validate_ip_cidr() {
  local value="$1" name="${2:-IP/CIDR}"
  python3 - "$value" "$name" <<'IPVALIDATE' || fatal "Invalid ${name}: ${value}"
import ipaddress, sys
ipaddress.ip_interface(sys.argv[1])
IPVALIDATE
}

validate_bind() {
  local value="${1,,}"
  case "$value" in
    auto|auto-lan|lan) return 0 ;;
    localhost) return 0 ;;
    0.0.0.0) return 0 ;;
  esac
  validate_ip "$1" "bind address"
}

print_banner() {
  cat <<BANNER
${C_BOLD}${APP_NAME} helper v${TOOLKIT_VERSION}${C_RESET}

This helper is intended to run on a Proxmox VE host. It will:
  - download/select a Debian LXC template using pveam
  - create an unprivileged LXC container with pct
  - install the EndpointOps proxy/cache control plane inside it
  - generate a TLS certificate for the control plane
  - generate the RSA selection-signing key + a pinnable public certificate
  - print and pct-pull a pinning bundle (AuthToken + SigningKeyId + public cert)
  - optionally install Squid as a deny-by-default LAN forward-proxy data plane

Log file: $LOG_FILE
BANNER
}

require_proxmox_host() {
  if [[ "${EUID}" -ne 0 ]]; then
    fatal "Run on the Proxmox host as root, for example: bash $0"
  fi
  command -v pct >/dev/null 2>&1 || fatal "pct was not found. This script must run on a Proxmox VE host."
  command -v pveam >/dev/null 2>&1 || fatal "pveam was not found. This script must run on a Proxmox VE host."
  command -v pvesm >/dev/null 2>&1 || fatal "pvesm was not found. This script must run on a Proxmox VE host."
}

verify_sha256_if_provided() {
  local file="$1" expected="${2:-}"
  [[ -z "$expected" ]] && return 0
  local actual
  actual="$(sha256sum "$file" | awk '{print $1}')"
  [[ "${actual,,}" == "${expected,,}" ]] || fatal "SHA256 mismatch for $file. Expected $expected but got $actual"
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

# Locate a directory that contains LinuxProxyCache/ with both required files.
# Works whether this script is run from the repo root, from inside
# LinuxProxyCache/, from an extracted platform folder, or against a ZIP/URL.
proxy_cache_dir_ok() {
  local root="$1"
  [[ -f "$root/LinuxProxyCache/endpointops-proxy-cache-server.py" && -f "$root/LinuxProxyCache/install-endpointops-proxy-cache.sh" ]]
}

unpack_toolkit_zip() {
  local archive="$1" expected_sha="${2:-}" candidate
  [[ -f "$archive" ]] || fatal "Toolkit ZIP was not found: $archive"
  verify_sha256_if_provided "$archive" "$expected_sha"
  validate_toolkit_zip "$archive"
  TMP_DIR="${TMP_DIR:-$(mktemp -d)}"
  rm -rf "$TMP_DIR/extracted-toolkit"
  mkdir -p "$TMP_DIR/extracted-toolkit"
  unzip -q "$archive" -d "$TMP_DIR/extracted-toolkit"
  candidate="$(find "$TMP_DIR/extracted-toolkit" -maxdepth 3 -type f -path '*/LinuxProxyCache/endpointops-proxy-cache-server.py' -printf '%h\n' | sed 's#/LinuxProxyCache$##' | head -n 1)"
  [[ -n "$candidate" ]] && proxy_cache_dir_ok "$candidate" || fatal "Could not locate LinuxProxyCache files in ZIP: $archive"
  echo "$candidate"
}

find_toolkit_root() {
  local script_dir candidate archive source_input expected_sha
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  for candidate in \
    "$script_dir/.." \
    "$script_dir" \
    "$(pwd)" \
    "$(pwd)/EndpointOpsPlatform_v${TOOLKIT_VERSION}"; do
    if [[ -d "$candidate" ]] && proxy_cache_dir_ok "$candidate"; then
      (cd "$candidate" && pwd)
      return 0
    fi
  done

  for archive in \
    "$script_dir/../EndpointOpsPlatform_v${TOOLKIT_VERSION}.zip" \
    "$(pwd)/EndpointOpsPlatform_v${TOOLKIT_VERSION}.zip" \
    "$(pwd)"/EndpointOpsPlatform_v*.zip; do
    if [[ -f "$archive" ]]; then
      warn "Using toolkit ZIP: $archive"
      unpack_toolkit_zip "$archive"
      return 0
    fi
  done

  warn "Could not find LinuxProxyCache files near this script."
  source_input="$(ask "Enter local toolkit directory, local ZIP path, or HTTPS ZIP URL")"
  [[ -n "$source_input" ]] || fatal "A toolkit directory, ZIP path, or URL is required."
  if [[ "$source_input" =~ ^https:// ]]; then
    TMP_DIR="${TMP_DIR:-$(mktemp -d)}"
    archive="$TMP_DIR/EndpointOpsPlatform.zip"
    expected_sha="$(ask "Expected SHA256 for downloaded ZIP (strongly recommended; blank requires acknowledgement)" "")"
    if [[ -z "$expected_sha" ]]; then
      yes_no "Continue downloading/extracting without SHA256 verification" "N" || fatal "SHA256 verification is required unless explicitly acknowledged."
    fi
    info "Downloading toolkit ZIP from $source_input"
    curl -fL --proto '=https' --tlsv1.2 -o "$archive" "$source_input"
    unpack_toolkit_zip "$archive" "$expected_sha"
    return 0
  elif [[ -d "$source_input" ]] && proxy_cache_dir_ok "$source_input"; then
    (cd "$source_input" && pwd)
    return 0
  elif [[ -f "$source_input" ]]; then
    expected_sha="$(ask "Expected SHA256 for local ZIP, blank to skip verification" "")"
    unpack_toolkit_zip "$source_input" "$expected_sha"
    return 0
  fi
  fatal "Source was not found or did not contain LinuxProxyCache/: $source_input"
}

next_ctid() {
  if command -v pvesh >/dev/null 2>&1; then
    local next
    next="$(pvesh get /cluster/nextid 2>/dev/null || true)"
    if [[ "$next" =~ ^[0-9]+$ ]]; then echo "$next"; return 0; fi
  fi
  local id
  for id in $(seq 100 999); do
    if ! pct status "$id" >/dev/null 2>&1; then echo "$id"; return 0; fi
  done
  echo "100"
}

storage_exists() {
  local storage="$1"
  pvesm status 2>/dev/null | awk 'NR>1 {print $1}' | grep -Fxq "$storage"
}

print_storage() {
  local heading="$1" content_filter="${2:-}"
  echo "$heading"
  if [[ -n "$content_filter" ]]; then
    pvesm status -content "$content_filter" 2>/dev/null || pvesm status
  else
    pvesm status
  fi
}

select_template() {
  local storage="$1" template="${2:-}" available volume_id
  info "Refreshing Proxmox LXC template index..."
  pveam update >/dev/null
  if [[ -z "$template" ]]; then
    available="$(pveam available --section system | awk '{print $2}' | grep -E "$DEFAULT_REQUESTED_TEMPLATE_REGEX" | sort -V | tail -n 1 || true)"
    [[ -n "$available" ]] || fatal "Could not find a Debian standard amd64 template. Specify one manually with advanced setup."
    template="$available"
  fi
  volume_id="${storage}:vztmpl/${template}"
  if pvesm path "$volume_id" >/dev/null 2>&1; then
    info "Template already exists: $volume_id"
  else
    info "Downloading template $template to storage $storage..."
    if ! pveam download "$storage" "$template" >&2; then
      warn "pveam download returned non-zero. Checking whether template is now available anyway."
      pvesm path "$volume_id" >/dev/null 2>&1 || fatal "Template download failed: $volume_id"
    fi
  fi
  echo "$volume_id"
}

wait_for_container() {
  local ctid="$1" tries=60
  info "Waiting for container $ctid to accept pct exec..."
  while (( tries > 0 )); do
    if pct exec "$ctid" -- /bin/sh -lc 'echo ready >/dev/null' >/dev/null 2>&1; then
      success "Container $ctid is responding."; return 0
    fi
    sleep 2; tries=$((tries - 1))
  done
  fatal "Container $ctid did not become ready for pct exec."
}

install_container_dependencies() {
  local ctid="$1" install_squid="$2"
  local packages="python3 python3-cryptography openssl ca-certificates curl iproute2 openssh-server"
  [[ "$install_squid" == "yes" ]] && packages="$packages squid"
  info "Installing dependencies inside container $ctid: $packages"
  pct exec "$ctid" -- bash -lc "export DEBIAN_FRONTEND=noninteractive; apt-get update && apt-get install -y $packages"
}

enable_root_ssh() {
  local ctid="$1"
  info "Enabling root SSH login (password auth) inside container $ctid..."
  pct exec "$ctid" -- bash -lc '
    set -e
    mkdir -p /etc/ssh/sshd_config.d
    printf "PermitRootLogin yes\n" > /etc/ssh/sshd_config.d/99-endpointops-root-login.conf
    systemctl enable --now ssh 2>/dev/null || systemctl enable --now sshd
    systemctl reload ssh 2>/dev/null || systemctl restart ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || systemctl restart sshd
  '
  success "SSH is enabled with root password login inside container $ctid."
}

set_container_root_password() {
  local ctid="$1" password_file="$2"
  [[ -f "$password_file" ]] || fatal "Root password file was not found."
  info "Setting Debian root password inside container $ctid..."
  pct push "$ctid" "$password_file" "/root/.endpointops-root-password"
  pct exec "$ctid" -- chmod 0600 /root/.endpointops-root-password
  pct exec "$ctid" -- bash -lc 'set -euo pipefail; trap "rm -f /root/.endpointops-root-password" EXIT; pw="$(tr -d "\r\n" < /root/.endpointops-root-password)"; if [[ -z "$pw" ]]; then echo "Root password file was empty" >&2; exit 1; fi; printf "root:%s\n" "$pw" | chpasswd'
  success "Debian root password has been set for container console login."
}

push_proxy_cache() {
  local ctid="$1" toolkit_root="$2"
  TMP_DIR="${TMP_DIR:-$(mktemp -d)}"
  local archive="$TMP_DIR/endpointops-proxy-cache-src.tar.gz"
  info "Packaging LinuxProxyCache for container transfer..."
  proxy_cache_dir_ok "$toolkit_root" || fatal "Invalid toolkit root for transfer: $toolkit_root"
  tar -C "$toolkit_root/LinuxProxyCache" \
    --exclude='__pycache__' --exclude='*.pyc' --exclude='.git' \
    -czf "$archive" .
  pct push "$ctid" "$archive" "/root/endpointops-proxy-cache-src.tar.gz"
  pct exec "$ctid" -- bash -lc 'rm -rf /root/endpointops-proxy-cache-src && mkdir -p /root/endpointops-proxy-cache-src && tar -xzf /root/endpointops-proxy-cache-src.tar.gz -C /root/endpointops-proxy-cache-src'
}

install_proxy_cache_inside_container() {
  local ctid="$1" cache_dir="$2"
  info "Running the proxy/cache installer inside container $ctid..."
  # The base installer creates config.json (with a random AuthToken, fail-closed),
  # installs the systemd unit, and starts the service. post_configure() then
  # layers TLS + signing on top and rewrites the tunable fields.
  pct exec "$ctid" -- env CACHE_DIR="$cache_dir" bash -lc 'bash /root/endpointops-proxy-cache-src/install-endpointops-proxy-cache.sh'
}

write_post_config_script() {
  local path="$1"
  cat > "$path" <<'PY'
import ipaddress
import json
import os
import pathlib
import re
import secrets
import shutil
import socket
import subprocess
from datetime import datetime, timezone

CONFIG = pathlib.Path('/etc/endpointops-proxy-cache/config.json')
SECRETS_DIR = pathlib.Path('/etc/endpointops-proxy-cache/secrets')
TLS_CERT = SECRETS_DIR / 'proxy-cache-tls.crt'
TLS_KEY = SECRETS_DIR / 'proxy-cache-tls.key'
SIGN_KEY = SECRETS_DIR / 'proxy-selection-signing.key'
SIGN_CERT = SECRETS_DIR / 'proxy-selection-signing.pub.pem'
PIN_BUNDLE = pathlib.Path('/root/endpointops-proxy-cache-pinning.json')
SERVICE_USER = 'endpointops-cache'


def env(name, default=''):
    return os.environ.get(name, default)


def truthy(value, default=True):
    if value is None or value == '':
        return default
    return str(value).strip().lower() in {'1', 'true', 'yes', 'y', 'on'}


def load_json(path, default):
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding='utf-8'))


def run(cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def ensure_tls(bind_address, public_host):
    if TLS_CERT.exists() and TLS_KEY.exists():
        return
    host = socket.getfqdn() or socket.gethostname() or 'endpointops-proxy-cache'
    sans = ['DNS:localhost', f'DNS:{host}', 'IP:127.0.0.1']
    for candidate in (bind_address, public_host):
        candidate = (candidate or '').strip()
        if not candidate:
            continue
        try:
            ip = ipaddress.ip_address(candidate)
            if not ip.is_unspecified and str(ip) != '127.0.0.1':
                sans.append(f'IP:{ip}')
        except ValueError:
            if candidate not in {'localhost', '0.0.0.0'}:
                sans.append(f'DNS:{candidate}')
    run(['openssl', 'req', '-x509', '-nodes', '-newkey', 'rsa:3072', '-sha256', '-days', '825',
         '-subj', f'/CN={host}',
         '-addext', 'subjectAltName = ' + ','.join(dict.fromkeys(sans)),
         '-keyout', str(TLS_KEY), '-out', str(TLS_CERT)])


def ensure_signing(site):
    if SIGN_KEY.exists() and SIGN_CERT.exists():
        return
    cn = f'EndpointOps Proxy Selection Signing ({site})'
    # -x509 gives us a private key AND a self-signed certificate whose public
    # key matches it. The server signs /api/proxy/select with SIGN_KEY; every
    # endpoint verifies with the public key inside SIGN_CERT (which the operator
    # pins) plus the shared SigningKeyId. 5-year validity: this is a live key,
    # rotate by regenerating and re-pinning.
    run(['openssl', 'req', '-x509', '-nodes', '-newkey', 'rsa:3072', '-sha256', '-days', '1825',
         '-subj', f'/CN={cn}',
         '-keyout', str(SIGN_KEY), '-out', str(SIGN_CERT)])


def main():
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    cfg = load_json(CONFIG, {})

    site = env('EP_SITE', 'Default').strip() or 'Default'
    public_url = env('EP_PUBLIC_URL', '').strip()
    public_host = ''
    if public_url:
        m = re.match(r'^https?://([^/:]+)', public_url)
        if m:
            public_host = m.group(1)
    bind_address = env('EP_BIND_ADDRESS', '0.0.0.0').strip() or '0.0.0.0'

    ensure_tls(bind_address, public_host)
    ensure_signing(site)

    key_id = env('EP_SIGNING_KEY_ID', '').strip()
    if not key_id:
        slug = re.sub(r'[^A-Za-z0-9]+', '-', site).strip('-').lower() or 'default'
        key_id = f'endpointops-proxy-{slug}-v1'

    # Preserve the fail-closed AuthToken the base installer generated; only mint
    # one if it is somehow missing/empty.
    auth_token = str(cfg.get('AuthToken') or '').strip()
    if not auth_token:
        auth_token = secrets.token_hex(32)

    cfg.update({
        'Name': env('EP_NAME', 'EndpointOps-ProxyCache-01').strip() or 'EndpointOps-ProxyCache-01',
        'Site': site,
        'PublicUrl': public_url,
        'BindAddress': bind_address,
        'Port': int(env('EP_PORT', '8443') or '8443'),
        'CacheDirectory': env('EP_CACHE_DIR', '/var/cache/endpointops-proxy-cache').strip() or '/var/cache/endpointops-proxy-cache',
        'MaxSizeGB': int(env('EP_MAX_SIZE_GB', '20') or '20'),
        'RetentionDays': int(env('EP_RETENTION_DAYS', '30') or '30'),
        'DirectInternetFallback': truthy(env('EP_DIRECT_FALLBACK'), True),
        'AllowCrossSiteFallback': truthy(env('EP_CROSS_SITE_FALLBACK'), True),
        'MaxProxyLoadPercent': int(env('EP_MAX_LOAD_PCT', '85') or '85'),
        'RequireAuthToken': True,
        'AuthToken': auth_token,
        'TlsCertFile': str(TLS_CERT),
        'TlsKeyFile': str(TLS_KEY),
        'SigningKeyFile': str(SIGN_KEY),
        'SigningKeyId': key_id,
        'SelectionTtlSeconds': int(env('EP_SELECTION_TTL', '30') or '30'),
    })
    cfg.setdefault('ProxyServers', [])

    tmp = CONFIG.with_suffix('.json.tmp')
    tmp.write_text(json.dumps(cfg, indent=2) + '\n', encoding='utf-8')
    tmp.replace(CONFIG)

    # Lock down. The service runs as the unprivileged account the installer
    # created, so the secrets are owner-only for that account and unreadable to
    # everyone else; root keeps access regardless. The pinning bundle written
    # below stays root's, it is for the operator and the service never reads it.
    os.chmod(SECRETS_DIR, 0o700)
    for p in (SIGN_KEY, TLS_KEY):
        if p.exists():
            os.chmod(p, 0o600)
    for p in (SIGN_CERT, TLS_CERT):
        if p.exists():
            os.chmod(p, 0o644)
    os.chmod(CONFIG, 0o640)
    for p in (SECRETS_DIR, SIGN_KEY, SIGN_CERT, TLS_KEY, TLS_CERT, CONFIG):
        if p.exists():
            shutil.chown(p, SERVICE_USER, SERVICE_USER)

    signing_cert_pem = SIGN_CERT.read_text(encoding='utf-8')
    bundle = {
        'GeneratedAt': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        'Name': cfg['Name'],
        'Site': cfg['Site'],
        'PublicUrl': cfg['PublicUrl'],
        'Port': cfg['Port'],
        'AuthToken': auth_token,
        'SigningKeyId': key_id,
        'SigningPublicCertificatePem': signing_cert_pem,
        'EndpointConfigKeys': {
            'UpdateProxyCache.Security.AuthToken': auth_token,
            'UpdateProxyCache.Security.RequireSignedProxyMetadata': True,
            'UpdateProxyCache.Security.TrustedProxyMetadataSigningKeyIds': [key_id],
            'UpdateProxyCache.Security.TrustedProxyMetadataSigningCertificates': [signing_cert_pem],
        },
    }
    PIN_BUNDLE.write_text(json.dumps(bundle, indent=2) + '\n', encoding='utf-8')
    os.chmod(PIN_BUNDLE, 0o600)

    print('POST_CONFIG_OK key_id=' + key_id)


if __name__ == '__main__':
    main()
PY
}

post_configure() {
  local ctid="$1" name="$2" site="$3" public_url="$4" bind_address="$5" port="$6" cache_dir="$7" max_size_gb="$8" retention_days="$9" direct_fallback="${10}" cross_site="${11}" signing_key_id="${12}"
  local post_py="$TMP_DIR/ep-proxy-post-config.py"
  write_post_config_script "$post_py"
  pct push "$ctid" "$post_py" "/root/ep-proxy-post-config.py"
  info "Applying TLS + selection-signing + config inside container..."
  pct exec "$ctid" -- env \
    EP_NAME="$name" \
    EP_SITE="$site" \
    EP_PUBLIC_URL="$public_url" \
    EP_BIND_ADDRESS="$bind_address" \
    EP_PORT="$port" \
    EP_CACHE_DIR="$cache_dir" \
    EP_MAX_SIZE_GB="$max_size_gb" \
    EP_RETENTION_DAYS="$retention_days" \
    EP_DIRECT_FALLBACK="$direct_fallback" \
    EP_CROSS_SITE_FALLBACK="$cross_site" \
    EP_SIGNING_KEY_ID="$signing_key_id" \
    python3 /root/ep-proxy-post-config.py
  pct exec "$ctid" -- rm -f /root/ep-proxy-post-config.py
}

install_squid_data_plane() {
  local ctid="$1" client_cidr="$2" cache_dir="$3" max_size_gb="$4"
  # LAN-only ACL, deny everything else: not an open forward proxy. The operator still
  # tunes destination allowlists and any http-repo caching for their environment.
  info "Writing a deny-by-default Squid config restricted to $client_cidr..."
  local conf="$TMP_DIR/endpointops-squid.conf"
  cat > "$conf" <<SQUID
# EndpointOps proxy/cache data plane -- conservative starting config.
# Managed alongside the EndpointOps control plane. Tune destinations for
# your environment; this file intentionally denies anything not explicitly
# allowed. TLS is NOT intercepted: HTTPS is tunnelled via CONNECT and the
# endpoint remains responsible for vendor certificate/signature validation.
http_port 3128

acl endpointops_clients src $client_cidr
acl SSL_ports port 443
acl Safe_ports port 80
acl Safe_ports port 443
acl CONNECT method CONNECT

http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow endpointops_clients
http_access deny all

cache_dir ufs $cache_dir/squid $(( max_size_gb * 1024 )) 16 256
maximum_object_size 4096 MB
coredump_dir $cache_dir/squid
SQUID
  pct exec "$ctid" -- mkdir -p /etc/squid/conf.d "$cache_dir/squid"
  pct push "$ctid" "$conf" "/etc/squid/conf.d/endpointops.conf"
  pct exec "$ctid" -- bash -lc 'chown -R proxy:proxy '"$cache_dir"'/squid 2>/dev/null || true; systemctl enable --now squid && systemctl restart squid'
  success "Squid data plane installed (LAN-only, deny-by-default) on port 3128."
}

restart_service() {
  local ctid="$1"
  info "Restarting endpointops-proxy-cache.service inside container..."
  pct exec "$ctid" -- systemctl daemon-reload
  pct exec "$ctid" -- systemctl enable --now endpointops-proxy-cache.service
  sleep 2
  pct exec "$ctid" -- systemctl status endpointops-proxy-cache.service --no-pager || true
}

is_valid_nonloopback_ipv4() {
  local value="$1"
  python3 - "$value" <<'PYIP' >/dev/null 2>&1
import ipaddress, sys
try:
    ip = ipaddress.ip_address(sys.argv[1])
except ValueError:
    raise SystemExit(1)
if ip.version != 4 or ip.is_loopback or ip.is_unspecified or ip.is_multicast:
    raise SystemExit(1)
PYIP
}

first_valid_ipv4_from_text() {
  local token
  for token in $*; do
    token="${token%%/*}"; token="${token//[$'\r\n\t ']/}"
    if is_valid_nonloopback_ipv4 "$token"; then echo "$token"; return 0; fi
  done
  return 1
}

container_ipv4() {
  local ctid="$1" raw ip
  raw="$(pct exec "$ctid" -- bash -lc "ip -4 -o addr show scope global 2>/dev/null | awk '{print \$4}'" 2>/dev/null | tr -d '\r' || true)"
  ip="$(first_valid_ipv4_from_text $raw || true)"
  if [[ -n "$ip" ]]; then echo "$ip"; return 0; fi
  raw="$(pct exec "$ctid" -- bash -lc "hostname -I 2>/dev/null" 2>/dev/null | tr -d '\r' || true)"
  ip="$(first_valid_ipv4_from_text $raw || true)"
  if [[ -n "$ip" ]]; then echo "$ip"; return 0; fi
  return 1
}

wait_for_container_ipv4() {
  local ctid="$1" timeout_seconds="${2:-90}" elapsed=0 ip
  while (( elapsed < timeout_seconds )); do
    ip="$(container_ipv4 "$ctid")"
    if [[ -n "$ip" ]]; then echo "$ip"; return 0; fi
    sleep 2; elapsed=$((elapsed + 2))
  done
  return 1
}

resolve_bind_address() {
  local requested="$1" ctid="$2" ip_mode="${3:-dhcp}" static_ip_cidr="${4:-}" ip
  case "${requested,,}" in
    localhost) echo "127.0.0.1"; return 0 ;;
    auto|auto-lan|lan)
      if [[ "${ip_mode,,}" == "static" && -n "$static_ip_cidr" ]]; then
        echo "${static_ip_cidr%%/*}"; return 0
      fi
      ip="$(wait_for_container_ipv4 "$ctid" 90)" || fatal "Could not determine the container LAN IPv4. Choose a static IP or an explicit bind address."
      echo "$ip"; return 0 ;;
    *) echo "$requested"; return 0 ;;
  esac
}

main() {
  print_banner
  require_proxmox_host
  TMP_DIR="$(mktemp -d)"

  local toolkit_root
  toolkit_root="$(find_toolkit_root)" || fatal "Could not find LinuxProxyCache files."
  info "Using toolkit root: $toolkit_root"

  local setup_mode
  if yes_no "Use default LXC settings" "Y"; then setup_mode="default"; else setup_mode="advanced"; fi

  local suggested_ctid ctid hostname root_pw_file template_storage rootfs_storage memory swap cores disk bridge ip_mode ip_addr gw dns net0 template_name volume_id
  suggested_ctid="$(next_ctid)"
  ctid="$(ask "Container ID" "$suggested_ctid")"; validate_ctid "$ctid"
  hostname="$(ask "Container hostname" "$DEFAULT_HOSTNAME")"; validate_hostname "$hostname"

  root_pw_file="$TMP_DIR/lxc-root-password.txt"
  local root_pw1 root_pw2
  while true; do
    read -r -s -p "LXC Debian root password, minimum 12 characters: " root_pw1 || true; printf '\n' >&2
    read -r -s -p "Confirm LXC Debian root password: " root_pw2 || true; printf '\n' >&2
    [[ "$root_pw1" == "$root_pw2" ]] || { warn "Root passwords do not match."; continue; }
    [[ ${#root_pw1} -ge 12 ]] || { warn "Root password must be at least 12 characters."; continue; }
    umask 077; printf '%s\n' "$root_pw1" > "$root_pw_file"; umask 022
    root_pw1=""; root_pw2=""; break
  done

  if [[ "$setup_mode" == "advanced" ]]; then
    print_storage "Available template-capable storages:" "vztmpl" || true
    template_storage="$(ask "Template storage" "$DEFAULT_TEMPLATE_STORAGE")"
    storage_exists "$template_storage" || fatal "Storage not found: $template_storage"
    print_storage "Available rootdir-capable storages:" "rootdir" || true
    rootfs_storage="$(ask "Root filesystem storage" "$DEFAULT_ROOTFS_STORAGE")"
    storage_exists "$rootfs_storage" || fatal "Storage not found: $rootfs_storage"
    template_name="$(ask "LXC template name from pveam, or blank for latest Debian standard" "")"
    memory="$(ask "Memory MB" "$DEFAULT_MEMORY_MB")"; validate_int_range "$memory" "Memory MB" 512 262144
    swap="$(ask "Swap MB" "$DEFAULT_SWAP_MB")"; validate_int_range "$swap" "Swap MB" 0 262144
    cores="$(ask "CPU cores" "$DEFAULT_CORES")"; validate_int_range "$cores" "CPU cores" 1 256
    disk="$(ask "Root disk size GB" "$DEFAULT_DISK_SIZE")"; validate_int_range "$disk" "Root disk size GB" 8 8192
    bridge="$(ask "Network bridge" "$DEFAULT_BRIDGE")"
    ip_mode="$(ask "IP mode: dhcp or static" "dhcp")"
  else
    template_storage="$DEFAULT_TEMPLATE_STORAGE"; rootfs_storage="$DEFAULT_ROOTFS_STORAGE"
    if ! storage_exists "$rootfs_storage"; then
      warn "Default rootfs storage $rootfs_storage was not found."
      print_storage "Available storages:"
      rootfs_storage="$(ask "Root filesystem storage")"; storage_exists "$rootfs_storage" || fatal "Storage not found: $rootfs_storage"
    fi
    template_name=""; memory="$DEFAULT_MEMORY_MB"; swap="$DEFAULT_SWAP_MB"; cores="$DEFAULT_CORES"; disk="$DEFAULT_DISK_SIZE"; bridge="$DEFAULT_BRIDGE"; ip_mode="dhcp"
  fi

  if [[ "${ip_mode,,}" == "static" ]]; then
    ip_addr="$(ask "Static IPv4 with CIDR, for example 192.168.1.60/24")"; validate_ip_cidr "$ip_addr" "static IPv4/CIDR"
    gw="$(ask "Gateway IPv4")"; validate_ip "$gw" "gateway IPv4"
    net0="name=eth0,bridge=${bridge},ip=${ip_addr},gw=${gw}"
  else
    net0="name=eth0,bridge=${bridge},ip=dhcp"
  fi
  dns="$(ask "DNS server for container, blank to use Proxmox/default" "")"
  [[ -z "$dns" ]] || validate_ip "$dns" "DNS server"

  local name site public_url bind_address port max_size_gb retention_days direct_fallback cross_site signing_key_id install_squid client_cidr
  name="$(ask "Proxy/cache node display name" "EndpointOps-ProxyCache-01")"
  site="$(ask "Site name (endpoints prefer a same-site cache)" "$DEFAULT_SITE")"
  bind_address="$(ask "Control-plane bind address: auto-lan, 127.0.0.1, 0.0.0.0, or a specific IP" "$DEFAULT_BIND_ADDRESS")"; validate_bind "$bind_address"
  port="$(ask "Control-plane port" "$DEFAULT_PORT")"; validate_port "$port" "Control-plane port"
  if [[ "$bind_address" == "0.0.0.0" ]]; then
    warn "Binding to 0.0.0.0 exposes the control plane on all interfaces. It is token-authenticated and fails closed, but prefer auto-lan or a specific management IP."
  fi
  public_url="$(ask "Public URL endpoints will use to reach this node" "https://<node-ip>:${port}")"
  max_size_gb="$(ask "Cache accounting cap GB (must be smaller than the ${disk}G disk)" "$DEFAULT_MAX_SIZE_GB")"; validate_int_range "$max_size_gb" "Cache cap GB" 1 8192
  (( max_size_gb <= disk - 4 )) || fatal "Cache cap ($max_size_gb GB) must be at least 4 GB smaller than the root disk (${disk}G)."
  retention_days="$(ask "Cache retention days" "$DEFAULT_RETENTION_DAYS")"; validate_int_range "$retention_days" "Retention days" 1 3650
  if yes_no "Allow direct-to-vendor fallback when no healthy cache is available (recommended, fail-safe)" "Y"; then direct_fallback="yes"; else direct_fallback="no"; fi
  if yes_no "Allow cross-site fallback to another site's cache" "Y"; then cross_site="yes"; else cross_site="no"; fi
  signing_key_id="$(ask "Selection-signing KeyId (blank to auto-generate one per site)" "")"

  install_squid="no"; client_cidr=""
  if yes_no "Also install Squid as a deny-by-default LAN forward-proxy data plane" "N"; then
    install_squid="yes"
    client_cidr="$(ask "Client CIDR allowed to use the proxy, for example 192.168.1.0/24")"; validate_ip_cidr "$client_cidr" "client CIDR"
    warn "Squid will be installed with a LAN-only, deny-by-default config on port 3128. TLS is NOT intercepted; tune destination allowlists for your environment."
  fi

  local cache_dir="/var/cache/endpointops-proxy-cache"

  echo
  cat <<SUMMARY
Planned deployment:
  CTID:                 $ctid
  Hostname:             $hostname
  Rootfs storage/size:  $rootfs_storage / ${disk}G
  Memory/swap/cores:    ${memory}MB / ${swap}MB / $cores
  Network:              $net0
  Node name / site:     $name / $site
  Control-plane bind:   ${bind_address}:${port}
  Public URL:           $public_url
  Cache cap / retention:${max_size_gb}GB / ${retention_days} days
  Direct fallback:      $direct_fallback
  Cross-site fallback:  $cross_site
  Selection signing:    RSA key + pinnable cert will be generated (KeyId: ${signing_key_id:-auto})
  Squid data plane:     $install_squid$([[ "$install_squid" == "yes" ]] && echo " (clients: $client_cidr)")
SUMMARY
  echo
  yes_no "Create the LXC and install the proxy/cache now" "Y" || fatal "Cancelled by user."

  volume_id="$(select_template "$template_storage" "$template_name")"
  info "Creating unprivileged LXC container $ctid..."
  local create_args=("$ctid" "$volume_id" --hostname "$hostname" --cores "$cores" --memory "$memory" --swap "$swap" --rootfs "${rootfs_storage}:${disk}" --net0 "$net0" --unprivileged 1 --features nesting=1 --onboot 1 --ostype debian)
  [[ -n "$dns" ]] && create_args+=(--nameserver "$dns")
  pct create "${create_args[@]}"
  pct start "$ctid"
  wait_for_container "$ctid"
  set_container_root_password "$ctid" "$root_pw_file"
  install_container_dependencies "$ctid" "$install_squid"
  warn "Enabling SSH root login (password auth) inside the container so the main EndpointOps server's Core can provision/manage this node via its zero-CLI SSH-provisioning features. Anyone who obtains the container root password can now SSH in remotely, not just via 'pct enter'. To turn this off later, remove /etc/ssh/sshd_config.d/99-endpointops-root-login.conf inside the container and reload sshd."
  enable_root_ssh "$ctid"
  push_proxy_cache "$ctid" "$toolkit_root"
  install_proxy_cache_inside_container "$ctid" "$cache_dir"

  local resolved_bind
  resolved_bind="$(resolve_bind_address "$bind_address" "$ctid" "${ip_mode,,}" "${ip_addr:-}")"
  [[ "$resolved_bind" != "$bind_address" ]] && info "Resolved bind address '$bind_address' to '$resolved_bind'."

  # If the operator left the placeholder PublicUrl, fill in the resolved IP.
  if [[ "$public_url" == "https://<node-ip>:${port}" ]] && is_valid_nonloopback_ipv4 "$resolved_bind"; then
    public_url="https://${resolved_bind}:${port}"
    info "Set Public URL to $public_url"
  fi

  post_configure "$ctid" "$name" "$site" "$public_url" "$resolved_bind" "$port" "$cache_dir" "$max_size_gb" "$retention_days" "$direct_fallback" "$cross_site" "$signing_key_id"

  [[ "$install_squid" == "yes" ]] && install_squid_data_plane "$ctid" "$client_cidr" "$cache_dir" "$max_size_gb"

  restart_service "$ctid"

  # Pull the pinning bundle back to the Proxmox host for convenience.
  local host_bundle="/root/endpointops-proxy-cache-pinning-${ctid}.json"
  pct pull "$ctid" "/root/endpointops-proxy-cache-pinning.json" "$host_bundle" 2>/dev/null && chmod 0600 "$host_bundle" || host_bundle=""

  local ip
  ip="$(container_ipv4 "$ctid" || true)"
  [[ -z "$ip" ]] && is_valid_nonloopback_ipv4 "$resolved_bind" && ip="$resolved_bind"

  echo
  success "EndpointOps proxy/cache LXC deployment completed."
  echo "Container ID:   $ctid"
  echo "Container IP:   ${ip:-unknown}"
  echo "SSH:            root login (password) enabled at ${ip:-<container-ip>}:22 -- uses the same root password set for this container."
  echo "Control plane:  ${public_url}"
  echo "Health check:   curl -sk -H 'Authorization: Bearer <AuthToken>' ${public_url%/}/health"
  echo
  echo "== Pin these into every endpoint's UpdateProxyCache.Security =="
  echo "The full bundle (AuthToken + SigningKeyId + public signing certificate + exact"
  echo "endpoint config keys) is inside the container at:"
  echo "  /root/endpointops-proxy-cache-pinning.json"
  [[ -n "$host_bundle" ]] && echo "and was copied to this Proxmox host at:" && echo "  $host_bundle"
  echo
  echo "Without RequireSignedProxyMetadata pinning, endpoints (default: signed-required)"
  echo "reject every selection and fall back to direct/static behavior -- so pin the"
  echo "SigningKeyId + certificate before relying on this node for routing."
  echo
  echo "Manage container:  pct enter $ctid"
  echo "Service logs:      pct exec $ctid -- journalctl -u endpointops-proxy-cache.service -n 100 --no-pager"
  echo "Setup log:         $LOG_FILE"
}

main "$@"
