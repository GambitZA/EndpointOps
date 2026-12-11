#!/usr/bin/env bash
set -Eeuo pipefail

TOOLKIT_VERSION="$(python3 -c 'import json,sys;print(str(json.load(open(sys.argv[1])).get("Version","")).lstrip("v"))' "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../EndpointOps.manifest.json" 2>/dev/null || true)"
[[ -n "$TOOLKIT_VERSION" ]] || TOOLKIT_VERSION="unknown"
APP_NAME="EndpointOps Server LXC"
DEFAULT_HOSTNAME="endpointops"
DEFAULT_TEMPLATE_STORAGE="local"
DEFAULT_ROOTFS_STORAGE="local-lvm"
DEFAULT_MEMORY_MB="2048"
DEFAULT_SWAP_MB="512"
DEFAULT_CORES="2"
DEFAULT_DISK_SIZE="16"
DEFAULT_BRIDGE="vmbr0"
DEFAULT_BIND_ADDRESS="auto-lan"
DEFAULT_CONFIGURATOR_PORT="4431"
# DEPRECATED: no listener is started on this port. Still written into the
# generated config so its shape matches the template.
DEFAULT_DASHBOARD_PORT="4432"
DEFAULT_REQUESTED_TEMPLATE_REGEX='debian-[0-9]+-standard_.*_amd64\.tar\.(zst|gz)$'
LOG_FILE="/tmp/endpointops-proxmox-lxc-$(date +%Y%m%d-%H%M%S).log"
TMP_DIR=""
# Extra temp dirs (e.g. push_toolkit()'s packaging dir) register here so
# cleanup() removes them.
TMP_DIRS_TO_CLEAN=()

# Must run BEFORE the exec below: afterwards stdout is a pipe to tee, so -t 1
# would never be true.
if [[ -t 1 ]]; then
  C_RESET='\033[0m'; C_BOLD='\033[1m'; C_DIM='\033[2m'
  C_RED='\033[0;31m'; C_GREEN='\033[0;32m'; C_YELLOW='\033[0;33m'; C_CYAN='\033[0;36m'
  C_BGREEN='\033[1;32m'; C_BYELLOW='\033[1;33m'; C_BRED='\033[1;31m'; C_BCYAN='\033[1;36m'
else
  C_RESET=''; C_BOLD=''; C_DIM=''; C_RED=''; C_GREEN=''; C_YELLOW=''; C_CYAN=''; C_BGREEN=''; C_BYELLOW=''; C_BRED=''; C_BCYAN=''
fi

exec > >(tee -a "$LOG_FILE") 2>&1

WHIPTAIL_BACKTITLE="EndpointOps Server LXC Helper v${TOOLKIT_VERSION}"

GLYPH_CHECK=$'\xe2\x9c\x93'
GLYPH_CROSS=$'\xe2\x9c\x97'
GLYPH_ARROW=$'\xe2\x9e\x9c'
GLYPH_BULLET=$'\xe2\x80\xa2'
ICON_OK="${C_BGREEN}${GLYPH_CHECK}${C_RESET}"
ICON_INFO="${C_BCYAN}${GLYPH_ARROW}${C_RESET}"
ICON_WARN="${C_BYELLOW}!${C_RESET}"
ICON_ERR="${C_BRED}${GLYPH_CROSS}${C_RESET}"

cleanup() {
  if [[ -n "${TMP_DIR:-}" && -d "$TMP_DIR" ]]; then
    rm -rf "$TMP_DIR"
  fi
  local d
  for d in "${TMP_DIRS_TO_CLEAN[@]}"; do
    [[ -n "$d" && -d "$d" ]] && rm -rf "$d"
  done
}
trap cleanup EXIT
trap 'echo -e " ${ICON_ERR} ${C_RED}setup failed at line $LINENO. Log: $LOG_FILE${C_RESET}" >&2' ERR

info() { echo -e " ${ICON_INFO} $*" >&2; }
success() { echo -e " ${ICON_OK} ${C_GREEN}$*${C_RESET}" >&2; }
warn() { echo -e " ${ICON_WARN} ${C_YELLOW}$*${C_RESET}" >&2; }
fatal() { echo -e " ${ICON_ERR} ${C_RED}$*${C_RESET}" >&2; exit 1; }
step() { echo -e "\n${C_BOLD}${C_CYAN}==>${C_RESET} ${C_BOLD}$*${C_RESET}" >&2; }

ask() {
  local prompt="$1" default="${2:-}" answer
  answer="$(whiptail --backtitle "$WHIPTAIL_BACKTITLE" --title "EndpointOps Setup" --inputbox "$prompt" 11 74 "$default" 3>&1 1>&2 2>&3)" || fatal "Cancelled by user."
  echo "$answer"
}

ask_secret() {
  local prompt="$1" answer
  answer="$(whiptail --backtitle "$WHIPTAIL_BACKTITLE" --title "EndpointOps Setup" --passwordbox "$prompt" 11 74 3>&1 1>&2 2>&3)" || fatal "Cancelled by user."
  echo "$answer"
}

# Returns 0 for Yes, 1 for No (also for Cancel/ESC).
yes_no() {
  local prompt="$1" default="${2:-Y}" extra_args=()
  case "${default^^}" in
    Y|YES) ;;
    *) extra_args+=(--defaultno) ;;
  esac
  whiptail --backtitle "$WHIPTAIL_BACKTITLE" --title "EndpointOps Setup" "${extra_args[@]}" --yesno "$prompt" 12 74
}

choose_setup_mode() {
  local choice
  choice="$(whiptail --backtitle "$WHIPTAIL_BACKTITLE" --title "EndpointOps Server LXC" --menu \
    "Choose an option:\nUse Arrow keys to navigate, ENTER to select." 14 70 2 \
    "Default Install" "Recommended defaults, minimal prompts" \
    "Advanced Install" "Customize storage, resources, and network" \
    3>&1 1>&2 2>&3)" || fatal "Cancelled by user."
  case "$choice" in
    "Default Install") echo "default" ;;
    "Advanced Install") echo "advanced" ;;
    *) fatal "Unexpected setup mode selection: $choice" ;;
  esac
}

# Cosmetic: EndpointOps only creates unprivileged containers (--unprivileged 1
# in main()). Picking Privileged shows a note explaining it is not honored.
choose_container_type() {
  local choice
  choice="$(whiptail --backtitle "$WHIPTAIL_BACKTITLE" --title "CONTAINER TYPE" --radiolist \
    "Choose container type:\nUse SPACE to select, ENTER to confirm." 12 62 2 \
    "1" "Unprivileged (recommended)" ON \
    "0" "Privileged" OFF \
    3>&1 1>&2 2>&3)" || fatal "Cancelled by user."
  if [[ "$choice" == "0" ]]; then
    whiptail --backtitle "$WHIPTAIL_BACKTITLE" --title "Not supported" --msgbox \
      "EndpointOps only supports unprivileged containers (they give much stronger isolation from the Proxmox host). This container will be created unprivileged regardless of this selection." 10 70
  fi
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
  esac
  validate_ip "$1" "bind address"
}

print_banner() {
  echo -e "${C_BCYAN}"
  cat <<'ASCII'
 _____           _             _       _    ___
| ____|_ __   __| |_ __   ___ (_)_ __ | |_ / _ \ _ __  ___
|  _| | '_ \ / _` | '_ \ / _ \| | '_ \| __| | | | '_ \/ __|
| |___| | | | (_| | |_) | (_) | | | | | |_| |_| | |_) \__ \
|_____|_| |_|\__,_| .__/ \___/|_|_| |_|\__|\___/| .__/|___/
                  |_|                           |_|
ASCII
  echo -e "${C_RESET}"
  echo -e "  ${C_DIM}Proxmox VE LXC deployment helper${C_RESET}  ${C_BOLD}v${TOOLKIT_VERSION}${C_RESET}"
  echo
  echo -e "  This helper will:"
  echo -e "    ${C_CYAN}${GLYPH_BULLET}${C_RESET} download/select a Debian LXC template using pveam"
  echo -e "    ${C_CYAN}${GLYPH_BULLET}${C_RESET} create an unprivileged LXC container with pct"
  echo -e "    ${C_CYAN}${GLYPH_BULLET}${C_RESET} install Linux application dependencies inside the container"
  echo -e "    ${C_CYAN}${GLYPH_BULLET}${C_RESET} copy this EndpointOps Platform into the container"
  echo -e "    ${C_CYAN}${GLYPH_BULLET}${C_RESET} install and start endpointops-webapp.service inside the container"
  echo
  echo -e "  ${C_DIM}Log file: $LOG_FILE${C_RESET}"
  echo
}

require_proxmox_host() {
  if [[ "${EUID}" -ne 0 ]]; then
    fatal "Run on the Proxmox host as root, for example: bash $0"
  fi
  command -v pct >/dev/null 2>&1 || fatal "pct was not found. This script must run on a Proxmox VE host."
  command -v pveam >/dev/null 2>&1 || fatal "pveam was not found. This script must run on a Proxmox VE host."
  command -v pvesm >/dev/null 2>&1 || fatal "pvesm was not found. This script must run on a Proxmox VE host."
  ensure_whiptail
}

ensure_whiptail() {
  if command -v whiptail >/dev/null 2>&1; then
    return 0
  fi
  info "Installing whiptail (needed for the interactive setup dialogs)..."
  apt-get update -qq && apt-get install -y -qq whiptail >/dev/null
  command -v whiptail >/dev/null 2>&1 || fatal "Could not install whiptail. Install it manually (apt-get install whiptail) and re-run."
}

verify_sha256_if_provided() {
  local file="$1" expected="${2:-}"
  if [[ -z "$expected" ]]; then
    return 0
  fi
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

unpack_toolkit_zip() {
  local archive="$1" expected_sha="${2:-}" candidate
  [[ -f "$archive" ]] || fatal "Toolkit ZIP was not found: $archive"
  verify_sha256_if_provided "$archive" "$expected_sha"
  validate_toolkit_zip "$archive"
  TMP_DIR="${TMP_DIR:-$(mktemp -d)}"
  rm -rf "$TMP_DIR/extracted-toolkit"
  mkdir -p "$TMP_DIR/extracted-toolkit"
  unzip -q "$archive" -d "$TMP_DIR/extracted-toolkit"
  candidate="$(find "$TMP_DIR/extracted-toolkit" -maxdepth 3 -type f -path '*/Server/EndpointOpsServer.py' -printf '%h\n' | sed 's#/Server$##' | head -n 1)"
  [[ -n "$candidate" && -f "$candidate/Server/install-endpointops-server.sh" ]] || fatal "Could not locate EndpointOps Platform files in ZIP: $archive"
  assert_toolkit_version "$candidate"
  echo "$candidate"
}

find_toolkit_root() {
  local script_dir candidate archive source_input expected_sha
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  for candidate in \
    "$script_dir" \
    "$script_dir/EndpointOpsPlatform_v${TOOLKIT_VERSION}" \
    "$(pwd)" \
    "$(pwd)/EndpointOpsPlatform_v${TOOLKIT_VERSION}"; do
    if [[ -f "$candidate/Server/EndpointOpsServer.py" && -f "$candidate/Server/install-endpointops-server.sh" ]]; then
      assert_toolkit_version "$candidate"
      echo "$candidate"
      return 0
    fi
  done

  for archive in \
    "$script_dir/EndpointOpsPlatform_v${TOOLKIT_VERSION}.zip" \
    "$(pwd)/EndpointOpsPlatform_v${TOOLKIT_VERSION}.zip" \
    "$script_dir"/EndpointOpsPlatform_v*.zip \
    "$(pwd)"/EndpointOpsPlatform_v*.zip; do
    if [[ -f "$archive" ]]; then
      warn "Using toolkit ZIP: $archive"
      unpack_toolkit_zip "$archive"
      return 0
    fi
  done

  warn "Could not find an extracted toolkit folder or same-folder toolkit ZIP."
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
  elif [[ -d "$source_input" ]]; then
    if [[ -f "$source_input/Server/EndpointOpsServer.py" && -f "$source_input/Server/install-endpointops-server.sh" ]]; then
      assert_toolkit_version "$source_input"
      echo "$(cd "$source_input" && pwd)"
      return 0
    fi
    fatal "Directory does not look like an EndpointOps Platform root: $source_input"
  elif [[ -f "$source_input" ]]; then
    expected_sha="$(ask "Expected SHA256 for local ZIP, blank to skip verification" "")"
    unpack_toolkit_zip "$source_input" "$expected_sha"
    return 0
  fi
  fatal "Source was not found or unsupported: $source_input"
}


next_ctid() {
  if command -v pvesh >/dev/null 2>&1; then
    local next
    next="$(pvesh get /cluster/nextid 2>/dev/null || true)"
    if [[ "$next" =~ ^[0-9]+$ ]]; then
      echo "$next"
      return 0
    fi
  fi
  local id
  for id in $(seq 100 999); do
    if ! pct status "$id" >/dev/null 2>&1; then
      echo "$id"
      return 0
    fi
  done
  echo "100"
}

storage_exists() {
  local storage="$1"
  pvesm status 2>/dev/null | awk 'NR>1 {print $1}' | grep -Fxq "$storage"
}

print_storage() {
  local heading="$1" content_filter="${2:-}" body
  if [[ -n "$content_filter" ]]; then
    body="$(pvesm status -content "$content_filter" 2>/dev/null || pvesm status)"
  else
    body="$(pvesm status)"
  fi
  whiptail --backtitle "$WHIPTAIL_BACKTITLE" --title "$heading" --msgbox "$body" 20 78
}

template_file_exists() {
  local volume_id="$1" resolved_path
  resolved_path="$(pvesm path "$volume_id" 2>/dev/null)" || return 1
  [[ -n "$resolved_path" && -f "$resolved_path" ]]
}

select_template() {
  local storage="$1" template="${2:-}" available downloaded volume_id
  info "Refreshing Proxmox LXC template index..."
  pveam update >/dev/null
  if [[ -z "$template" ]]; then
    available="$(pveam available --section system | awk '{print $2}' | grep -E "$DEFAULT_REQUESTED_TEMPLATE_REGEX" | sort -V | tail -n 1 || true)"
    if [[ -z "$available" ]]; then
      fatal "Could not find a Debian standard amd64 template in pveam available output. Specify one manually with advanced setup."
    fi
    template="$available"
  fi
  volume_id="${storage}:vztmpl/${template}"
  if template_file_exists "$volume_id"; then
    info "Template already exists: $volume_id"
  else
    info "Downloading template $template to storage $storage..."
    if ! pveam download "$storage" "$template" >&2; then
      warn "pveam download returned non-zero. Checking whether template is now available anyway."
    fi
    template_file_exists "$volume_id" || fatal "Template download failed: $volume_id"
  fi
  echo "$volume_id"
}

wait_for_container() {
  local ctid="$1" tries=60
  info "Waiting for container $ctid to accept pct exec..."
  while (( tries > 0 )); do
    if pct exec "$ctid" -- /bin/sh -lc 'echo ready >/dev/null' >/dev/null 2>&1; then
      success "Container $ctid is responding."
      return 0
    fi
    sleep 2
    tries=$((tries - 1))
  done
  fatal "Container $ctid did not become ready for pct exec."
}

install_container_dependencies() {
  local ctid="$1" install_ldap="$2"
  # git and gnupg are required by endpointops-toolkit-update.sh's --git-ref path
  # (verified update): git to clone/fetch, gpg to verify the signed release tag.
  local packages="python3 python3-pip unzip rsync curl ca-certificates openssl iproute2 openssh-server git gnupg"
  if [[ "$install_ldap" == "yes" ]]; then
    packages="$packages ldap-utils"
  fi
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

push_toolkit() {
  local ctid="$1" toolkit_root="$2"
  # Function-local temp dir registered in TMP_DIRS_TO_CLEAN, which the global
  # cleanup() EXIT trap removes. A RETURN trap would not be function-scoped in
  # bash and would not fire on the fatal() exit path.
  local pkg_tmp_dir
  pkg_tmp_dir="$(mktemp -d)"
  TMP_DIRS_TO_CLEAN+=("$pkg_tmp_dir")
  local archive="$pkg_tmp_dir/EndpointOpsPlatform_v${TOOLKIT_VERSION}.tar.gz"
  info "Packaging toolkit for container transfer..."
  [[ -d "$toolkit_root" && -f "$toolkit_root/Server/install-endpointops-server.sh" ]] || fatal "Invalid toolkit root for container transfer: $toolkit_root"
  tar -C "$toolkit_root" \
    --exclude='__pycache__' \
    --exclude='*.pyc' \
    --exclude='*.zip' \
    --exclude='.git' \
    -czf "$archive" .
  info "Copying toolkit into container $ctid..."
  pct push "$ctid" "$archive" "/root/EndpointOpsPlatform_v${TOOLKIT_VERSION}.tar.gz"
  pct exec "$ctid" -- bash -lc "rm -rf /root/EndpointOpsPlatform && mkdir -p /root/EndpointOpsPlatform && tar -xzf /root/EndpointOpsPlatform_v${TOOLKIT_VERSION}.tar.gz -C /root/EndpointOpsPlatform"
}

install_webapp_inside_container() {
  local ctid="$1" allow_web_dep_update="${2:-no}"
  local enable_flag="0"
  [[ "$allow_web_dep_update" == "yes" ]] && enable_flag="1"
  info "Installing EndpointOps web app inside container $ctid..."
  pct exec "$ctid" -- env ENABLE_DEPENDENCY_BROKER="$enable_flag" ENABLE_SYSTEM_MAINTENANCE="$enable_flag" bash -lc 'APP_ROOT=/opt/endpointops-app CONFIG_DIR=/etc/endpointops DATA_DIR=/var/lib/endpointops-app LOG_DIR=/var/log/endpointops-app ENABLE_DEPENDENCY_BROKER="$ENABLE_DEPENDENCY_BROKER" ENABLE_SYSTEM_MAINTENANCE="$ENABLE_SYSTEM_MAINTENANCE" bash /root/EndpointOpsPlatform/Server/install-endpointops-server.sh'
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

write_post_config_script() {
  local path="$1"
  cat > "$path" <<'PY'
import base64
import hashlib
import json
import mimetypes
import os
import pathlib
import pwd
import grp
import secrets
import shutil
import subprocess
import socket
import ipaddress
from datetime import datetime, timezone

CONFIG_PATH = pathlib.Path('/etc/endpointops/EndpointOps.config.json')
DATA_DIR = pathlib.Path('/var/lib/endpointops-app')
ASSET_DIR = DATA_DIR / 'assets'
AUTH_DIR = DATA_DIR / 'auth'
USERS_FILE = AUTH_DIR / 'users.json'
PASSWORD_FILE = pathlib.Path('/root/eu-admin-password.txt')
LOGO_FILE = pathlib.Path('/root/eu-client-logo-upload')
CERT_DIR = pathlib.Path('/etc/endpointops/secrets')
CERT_FILE = CERT_DIR / 'webapp.crt'
KEY_FILE = CERT_DIR / 'webapp.key'

def truthy(value, default=False):
    if value is None:
        return default
    return str(value).strip().lower() in {'1','true','yes','y','on'}

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    iterations = 260000
    digest = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
    return f'pbkdf2_sha256${iterations}${b64url(salt)}${b64url(digest)}'

def ensure_tls_certificate(bind_address: str):
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    host_name = socket.getfqdn() or socket.gethostname() or 'endpointops'
    sans = ['DNS:localhost', f'DNS:{host_name}', 'IP:127.0.0.1']
    try:
        ip = ipaddress.ip_address(bind_address)
        if not ip.is_unspecified and str(ip) != '127.0.0.1':
            sans.append(f'IP:{ip}')
    except ValueError:
        if bind_address and bind_address not in {'localhost', '0.0.0.0'}:
            sans.append(f'DNS:{bind_address}')
    subprocess.run([
        'openssl', 'req', '-x509', '-nodes', '-newkey', 'rsa:3072', '-sha256', '-days', '825',
        '-subj', f'/CN={host_name}',
        '-addext', 'subjectAltName = ' + ','.join(sans),
        '-keyout', str(KEY_FILE), '-out', str(CERT_FILE)
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        gid = grp.getgrnam('endpointops').gr_gid
        os.chown(CERT_DIR, 0, gid); os.chown(CERT_FILE, 0, gid); os.chown(KEY_FILE, 0, gid)
    except Exception:
        pass
    os.chmod(CERT_DIR, 0o770); os.chmod(CERT_FILE, 0o644); os.chmod(KEY_FILE, 0o640)

def load_json(path, default):
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding='utf-8'))

def write_json(path, data, mode=0o640):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
    os.chmod(tmp, mode)
    tmp.replace(path)

cfg = load_json(CONFIG_PATH, {})

cfg.setdefault('SchemaVersion', os.environ.get('EU_VERSION',''))
cfg['SchemaVersion'] = os.environ.get('EU_VERSION','')
cfg.setdefault('WebServer', {})
cfg['WebServer']['Enabled'] = True
cfg['WebServer']['BindAddress'] = os.environ.get('EU_BIND_ADDRESS', '0.0.0.0')
cfg['WebServer']['BindAddressMode'] = os.environ.get('EU_BIND_ADDRESS_MODE', 'static')
cfg['WebServer']['ConfiguratorPort'] = int(os.environ.get('EU_CONFIGURATOR_PORT', '4431'))
cfg['WebServer']['DashboardPort'] = int(os.environ.get('EU_DASHBOARD_PORT', '4432'))
cfg['WebServer']['ConfigPath'] = str(CONFIG_PATH)
cfg['WebServer']['DataDir'] = str(DATA_DIR)
cfg['WebServer']['LogDir'] = '/var/log/endpointops-app'
cfg['WebServer']['AssetDir'] = str(ASSET_DIR)
ensure_tls_certificate(cfg['WebServer']['BindAddress'])
cfg['WebServer']['TlsEnabled'] = True
cfg['WebServer']['TlsCertFile'] = str(CERT_FILE)
cfg['WebServer']['TlsKeyFile'] = str(KEY_FILE)
cfg['WebServer']['TlsManagedSelfSigned'] = True
cfg['WebServer']['TlsSelfSignedDays'] = 825

cfg.setdefault('Dashboard', {})
cfg['Dashboard']['Enabled'] = True
cfg['Dashboard']['EndpointStatusDirs'] = [str(DATA_DIR / 'endpoint-status'), '/var/lib/endpointops/logs']
cfg['Dashboard']['ReportOutputDir'] = str(DATA_DIR / 'reports')

cfg.setdefault('Branding', {})
org = os.environ.get('EU_ORG_NAME','').strip()
if org:
    cfg['Branding']['ClientName'] = org
    cfg['Branding']['OrganizationName'] = org

if LOGO_FILE.exists() and LOGO_FILE.is_file():
    ASSET_DIR.mkdir(parents=True, exist_ok=True)
    ext = pathlib.Path(os.environ.get('EU_LOGO_NAME','client-logo.png')).suffix.lower()
    if ext not in {'.png','.jpg','.jpeg','.gif'}:
        ext = '.png'
    dest = ASSET_DIR / ('client-logo' + ext)
    shutil.copyfile(LOGO_FILE, dest)
    os.chmod(dest, 0o640)
    cfg['Branding']['Enabled'] = True
    cfg['Branding']['LogoPath'] = str(dest)
    cfg['Branding']['LogoUrl'] = '/assets/' + dest.name
    if truthy(os.environ.get('EU_EMBED_LOGO'), False) and dest.stat().st_size <= 1048576:
        mime = mimetypes.guess_type(dest.name)[0] or 'image/png'
        cfg['Branding']['LogoDataUri'] = 'data:' + mime + ';base64,' + base64.b64encode(dest.read_bytes()).decode('ascii')

AUTH_DIR.mkdir(parents=True, exist_ok=True)
cfg.setdefault('Authentication', {})
cfg.setdefault('LocalAccounts', {})
cfg.setdefault('Ldap', {})
cfg.setdefault('Sso', {})
cfg['Authentication']['SessionSecretFile'] = str(AUTH_DIR / 'session-secret.key')
cfg['Authentication']['CookieSecure'] = True
cfg['LocalAccounts']['UsersFile'] = str(USERS_FILE)

enable_auth = truthy(os.environ.get('EU_ENABLE_AUTH'), False)
cfg['Authentication']['Enabled'] = enable_auth
cfg['LocalAccounts']['Enabled'] = enable_auth or truthy(os.environ.get('EU_ENABLE_LOCAL_ACCOUNTS'), False)
deployment_mode = os.environ.get('EU_DEPLOYMENT_MODE', 'Enterprise').strip().lower()
if deployment_mode not in {'enterprise', 'standard'}:
    raise SystemExit('Deployment mode must be Enterprise or Standard.')
is_standard = deployment_mode == 'standard'
cfg['Ldap']['Enabled'] = (not is_standard) and truthy(os.environ.get('EU_ENABLE_LDAP'), False)
cfg['Sso']['Enabled'] = (not is_standard) and truthy(os.environ.get('EU_ENABLE_OIDC'), False)

if enable_auth and PASSWORD_FILE.exists():
    username = os.environ.get('EU_ADMIN_USER','admin').strip() or 'admin'
    password = PASSWORD_FILE.read_text(encoding='utf-8').strip()
    if len(password) < 12:
        raise SystemExit('Admin password must be at least 12 characters.')
    users = load_json(USERS_FILE, {'Users': []})
    existing = [u for u in users.get('Users', []) if str(u.get('Username','')).lower() != username.lower()]
    existing.append({
        'Username': username,
        'PasswordHash': hash_password(password),
        'Roles': ['admin'],
        'UpdatedAt': datetime.now(timezone.utc).isoformat().replace('+00:00','Z')
    })
    write_json(USERS_FILE, {'Users': existing}, 0o600)

cfg.setdefault('Dependencies', {})
cfg['Dependencies']['AllowWebUpdate'] = truthy(os.environ.get('EU_ALLOW_WEB_DEP_UPDATE'), False)
cfg['Dependencies']['LastReportPath'] = str(DATA_DIR / 'dependency-update-last.json')
cfg['Dependencies'].setdefault('PrivilegedHelper', '/usr/local/sbin/endpointops-privileged-helper')
cfg['Dependencies'].setdefault('RequireWebUpdateConfirmation', False)
cfg['Dependencies']['RequestQueueDir'] = str(DATA_DIR / 'dependency-requests')
cfg['Dependencies']['EnableFile'] = '/etc/endpointops-privileged/dependency-update.enabled'
cfg['Dependencies']['StatePath'] = str(DATA_DIR / 'dependency-update-state.json')
cfg['Dependencies'].setdefault('MaxTimeoutSeconds', 1800)
cfg['Dependencies'].setdefault('CooldownSeconds', 900)
cfg['Dependencies'].setdefault('ReportOwner', 'endpointops')
cfg['Dependencies'].setdefault('ReportGroup', 'endpointops')
cfg['Dependencies'].setdefault('TryStartBrokerService', True)

system_enabled = truthy(os.environ.get('EU_ALLOW_WEB_DEP_UPDATE'), False)
cfg.setdefault('SystemUpdate', {})
cfg['SystemUpdate'].update({
    'Enabled': system_enabled,
    'AllowWebUpdate': system_enabled,
    'PackageManager': 'auto',
    'TimeoutSeconds': 1800,
    'MaxTimeoutSeconds': 7200,
    'CooldownSeconds': 900,
    'RequestQueueDir': str(DATA_DIR / 'dependency-requests'),
    'UploadDir': str(DATA_DIR / 'system-update-uploads'),
    'LastReportPath': str(DATA_DIR / 'system-update-last.json'),
    'StatePath': str(DATA_DIR / 'system-update-state.json'),
    'EnableFile': '/etc/endpointops-privileged/dependency-update.enabled',
    'TryStartBrokerService': True,
    'RebootPolicy': 'ReportOnly',
})

enable_standard = is_standard
cfg.setdefault('Deployment', {})
cfg['Deployment']['Mode'] = 'Standard' if enable_standard else 'Enterprise'
cfg['Deployment']['AllowedModes'] = ['Enterprise', 'Standard']
cfg['Deployment']['EnableStandardFeatures'] = enable_standard
cfg['Deployment'].setdefault('DefaultEndpointGroup', 'Default Standard')
cfg.setdefault('AgentApi', {})
cfg['AgentApi']['Enabled'] = enable_standard
cfg['AgentApi'].setdefault('BasePath', '/api/agent')
cfg['AgentApi'].setdefault('RequireHttps', True)
cfg['AgentApi'].setdefault('CheckInIntervalMinutes', 60)
cfg['AgentApi'].setdefault('EnrollmentTokenHours', 24)
cfg['AgentApi'].setdefault('DefaultMaxUses', 10)
cfg['AgentApi']['TokensFile'] = str(DATA_DIR / 'standard' / 'enrollment-tokens.json')
cfg['AgentApi']['EndpointsFile'] = str(DATA_DIR / 'standard' / 'endpoints.json')
cfg['AgentApi']['JobsFile'] = str(DATA_DIR / 'standard' / 'jobs.json')
cfg['AgentApi']['ReportsDir'] = str(DATA_DIR / 'endpoint-status' / 'standard')
cfg['AgentApi']['MaxReportBytes'] = 16777216
cfg.setdefault('Repository', {})
cfg['Repository']['Enabled'] = enable_standard
cfg['Repository']['Path'] = str(DATA_DIR / 'repository')
cfg['Repository']['AllowPackageDownload'] = enable_standard
cfg['Repository']['WindowsPath'] = str(DATA_DIR / 'repository' / 'windows')
cfg['Repository']['LinuxPath'] = str(DATA_DIR / 'repository' / 'linux')
cfg['Repository']['ManifestPath'] = str(DATA_DIR / 'repository' / 'repository-manifest.json')
cfg.setdefault('StandardDeployment', {})
cfg['StandardDeployment']['Enabled'] = enable_standard
cfg['StandardDeployment'].setdefault('PreferredMode', 'PullAgent')
cfg['StandardDeployment'].setdefault('AllowPushWizard', False)
cfg['StandardDeployment'].setdefault('StorePushCredentials', False)
cfg['StandardDeployment']['EnrollmentPackageOutputDir'] = str(DATA_DIR / 'enrollment-packages')
cfg['StandardDeployment'].setdefault('WindowsAgentInstallRoot', 'C:\\ProgramData\\EndpointOpsStandard')
cfg['StandardDeployment'].setdefault('LinuxAgentInstallRoot', '/opt/endpointops-standard-agent')
cfg['StandardDeployment'].setdefault('MacOSAgentInstallRoot', '/Library/Application Support/EndpointOpsStandard')
cfg.setdefault('ToolkitUpdate', {})
cfg['ToolkitUpdate']['Enabled'] = True
cfg['ToolkitUpdate']['InstalledVersion'] = os.environ.get('EU_VERSION','')
cfg['ToolkitUpdate']['UpdateCommand'] = '/usr/local/sbin/endpointops-toolkit-update'
cfg['ToolkitUpdate']['BackupDir'] = '/var/backups/endpointops-app'
cfg['ToolkitUpdate']['Mode'] = 'SystemMenuQueued'
cfg['ToolkitUpdate']['AllowWebUpdate'] = system_enabled
cfg['ToolkitUpdate']['UploadDir'] = str(DATA_DIR / 'system-update-uploads')

for d in [DATA_DIR / 'standard', DATA_DIR / 'endpoint-status' / 'standard', DATA_DIR / 'repository', DATA_DIR / 'repository' / 'windows', DATA_DIR / 'repository' / 'linux', DATA_DIR / 'enrollment-packages']:
    d.mkdir(parents=True, exist_ok=True)

write_json(CONFIG_PATH, cfg, 0o660)
try:
    uid = pwd.getpwnam('endpointops').pw_uid
    gid = grp.getgrnam('endpointops').gr_gid
    os.chown(CONFIG_PATH, 0, gid)
    if USERS_FILE.exists():
        os.chown(USERS_FILE, uid, gid)
    for directory in [DATA_DIR, ASSET_DIR, AUTH_DIR, DATA_DIR / 'endpoint-status', DATA_DIR / 'endpoint-status' / 'standard', DATA_DIR / 'reports', DATA_DIR / 'system-update-uploads', DATA_DIR / 'standard', DATA_DIR / 'repository', DATA_DIR / 'repository' / 'windows', DATA_DIR / 'repository' / 'linux', DATA_DIR / 'enrollment-packages', pathlib.Path('/var/log/endpointops-app')]:
        if directory.exists():
            for root, dirs, files in os.walk(directory):
                os.chown(root, uid, gid)
                for name in dirs:
                    os.chown(os.path.join(root, name), uid, gid)
                for name in files:
                    os.chown(os.path.join(root, name), uid, gid)
except Exception:
    pass

for p in [PASSWORD_FILE, LOGO_FILE, pathlib.Path('/root/eu-post-config.py')]:
    try:
        if p.exists():
            p.unlink()
    except OSError:
        pass
PY
}

post_configure_webapp() {
  local ctid="$1" bind_address="$2" bind_address_mode="$3" configurator_port="$4" dashboard_port="$5" org_name="$6" enable_auth="$7" admin_user="$8" admin_password_file="$9" logo_path="${10}" embed_logo="${11}" install_ldap="${12}" enable_oidc="${13}" allow_web_dep_update="${14}" deployment_mode="${15}"
  local post_py="$TMP_DIR/eu-post-config.py"
  write_post_config_script "$post_py"
  pct push "$ctid" "$post_py" "/root/eu-post-config.py"
  if [[ -n "$admin_password_file" && -f "$admin_password_file" ]]; then
    pct push "$ctid" "$admin_password_file" "/root/eu-admin-password.txt"
    pct exec "$ctid" -- chmod 0600 /root/eu-admin-password.txt
  fi
  if [[ -n "$logo_path" && -f "$logo_path" ]]; then
    pct push "$ctid" "$logo_path" "/root/eu-client-logo-upload"
  fi
  info "Applying EndpointOps web app configuration inside container..."
  pct exec "$ctid" -- env \
    EU_VERSION="$TOOLKIT_VERSION" \
    EU_BIND_ADDRESS="$bind_address" \
    EU_BIND_ADDRESS_MODE="$bind_address_mode" \
    EU_CONFIGURATOR_PORT="$configurator_port" \
    EU_DASHBOARD_PORT="$dashboard_port" \
    EU_ORG_NAME="$org_name" \
    EU_ENABLE_AUTH="$enable_auth" \
    EU_ENABLE_LOCAL_ACCOUNTS="$enable_auth" \
    EU_ADMIN_USER="$admin_user" \
    EU_ENABLE_LDAP="$install_ldap" \
    EU_ENABLE_OIDC="$enable_oidc" \
    EU_ALLOW_WEB_DEP_UPDATE="$allow_web_dep_update" \
    EU_DEPLOYMENT_MODE="$deployment_mode" \
    EU_EMBED_LOGO="$embed_logo" \
    EU_LOGO_NAME="$(basename "${logo_path:-client-logo.png}")" \
    python3 /root/eu-post-config.py
  if [[ "$allow_web_dep_update" == "yes" ]]; then
    pct exec "$ctid" -- systemctl enable --now endpointops-dependency-update.path >/dev/null 2>&1 || true
  else
    pct exec "$ctid" -- systemctl disable --now endpointops-dependency-update.path >/dev/null 2>&1 || true
  fi
}

restart_webapp() {
  local ctid="$1"
  info "Starting endpointops-webapp.service inside container..."
  pct exec "$ctid" -- systemctl daemon-reload
  pct exec "$ctid" -- systemctl enable --now endpointops-webapp.service
  sleep 2
  pct exec "$ctid" -- systemctl status endpointops-webapp.service --no-pager || true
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
    token="${token%%/*}"
    token="${token//[$'\r\n\t ']/}"
    if is_valid_nonloopback_ipv4 "$token"; then
      echo "$token"
      return 0
    fi
  done
  return 1
}

container_ipv4() {
  local ctid="$1" raw ip
  # Prefer iproute2 output from inside the container. It returns interface addresses only,
  # avoiding any Proxmox/table output that could be confused with a CTID.
  raw="$(pct exec "$ctid" -- bash -lc "ip -4 -o addr show scope global 2>/dev/null | awk '{print \$4}'" 2>/dev/null | tr -d '\r' || true)"
  ip="$(first_valid_ipv4_from_text $raw || true)"
  if [[ -n "$ip" ]]; then
    echo "$ip"
    return 0
  fi

  # Fallback for very small containers where iproute2 output is unavailable.
  raw="$(pct exec "$ctid" -- bash -lc "hostname -I 2>/dev/null" 2>/dev/null | tr -d '\r' || true)"
  ip="$(first_valid_ipv4_from_text $raw || true)"
  if [[ -n "$ip" ]]; then
    echo "$ip"
    return 0
  fi

  return 1
}

wait_for_container_ipv4() {
  local ctid="$1" timeout_seconds="${2:-60}" elapsed=0 ip
  while (( elapsed < timeout_seconds )); do
    ip="$(container_ipv4 "$ctid")"
    if [[ -n "$ip" ]]; then
      echo "$ip"
      return 0
    fi
    sleep 2
    elapsed=$((elapsed + 2))
  done
  return 1
}

resolve_bind_address() {
  local requested="$1" ctid="$2" ip_mode="${3:-dhcp}" static_ip_cidr="${4:-}" ip
  case "${requested,,}" in
    localhost) echo "127.0.0.1"; return 0 ;;
    auto|auto-lan|lan)
      if [[ "${ip_mode,,}" == "static" && -n "$static_ip_cidr" ]]; then
        echo "${static_ip_cidr%%/*}"
        return 0
      fi
      ip="$(wait_for_container_ipv4 "$ctid" 90)" || fatal "Could not determine the container LAN IPv4 address. Choose a static IP or rerun with an explicit bind address such as 0.0.0.0 or 127.0.0.1."
      echo "$ip"
      return 0
      ;;
    *) echo "$requested"; return 0 ;;
  esac
}

main() {
  print_banner
  require_proxmox_host
  TMP_DIR="$(mktemp -d)"

  step "Locating the EndpointOps toolkit"
  local toolkit_root
  if toolkit_root="$(find_toolkit_root)"; then
    info "Using local toolkit root: $toolkit_root"
  else
    fatal "Could not find toolkit files. Run this script from the extracted EndpointOpsPlatform_v${TOOLKIT_VERSION} folder."
  fi

  step "Container configuration"
  local setup_mode
  setup_mode="$(choose_setup_mode)"
  choose_container_type

  local suggested_ctid ctid hostname root_pw_file template_storage rootfs_storage memory swap cores disk bridge ip_mode ip_addr gw dns net0 template_name volume_id
  suggested_ctid="$(next_ctid)"
  ctid="$(ask "Container ID" "$suggested_ctid")"; validate_ctid "$ctid"
  hostname="$(ask "Container hostname" "$DEFAULT_HOSTNAME")"; validate_hostname "$hostname"

  root_pw_file="$TMP_DIR/lxc-root-password.txt"
  local root_pw1 root_pw2
  while true; do
    root_pw1="$(ask_secret "LXC Debian root password, minimum 12 characters")"
    root_pw2="$(ask_secret "Confirm LXC Debian root password")"
    [[ "$root_pw1" == "$root_pw2" ]] || { warn "Root passwords do not match."; continue; }
    [[ ${#root_pw1} -ge 12 ]] || { warn "Root password must be at least 12 characters."; continue; }
    umask 077; printf '%s\n' "$root_pw1" > "$root_pw_file"; umask 022
    root_pw1=""; root_pw2=""
    break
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
    disk="$(ask "Root disk size GB" "$DEFAULT_DISK_SIZE")"; validate_int_range "$disk" "Root disk size GB" 8 4096
    bridge="$(ask "Network bridge" "$DEFAULT_BRIDGE")"
    ip_mode="$(ask "IP mode: dhcp or static" "dhcp")"
  else
    template_storage="$DEFAULT_TEMPLATE_STORAGE"
    rootfs_storage="$DEFAULT_ROOTFS_STORAGE"
    if ! storage_exists "$rootfs_storage"; then
      warn "Default rootfs storage $rootfs_storage was not found."
      print_storage "Available storages:"
      rootfs_storage="$(ask "Root filesystem storage")"
      storage_exists "$rootfs_storage" || fatal "Storage not found: $rootfs_storage"
    fi
    template_name=""
    memory="$DEFAULT_MEMORY_MB"; swap="$DEFAULT_SWAP_MB"; cores="$DEFAULT_CORES"; disk="$DEFAULT_DISK_SIZE"; bridge="$DEFAULT_BRIDGE"; ip_mode="dhcp"
  fi

  if [[ "${ip_mode,,}" == "static" ]]; then
    ip_addr="$(ask "Static IPv4 with CIDR, for example 192.168.1.50/24")"; validate_ip_cidr "$ip_addr" "static IPv4/CIDR"
    gw="$(ask "Gateway IPv4")"; validate_ip "$gw" "gateway IPv4"
    net0="name=eth0,bridge=${bridge},ip=${ip_addr},gw=${gw}"
  else
    net0="name=eth0,bridge=${bridge},ip=dhcp"
  fi
  dns="$(ask "DNS server for container, blank to use Proxmox/default" "")"
  [[ -z "$dns" ]] || validate_ip "$dns" "DNS server"

  local bind_address bind_address_mode configurator_port dashboard_port org_name deployment_mode enable_auth admin_user admin_pw_file logo_path embed_logo install_ldap enable_oidc allow_web_dep_update install_agent enable_root_ssh_choice
  bind_address="$(ask "Web app bind address inside container: auto-lan, 127.0.0.1, 0.0.0.0, or a specific IP" "$DEFAULT_BIND_ADDRESS")"; validate_bind "$bind_address"
  bind_address_mode="static"
  case "${bind_address,,}" in auto|auto-lan|lan) bind_address_mode="auto-lan" ;; esac
  if [[ "${bind_address,,}" == "auto" || "${bind_address,,}" == "auto-lan" || "${bind_address,,}" == "lan" ]]; then
    warn "Default auto-lan binding exposes Core and Dashboard on the container LAN IP over HTTPS with an installer-generated self-signed certificate. Use only on a trusted management LAN, or replace it with a trusted certificate/reverse proxy."
  fi
  if [[ "$bind_address" == "0.0.0.0" ]]; then
    warn "Binding to 0.0.0.0 exposes HTTPS on all container interfaces using an installer-generated self-signed certificate unless you replace it with a trusted certificate/reverse proxy."
    yes_no "I understand this is high risk without HTTPS and access controls; continue with 0.0.0.0" "N" || fatal "Choose auto-lan, 127.0.0.1, or deploy a reverse proxy/TLS design before exposing the app."
  fi
  configurator_port="$(ask "Core port" "$DEFAULT_CONFIGURATOR_PORT")"; validate_port "$configurator_port" "Core port"
  dashboard_port="$DEFAULT_DASHBOARD_PORT"
  org_name="$(ask "Organization/client display name, blank to skip" "")"

  deployment_mode="$(whiptail --backtitle "$WHIPTAIL_BACKTITLE" --title "Deployment mode" --menu \
    "Enterprise and Standard modes are mutually exclusive.\nUse Arrow keys to navigate, ENTER to select." 14 70 2 \
    "Enterprise" "LDAP/OIDC, no Standard Agent API/enrollment" \
    "Standard" "Agent-first, disables LDAP/OIDC/domain features" \
    3>&1 1>&2 2>&3)" || fatal "Cancelled by user."
  if [[ "$deployment_mode" == "Standard" ]]; then
    warn "Standard mode is agent-first. LDAP/OIDC/domain features will be disabled for this LXC."
  else
    warn "Enterprise mode disables Standard Agent API/enrollment features."
  fi

  enable_auth="no"; admin_user="admin"; admin_pw_file=""
  if yes_no "Enable GUI/web login and create a local admin account" "Y"; then
    enable_auth="yes"
    admin_user="$(ask "Initial GUI/web admin username" "admin")"
    local pw1 pw2
    while true; do
      pw1="$(ask_secret "Initial GUI/web admin password, minimum 12 characters")"
      pw2="$(ask_secret "Confirm initial GUI/web admin password")"
      [[ "$pw1" == "$pw2" ]] || { warn "GUI/web admin passwords do not match."; continue; }
      [[ ${#pw1} -ge 12 ]] || { warn "GUI/web admin password must be at least 12 characters."; continue; }
      admin_pw_file="$TMP_DIR/admin-password.txt"
      umask 077; printf '%s\n' "$pw1" > "$admin_pw_file"; umask 022
      break
    done
  fi

  logo_path=""; embed_logo="no"
  if yes_no "Import a client logo from the Proxmox host" "N"; then
    logo_path="$(ask "Path to PNG/JPEG/GIF logo on Proxmox host")"
    [[ -f "$logo_path" ]] || fatal "Logo file not found: $logo_path"
    case "${logo_path,,}" in
      *.png|*.jpg|*.jpeg|*.gif) ;;
      *) fatal "Logo must be PNG, JPEG, or GIF." ;;
    esac
    if yes_no "Also embed logo as data URI for endpoint portability" "N"; then embed_logo="yes"; fi
  fi

  install_ldap="no"; enable_oidc="no"; install_agent="no"
  if [[ "$deployment_mode" == "Enterprise" ]]; then
    if yes_no "Install LDAP client tools and enable LDAP connector scaffold" "N"; then install_ldap="yes"; fi
    if yes_no "Enable OIDC/cloud SSO connector scaffold in config" "N"; then enable_oidc="yes"; fi
  else
    install_ldap="no"
    enable_oidc="no"
    warn "Skipping LDAP/OIDC prompts because Standard mode was selected."
  fi
  # Always on: the root-owned systemd broker for dependency/OS-kernel/toolkit
  # update actions from Core's System Maintenance page. OS/kernel and toolkit
  # replacement actions still require typed UI confirmations
  # (UPDATE_SYSTEM / UPDATE_TOOLKIT).
  allow_web_dep_update="yes"
  info "Core System menu privileged maintenance actions: enabled (OS/kernel and toolkit replacement actions still require typed UI confirmations)."
  # Only offered in Enterprise mode. That agent is the Enterprise-style check-only timer; in Standard mode endpoints
  # join by enrolment token from Deploy Agents, so installing it here would add a service that never reports anything.
  if [[ "$deployment_mode" == "Enterprise" ]]; then
    if yes_no "Also install the Linux EndpointOps agent/timer inside this LXC" "N"; then install_agent="yes"; fi
  fi

  # Opt-in, default No: password-based root SSH widens LAN exposure, so it is
  # gated at the same bar as the 0.0.0.0 bind.
  enable_root_ssh_choice="no"
  warn "Core's zero-CLI SSH provisioning (the Add-a-cache-node wizard and the first-run local proxy/cache step) needs root SSH with password auth inside this container. Enabling it means anyone holding the container root password can log in remotely, not only via 'pct enter'. Leave it off unless you intend to use those wizards; it can be enabled later."
  if yes_no "Enable root SSH login (password auth) inside the container? Required only for Core's SSH-provisioning wizards. Choose No if unsure" "N"; then
    enable_root_ssh_choice="yes"
  fi

  step "Planned deployment"
  local summary
  summary="$(cat <<SUMMARY
CTID:                   $ctid
Hostname:               $hostname
Template storage:       $template_storage
Rootfs storage:         $rootfs_storage
Rootfs size:            ${disk}G
Memory/swap/cores:      ${memory}MB / ${swap}MB / $cores
Network:                $net0
LXC root password:      will be set for Debian root console login
Bind/ports:             ${bind_address}:${configurator_port}
Bind mode:              ${bind_address_mode} $([[ "$bind_address_mode" == "auto-lan" ]] && echo "(resolves to the container LAN IPv4 at startup)")
Deployment mode:        $deployment_mode
GUI/web login enabled:  $enable_auth
LDAP scaffold:          $install_ldap
OIDC scaffold:          $enable_oidc
System maintenance UI:  $allow_web_dep_update
Standard Agent API:    $([[ "$deployment_mode" == "Standard" ]] && echo "enabled" || echo "disabled")
Toolkit update cmd:     /usr/local/sbin/endpointops-toolkit-update
Install endpoint agent: $install_agent
Root SSH (password):    $enable_root_ssh_choice
SUMMARY
)"
  whiptail --backtitle "$WHIPTAIL_BACKTITLE" --title "Planned deployment" --yes-button "Create" --no-button "Cancel" --yesno "$summary" 24 78 || fatal "Cancelled by user."

  step "Creating the LXC container"
  volume_id="$(select_template "$template_storage" "$template_name")"
  info "Creating unprivileged LXC container $ctid..."
  local create_args=("$ctid" "$volume_id" --hostname "$hostname" --cores "$cores" --memory "$memory" --swap "$swap" --rootfs "${rootfs_storage}:${disk}" --net0 "$net0" --unprivileged 1 --features nesting=1 --onboot 1 --ostype debian)
  if [[ -n "$dns" ]]; then
    create_args+=(--nameserver "$dns")
  fi
  pct create "${create_args[@]}"
  pct start "$ctid"
  wait_for_container "$ctid"
  set_container_root_password "$ctid" "$root_pw_file"
  install_container_dependencies "$ctid" "$install_ldap"
  if [[ "$enable_root_ssh_choice" == "yes" ]]; then
    warn "Enabling SSH root login (password auth) inside the container, as requested, so Core's zero-CLI SSH-provisioning features (Add-a-cache-node wizard, first-run local proxy/cache step) work immediately. Anyone who obtains the container root password can now SSH in remotely, not just via 'pct enter'. To turn this off later, remove /etc/ssh/sshd_config.d/99-endpointops-root-login.conf inside the container and reload sshd."
    enable_root_ssh "$ctid"
  else
    info "Root SSH login left disabled inside the container. Core's SSH-provisioning wizards (Add-a-cache-node, first-run local proxy/cache) will not work until it is enabled: write 'PermitRootLogin yes' to /etc/ssh/sshd_config.d/99-endpointops-root-login.conf inside the container and reload sshd."
  fi

  step "Deploying EndpointOps into the container"
  push_toolkit "$ctid" "$toolkit_root"
  install_webapp_inside_container "$ctid" "$allow_web_dep_update"

  local resolved_bind_address
  resolved_bind_address="$(resolve_bind_address "$bind_address" "$ctid" "${ip_mode,,}" "${ip_addr:-}")"
  if [[ "$resolved_bind_address" != "$bind_address" ]]; then
    info "Resolved web app bind address '$bind_address' to '$resolved_bind_address'."
  fi
  post_configure_webapp "$ctid" "$resolved_bind_address" "$bind_address_mode" "$configurator_port" "$dashboard_port" "$org_name" "$enable_auth" "$admin_user" "$admin_pw_file" "$logo_path" "$embed_logo" "$install_ldap" "$enable_oidc" "$allow_web_dep_update" "$deployment_mode"

  if [[ "$install_agent" == "yes" ]]; then
    info "Installing Linux EndpointOps agent/timer inside container..."
    pct exec "$ctid" -- bash -lc 'bash /root/EndpointOpsPlatform/Linux/install-linux-endpointops.sh'
  fi

  restart_webapp "$ctid"

  local ip
  ip="$(container_ipv4 "$ctid" || true)"
  if [[ -z "$ip" ]] && is_valid_nonloopback_ipv4 "$resolved_bind_address"; then
    ip="$resolved_bind_address"
  fi
  if [[ "$ip" == "$ctid" ]]; then
    warn "Detected container IP matched CTID, which is not a valid LAN address. Treating container IP as unknown."
    ip=""
  fi
  step "Deployment complete"
  echo -e "${C_BGREEN}${GLYPH_CHECK}${C_RESET} ${C_BOLD}EndpointOps has been successfully deployed!${C_RESET}"
  echo
  echo -e "${C_BOLD}  Container ID:${C_RESET} $ctid"
  echo -e "${C_BOLD}  Container IP:${C_RESET} ${ip:-unknown}"
  echo
  if [[ "$resolved_bind_address" == "127.0.0.1" || "$resolved_bind_address" == "localhost" ]]; then
    warn "The web app is bound to localhost inside the LXC. Use pct enter, a reverse proxy, or change BindAddress after adding TLS/access controls."
    echo -e "  ${C_CYAN}${GLYPH_ARROW}${C_RESET} Container-local Core:         ${C_BOLD}https://127.0.0.1:${configurator_port}/${C_RESET}"
  elif [[ -n "$ip" ]]; then
    echo -e "  ${C_CYAN}${GLYPH_ARROW}${C_RESET} Core:         ${C_BOLD}https://${ip}:${configurator_port}/${C_RESET}"
  else
    echo -e "  ${C_CYAN}${GLYPH_ARROW}${C_RESET} Core:         ${C_BOLD}https://<container-ip>:${configurator_port}/${C_RESET}"
  fi
  echo
  echo -e "${C_DIM}  SSH: root login (password) enabled at ${ip:-<container-ip>}:22, uses the same root password set for this container.${C_RESET}"
  echo -e "${C_DIM}  Manage container: pct status $ctid ; pct enter $ctid${C_RESET}"
  echo -e "${C_DIM}  Web service logs: pct exec $ctid -- journalctl -u endpointops-webapp.service -n 100 --no-pager${C_RESET}"
  echo -e "${C_DIM}  Setup log: $LOG_FILE${C_RESET}"
  echo
}

main "$@"
