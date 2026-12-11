#!/usr/bin/env bash
# Installs EndpointOps from the newest signed release of the public repository.
#
#   sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/GambitZA/EndpointOps/main/install.sh)"
#
# The release is fetched with git and used only if its tag is signed by the
# EndpointOps release key whose fingerprint is pinned below. On a Proxmox host
# it creates the EndpointOps container; on any other Linux host it installs the
# server there. Options: --version vYY.MM.N, --mode lxc|server, --help.
set -Eeuo pipefail

REPO_URL="${ENDPOINTOPS_REPO_URL:-https://github.com/GambitZA/EndpointOps.git}"
RELEASE_KEY_FPR="D182059CB5D45127683733172110E629FF780352"
RELEASE_KEY_FILE="Server/release-signing-key.asc"

WANT_VERSION=""
MODE=""
WORK_DIR=""

if [[ -t 1 ]]; then
  C_RESET='\033[0m'; C_GREEN='\033[32m'; C_YELLOW='\033[33m'; C_RED='\033[31m'; C_BLUE='\033[34m'
else
  C_RESET=''; C_GREEN=''; C_YELLOW=''; C_RED=''; C_BLUE=''
fi
info() { echo -e "${C_BLUE}INFO:${C_RESET} $*" >&2; }
ok() { echo -e "${C_GREEN}OK:${C_RESET} $*" >&2; }
warn() { echo -e "${C_YELLOW}WARN:${C_RESET} $*" >&2; }
fatal() { echo -e "${C_RED}ERROR:${C_RESET} $*" >&2; exit 1; }

cleanup() {
  if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage: install.sh [--version vYY.MM.N] [--mode lxc|server]

  --version  Install this release tag instead of the newest signed one.
  --mode     lxc     create the EndpointOps container on this Proxmox host
             server  install the EndpointOps server on this machine
             Without --mode the script asks on a Proxmox host and installs the
             server directly everywhere else.

Run it as root, for example:
  sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/GambitZA/EndpointOps/main/install.sh)"
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) WANT_VERSION="${2:-}"; [[ -n "$WANT_VERSION" ]] || fatal "--version needs a value such as v26.12.10."; shift 2 ;;
    --mode) MODE="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; fatal "Unknown option: $1" ;;
  esac
done
[[ -z "$WANT_VERSION" || "$WANT_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fatal "--version must look like v26.12.10."
[[ -z "$MODE" || "$MODE" == "lxc" || "$MODE" == "server" ]] || fatal "--mode must be lxc or server."

[[ "$(uname -s)" == "Linux" ]] || fatal "This installer runs on Linux. The server and the Proxmox container both need a Linux host."
[[ "$(id -u)" -eq 0 ]] || fatal "Run this as root: sudo bash -c \"\$(curl -fsSL https://raw.githubusercontent.com/GambitZA/EndpointOps/main/install.sh)\""

install_prerequisites() {
  local missing=()
  command -v git >/dev/null 2>&1 || missing+=(git)
  command -v gpg >/dev/null 2>&1 || missing+=(gnupg)
  command -v curl >/dev/null 2>&1 || missing+=(curl)
  [[ ${#missing[@]} -eq 0 ]] && return 0
  info "Installing missing prerequisites: ${missing[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -y && DEBIAN_FRONTEND=noninteractive apt-get install -y "${missing[@]}" ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y "${missing[@]/gnupg/gnupg2}" ca-certificates
  elif command -v yum >/dev/null 2>&1; then
    yum install -y "${missing[@]/gnupg/gnupg2}" ca-certificates
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive install "${missing[@]}" ca-certificates
  else
    fatal "Install ${missing[*]} and run this again."
  fi
}

verify_tag() {
  local dir="$1" tag="$2" gnupg_home raw signer
  [[ -f "$dir/$RELEASE_KEY_FILE" ]] || return 1
  gnupg_home="$WORK_DIR/gnupg"
  rm -rf "$gnupg_home"
  install -d -m 0700 "$gnupg_home"
  GNUPGHOME="$gnupg_home" gpg --batch --quiet --import "$dir/$RELEASE_KEY_FILE" >/dev/null 2>&1 || return 1
  raw="$WORK_DIR/verify-tag.raw"
  GNUPGHOME="$gnupg_home" git -C "$dir" verify-tag --raw "$tag" >"$raw" 2>&1 || return 1
  signer="$(awk '/^\[GNUPG:\] VALIDSIG /{print $NF; exit}' "$raw")"
  [[ "$signer" == "$RELEASE_KEY_FPR" ]]
}

fetch_release() {
  local tag candidates clone
  if [[ -n "$WANT_VERSION" ]]; then
    candidates="$WANT_VERSION"
  else
    info "Looking for the newest signed release at $REPO_URL"
    candidates="$(git ls-remote --tags "$REPO_URL" 'refs/tags/v*' 2>/dev/null \
      | sed -n 's#.*refs/tags/\(v[0-9][0-9.]*\)$#\1#p' | sort -Vr)" \
      || fatal "Could not reach $REPO_URL. Check the network connection and try again."
    [[ -n "$candidates" ]] || fatal "No release tags were found at $REPO_URL."
  fi
  while IFS= read -r tag; do
    [[ -n "$tag" ]] || continue
    clone="$WORK_DIR/release"
    rm -rf "$clone"
    if ! git clone --quiet --depth 1 --branch "$tag" "$REPO_URL" "$clone" >/dev/null 2>&1; then
      [[ -n "$WANT_VERSION" ]] && fatal "Could not download $tag from $REPO_URL."
      continue
    fi
    if verify_tag "$clone" "$tag"; then
      ok "$tag is signed by the EndpointOps release key ($RELEASE_KEY_FPR)."
      RELEASE_TAG="$tag"
      RELEASE_DIR="$clone"
      return 0
    fi
    warn "$tag is not signed by the EndpointOps release key; skipping it."
    [[ -n "$WANT_VERSION" ]] && fatal "Refusing to install $tag."
  done <<< "$candidates"
  fatal "No release signed by the EndpointOps release key was found, so nothing was installed."
}

choose_mode() {
  [[ -n "$MODE" ]] && return 0
  if command -v pct >/dev/null 2>&1 && command -v pveversion >/dev/null 2>&1; then
    local answer
    info "This is a Proxmox host. EndpointOps runs best in its own container."
    read -r -p "Create the EndpointOps container now? [Y/n]: " answer || true
    case "${answer:-Y}" in
      [Nn]*) MODE="server" ;;
      *) MODE="lxc" ;;
    esac
  else
    MODE="server"
  fi
}

install_prerequisites
WORK_DIR="$(mktemp -d /tmp/endpointops-install.XXXXXX)"
RELEASE_TAG=""
RELEASE_DIR=""
fetch_release
choose_mode

cd "$RELEASE_DIR"
case "$MODE" in
  lxc)
    command -v pct >/dev/null 2>&1 || fatal "--mode lxc needs a Proxmox host (the pct command was not found)."
    bash Server/proxmox-create-endpointops-lxc.sh
    ;;
  server)
    bash Server/install-endpointops-server-helper.sh
    ;;
esac
ok "EndpointOps $RELEASE_TAG install finished."
