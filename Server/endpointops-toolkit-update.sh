#!/usr/bin/env bash
set -Eeuo pipefail

VERSION="12.26.07.0.7"
APP_ROOT="${APP_ROOT:-/opt/endpointops-app}"
CONFIG_DIR="${CONFIG_DIR:-/etc/endpointops}"
DATA_DIR="${DATA_DIR:-/var/lib/endpointops-app}"
LOG_DIR="${LOG_DIR:-/var/log/endpointops-app}"
SERVICE_NAME="${SERVICE_NAME:-endpointops-webapp.service}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/endpointops-app}"
TMP_DIR=""
ZIP_PATH=""
URL=""
GIT_REF=""
EXPECTED_SHA=""
NO_RESTART="0"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
LOG_FILE="${LOG_DIR%/}/toolkit-update.log"
STATUS_FILE="${DATA_DIR%/}/toolkit-update-last.json"
LOG_READY="0"
OLD_VERSION="unknown"
NEW_VERSION="unknown"
BACKUP_FILE=""
LOG_BACKUP_FILE=""
# Set once a terminal status has been recorded, so the ERR trap and
# fatal() cannot both write and cannot recurse if write_status itself fails.
STATUS_FAILURE_RECORDED="0"

detect_service_identity() {
  local svc_user svc_group
  svc_user="${SERVICE_USER:-}"
  if [[ -z "$svc_user" ]] && command -v systemctl >/dev/null 2>&1; then
    svc_user="$(systemctl cat "$SERVICE_NAME" 2>/dev/null | awk -F= '/^[[:space:]]*User=/{print $2; exit}' | tr -d '[:space:]')"
  fi
  if [[ -z "$svc_user" ]]; then svc_user="endpointops"; fi
  if id -u "$svc_user" >/dev/null 2>&1; then
    svc_group="$(id -gn "$svc_user" 2>/dev/null || echo "$svc_user")"
  else
    svc_user="root"
    svc_group="root"
  fi
  printf '%s:%s\n' "$svc_user" "$svc_group"
}

repair_runtime_permissions() {
  local ident svc_user svc_group status runtime_dir runtime_tree
  ident="$(detect_service_identity)"
  svc_user="${ident%%:*}"
  svc_group="${ident#*:}"
  install -d -o "$svc_user" -g "$svc_group" -m 0750 "$LOG_DIR" 2>/dev/null || mkdir -p "$LOG_DIR"
  for log_name in endpointops-webapp.log endpointops-audit.log toolkit-update.log system-maintenance.log toolkit-update-bootstrap.log; do
    touch "$LOG_DIR/$log_name" 2>/dev/null || true
    chown "$svc_user:$svc_group" "$LOG_DIR/$log_name" 2>/dev/null || true
    chmod 0640 "$LOG_DIR/$log_name" 2>/dev/null || true
  done
  # Preserve every existing log file. Ownership/permissions may be repaired,
  # but files are never removed, truncated, or recreated over existing content.
  if [[ -d "$LOG_DIR" ]]; then
    while IFS= read -r -d '' existing_log; do
      chown "$svc_user:$svc_group" "$existing_log" 2>/dev/null || true
      chmod 0640 "$existing_log" 2>/dev/null || true
    done < <(find "$LOG_DIR" -maxdepth 1 -type f -print0 2>/dev/null || true)
  fi
  chown "$svc_user:$svc_group" "$LOG_DIR" 2>/dev/null || true
  chmod 0750 "$LOG_DIR" 2>/dev/null || true
  install -d -o "$svc_user" -g "$svc_group" -m 0750 "$DATA_DIR" 2>/dev/null || mkdir -p "$DATA_DIR"
  for runtime_dir in \
    "$DATA_DIR" \
    "$DATA_DIR/standard" \
    "$DATA_DIR/endpoint-status" \
    "$DATA_DIR/endpoint-status/standard" \
    "$DATA_DIR/reports" \
    "$DATA_DIR/repository" \
    "$DATA_DIR/repository/windows" \
    "$DATA_DIR/repository/linux" \
    "$DATA_DIR/enrollment-packages" \
    "$DATA_DIR/system-update-uploads" \
    "$DATA_DIR/dependency-requests"; do
    install -d -o "$svc_user" -g "$svc_group" -m 0750 "$runtime_dir" 2>/dev/null || mkdir -p "$runtime_dir" 2>/dev/null || true
    chown "$svc_user:$svc_group" "$runtime_dir" 2>/dev/null || true
    chmod 0750 "$runtime_dir" 2>/dev/null || true
  done
  for runtime_tree in \
    "$DATA_DIR/standard" \
    "$DATA_DIR/endpoint-status" \
    "$DATA_DIR/reports" \
    "$DATA_DIR/repository" \
    "$DATA_DIR/enrollment-packages" \
    "$DATA_DIR/system-update-uploads" \
    "$DATA_DIR/dependency-requests"; do
    [[ -d "$runtime_tree" ]] || continue
    chown -R "$svc_user:$svc_group" "$runtime_tree" 2>/dev/null || true
    find "$runtime_tree" -type d -exec chmod 0750 {} + 2>/dev/null || true
    find "$runtime_tree" -type f -exec chmod 0640 {} + 2>/dev/null || true
  done
  # TLS state (Let's Encrypt cert dir, ACME challenge dir, self-signed cert).
  # The ACME renewal job runs as the service account and must be able to write
  # them. Ownership only, no chmod: the private keys are 0600 and stay that way.
  # The tree is writable by the service account, so the top directory must not
  # be a symlink, -R without -H/-L never traverses a symlink, and
  # --no-dereference changes a link's own owner, never its target's.
  if [[ -d "$DATA_DIR/tls" && ! -L "$DATA_DIR/tls" ]]; then
    chown -R --no-dereference "$svc_user:$svc_group" "$DATA_DIR/tls" 2>/dev/null || true
  fi
  for status in "$DATA_DIR/toolkit-update-last.json" "$DATA_DIR/system-update-last.json" "$DATA_DIR/dependency-update-last.json"; do
    if [[ -e "$status" ]]; then
      chown "$svc_user:$svc_group" "$status" 2>/dev/null || true
      chmod 0640 "$status" 2>/dev/null || true
    fi
  done
}

init_logging() {
  repair_runtime_permissions
  LOG_READY="1"
}

log_line() {
  local level="$1"; shift || true
  local message="$*"
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "${level}: ${message}" >&2
  if [[ "$LOG_READY" == "1" ]]; then
    printf '%s [%s] [run:%s] %s\n' "$ts" "$level" "$RUN_ID" "$message" >> "$LOG_FILE" 2>/dev/null || true
  fi
}

write_status() {
  local status="$1"; shift || true
  local message="$*"
  install -d -m 0750 "$DATA_DIR" 2>/dev/null || mkdir -p "$DATA_DIR" 2>/dev/null || true
  python3 - "$STATUS_FILE" "$VERSION" "$status" "$message" "$RUN_ID" "$OLD_VERSION" "$NEW_VERSION" "$BACKUP_FILE" "$LOG_BACKUP_FILE" "$LOG_FILE" <<'PYSTATUS' 2>/dev/null || true
import json, pathlib, sys
from datetime import datetime, timezone
path=pathlib.Path(sys.argv[1])
data={
  "Version": sys.argv[2],
  "GeneratedAt": datetime.now(timezone.utc).isoformat().replace('+00:00','Z'),
  "Operation": "toolkit-update-cli",
  "Succeeded": sys.argv[3].lower() == "success",
  "Status": sys.argv[3],
  "Message": sys.argv[4],
  "RunId": sys.argv[5],
  "PreviousVersion": sys.argv[6] if len(sys.argv) > 6 else "",
  "NewVersion": sys.argv[7] if len(sys.argv) > 7 else "",
  "BackupPath": sys.argv[8] if len(sys.argv) > 8 else "",
  "LogBackupPath": sys.argv[9] if len(sys.argv) > 9 else "",
  "LogPath": sys.argv[10] if len(sys.argv) > 10 else "",
}
path.write_text(json.dumps(data, indent=2)+"\n", encoding="utf-8")
PYSTATUS
  local ident svc_user svc_group
  ident="$(detect_service_identity)"
  svc_user="${ident%%:*}"
  svc_group="${ident#*:}"
  chown "$svc_user:$svc_group" "$STATUS_FILE" 2>/dev/null || true
  chmod 0640 "$STATUS_FILE" 2>/dev/null || true
}

usage() {
  cat <<EOF
EndpointOps in-place toolkit updater v${VERSION}

Usage:
  endpointops-toolkit-update --zip /path/EndpointOpsPlatform_vX.zip --sha256 HASH [--no-restart]
    (--sha256 is required: the archive is otherwise unauthenticated, and only its
     internal layout would be checked. Set ZIP_REQUIRE_SHA256=0 in the root-owned
     updater config to override; the skip is then logged as a WARNING.)
  endpointops-toolkit-update --url https://example/toolkit.zip --sha256 HASH [--no-restart]
  endpointops-toolkit-update --git-ref v12.26.07.0.26 [--no-restart]
    (git-ref mode reads GIT_REMOTE_URL and optionally GIT_DEPLOY_KEY_FILE from the environment;
     it is intended to be invoked by the root-owned broker, which sources both from a
     root-only config file, never from the web-facing request itself. Unless
     GIT_TAG_REQUIRE_SIGNED=0, the ref must be a GPG-signed annotated tag whose signer
     fingerprint is pinned in GIT_TAG_TRUSTED_FINGERPRINTS -- a floating branch such as
     "main" will fail verification and the update will not be applied.)

This updates the installed application files in APP_ROOT while preserving:
  - ${CONFIG_DIR}
  - ${DATA_DIR}
  - ${LOG_DIR}

A backup of the previous APP_ROOT is written to ${BACKUP_DIR} before changes are applied.
EOF
}

cleanup() {
  if [[ -n "${TMP_DIR:-}" && -d "$TMP_DIR" ]]; then rm -rf "$TMP_DIR"; fi
}
trap cleanup EXIT

# Every failure records a terminal status, not just those routed through fatal().
# A command failing under set -e would otherwise leave STATUS_FILE at
# "running" while the service may be down.
# set -E makes this trap inherited by functions and subshells.
on_error() {
  local exit_code=$?
  local line_no="${1:-unknown}"
  local failed_command="${2:-unknown}"
  # Guarded because write_status itself runs python3 and install; a failure
  # inside this handler would otherwise re-enter it.
  if [[ "$STATUS_FAILURE_RECORDED" == "1" ]]; then
    exit "$exit_code"
  fi
  STATUS_FAILURE_RECORDED="1"
  local message="Toolkit update failed at line ${line_no} (exit ${exit_code}): ${failed_command}"
  # The service being down is what an operator has to act on, so it is stated.
  if [[ "$failed_command" == *"systemctl restart"* || "$failed_command" == *"systemctl start"* ]]; then
    message="${message}. The updated files are already in place but ${SERVICE_NAME} did not come back up -- check 'systemctl status ${SERVICE_NAME}' and 'journalctl -u ${SERVICE_NAME}'."
  fi
  log_line "ERROR" "$message"
  write_status "failed" "$message"
  exit "$exit_code"
}
trap 'on_error "$LINENO" "$BASH_COMMAND"' ERR

fatal() { STATUS_FAILURE_RECORDED="1"; log_line "ERROR" "$*"; write_status "failed" "$*"; exit 1; }
info() { log_line "INFO" "$*"; }

# --- version floor ---------------------------------------------------------
# The toolkit never moves to a release older than the one installed unless the root-owned trust file says
# AllowToolkitVersionRollback=true. Applied to every source (--zip, --url, --git-ref latest and an explicit --git-ref) once the
# candidate's own manifest version is known, so a tag name cannot stand in for the version it contains. Re-applying the installed
# version is not a downgrade and stays allowed.
version_is_older() {
  # True when $1 is strictly older than $2 (dotted numeric versions).
  [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" == "$1" ]]
}

rollback_permitted() {
  # The broker passes GIT_ALLOW_ROLLBACK from the same trust file; a direct run has no such variable, so read the file here.
  # A trust file that is missing, unreadable, not root-owned or writable by anyone else counts as "not permitted".
  if [[ -n "${GIT_ALLOW_ROLLBACK:-}" ]]; then [[ "$GIT_ALLOW_ROLLBACK" == "1" ]]; return; fi
  python3 - "${TOOLKIT_TRUST_FILE:-/etc/endpointops-privileged/toolkit-update-trust.json}" <<'PYROLLBACK' 2>/dev/null
import json, os, sys
path = sys.argv[1]
try:
    if not os.path.isfile(path) or os.path.islink(path):
        sys.exit(1)
    st = os.stat(path)
    if st.st_uid != 0 or (st.st_mode & 0o022):
        sys.exit(1)
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    sys.exit(0 if isinstance(data, dict) and data.get("AllowToolkitVersionRollback") is True else 1)
except Exception:
    sys.exit(1)
PYROLLBACK
}

enforce_version_floor() {
  local old="${1#v}" new="${2#v}" numeric='^[0-9]+(\.[0-9]+)*$'
  [[ "$old" =~ $numeric ]] || return 0
  if [[ "$new" =~ $numeric ]] && ! version_is_older "$new" "$old"; then return 0; fi
  if rollback_permitted; then
    log_line "WARNING" "AUDIT: ROLLBACK PERMITTED. Installing toolkit version ${new} over newer installed version ${old} because AllowToolkitVersionRollback=true in the root-owned toolkit trust file."
    return 0
  fi
  fatal "Refusing to install toolkit version ${new}: it is older than the installed version ${old}, and downgrades are not permitted on this server. Nothing was changed. To install an older release on purpose, a root operator sets AllowToolkitVersionRollback to true in /etc/endpointops-privileged/toolkit-update-trust.json and runs the update again."
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --zip) ZIP_PATH="${2:-}"; shift 2 ;;
    --url) URL="${2:-}"; shift 2 ;;
    --git-ref) GIT_REF="${2:-}"; shift 2 ;;
    --sha256) EXPECTED_SHA="${2:-}"; shift 2 ;;
    --no-restart) NO_RESTART="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) fatal "Unknown argument: $1" ;;
  esac
done

[[ "${EUID}" -eq 0 ]] || fatal "Run as root."
SOURCE_COUNT=0
[[ -n "$ZIP_PATH" ]] && SOURCE_COUNT=$((SOURCE_COUNT+1))
[[ -n "$URL" ]] && SOURCE_COUNT=$((SOURCE_COUNT+1))
[[ -n "$GIT_REF" ]] && SOURCE_COUNT=$((SOURCE_COUNT+1))
[[ "$SOURCE_COUNT" -ge 1 ]] || { usage; fatal "Specify --zip, --url, or --git-ref."; }
[[ "$SOURCE_COUNT" -eq 1 ]] || fatal "Specify only one of --zip, --url, or --git-ref."
command -v python3 >/dev/null 2>&1 || fatal "python3 is required."
command -v rsync >/dev/null 2>&1 || fatal "rsync is required."
if [[ -n "$GIT_REF" ]]; then
  command -v git >/dev/null 2>&1 || fatal "git is required for --git-ref updates."
  if [[ "${GIT_TAG_REQUIRE_SIGNED:-1}" != "0" ]]; then
    command -v gpg >/dev/null 2>&1 || fatal "gpg is required to verify signed git-ref updates."
  fi
else
  command -v unzip >/dev/null 2>&1 || fatal "unzip is required."
  command -v sha256sum >/dev/null 2>&1 || fatal "sha256sum is required."
fi
init_logging
info "Starting toolkit update run $RUN_ID. AppRoot=$APP_ROOT ConfigDir=$CONFIG_DIR DataDir=$DATA_DIR LogDir=$LOG_DIR"

TMP_DIR="$(mktemp -d /tmp/endpointops-toolkit-update.XXXXXX)"
EXTRACT_DIR="$TMP_DIR/extracted"

if [[ -n "$GIT_REF" ]]; then
  # Self-supply what the broker normally injects (GIT_REMOTE_URL,
  # GIT_TAG_TRUSTED_FINGERPRINTS, GIT_DEPLOY_KEY_FILE), read from the same
  # root-owned files the privileged helper reads, so a --git-ref run works when
  # the broker cannot run it. Values already in the environment always win.
  # The signature gate below is unchanged.
  TOOLKIT_GIT_CONFIG="${TOOLKIT_GIT_CONFIG:-/etc/endpointops-privileged/toolkit-git-update.json}"
  TOOLKIT_TRUST_FILE="${TOOLKIT_TRUST_FILE:-/etc/endpointops-privileged/toolkit-update-trust.json}"
  if [[ -z "${GIT_REMOTE_URL:-}" || -z "${GIT_TAG_TRUSTED_FINGERPRINTS:-}" || -z "${GIT_DEPLOY_KEY_FILE:-}" ]]; then
    _self_supply="$(
      python3 - "$TOOLKIT_GIT_CONFIG" "$TOOLKIT_TRUST_FILE" <<'PYEOF' 2>/dev/null || true
import json, os, sys, shlex

def load(path):
    """Root-owned and not group/other-writable, or it is not read at all --
    the same custody rule load_agent_update_trust_file() applies, for the same
    reason: a file anyone else can write is not a trust anchor."""
    try:
        if not os.path.isfile(path) or os.path.islink(path):
            return {}
        st = os.stat(path)
        if st.st_uid != 0 or (st.st_mode & 0o022):
            print("# refused %s: not root-owned or group/other-writable" % path, file=sys.stderr)
            return {}
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}

cfg = load(sys.argv[1])
trust = load(sys.argv[2])

def emit(name, value):
    # One line per variable, always: the shell side reads this line by line, so
    # a value with a real newline (the armored public keys) would split. Bash
    # ANSI-C quoting keeps it on one line and eval restores the newlines.
    if value:
        v = str(value).replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n").replace("\r", "")
        print("%s=$'%s'" % (name, v))

emit("GIT_REMOTE_URL", str(cfg.get("GitRemoteUrl") or "").strip())
emit("GIT_DEPLOY_KEY_FILE", str(cfg.get("GitDeployKeyFile") or "").strip())

fps = trust.get("TrustedGitTagSigningFingerprints") or []
if isinstance(fps, str):
    fps = [fps]
emit("GIT_TAG_TRUSTED_FINGERPRINTS", ",".join(str(f).strip() for f in fps if str(f).strip()))

keys = trust.get("TrustedGitTagSigningPublicKeys") or []
if isinstance(keys, str):
    keys = [keys]
emit("GIT_TAG_TRUSTED_PUBKEYS", chr(10).join(str(k) for k in keys if str(k).strip()))
PYEOF
    )"
    while IFS= read -r _line; do
      [[ -n "$_line" && "$_line" != \#* ]] || continue
      _name="${_line%%=*}"
      # Never override the broker. This only fills what is missing.
      [[ -z "${!_name:-}" ]] || continue
      eval "export $_line"
      info "Self-supplied $_name from ${TOOLKIT_GIT_CONFIG##*/}/${TOOLKIT_TRUST_FILE##*/} (no broker environment)."
    done <<< "$_self_supply"
    unset _self_supply _line _name
  fi
  [[ -n "${GIT_REMOTE_URL:-}" ]] || fatal "GIT_REMOTE_URL is not set and could not be read from $TOOLKIT_GIT_CONFIG (GitRemoteUrl). Supply it in the environment, or fix that file."
  # StrictHostKeyChecking=accept-new gives trust-on-first-use only if the accepted
  # key can be written and read back. The known-hosts file is pinned to a
  # writable path under DATA_DIR because ~/.ssh is read-only under this unit.
  GIT_KNOWN_HOSTS="$DATA_DIR/.ssh/known_hosts"
  if ! install -d -m 0700 "$(dirname "$GIT_KNOWN_HOSTS")" 2>/dev/null; then
    fatal "Could not create $(dirname "$GIT_KNOWN_HOSTS") for SSH host-key verification."
  fi
  [[ -e "$GIT_KNOWN_HOSTS" ]] || { : > "$GIT_KNOWN_HOSTS"; chmod 0600 "$GIT_KNOWN_HOSTS"; }
  GIT_SSH_CMD="ssh -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o UserKnownHostsFile=$GIT_KNOWN_HOSTS"
  if [[ -n "${GIT_DEPLOY_KEY_FILE:-}" ]]; then
    [[ -f "$GIT_DEPLOY_KEY_FILE" ]] || fatal "GIT_DEPLOY_KEY_FILE not found: $GIT_DEPLOY_KEY_FILE"
    GIT_SSH_CMD="$GIT_SSH_CMD -i $GIT_DEPLOY_KEY_FILE"
  fi
  # "latest" resolution: pick the newest validly-signed release tag >= the
  # installed floor. This only chooses the ref handed to the clone+verify block
  # below, which re-verifies it before anything is applied. Candidates are tried
  # highest-first, so an unsigned high tag is skipped, not fatal (matches
  # select_latest_signed_version() in the Python broker).
  if [[ "$GIT_REF" == "latest" ]]; then
    info "Resolving 'latest' to the newest validly-signed release tag at $GIT_REMOTE_URL"
    # Capture git's stderr and check the exit status explicitly via `if !`, so a
    # failure (bad deploy key, untrusted host key, network) reaches fatal() with a
    # real message instead of being cut short by set -e.
    LS_REMOTE_ERR="$TMP_DIR/ls-remote.stderr"
    if ! ALL_TAGS="$(GIT_SSH_COMMAND="$GIT_SSH_CMD" git ls-remote --tags "$GIT_REMOTE_URL" 'refs/tags/v*' 2>"$LS_REMOTE_ERR" \
      | sed -n 's#.*refs/tags/\(v[0-9][0-9.]*\)$#\1#p' | sort -Vr)"; then
      fatal "Could not list tags at $GIT_REMOTE_URL: $(tr '\n' ' ' < "$LS_REMOTE_ERR" 2>/dev/null)"
    fi
    [[ -n "$ALL_TAGS" ]] || fatal "No version tags found at $GIT_REMOTE_URL to resolve 'latest'."
    # ${VAR:-} guards: under `set -u`, unset values would raise "unbound variable"
    # before fatal() runs if --git-ref latest is invoked without them exported.
    MIN_V="${GIT_MIN_VERSION:-}"
    MIN_V="${MIN_V#v}"
    RESOLVED_REF=""
    if [[ "${GIT_TAG_REQUIRE_SIGNED:-1}" != "0" ]]; then
      [[ -n "${GIT_TAG_TRUSTED_FINGERPRINTS:-}" ]] || fatal "Signed git-tag verification is required to resolve 'latest', but no trusted fingerprints were supplied by the broker."
      [[ -n "${GIT_TAG_TRUSTED_PUBKEYS:-}" ]] || fatal "Signed git-tag verification is required to resolve 'latest', but no trusted public keys were supplied by the broker."
    fi
    while IFS= read -r cand; do
      [[ -n "$cand" ]] || continue
      cand_v="${cand#v}"
      # Downgrade floor: skip anything below the installed version unless a rollback
      # is permitted. The list is descending, so stop at the first candidate below it.
      if [[ "${GIT_ALLOW_ROLLBACK:-0}" != "1" && -n "$MIN_V" ]]; then
        lowest="$(printf '%s\n%s\n' "$cand_v" "$MIN_V" | sort -V | head -1)"
        if [[ "$cand_v" != "$MIN_V" && "$lowest" == "$cand_v" ]]; then break; fi
      fi
      if [[ "${GIT_TAG_REQUIRE_SIGNED:-1}" == "0" ]]; then RESOLVED_REF="$cand"; break; fi
      CAND_DIR="$TMP_DIR/resolve-${cand//\//_}"
      GIT_SSH_COMMAND="$GIT_SSH_CMD" git clone --depth 1 --branch "$cand" "$GIT_REMOTE_URL" "$CAND_DIR" >/dev/null 2>&1 \
        || { rm -rf "$CAND_DIR"; continue; }
      RHOME="$TMP_DIR/gnupg-resolve"
      install -d -m 0700 "$RHOME" 2>/dev/null || true
      printf '%s\n' "$GIT_TAG_TRUSTED_PUBKEYS" | GNUPGHOME="$RHOME" gpg --batch --quiet --import - >/dev/null 2>&1 || true
      RSIG=""
      if GNUPGHOME="$RHOME" git -C "$CAND_DIR" verify-tag --raw "$cand" > "$TMP_DIR/resolve-verify.raw" 2>&1; then
        RSIG="$(awk '/^\[GNUPG:\] VALIDSIG /{print $3; exit}' "$TMP_DIR/resolve-verify.raw")"
      fi
      rm -rf "$CAND_DIR"
      [[ -n "$RSIG" ]] || continue
      IFS=',' read -ra _RFPRS <<< "$GIT_TAG_TRUSTED_FINGERPRINTS"
      for f in "${_RFPRS[@]}"; do
        fn="$(printf '%s' "$f" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')"
        [[ -n "$fn" ]] || continue
        if [[ "$fn" == "$RSIG" ]]; then RESOLVED_REF="$cand"; break; fi
      done
      [[ -n "$RESOLVED_REF" ]] && break
    done <<< "$ALL_TAGS"
    [[ -n "$RESOLVED_REF" ]] || fatal "No validly-signed release tag at or above the installed version (${GIT_MIN_VERSION:-none}) was found; refusing to apply an unverified 'latest'."
    info "Resolved 'latest' to $RESOLVED_REF (re-verified authoritatively before apply)."
    GIT_REF="$RESOLVED_REF"
  fi

  info "Cloning $GIT_REMOTE_URL at ref $GIT_REF"
  GIT_SSH_COMMAND="$GIT_SSH_CMD" git clone --depth 1 --branch "$GIT_REF" "$GIT_REMOTE_URL" "$EXTRACT_DIR" \
    || fatal "git clone failed for $GIT_REMOTE_URL @ $GIT_REF"

  GIT_TAG_SIGNER=""
  if [[ "${GIT_TAG_REQUIRE_SIGNED:-1}" != "0" ]]; then
    info "Verifying GPG signature on git ref $GIT_REF before trusting the cloned tree."
    [[ -n "${GIT_TAG_TRUSTED_FINGERPRINTS:-}" ]] || fatal "Signed git-tag verification is required, but no trusted fingerprints were supplied by the broker."
    [[ -n "${GIT_TAG_TRUSTED_PUBKEYS:-}" ]] || fatal "Signed git-tag verification is required, but no trusted public keys were supplied by the broker."
    GNUPG_VERIFY_HOME="$TMP_DIR/gnupg-verify"
    install -d -m 0700 "$GNUPG_VERIFY_HOME"
    printf '%s\n' "$GIT_TAG_TRUSTED_PUBKEYS" | GNUPGHOME="$GNUPG_VERIFY_HOME" gpg --batch --quiet --import - \
      || fatal "Failed to import trusted git-tag signing public key(s)."
    VERIFY_OUT="$TMP_DIR/verify-tag.raw"
    if ! GNUPGHOME="$GNUPG_VERIFY_HOME" git -C "$EXTRACT_DIR" verify-tag --raw "$GIT_REF" > "$VERIFY_OUT" 2>&1; then
      fatal "Git ref $GIT_REF is not a validly GPG-signed tag (refusing to apply unverified code). Details: $(tail -c 2000 "$VERIFY_OUT")"
    fi
    GIT_TAG_SIGNER="$(awk '/^\[GNUPG:\] VALIDSIG /{print $3; exit}' "$VERIFY_OUT")"
    [[ -n "$GIT_TAG_SIGNER" ]] || fatal "Could not determine the signer fingerprint from git verify-tag output."
    TAG_TRUSTED="0"
    IFS=',' read -ra TAG_TRUSTED_FPRS <<< "$GIT_TAG_TRUSTED_FINGERPRINTS"
    for fpr in "${TAG_TRUSTED_FPRS[@]}"; do
      fpr_norm="$(printf '%s' "$fpr" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')"
      [[ -n "$fpr_norm" ]] || continue
      if [[ "$fpr_norm" == "$GIT_TAG_SIGNER" ]]; then TAG_TRUSTED="1"; break; fi
    done
    [[ "$TAG_TRUSTED" == "1" ]] || fatal "Git tag $GIT_REF was signed by a key that is not pinned as trusted (fingerprint $GIT_TAG_SIGNER)."
    info "Git ref $GIT_REF signature verified: trusted key $GIT_TAG_SIGNER."
  else
    info "WARNING: proceeding without git-tag signature verification (RequireSignedGitTag disabled by root-owned trust config). Not recommended for production."
  fi

  rm -rf "$EXTRACT_DIR/.git"
  [[ -f "$EXTRACT_DIR/EndpointOps.manifest.json" && -f "$EXTRACT_DIR/Server/EndpointOpsServer.py" ]] \
    || fatal "Cloned repository is missing EndpointOps.manifest.json or Server/EndpointOpsServer.py."
else
  if [[ -n "$URL" ]]; then
    [[ "$URL" =~ ^https:// ]] || fatal "Only HTTPS URLs are allowed for --url."
    [[ -n "$EXPECTED_SHA" ]] || fatal "--sha256 is required when using --url."
    command -v curl >/dev/null 2>&1 || fatal "curl is required for --url updates."
    ZIP_PATH="$TMP_DIR/toolkit.zip"
    info "Downloading toolkit from $URL"
    curl -fL --proto '=https' --tlsv1.2 -o "$ZIP_PATH" "$URL"
  fi

  [[ -f "$ZIP_PATH" ]] || fatal "Toolkit ZIP not found: $ZIP_PATH"
  # --zip requires a checksum by default, like --url's --sha256 and --git-ref's
  # pinned signature, since the archive layout alone does not establish
  # provenance. The escape hatch is an env toggle from the root-owned broker
  # config, never a web-facing request, and it logs a loud warning.
  if [[ -z "$EXPECTED_SHA" ]]; then
    if [[ "${ZIP_REQUIRE_SHA256:-1}" != "0" ]]; then
      fatal "--sha256 is required when using --zip (refusing to apply a toolkit archive whose provenance has not been verified). Set ZIP_REQUIRE_SHA256=0 in the root-owned updater config to override, which is not recommended for production."
    fi
    info "WARNING: proceeding without ZIP integrity verification (ZIP_REQUIRE_SHA256 disabled by root-owned trust config). The archive's contents are structurally validated but NOT authenticated. Not recommended for production."
  else
    actual="$(sha256sum "$ZIP_PATH" | awk '{print $1}')"
    [[ "${actual,,}" == "${EXPECTED_SHA,,}" ]] || fatal "SHA256 mismatch. Expected $EXPECTED_SHA but got $actual"
  fi

  info "Validating toolkit ZIP safety and manifest."
  python3 - "$ZIP_PATH" <<'PYZIP'
import json, pathlib, stat, sys, zipfile
archive = pathlib.Path(sys.argv[1])
with zipfile.ZipFile(archive) as zf:
    names = []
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
        names.append(name)
    if not any(n.endswith('EndpointOps.manifest.json') for n in names):
        raise SystemExit('Missing EndpointOps.manifest.json')
    if not any(n.endswith('Server/EndpointOpsServer.py') for n in names):
        raise SystemExit('Missing Server/EndpointOpsServer.py')
print('ZIP validation passed')
PYZIP

  unzip -q "$ZIP_PATH" -d "$EXTRACT_DIR"
fi

CANDIDATE="$(find "$EXTRACT_DIR" -maxdepth 3 -type f -name EndpointOps.manifest.json -printf '%h\n' | while read -r d; do [[ -f "$d/Server/EndpointOpsServer.py" ]] && echo "$d" && break; done)"
[[ -n "$CANDIDATE" ]] || fatal "Could not locate toolkit root inside ZIP."
NEW_VERSION="$(python3 - "$CANDIDATE/EndpointOps.manifest.json" <<'PYVER'
import json, pathlib, sys
p=pathlib.Path(sys.argv[1]); data=json.loads(p.read_text(encoding='utf-8'))
print(str(data.get('Version') or data.get('SchemaVersion') or 'unknown').lstrip('v'))
PYVER
)"
OLD_VERSION="unknown"
if [[ -f "$APP_ROOT/EndpointOps.manifest.json" ]]; then
  OLD_VERSION="$(python3 - "$APP_ROOT/EndpointOps.manifest.json" <<'PYOLD' || true
import json, pathlib, sys
try:
    data=json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))
    print(str(data.get('Version') or data.get('SchemaVersion') or 'unknown').lstrip('v'))
except Exception:
    print('unknown')
PYOLD
)"
fi

enforce_version_floor "$OLD_VERSION" "$NEW_VERSION"

PRESERVE_FILE="$TMP_DIR/preserved-runtime-config.json"
if [[ -f "$CONFIG_DIR/EndpointOps.config.json" ]]; then
  info "Capturing current deployment mode and web server settings before upgrade."
  python3 - "$CONFIG_DIR/EndpointOps.config.json" "$PRESERVE_FILE" <<'PYPRESERVE'
import json, pathlib, sys
config_path = pathlib.Path(sys.argv[1])
out_path = pathlib.Path(sys.argv[2])

def as_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "y", "on"}

def nested(cfg, name):
    value = cfg.get(name)
    return value if isinstance(value, dict) else {}

def detect_mode(cfg):
    deploy = nested(cfg, "Deployment")
    raw = str(deploy.get("Mode") or "").strip().lower()
    if raw in {"standard", "standardonly", "standard-only"}:
        return "Standard"
    if raw in {"enterprise", "enterpriseready", "enterprise-ready"}:
        return "Enterprise"
    # Migration safety: infer Standard from enabled Standard features.
    if as_bool(deploy.get("EnableStandardFeatures"), False):
        return "Standard"
    if as_bool(nested(cfg, "AgentApi").get("Enabled"), False):
        return "Standard"
    if as_bool(nested(cfg, "StandardDeployment").get("Enabled"), False):
        return "Standard"
    if as_bool(nested(cfg, "Repository").get("Enabled"), False):
        return "Standard"
    return "Enterprise"

cfg = json.loads(config_path.read_text(encoding="utf-8"))
web = nested(cfg, "WebServer")
web_keys = [
    # DashboardPort is deprecated and unread, but it is still preserved: it must
    # remain present in a deployed config for Assert-ConfigSchemaStrict, and
    # dropping it here would strip it on the next toolkit update.
    "BindAddressMode", "BindAddress", "ConfiguratorPort", "DashboardPort",
    "TlsEnabled", "TlsCertFile", "TlsKeyFile", "TlsManagedSelfSigned",
    "TlsSelfSignedDays", "RequireLocalhostByDefault", "ConfigPath",
    "DataDir", "LogDir", "AssetDir"
]
def is_local_bind(value):
    text = str(value or '').strip().lower()
    return text in {'', 'localhost', '127.0.0.1', '::1'} or text.startswith('127.')

mode = detect_mode(cfg)
preserved_web = {k: web[k] for k in web_keys if k in web}
# Standard endpoints must be able to reach the service. If the current config
# was normalized to localhost/static, preserve Standard deployment mode and
# repair the web bind to auto-lan.
#
# A loopback bind in Standard mode may be deliberate (reverse proxy), so the
# rewrite is recorded for a WARNING in the shell, and
# ALLOW_STANDARD_BIND_REPAIR=0 disables it.
import os
allow_bind_repair = str(os.environ.get('ALLOW_STANDARD_BIND_REPAIR', '1')).strip().lower() not in {'0', 'false', 'no', 'off'}
if mode == 'Standard' and is_local_bind(preserved_web.get('BindAddress')):
    if allow_bind_repair:
        preserved_web['PreservationRepairFrom'] = str(preserved_web.get('BindAddress') or '(unset)')
        preserved_web['BindAddressMode'] = 'auto-lan'
        preserved_web['BindAddress'] = 'auto-lan'
        preserved_web['RequireLocalhostByDefault'] = False
        preserved_web['PreservationRepair'] = 'standard-localhost-to-auto-lan'
    else:
        preserved_web['PreservationRepair'] = 'skipped-by-operator'
        preserved_web['PreservationRepairFrom'] = str(preserved_web.get('BindAddress') or '(unset)')

preserved = {
    "DeploymentMode": mode,
    "Deployment": nested(cfg, "Deployment"),
    "WebServer": preserved_web,
}
out_path.write_text(json.dumps(preserved, indent=2) + "\n", encoding="utf-8")
print(json.dumps({"DeploymentMode": preserved["DeploymentMode"], "WebServer": preserved["WebServer"]}, separators=(",", ":")))
PYPRESERVE
  # Surfaced as a logged WARNING: this changes which interfaces Core and
  # Dashboard listen on.
  if [[ -f "$PRESERVE_FILE" ]]; then
    REPAIR_KIND="$(python3 -c 'import json,sys; w=json.load(open(sys.argv[1]))["WebServer"]; print(w.get("PreservationRepair") or "")' "$PRESERVE_FILE" 2>/dev/null || true)"
    REPAIR_FROM="$(python3 -c 'import json,sys; w=json.load(open(sys.argv[1]))["WebServer"]; print(w.get("PreservationRepairFrom") or "")' "$PRESERVE_FILE" 2>/dev/null || true)"
    case "$REPAIR_KIND" in
      standard-localhost-to-auto-lan)
        info "WARNING: this update CHANGED the preserved web bind address from '${REPAIR_FROM}' to 'auto-lan' because the deployment is in Standard mode and a loopback bind leaves agents unable to check in. Core and Dashboard will now listen on the LAN interface using whatever certificate is configured (the installer's self-signed one unless you replaced it). If the loopback bind was deliberate -- for example behind your own reverse proxy -- re-apply it after this update and set ALLOW_STANDARD_BIND_REPAIR=0 in the root-owned updater config so future updates leave it alone."
        ;;
      skipped-by-operator)
        info "Preserved the existing loopback web bind '${REPAIR_FROM}' unchanged (ALLOW_STANDARD_BIND_REPAIR=0). Note that Standard agents cannot reach Core on a loopback bind unless something else forwards to it."
        ;;
    esac
  fi
fi

install -d -o root -g root -m 0750 "$BACKUP_DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_FILE="$BACKUP_DIR/endpointops-app-${OLD_VERSION}-${STAMP}.tar.gz"
LOG_BACKUP_FILE="$BACKUP_DIR/endpointops-logs-${OLD_VERSION}-${STAMP}.tar.gz"
if [[ -d "$LOG_DIR" ]]; then
  info "Backing up existing log directory to $LOG_BACKUP_FILE"
  # The webapp is still writing its log while this runs, so GNU tar exits 1 ("file changed as we read
  # it"). That is a warning about a live log, not a failed backup: tolerate exit 1, fail on anything else.
  log_tar_rc=0
  tar -C "$(dirname "$LOG_DIR")" -czf "$LOG_BACKUP_FILE" "$(basename "$LOG_DIR")" || log_tar_rc=$?
  if [[ "$log_tar_rc" -gt 1 ]]; then
    fatal "Log backup failed (tar exit $log_tar_rc)."
  elif [[ "$log_tar_rc" -eq 1 ]]; then
    info "Log backup finished with a 'file changed as we read it' warning (a live log); continuing."
  fi
  chmod 0640 "$LOG_BACKUP_FILE" 2>/dev/null || true
fi
if [[ -d "$APP_ROOT" ]]; then
  info "Backing up existing app root to $BACKUP_FILE"
  tar -C "$(dirname "$APP_ROOT")" -czf "$BACKUP_FILE" "$(basename "$APP_ROOT")"
  chmod 0640 "$BACKUP_FILE"
fi

info "Applying toolkit version $NEW_VERSION to $APP_ROOT"
write_status "running" "Applying toolkit version $NEW_VERSION to $APP_ROOT"
install -d -o root -g root -m 0755 "$APP_ROOT"
rsync -a --delete --exclude '__pycache__' --exclude '*.pyc' --exclude '.git' "$CANDIDATE/" "$APP_ROOT/"
chown -R root:root "$APP_ROOT"
chmod -R go-w "$APP_ROOT"

# Datastore/secret-store encryption keys: owned entirely by the webapp's own
# account, unlike other paths under /etc/endpointops-privileged. Idempotent.
if [[ -d /etc/endpointops-privileged ]]; then
  ident="$(detect_service_identity)"
  svc_user="${ident%%:*}"
  svc_group="${ident#*:}"
  install -d -o "$svc_user" -g "$svc_group" -m 0700 /etc/endpointops-privileged/webapp-secrets
fi

# The SQLite datastore's SQLCipher binding (sqlcipher3-binary) ships as a
# self-contained PyPI wheel, as no native package is available consistently
# across the supported package managers. Installed here so it is present
# before the webapp restarts at the end of this update.
info "Ensuring the SQLCipher Python binding (sqlcipher3-binary) is installed"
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
    *) info "WARNING: no supported package manager found to install python3-pip; skipping sqlcipher3-binary install." ;;
  esac
fi
if command -v pip3 >/dev/null 2>&1; then
  # Versions are pinned for supply-chain control; keep in sync with the same pins
  # in install-endpointops-server.sh, install-endpointops-server-helper.sh and
  # endpointops-privileged-helper.py's PIP_DEPENDENCY_PACKAGES.
  #
  # Preferred path: the hash-locked set, verifying every artifact's SHA-256.
  # Read from $APP_ROOT so the lock matches the pins just installed.
  # --require-hashes is all-or-nothing and cannot express the per-package
  # severity below, so the fallback remains and says when it installs unverified.
  LOCKED_REQUIREMENTS="$APP_ROOT/Server/requirements-locked.txt"
  PIP_HASHED_OK=0
  if [[ -f "$LOCKED_REQUIREMENTS" ]]; then
    info "Installing Python dependencies from the hash-locked set"
    if pip3 install --break-system-packages --quiet --require-hashes -r "$LOCKED_REQUIREMENTS" \
      || pip3 install --quiet --require-hashes -r "$LOCKED_REQUIREMENTS"; then
      PIP_HASHED_OK=1
      info "Python dependencies installed with SHA-256 verification"
    else
      info "WARNING: the hash-locked install failed -- expected on a CPython version or architecture the lock does not cover, not otherwise. Falling back to pinned-but-unverified installs."
    fi
  else
    info "WARNING: $LOCKED_REQUIREMENTS is missing, so Python dependencies cannot be hash-verified and will be installed with version pins only. Expected when updating from a toolkit older than this file."
  fi

  if [[ "$PIP_HASHED_OK" -eq 0 ]]; then
  pip3 install --break-system-packages --quiet sqlcipher3-binary==0.6.0 \
    || pip3 install --quiet sqlcipher3-binary==0.6.0 \
    || info "WARNING: pip3 install sqlcipher3-binary failed -- the webapp will fail to start until this is resolved manually."
  # Real CVSS v2/v3/v4 vector parsing for vulnerability-scan severity
  # labels -- a quality-of-display dependency, not a hard requirement
  # (cvss_severity_label_and_score() degrades to "Unknown" if missing),
  # so a failed install here is a warning, not fatal to this deploy.
  info "Ensuring the CVSS vector parsing library (cvss) is installed"
  pip3 install --break-system-packages --quiet cvss==3.6 \
    || pip3 install --quiet cvss==3.6 \
    || info "WARNING: pip3 install cvss failed -- vulnerability scan severity labels will show as 'Unknown' until this is resolved."
  # SSH/SFTP client for the zero-CLI cache-node provisioning action -- a
  # failed install here is a warning, not fatal to this deploy, same
  # treatment as cvss above.
  info "Ensuring the SSH/SFTP client library (paramiko) is installed"
  pip3 install --break-system-packages --quiet paramiko==5.0.0 \
    || pip3 install --quiet paramiko==5.0.0 \
    || info "WARNING: pip3 install paramiko failed -- the zero-CLI cache-node SSH provisioning action will be unavailable until this is resolved."
  # Used directly by endpointops_agent_ca.py (mTLS CA issuance),
  # endpointops_acme.py (Let's Encrypt), and endpointops_policy_signing.py
  # (Conform desired-state-policy signing); pinned explicitly rather than relying
  # on paramiko's transitive dependency. A failed install is a warning, not
  # fatal, same as cvss/paramiko above.
  info "Ensuring the cryptography library is installed (mTLS CA, ACME, Conform policy signing)"
  pip3 install --break-system-packages --quiet cryptography==49.0.0 \
    || pip3 install --quiet cryptography==49.0.0 \
    || info "WARNING: pip3 install cryptography failed -- mTLS client-certificate issuance, ACME/Let's Encrypt renewal, and EndpointOps Conform policy verification will be unavailable until this is resolved."
  # Only the installer-candidates route needs this; without it that route answers 501.
  pip3 install --break-system-packages --quiet PyYAML==6.0.3 \
    || pip3 install --quiet PyYAML==6.0.3 \
    || info "WARNING: pip3 install PyYAML failed -- the WinGet installer-candidates lookup will answer 501 until this is resolved."
  fi
fi

if [[ -f "$APP_ROOT/Server/endpointops-resolve-bind-ip.py" ]]; then
  install -o root -g root -m 0755 "$APP_ROOT/Server/endpointops-resolve-bind-ip.py" /usr/local/sbin/endpointops-resolve-bind-ip
fi
if [[ -f "$APP_ROOT/Server/endpointops-privileged-helper.py" ]]; then
  install -o root -g root -m 0750 "$APP_ROOT/Server/endpointops-privileged-helper.py" /usr/local/sbin/endpointops-privileged-helper
fi
if [[ -f "$APP_ROOT/Server/endpointops-toolkit-update.sh" ]]; then
  install -o root -g root -m 0750 "$APP_ROOT/Server/endpointops-toolkit-update.sh" /usr/local/sbin/endpointops-toolkit-update
fi
if [[ -f "$APP_ROOT/Server/merge-operation-allowlist.sh" && -f /etc/endpointops-privileged/operation-allowlist.json ]]; then
  info "Adding any privileged operations this release introduced to the operation allowlist"
  APP_ROOT="$APP_ROOT" CONFIG_DIR="$CONFIG_DIR" DATA_DIR="$DATA_DIR" LOG_DIR="$LOG_DIR" bash "$APP_ROOT/Server/merge-operation-allowlist.sh" \
    || info "WARNING: the operation allowlist was not updated. Run: sudo bash $APP_ROOT/Server/merge-operation-allowlist.sh"
fi

# Migration: move the Standard agent self-update trust bundle out of the
# web-app-writable EndpointOps.config.json into a root-owned file the web app
# can only read. Runs on every update; a no-op once the target file exists.
install -d -o root -g root -m 0755 /etc/endpointops-privileged 2>/dev/null || true
# The web app writes secrets (NVD key, Wazuh token) into the secrets folder, so it
# must stay group-writable.
if [[ -d "$CONFIG_DIR/secrets" ]]; then
  chmod 0770 "$CONFIG_DIR/secrets" 2>/dev/null || true
  chgrp "$(id -gn endpointops 2>/dev/null || echo endpointops)" "$CONFIG_DIR/secrets" 2>/dev/null || true
fi
if [[ ! -f /etc/endpointops-privileged/agent-update-trust.json && -f "$CONFIG_DIR/EndpointOps.config.json" ]]; then
  python3 - "$CONFIG_DIR/EndpointOps.config.json" "$APP_ROOT" <<'PYMIGRATETRUST'
import json, os, ssl, sys
from pathlib import Path
config_path = sys.argv[1]
app_root = Path(sys.argv[2])
target_path = "/etc/endpointops-privileged/agent-update-trust.json"
try:
    with open(config_path, "r", encoding="utf-8") as f:
        config = json.load(f)
except Exception:
    config = {}
au = config.get("AgentUpdate") if isinstance(config.get("AgentUpdate"), dict) else {}
trust = {
    "RequireSignedAgentUpdates": bool(au.get("RequireSignedAgentUpdates", True)),
    "TrustedUpdateSigningKeyIds": [str(x) for x in (au.get("TrustedUpdateSigningKeyIds") or []) if str(x).strip()],
    "TrustedUpdateSigningCertificates": [str(x) for x in (au.get("TrustedUpdateSigningCertificates") or []) if str(x).strip()],
    "TrustedUpdateSigningCertificateFiles": [str(x) for x in (au.get("TrustedUpdateSigningCertificateFiles") or []) if str(x).strip()],
    "RequireInstalledArtifactSignature": bool(au.get("RequireInstalledArtifactSignature", False)),
}
# An install that never pinned anything (a fresh one) gets the release key that ships with this version, as the
# installer does for a new install. A list the operator already filled in is migrated exactly as it was.
if not trust["TrustedUpdateSigningKeyIds"] and not trust["TrustedUpdateSigningCertificates"] and not trust["TrustedUpdateSigningCertificateFiles"]:
    try:
        pem = (app_root / "Server" / "agent-update-signing.cert.pem").read_text(encoding="ascii").strip()
        ssl.PEM_cert_to_DER_cert(pem)
        key_id = ""
        for rel in (("Standard", "windows", "EndpointOpsStandardAgent.ps1.manifest.json"), ("Standard", "linux", "endpointops-standard-agent.py.manifest.json")):
            try:
                key_id = str(json.loads(app_root.joinpath(*rel).read_text(encoding="utf-8")).get("KeyId") or "").strip()
            except (OSError, ValueError):
                continue
            if key_id:
                break
        if key_id and pem.count("-----BEGIN ") == 1 and pem.startswith("-----BEGIN CERTIFICATE-----") and "PRIVATE KEY" not in pem:
            trust["TrustedUpdateSigningKeyIds"] = [key_id]
            trust["TrustedUpdateSigningCertificates"] = [pem + chr(10)]
            print("Pinned the release signing key " + key_id + " because none was pinned.")
    except Exception as exc:
        print("Release signing key not pinned: " + str(exc))
tmp = target_path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(trust, f, indent=2)
    f.write("\n")
os.chmod(tmp, 0o644)
os.replace(tmp, target_path)
os.chown(target_path, 0, 0)
print(f"Migrated agent-update trust settings to {target_path} ({len(trust['TrustedUpdateSigningCertificates'])} certificate(s), {len(trust['TrustedUpdateSigningKeyIds'])} key ID(s)).")
PYMIGRATETRUST
fi
if [[ -f "$APP_ROOT/Server/endpointops-set-deployment-mode.py" ]]; then
  install -o root -g root -m 0750 "$APP_ROOT/Server/endpointops-set-deployment-mode.py" /usr/local/sbin/endpointops-set-deployment-mode
fi
if [[ -f "$APP_ROOT/Server/endpointops-webapp.service" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-webapp.service" /etc/systemd/system/endpointops-webapp.service
fi
# Reinstalled on every update like the units around it. The ACME renewal refuses
# to run as root (it says how to fix it) rather than run over paths the web
# account controls.
if [[ -f "$APP_ROOT/Server/endpointops-acme-renew.service" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-acme-renew.service" /etc/systemd/system/endpointops-acme-renew.service
fi
if [[ -f "$APP_ROOT/Server/endpointops-acme-renew.timer" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-acme-renew.timer" /etc/systemd/system/endpointops-acme-renew.timer
fi
if [[ -f "$APP_ROOT/Server/endpointops-dependency-update.service" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-dependency-update.service" /etc/systemd/system/endpointops-dependency-update.service
fi
if [[ -f "$APP_ROOT/Server/endpointops-dependency-update.path" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-dependency-update.path" /etc/systemd/system/endpointops-dependency-update.path
fi
if [[ -f "$APP_ROOT/Server/endpointops-scheduled-backup.service" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-scheduled-backup.service" /etc/systemd/system/endpointops-scheduled-backup.service
fi
if [[ -f "$APP_ROOT/Server/endpointops-scheduled-backup.timer" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-scheduled-backup.timer" /etc/systemd/system/endpointops-scheduled-backup.timer
fi
if [[ -f "$APP_ROOT/Server/endpointops-metrics-sample.service" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-metrics-sample.service" /etc/systemd/system/endpointops-metrics-sample.service
fi
if [[ -f "$APP_ROOT/Server/endpointops-metrics-sample.timer" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-metrics-sample.timer" /etc/systemd/system/endpointops-metrics-sample.timer
fi
if [[ -f "$APP_ROOT/Server/endpointops-vulnerability-scan.service" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-vulnerability-scan.service" /etc/systemd/system/endpointops-vulnerability-scan.service
fi
if [[ -f "$APP_ROOT/Server/endpointops-vulnerability-scan.timer" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-vulnerability-scan.timer" /etc/systemd/system/endpointops-vulnerability-scan.timer
fi
if [[ -f "$APP_ROOT/Server/endpointops-third-party-app-discovery.service" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-third-party-app-discovery.service" /etc/systemd/system/endpointops-third-party-app-discovery.service
fi
if [[ -f "$APP_ROOT/Server/endpointops-third-party-app-discovery.timer" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-third-party-app-discovery.timer" /etc/systemd/system/endpointops-third-party-app-discovery.timer
fi
if [[ -f "$APP_ROOT/Server/endpointops-vuln-kb-sync.service" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-vuln-kb-sync.service" /etc/systemd/system/endpointops-vuln-kb-sync.service
fi
if [[ -f "$APP_ROOT/Server/endpointops-vuln-kb-sync.timer" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-vuln-kb-sync.timer" /etc/systemd/system/endpointops-vuln-kb-sync.timer
fi
if [[ -f "$APP_ROOT/Server/endpointops-conform-license-poll.service" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-conform-license-poll.service" /etc/systemd/system/endpointops-conform-license-poll.service
fi
if [[ -f "$APP_ROOT/Server/endpointops-conform-license-poll.timer" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-conform-license-poll.timer" /etc/systemd/system/endpointops-conform-license-poll.timer
fi
if [[ -f "$APP_ROOT/Server/endpointops-conform-ticket-refresh.service" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-conform-ticket-refresh.service" /etc/systemd/system/endpointops-conform-ticket-refresh.service
fi
if [[ -f "$APP_ROOT/Server/endpointops-conform-ticket-refresh.timer" ]]; then
  install -m 0644 "$APP_ROOT/Server/endpointops-conform-ticket-refresh.timer" /etc/systemd/system/endpointops-conform-ticket-refresh.timer
fi
# There is exactly one Licensing Authority (vendor-operated), and its
# entitlement-signing certificate is a fixed value for every deployment, so it
# ships bundled. An existing file is never overwritten, so a customization
# (e.g. a private/test Licensing Authority) survives a git-pull upgrade.
if [[ -f "$APP_ROOT/Server/licensing-authority-trust.default.json" && ! -f /etc/endpointops-privileged/licensing-authority-trust.json ]]; then
  install -o root -g root -m 0644 "$APP_ROOT/Server/licensing-authority-trust.default.json" /etc/endpointops-privileged/licensing-authority-trust.json
fi

# Re-render installed systemd units for effective install paths so advanced/custom
# deployments do not fall back to default paths during toolkit updates.
python3 - "$APP_ROOT" "$CONFIG_DIR" "$DATA_DIR" "$LOG_DIR" <<'PYUNITS'
from pathlib import Path
import re, sys
app_root, config_dir, data_dir, log_dir = sys.argv[1:5]
web = Path('/etc/systemd/system/endpointops-webapp.service')
if web.exists():
    text = web.read_text(encoding='utf-8')
    text = re.sub(r'ExecStart=/usr/bin/python3\s+\S+/Server/EndpointOpsServer.py\s+--config\s+\S+', f'ExecStart=/usr/bin/python3 {app_root}/Server/EndpointOpsServer.py --config {config_dir}/EndpointOps.config.json', text)
    text = re.sub(r'WorkingDirectory=\S+', f'WorkingDirectory={app_root}', text)
    text = re.sub(r'ReadWritePaths=.*', f'ReadWritePaths={config_dir} {data_dir} {log_dir} /etc/endpointops-privileged/webapp-secrets', text)
    web.write_text(text, encoding='utf-8')
svc = Path('/etc/systemd/system/endpointops-dependency-update.service')
if svc.exists():
    text = svc.read_text(encoding='utf-8')
    text = re.sub(r'--queue-dir\s+\S+', f'--queue-dir {data_dir}/dependency-requests', text)
    text = re.sub(r'--report-path\s+\S+', f'--report-path {data_dir}/system-update-last.json', text)
    text = re.sub(r'--state-path\s+\S+', f'--state-path {data_dir}/system-update-state.json', text)
    text = re.sub(r'--upload-dir\s+\S+', f'--upload-dir {data_dir}/system-update-uploads', text)
    if '--signing-secret-file' not in text:
        text = re.sub(r'(process-dependency-queue[^\n]*)', r'\1 --signing-secret-file /etc/endpointops-privileged/request-signing.key', text)
    if '--operation-allowlist-file' not in text:
        text = re.sub(r'(process-dependency-queue[^\n]*)', r'\1 --operation-allowlist-file /etc/endpointops-privileged/operation-allowlist.json', text)
    if '--approval-dir' not in text:
        text = re.sub(r'(process-dependency-queue[^\n]*)', r'\1 --approval-dir /etc/endpointops-privileged/approved-requests', text)
    svc.write_text(text, encoding='utf-8')
path = Path('/etc/systemd/system/endpointops-dependency-update.path')
if path.exists():
    text = path.read_text(encoding='utf-8')
    text = re.sub(r'^PathExistsGlob=.*$', f'PathExistsGlob={data_dir}/dependency-requests/*.json', text, flags=re.MULTILINE)
    path.write_text(text, encoding='utf-8')
PYUNITS

# Workgroup/Domain -> Standard/Enterprise is a hard cutover at runtime, so an
# existing config and data directory are rewritten here, once, before anything
# below reads them. Idempotent: a no-op on every later update.
if [[ -f "$CONFIG_DIR/EndpointOps.config.json" && -f "$APP_ROOT/Server/endpointops_mode_migration.py" ]]; then
  info "Migrating Workgroup/Domain names in the config and data directory to Standard/Enterprise."
  python3 "$APP_ROOT/Server/endpointops_mode_migration.py" "$CONFIG_DIR/EndpointOps.config.json" "$DATA_DIR"     || fatal "Mode-rename migration failed; the config is unchanged and a backup of the app root is at $BACKUP_FILE."
fi

if [[ -f "$CONFIG_DIR/EndpointOps.config.json" ]]; then
  info "Updating config SchemaVersion, preserving deployment mode, and restoring web server settings."
  python3 - "$CONFIG_DIR/EndpointOps.config.json" "$NEW_VERSION" "$OLD_VERSION" "$BACKUP_FILE" "$PRESERVE_FILE" <<'PYCFG'
import json, pathlib, sys
from datetime import datetime, timezone
p=pathlib.Path(sys.argv[1]); new=sys.argv[2]; old=sys.argv[3]; backup=sys.argv[4]; preserve_path=pathlib.Path(sys.argv[5])
import grp, os
if p.is_symlink():
    # The config directory is writable by the service account; a link here would make root read, and rewrite, a file
    # the web account chose.
    raise SystemExit(f"{p} is a symbolic link; refusing to rewrite it as root.")
c=json.loads(p.read_text(encoding='utf-8'))

def nested(cfg, name):
    value = cfg.get(name)
    return value if isinstance(value, dict) else {}

def load_preserved():
    if preserve_path.exists():
        try:
            data = json.loads(preserve_path.read_text(encoding='utf-8'))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}
    return {}

def set_mode(cfg, mode):
    mode = "Standard" if str(mode).strip().lower().startswith('standard') else "Enterprise"
    web = cfg.setdefault('WebServer', {})
    data_dir = str(web.get('DataDir') or '/var/lib/endpointops-app')
    def is_local_bind(value):
        text = str(value or '').strip().lower()
        return text in {'', 'localhost', '127.0.0.1', '::1'} or text.startswith('127.')
    # Same toggle as the preservation step above: the rewrite is on by default but
    # must not override a deliberate reverse-proxy deployment. Applied here too
    # because the settings pass through both places.
    import os as _os
    _allow_bind_repair = str(_os.environ.get('ALLOW_STANDARD_BIND_REPAIR', '1')).strip().lower() not in {'0', 'false', 'no', 'off'}
    if mode == 'Standard' and _allow_bind_repair and is_local_bind(web.get('BindAddress')):
        web['BindAddressMode'] = 'auto-lan'
        web['BindAddress'] = 'auto-lan'
        web['RequireLocalhostByDefault'] = False
    deploy = cfg.setdefault('Deployment', {})
    deploy['Mode'] = mode
    deploy['AllowedModes'] = ['Enterprise', 'Standard']
    deploy['EnableStandardFeatures'] = mode == 'Standard'
    deploy.setdefault('DefaultEndpointGroup', 'Default Standard')
    agent = cfg.setdefault('AgentApi', {})
    repo = cfg.setdefault('Repository', {})
    wg = cfg.setdefault('StandardDeployment', {})
    agent.setdefault('BasePath', '/api/agent')
    agent.setdefault('RequireHttps', True)
    agent.setdefault('CheckInIntervalMinutes', 60)
    agent.setdefault('EnrollmentTokenHours', 24)
    agent.setdefault('DefaultMaxUses', 10)
    agent.setdefault('TokensFile', data_dir + '/standard/enrollment-tokens.json')
    agent.setdefault('EndpointsFile', data_dir + '/standard/endpoints.json')
    agent.setdefault('JobsFile', data_dir + '/standard/jobs.json')
    agent.setdefault('ReportsDir', data_dir + '/endpoint-status/standard')
    agent.setdefault('MaxReportBytes', 16777216)
    repo.setdefault('Path', data_dir + '/repository')
    repo.setdefault('WindowsPath', data_dir + '/repository/windows')
    repo.setdefault('LinuxPath', data_dir + '/repository/linux')
    repo.setdefault('ManifestPath', data_dir + '/repository/repository-manifest.json')
    wg.setdefault('PreferredMode', 'PullAgent')
    wg.setdefault('AllowPushWizard', False)
    wg.setdefault('StorePushCredentials', False)
    wg.setdefault('EnrollmentPackageOutputDir', data_dir + '/enrollment-packages')
    wg.setdefault('WindowsAgentInstallRoot', r'C:\ProgramData\EndpointOpsStandard')
    wg.setdefault('LinuxAgentInstallRoot', '/opt/endpointops-standard-agent')
    if mode == 'Standard':
        agent['Enabled'] = True
        repo['Enabled'] = True
        repo['AllowPackageDownload'] = True
        wg['Enabled'] = True
        cfg.setdefault('Ldap', {})['Enabled'] = False
        cfg.setdefault('Sso', {})['Enabled'] = False
        cfg.setdefault('Dependencies', {})['InstallLdapTools'] = False
    else:
        agent['Enabled'] = False
        repo['Enabled'] = False
        repo['AllowPackageDownload'] = False
        wg['Enabled'] = False
        deploy['EnableStandardFeatures'] = False
    return mode

preserved = load_preserved()
mode = preserved.get('DeploymentMode') or nested(c, 'Deployment').get('Mode') or 'Enterprise'
# Restore web server runtime settings before enforcing mode so DataDir and paths remain stable.
web = c.setdefault('WebServer', {})
for key, value in (preserved.get('WebServer') or {}).items():
    web[key] = value
mode = set_mode(c, mode)
c['SchemaVersion']=new
tu=c.setdefault('ToolkitUpdate', {})
tu['Enabled']=True
tu['InstalledVersion']=new
tu['PreviousVersion']=old
tu['LastUpdatedAt']=datetime.now(timezone.utc).isoformat().replace('+00:00','Z')
tu['LastBackupPath']=backup
tu['LastPreservedDeploymentMode']=mode
tu['LastPreservedWebServer']={k: web.get(k) for k in ['BindAddressMode','BindAddress','ConfiguratorPort','DashboardPort','TlsEnabled'] if k in web}
tu.setdefault('UpdateCommand','/usr/local/sbin/endpointops-toolkit-update')
tmp=p.with_name(p.name+'.tmp')
try:
    os.unlink(tmp)
except FileNotFoundError:
    pass
fd=os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0), 0o660)
try:
    try:
        os.fchown(fd, 0, grp.getgrnam('endpointops').gr_gid)
    except KeyError:
        pass
    os.fchmod(fd, 0o660)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        fd=-1
        handle.write(json.dumps(c, indent=2)+'\n')
finally:
    if fd != -1:
        os.close(fd)
os.replace(tmp, p)
print(f"Deployment mode preserved: {mode}")
print("Web server settings preserved: " + json.dumps(tu['LastPreservedWebServer'], separators=(',', ':')))
PYCFG
fi

systemctl daemon-reload
# Always-on like endpointops-acme-renew.timer: a no-op until
# LicensingAuthority.* is configured, so a git-pull upgrade (which never
# re-runs the installer's enable step) picks up continuous license
# revalidation. Likewise the knowledge base sync: a no-op unless third-party
# app scanning is enabled and its engine is not "legacy".
if [[ -f /etc/systemd/system/endpointops-vuln-kb-sync.timer ]]; then
  systemctl enable --now endpointops-vuln-kb-sync.timer >/dev/null 2>&1 || true
fi
# The scan timer is always enabled too: the scan is a no-op while every VulnerabilityScanning switch is off, and a server whose
# switches were turned on after setup would otherwise never produce results.
if [[ -f /etc/systemd/system/endpointops-metrics-sample.timer ]]; then
  systemctl enable --now endpointops-metrics-sample.timer >/dev/null 2>&1 || true
fi
if [[ -f /etc/systemd/system/endpointops-vulnerability-scan.timer ]]; then
  systemctl enable --now endpointops-vulnerability-scan.timer >/dev/null 2>&1 || true
fi
if [[ -f /etc/systemd/system/endpointops-conform-license-poll.timer ]]; then
  systemctl enable --now endpointops-conform-license-poll.timer >/dev/null 2>&1 || true
fi
if [[ -f /etc/systemd/system/endpointops-conform-ticket-refresh.timer ]]; then
  systemctl enable --now endpointops-conform-ticket-refresh.timer >/dev/null 2>&1 || true
fi
info "Repairing runtime log/status ownership before service restart."
repair_runtime_permissions
# Seed the dedicated audit log from legacy webapp log entries. This preserves
# audit history across the transition from webapp-derived audit display to a
# dedicated audit file without truncating either source.
python3 - "$LOG_DIR" <<'PYAUDIT' 2>/dev/null || true
import pathlib, re, sys
log_dir=pathlib.Path(sys.argv[1])
web=log_dir/'endpointops-webapp.log'
audit=log_dir/'endpointops-audit.log'
pattern=re.compile(r'\b(by|deleted by|queued by|created by|uploaded by|saved through web app by|upserted by)\b', re.I)
existing=set()
if audit.exists():
    existing=set(audit.read_text(encoding='utf-8', errors='replace').splitlines())
lines=[]
if web.exists():
    for line in web.read_text(encoding='utf-8', errors='replace').splitlines():
        if pattern.search(line) and line not in existing:
            lines.append(line)
if lines:
    with audit.open('a', encoding='utf-8') as f:
        for line in lines:
            f.write(line+'\n')
PYAUDIT
repair_runtime_permissions
if [[ "$NO_RESTART" != "1" ]]; then
  info "Restarting $SERVICE_NAME"
  systemctl restart "$SERVICE_NAME"
else
  info "Service restart skipped because --no-restart was supplied."
fi
write_status "success" "EndpointOps has been updated successfully to build $NEW_VERSION."
info "Toolkit update completed successfully. Previous=$OLD_VERSION New=$NEW_VERSION Backup=$BACKUP_FILE"

cat <<EOF
OK: EndpointOps Platform update complete.
Friendly message: EndpointOps has been updated successfully to build $NEW_VERSION.
Previous version: $OLD_VERSION
New version:      $NEW_VERSION
Backup:           $BACKUP_FILE
Log backup:       $LOG_BACKUP_FILE
Preserved mode:   $(python3 - "$CONFIG_DIR/EndpointOps.config.json" <<'PYOUT' 2>/dev/null || echo unknown
import json, pathlib, sys
c=json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))
print(c.get('Deployment',{}).get('Mode','unknown'))
PYOUT
)
App root:         $APP_ROOT
Service:          $SERVICE_NAME
Log file:         $LOG_FILE
Status file:      $STATUS_FILE
Git tag signer:   ${GIT_TAG_SIGNER:-N/A}
EOF
