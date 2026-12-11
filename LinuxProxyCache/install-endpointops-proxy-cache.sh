#!/usr/bin/env bash
set -euo pipefail
INSTALL_ROOT="${INSTALL_ROOT:-/opt/endpointops-proxy-cache}"
CONFIG_DIR="${CONFIG_DIR:-/etc/endpointops-proxy-cache}"
CACHE_DIR="${CACHE_DIR:-/var/cache/endpointops-proxy-cache}"
LOG_DIR="${LOG_DIR:-/var/log/endpointops-proxy-cache}"
SERVICE_FILE="${SERVICE_FILE:-/etc/systemd/system/endpointops-proxy-cache.service}"
mkdir -p "$INSTALL_ROOT" "$CONFIG_DIR" "$CACHE_DIR" "$LOG_DIR"
install -m 0755 "$(dirname "$0")/endpointops-proxy-cache-server.py" "$INSTALL_ROOT/endpointops-proxy-cache-server.py"
if [ ! -f "$CONFIG_DIR/config.json" ]; then
  # The server fails closed (refuses every request) if AuthToken is empty, so a fresh
  # install generates a random token. Copy this value into every endpoint's
  # UpdateProxyCache.Security.AuthToken.
  if command -v openssl >/dev/null 2>&1; then
    AUTH_TOKEN="$(openssl rand -hex 32)"
  else
    AUTH_TOKEN="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  fi
  cat > "$CONFIG_DIR/config.json" <<JSON
{
  "Name": "EndpointOps-ProxyCache-01",
  "Site": "Default",
  "PublicUrl": "https://proxy-cache.example.com:8443",
  "BindAddress": "0.0.0.0",
  "Port": 8443,
  "TlsCertFile": "",
  "TlsKeyFile": "",
  "CacheDirectory": "$CACHE_DIR",
  "MaxSizeGB": 100,
  "RetentionDays": 30,
  "DirectInternetFallback": true,
  "AllowCrossSiteFallback": true,
  "MaxProxyLoadPercent": 85,
  "RequireAuthToken": true,
  "AuthToken": "$AUTH_TOKEN",
  "SigningKeyFile": "",
  "SigningKeyId": "",
  "SelectionTtlSeconds": 30,
  "ProxyServers": []
}
JSON
  chmod 0640 "$CONFIG_DIR/config.json"
fi

# Generate a self-signed, SAN-aware TLS cert/key if config.json names paths that don't
# exist yet. Skipped if TlsCertFile/TlsKeyFile are blank (TLS terminated at a reverse
# proxy) or if the files already exist (an existing certificate is never overwritten).
if command -v openssl >/dev/null 2>&1; then
  python3 - "$CONFIG_DIR/config.json" <<'PYEOF'
import ipaddress, json, socket, subprocess, sys
from pathlib import Path

config_path = Path(sys.argv[1])
cfg = json.loads(config_path.read_text(encoding="utf-8"))
cert_path = str(cfg.get("TlsCertFile") or "").strip()
key_path = str(cfg.get("TlsKeyFile") or "").strip()
if not cert_path or not key_path:
    sys.exit(0)  # no TLS paths configured -- reverse-proxy-terminated TLS is the intended setup
cert_path, key_path = Path(cert_path), Path(key_path)
if cert_path.exists() and key_path.exists():
    sys.exit(0)  # already provisioned (by an admin or an earlier run) -- never overwrite

bind_address = str(cfg.get("BindAddress") or "")
public_url = str(cfg.get("PublicUrl") or "")
public_host = ""
if public_url:
    from urllib.parse import urlparse
    public_host = urlparse(public_url).hostname or ""

host = socket.getfqdn() or socket.gethostname() or "endpointops-proxy-cache"
sans = ["DNS:localhost", f"DNS:{host}", "IP:127.0.0.1"]
for candidate in (bind_address, public_host):
    candidate = (candidate or "").strip()
    if not candidate:
        continue
    try:
        ip = ipaddress.ip_address(candidate)
        if not ip.is_unspecified and str(ip) != "127.0.0.1":
            sans.append(f"IP:{ip}")
    except ValueError:
        if candidate not in {"localhost", "0.0.0.0"}:
            sans.append(f"DNS:{candidate}")

cert_path.parent.mkdir(parents=True, exist_ok=True)
subprocess.run(
    ["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:3072", "-sha256", "-days", "825",
     "-subj", f"/CN={host}",
     "-addext", "subjectAltName = " + ",".join(dict.fromkeys(sans)),
     "-keyout", str(key_path), "-out", str(cert_path)],
    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
key_path.chmod(0o600)
cert_path.chmod(0o644)
PYEOF
fi

# The service runs as a dedicated unprivileged account, not root: it is a
# network-facing HTTP listener that parses untrusted paths and JSON, and nothing it
# does needs root. Ownership of existing root-owned trees (the cache can be tens of GB)
# is migrated here, and the unit is switched only after every step has succeeded.
# Re-running is safe and resumes where a failure stopped.
SERVICE_USER="${SERVICE_USER:-endpointops-cache}"
SERVICE_NAME="endpointops-proxy-cache.service"

write_unit() {
  local run_as="$1"
  # CAP_NET_BIND_SERVICE keeps a config that names a port below 1024 working
  # without root; it grants nothing else.
  cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=EndpointOps Proxy Cache Control Plane
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/env python3 $INSTALL_ROOT/endpointops-proxy-cache-server.py --config $CONFIG_DIR/config.json
Restart=on-failure
RestartSec=5
User=$run_as
Group=$run_as
NoNewPrivileges=true
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=$CONFIG_DIR $CACHE_DIR $LOG_DIR

[Install]
WantedBy=multi-user.target
EOF
}

ensure_service_account() {
  if getent passwd "$SERVICE_USER" >/dev/null 2>&1; then
    return 0
  fi
  local nologin
  nologin="$(command -v nologin 2>/dev/null || true)"
  [ -n "$nologin" ] || nologin=/usr/sbin/nologin
  useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "$nologin" "$SERVICE_USER"
}

# chown -R is run as root over trees a less-privileged account has been
# writing into, so a planted symlink must never be followed: find does not
# descend into symlinks by default and chown -h acts on the link itself.
# -xdev keeps it off other filesystems. Only entries not already owned by the
# service account are touched, which makes the pass resumable and cheap to
# re-run. A tree that is not clearly an application directory is refused
# rather than chowned.
own_tree() {
  local tree="$1" skip="${2:-}"
  case "$tree" in
    /*) ;;
    *) echo "refusing to chown a relative path: $tree" >&2; return 1 ;;
  esac
  while [ "${#tree}" -gt 1 ] && [ "${tree%/}" != "$tree" ]; do tree="${tree%/}"; done
  case "$tree" in
    /|/etc|/var|/usr|/bin|/sbin|/lib|/lib32|/lib64|/boot|/dev|/proc|/sys|/run|/root|/home|/opt|/srv|/tmp|/mnt|/media \
    |/var/cache|/var/log|/var/lib|/var/tmp|/usr/local|/etc/systemd|/etc/ssl)
      echo "refusing to chown a shared system directory: $tree" >&2
      return 1 ;;
    *..*)
      echo "refusing a path containing '..': $tree" >&2
      return 1 ;;
  esac
  mkdir -p "$tree" || return 1
  if [ -n "$skip" ]; then
    find "$tree" -xdev -path "$skip" -prune -o \( ! -user "$SERVICE_USER" -o ! -group "$SERVICE_USER" \) -exec chown -h "$SERVICE_USER:$SERVICE_USER" {} + || return 1
  else
    find "$tree" -xdev \( ! -user "$SERVICE_USER" -o ! -group "$SERVICE_USER" \) -exec chown -h "$SERVICE_USER:$SERVICE_USER" {} + || return 1
  fi
}

# Files config.json points at that live outside the trees above (an admin's own
# certificate, for instance). They are chowned individually; their parent
# directories are never touched, and the readability check below reports a
# parent the account cannot traverse instead of widening it.
configured_external_files() {
  python3 - "$CONFIG_DIR/config.json" <<'PYEOF'
import json, sys
from pathlib import Path
try:
    cfg = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
except (OSError, ValueError):
    sys.exit(0)
for key in ("TlsCertFile", "TlsKeyFile", "SigningKeyFile"):
    value = str(cfg.get(key) or "").strip()
    if value:
        print(value)
PYEOF
}

configured_cache_dir() {
  python3 - "$CONFIG_DIR/config.json" <<'PYEOF'
import json, sys
from pathlib import Path
try:
    cfg = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
except (OSError, ValueError):
    sys.exit(0)
value = str(cfg.get("CacheDirectory") or "").strip()
if value:
    print(value)
PYEOF
}

service_can_read() {
  runuser -u "$SERVICE_USER" -- test -r "$1"
}

migrate_to_service_account() {
  ensure_service_account || return 1

  # The config tree: the service rewrites config.json by atomic replace, so it
  # needs the directory, not just the file. The application code under
  # $INSTALL_ROOT stays root-owned so the service cannot rewrite itself.
  own_tree "$CONFIG_DIR" || return 1
  # squid's own cache lives under the cache directory and belongs to squid's
  # account; taking it would break the data plane.
  own_tree "$CACHE_DIR" "$CACHE_DIR/squid" || return 1
  own_tree "$LOG_DIR" || return 1

  local cfg_cache_dir
  cfg_cache_dir="$(configured_cache_dir || true)"
  if [ -n "$cfg_cache_dir" ] && [ "$cfg_cache_dir" != "$CACHE_DIR" ]; then
    echo "config.json CacheDirectory ($cfg_cache_dir) differs from CACHE_DIR ($CACHE_DIR); the unit only grants write access to CACHE_DIR." >&2
    echo "Re-run with CACHE_DIR=$cfg_cache_dir." >&2
    return 1
  fi

  local f
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    if [ -e "$f" ] || [ -L "$f" ]; then
      chown -h "$SERVICE_USER:$SERVICE_USER" "$f" || return 1
    fi
    if [ -e "$f" ] && ! service_can_read "$f"; then
      echo "$SERVICE_USER cannot read $f (check the permissions of its parent directories)." >&2
      return 1
    fi
  done < <(configured_external_files)

  service_can_read "$CONFIG_DIR/config.json" || { echo "$SERVICE_USER cannot read $CONFIG_DIR/config.json" >&2; return 1; }
  runuser -u "$SERVICE_USER" -- test -w "$CONFIG_DIR" || { echo "$SERVICE_USER cannot write to $CONFIG_DIR" >&2; return 1; }
  runuser -u "$SERVICE_USER" -- test -w "$CACHE_DIR" || { echo "$SERVICE_USER cannot write to $CACHE_DIR" >&2; return 1; }
  runuser -u "$SERVICE_USER" -- test -w "$LOG_DIR" || { echo "$SERVICE_USER cannot write to $LOG_DIR" >&2; return 1; }
}

# Stopped while ownership changes so the old root-run process is not creating
# root-owned files behind the pass.
if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
  systemctl stop "$SERVICE_NAME"
fi

RUN_AS="$SERVICE_USER"
if ! migrate_to_service_account; then
  echo "Service-account migration failed; leaving the unit running as root. Fix the error above and re-run this installer." >&2
  RUN_AS=root
fi

write_unit "$RUN_AS"
systemctl daemon-reload
systemctl enable "$SERVICE_NAME"
systemctl restart "$SERVICE_NAME"

if [ "$RUN_AS" != "root" ]; then
  # A node that cannot start under the new account is an outage that did not
  # exist before; fall back to root and say so rather than leave it down.
  started=0
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 1
    if systemctl is-active --quiet "$SERVICE_NAME"; then started=1; break; fi
  done
  if [ "$started" -ne 1 ]; then
    journalctl -u "$SERVICE_NAME" -n 20 --no-pager >&2 || true
    echo "The service did not start as $SERVICE_USER; reverting the unit to root." >&2
    RUN_AS=root
    write_unit root
    systemctl daemon-reload
    systemctl restart "$SERVICE_NAME"
  fi
fi

if [ "$RUN_AS" = "root" ]; then
  echo "WARNING: $SERVICE_NAME is running as root. See the messages above." >&2
fi
cat <<MSG
EndpointOps proxy/cache control-plane role installed.
Config: $CONFIG_DIR/config.json
Cache dir: $CACHE_DIR
Service: systemctl status endpointops-proxy-cache.service (runs as $RUN_AS)
TLS: a self-signed certificate is auto-generated if config.json names TlsCertFile/
TlsKeyFile paths that don't already exist. Leave both blank in config.json instead
if you'd rather terminate TLS at a reverse proxy.

Node authentication: a random AuthToken was generated in $CONFIG_DIR/config.json.
Copy its exact value into every endpoint's UpdateProxyCache.Security.AuthToken so
they can reach this control plane (RequireAuthToken=true means every request,
including /health, is refused without it).

Response signing (RequireSignedProxyMetadata, default true on every endpoint):
SigningKeyFile/SigningKeyId are NOT set yet -- generate an RSA key and a
matching self-signed certificate, set SigningKeyFile to the private key path
in this config, and pin the public certificate + a KeyId of your choosing into
every endpoint's UpdateProxyCache.Security.TrustedProxyMetadataSigningCertificates
/ TrustedProxyMetadataSigningKeyIds. Until that is done, /api/proxy/select
responses go out unsigned and endpoints enforcing RequireSignedProxyMetadata
(the default) will reject every selection, falling back to direct/static
behavior rather than trusting an unverified traffic-controller response.
MSG
