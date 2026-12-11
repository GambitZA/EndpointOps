#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/endpointops"
CONFIG_DIR="/etc/endpointops"
LOG_DIR="/var/lib/endpointops/logs"
STATE_DIR="/var/lib/endpointops"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this installer as root." >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required for the Linux EndpointOps." >&2
  exit 2
fi

# $CONFIG_DIR is shared with the server install when both run on one host
# (/etc/endpointops is 0770 root:endpointops there so the web app can save its
# own config). Only create it when absent; never loosen or tighten an existing one.
install -d -m 0755 "$INSTALL_DIR" "$INSTALL_DIR/support"
[[ -d "$CONFIG_DIR" ]] || install -d -m 0755 "$CONFIG_DIR"
install -d -m 0700 "$STATE_DIR" "$LOG_DIR"
# The hardened check-only unit declares ReadWritePaths=/var/log/endpointops. systemd requires every ReadWritePaths entry to exist at namespace-setup time, so create it here.
install -d -m 0755 /var/log/endpointops
install -m 0755 "$SRC_DIR/LinuxEndpointOps.py" "$INSTALL_DIR/LinuxEndpointOps.py"

# The agent's self-check reads a detached RSA manifest and signature beside the script. Install both or neither; a package with no pair removes any old one, which would no longer match the script.
MANIFEST_JSON="$SRC_DIR/LinuxEndpointOps.py.manifest.json"
MANIFEST_SIG="$SRC_DIR/LinuxEndpointOps.py.manifest.sig"
HAVE_MANIFEST=0
if [[ -f "$MANIFEST_JSON" && -f "$MANIFEST_SIG" ]]; then
  install -m 0644 "$MANIFEST_JSON" "$INSTALL_DIR/LinuxEndpointOps.py.manifest.json"
  install -m 0644 "$MANIFEST_SIG" "$INSTALL_DIR/LinuxEndpointOps.py.manifest.sig"
  HAVE_MANIFEST=1
else
  rm -f "$INSTALL_DIR/LinuxEndpointOps.py.manifest.json" "$INSTALL_DIR/LinuxEndpointOps.py.manifest.sig"
  echo "WARNING: no signed manifest and signature beside LinuxEndpointOps.py in the package; the installed-artifact self-check will report NotDeployed." >&2
fi

# The public half of the agent-update signing key. It is public, so it may ride
# in the package; what makes it trusted is the endpoint's own config naming it.
TRUST_CERT=""
for candidate in "$SRC_DIR/agent-update-signing.cert.pem" "$SRC_DIR/../Server/agent-update-signing.cert.pem"; do
  if [[ -f "$candidate" ]]; then
    TRUST_CERT="$candidate"
    break
  fi
done
if [[ -n "$TRUST_CERT" ]]; then
  install -m 0644 "$TRUST_CERT" "$CONFIG_DIR/agent-update-signing.cert.pem"
fi

install -m 0644 "$SRC_DIR/README-Linux.md" "$INSTALL_DIR/README-Linux.md"
install -m 0644 "$SRC_DIR/LinuxRequiredSoftware.csv" "$CONFIG_DIR/LinuxRequiredSoftware.csv"

if [[ ! -f "$CONFIG_DIR/linux-endpointops.json" ]]; then
  # 0600: this config can hold a secret AuthToken, so the file must not be world-readable.
  install -m 0600 "$SRC_DIR/linux-endpointops.config.template.json" "$CONFIG_DIR/linux-endpointops.json"
  echo "Created default config: $CONFIG_DIR/linux-endpointops.json"
  # Pin the signing key in the NEW config only; an existing config is the operator's and is never edited. Pinning makes the self-check active (non-strict).
  if [[ "$HAVE_MANIFEST" -eq 1 && -n "$TRUST_CERT" ]]; then
    if python3 - "$CONFIG_DIR/linux-endpointops.json" "$INSTALL_DIR/LinuxEndpointOps.py.manifest.json" "$CONFIG_DIR/agent-update-signing.cert.pem" <<'PIN_TRUST'
import json
import os
import sys

config_path, manifest_path, cert_path = sys.argv[1:4]
with open(manifest_path, encoding="utf-8") as handle:
    key_id = str(json.load(handle).get("KeyId") or "").strip()
if not key_id:
    sys.exit("the manifest carries no KeyId")
with open(config_path, encoding="utf-8") as handle:
    config = json.load(handle)
integrity = config.setdefault("IntegrityCheck", {})
integrity["TrustedUpdateSigningKeyIds"] = [key_id]
integrity["TrustedUpdateSigningCertificateFiles"] = [cert_path]
temp_path = config_path + ".tmp"
with open(temp_path, "w", encoding="utf-8") as handle:
    json.dump(config, handle, indent=2)
    handle.write("\n")
os.chmod(temp_path, 0o600)
os.replace(temp_path, config_path)
PIN_TRUST
    then
      echo "Pinned the agent-update signing key in the new config; the installed-artifact self-check is active."
    else
      echo "WARNING: could not pin the signing key in $CONFIG_DIR/linux-endpointops.json; set IntegrityCheck.TrustedUpdateSigningKeyIds and TrustedUpdateSigningCertificateFiles by hand." >&2
    fi
  fi
else
  echo "Config already exists; leaving unchanged: $CONFIG_DIR/linux-endpointops.json"
  if [[ "$HAVE_MANIFEST" -eq 1 && -n "$TRUST_CERT" ]]; then
    echo "To activate the installed-artifact self-check on this endpoint, pin the signing key (IntegrityCheck.TrustedUpdateSigningKeyIds and the certificate) with the provisioning tool from the package: python3 $SRC_DIR/endpointops-trust-pins.py bundle --certificate $CONFIG_DIR/agent-update-signing.cert.pem --key-id <the manifest's KeyId> --out <bundle>, then apply --bundle <bundle> --expected-thumbprint <thumbprint read from the certificate>."
  fi
fi

install -m 0644 "$SRC_DIR/endpointops.service" /etc/systemd/system/endpointops.service
if [[ -f "$SRC_DIR/endpointops-checkonly.service" ]]; then
  install -m 0644 "$SRC_DIR/endpointops-checkonly.service" /etc/systemd/system/endpointops-checkonly.service
fi
install -m 0644 "$SRC_DIR/endpointops.timer" /etc/systemd/system/endpointops.timer

systemctl daemon-reload
systemctl enable endpointops.timer

echo "Installed Linux EndpointOps."
echo "Edit $CONFIG_DIR/linux-endpointops.json before starting production updates."
echo "Test check-only with: systemctl start endpointops-checkonly.service"
echo "Test live service with: systemctl start endpointops.service"
echo "Start timer with: systemctl start endpointops.timer"
