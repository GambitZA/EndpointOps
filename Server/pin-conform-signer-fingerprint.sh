#!/usr/bin/env bash
# Records the fingerprint of the Conform Signer's key, so the setup wizard can trust that one key on this server without a
# console approval. Only the very first key is affected: the server accepts a first-trust request when its certificate has
# exactly this fingerprint and no key is trusted yet. Changing keys later is approved by the Conform Signer itself.
# Safe to run again; it never replaces a different fingerprint unless you say so.
#
#   sudo bash Server/pin-conform-signer-fingerprint.sh AB:CD:...            the fingerprint shown in the Conform Signer
#   sudo CONFORM_SIGNER_FINGERPRINT=AB:CD:... bash Server/pin-conform-signer-fingerprint.sh
#   sudo bash Server/pin-conform-signer-fingerprint.sh                      asks for it
#   sudo bash Server/pin-conform-signer-fingerprint.sh --replace AB:CD:...  replaces a different recorded fingerprint
#   sudo bash Server/pin-conform-signer-fingerprint.sh --remove             goes back to console approval for a first key
#
# PRIVILEGED_CONFIG_DIR    where the root-owned settings live (default /etc/endpointops-privileged)
set -euo pipefail

CONFIG_DIR="${PRIVILEGED_CONFIG_DIR:-/etc/endpointops-privileged}"
TARGET="$CONFIG_DIR/conform-signer-fingerprint"
REPLACE=0
REMOVE=0
SUPPLIED="${CONFORM_SIGNER_FINGERPRINT:-}"

fail() { echo "ERROR: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --replace) REPLACE=1 ;;
    --remove) REMOVE=1 ;;
    -*) fail "Unknown option $1. Use --replace or --remove, or give the fingerprint." ;;
    *) SUPPLIED="$1" ;;
  esac
  shift
done

[[ "$(id -u)" -eq 0 ]] || fail "Run this as root: sudo bash $0"
command -v python3 >/dev/null 2>&1 || fail "python3 is required."
[[ -d "$CONFIG_DIR" ]] || fail "$CONFIG_DIR does not exist. Install the EndpointOps server first."

if [[ "$REMOVE" == "1" ]]; then
  if [[ -e "$TARGET" ]]; then
    rm -f -- "$TARGET"
    echo "Removed $TARGET. A first signing key now needs a console approval again."
  else
    echo "No Conform Signer fingerprint was recorded; nothing to remove."
  fi
  exit 0
fi

if [[ -z "$SUPPLIED" && -s "$TARGET" ]]; then
  echo "Conform Signer fingerprint already recorded: $(tr -d '\n' < "$TARGET")"
  exit 0
fi

if [[ -z "$SUPPLIED" ]]; then
  if [[ -t 0 ]]; then
    echo "Setup can trust your Conform Signer's key without a console step if you give its fingerprint now."
    echo "Open the Conform Signer and copy the 'Key fingerprint' line (it looks like AB:CD:EF:...)."
    read -r -p "Conform Signer key fingerprint (press Enter to skip): " SUPPLIED || SUPPLIED=""
  fi
  if [[ -z "$SUPPLIED" ]]; then
    echo "No fingerprint given, so the first signing key will need a console approval from the setup wizard."
    echo "To add it later: sudo bash $0 <fingerprint>"
    exit 0
  fi
fi

TARGET="$TARGET" SUPPLIED="$SUPPLIED" REPLACE="$REPLACE" python3 - <<'PYPIN'
import os
import re
import sys
import tempfile
from pathlib import Path

target = Path(os.environ["TARGET"])
raw = os.environ["SUPPLIED"]
text = re.sub(r"[\s:]", "", raw).upper()
if not re.fullmatch(r"[0-9A-F]{64}", text):
    sys.exit("ERROR: '" + raw.strip() + "' is not a SHA-256 fingerprint (32 bytes: 64 hex digits, usually shown with colons). Copy the 'Key fingerprint' line from the Conform Signer and run this again. Nothing was changed.")
fingerprint = ":".join(text[i:i + 2] for i in range(0, 64, 2))

if target.exists():
    current = re.sub(r"[\s:]", "", target.read_text(encoding="utf-8")).upper()
    if current == text:
        print("Conform Signer fingerprint already recorded: " + fingerprint)
        sys.exit(0)
    if os.environ["REPLACE"] != "1":
        sys.exit("A different Conform Signer fingerprint is already recorded in " + str(target) + ": " + ":".join(current[i:i + 2] for i in range(0, len(current), 2)) + ". It was kept. If you changed signers on purpose, run this again with --replace.")
    print("Replacing the recorded Conform Signer fingerprint.")

fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".pin-")
with os.fdopen(fd, "w", encoding="utf-8") as handle:
    handle.write(fingerprint + chr(10))
    handle.flush()
    os.fsync(handle.fileno())
os.chmod(tmp, 0o644)
os.chown(tmp, 0, 0)
os.replace(tmp, target)
print("Recorded Conform Signer fingerprint " + fingerprint + " in " + str(target) + ".")
print("The setup wizard can now trust a first signing key with this fingerprint without a console approval.")
PYPIN
