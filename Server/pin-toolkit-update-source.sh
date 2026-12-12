#!/usr/bin/env bash
# Lets "Update to latest (verified)" work: sets the public release repository as the update source and pins the
# release signing key that update tags must be signed with. Safe to run again; it only fills what is missing.
#
#   sudo bash Server/pin-toolkit-update-source.sh
#
# TOOLKIT_GIT_REMOTE_URL     use another repository as the update source
# PRIVILEGED_CONFIG_DIR      where the root-owned settings live (default /etc/endpointops-privileged)
set -euo pipefail

RELEASE_KEY_FPR="D182059CB5D45127683733172110E629FF780352"
DEFAULT_REMOTE="https://github.com/GambitZA/EndpointOps.git"
CONFIG_DIR="${PRIVILEGED_CONFIG_DIR:-/etc/endpointops-privileged}"
REMOTE_URL="${TOOLKIT_GIT_REMOTE_URL:-$DEFAULT_REMOTE}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEY_FILE="${RELEASE_KEY_FILE:-$HERE/release-signing-key.asc}"

fail() { echo "ERROR: $*" >&2; exit 1; }

[[ "$(id -u)" -eq 0 ]] || fail "Run this as root: sudo bash $0"
[[ -f "$KEY_FILE" ]] || fail "The release key file was not found at $KEY_FILE."
command -v python3 >/dev/null 2>&1 || fail "python3 is required."
command -v gpg >/dev/null 2>&1 || fail "gpg is required to check the release key. Install it with: apt-get install -y gnupg"
[[ -d "$CONFIG_DIR" ]] || fail "$CONFIG_DIR does not exist. Install the EndpointOps server first."

found="$(gpg --batch --with-colons --import-options show-only --import "$KEY_FILE" 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')"
[[ "$found" == "$RELEASE_KEY_FPR" ]] || fail "The key in $KEY_FILE has fingerprint '${found:-none}', not the release key $RELEASE_KEY_FPR. Nothing was changed."

CONFIG_DIR="$CONFIG_DIR" REMOTE_URL="$REMOTE_URL" KEY_FILE="$KEY_FILE" RELEASE_KEY_FPR="$RELEASE_KEY_FPR" python3 - <<'PYPIN'
import json, os, tempfile
from pathlib import Path

config_dir = Path(os.environ["CONFIG_DIR"])
armored = Path(os.environ["KEY_FILE"]).read_text(encoding="ascii").strip() + chr(10)
fpr = os.environ["RELEASE_KEY_FPR"]


def load(path):
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SystemExit(str(path) + " is not a JSON object; fix or remove it and run this again.")
    return data


def store(path, data):
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".pin-")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
        handle.write(chr(10))
    os.chmod(tmp, 0o644)
    os.chown(tmp, 0, 0)
    os.replace(tmp, path)


git_path = config_dir / "toolkit-git-update.json"
git = load(git_path)
if str(git.get("GitRemoteUrl") or "").strip():
    print("Update source already set: " + str(git["GitRemoteUrl"]))
else:
    git["GitRemoteUrl"] = os.environ["REMOTE_URL"]
    git.setdefault("GitRef", "latest")
    git.setdefault("GitDeployKeyFile", "")
    store(git_path, git)
    print("Update source set to " + git["GitRemoteUrl"])

trust_path = config_dir / "toolkit-update-trust.json"
trust = load(trust_path)
prints = [str(x).strip().upper().replace(" ", "") for x in trust.get("TrustedGitTagSigningFingerprints") or [] if str(x).strip()]
if prints:
    print("Update signing key already pinned: " + ", ".join(prints))
else:
    trust.setdefault("RequireSignedToolkitPackages", True)
    trust.setdefault("TrustedSigningCertificates", [])
    trust.setdefault("TrustedSigningKeyIds", [])
    trust.setdefault("AllowToolkitVersionRollback", False)
    trust["RequireSignedGitTag"] = True
    trust["TrustedGitTagSigningFingerprints"] = [fpr]
    trust["TrustedGitTagSigningPublicKeys"] = [armored]
    store(trust_path, trust)
    print("Pinned the release signing key " + fpr)
PYPIN
