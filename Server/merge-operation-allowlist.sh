#!/usr/bin/env bash
# merge-operation-allowlist.sh: adds the privileged operations this release knows about to an existing
# /etc/endpointops-privileged/operation-allowlist.json that an older install wrote.
#
# Entries that are already in the file are never changed, loosened or removed; only operations that are missing
# are added, with the same defaults a fresh install writes. The file is replaced atomically, root-owned, mode 0644.
# Running it again changes nothing. Run as root:  sudo bash /opt/endpointops-app/Server/merge-operation-allowlist.sh
# The queue signer and the broker read the list on every request, so no restart is needed.
set -Eeuo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "This script writes a root-owned file. Run it as root:  sudo bash $0" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required but was not found on PATH." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export SCRIPT_DIR
export ALLOWLIST_FILE="${OPERATION_ALLOWLIST_FILE:-${PRIVILEGED_CONFIG_DIR:-/etc/endpointops-privileged}/operation-allowlist.json}"

python3 - <<'PYMERGE'
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path

script_dir = Path(os.environ["SCRIPT_DIR"])
target = Path(os.environ["ALLOWLIST_FILE"])


def fail(message):
    print("ERROR: " + message, file=sys.stderr)
    sys.exit(1)


def load_defaults(filename, module_name):
    path = script_dir / filename
    if not path.is_file():
        fail(f"{path} is missing, so the default operations are unknown. Re-run the installer or update the toolkit, then run this script again.")
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.DEFAULT_OPERATION_ALLOWLIST["Operations"]


defaults = dict(load_defaults("endpointops-queue-signer.py", "eo_queue_signer_defaults"))
defaults.update(load_defaults("endpointops-privileged-helper.py", "eo_helper_defaults"))

if target.is_symlink() or (target.exists() and not target.is_file()):
    fail(f"{target} is not a regular file, so it was left alone. Inspect it on the server console.")
if not target.exists():
    fail(f"{target} does not exist. A server without this file uses the built-in defaults, which already include every operation; nothing to merge.")
try:
    current = json.loads(target.read_text(encoding="utf-8"))
except Exception as exc:
    fail(f"{target} is not valid JSON ({exc}), so it was left alone. Fix or move it aside, then run this script again.")
if not isinstance(current, dict) or not isinstance(current.get("Operations"), dict):
    fail(f"{target} has no \"Operations\" object, so it was left alone. Move it aside and re-run the installer to write a fresh one.")

path_keys = ("APP_ROOT", "CONFIG_DIR", "DATA_DIR", "LOG_DIR")
default_paths = defaults["toolkit-git-update"]["InstallPaths"]
actual_paths = {}
for key in path_keys:
    value = os.environ.get(key, "").strip()
    if not value:
        for name in ("toolkit-git-update", "toolkit-update", "restore-backup"):
            entry = current["Operations"].get(name)
            listed = ((entry or {}).get("InstallPaths") or {}).get(key) if isinstance(entry, dict) else None
            if isinstance(listed, list) and len(listed) == 1 and isinstance(listed[0], str) and listed[0].startswith("/"):
                value = listed[0]
                break
    actual_paths[key] = value or default_paths[key][0]
replacements = [(default_paths[key][0], actual_paths[key]) for key in path_keys if default_paths[key][0] != actual_paths[key]]


def localise(value):
    if isinstance(value, str):
        for old, new in replacements:
            if value == old or value.startswith(old + "/"):
                return new + value[len(old):]
        return value
    if isinstance(value, list):
        return [localise(x) for x in value]
    if isinstance(value, dict):
        return {k: localise(v) for k, v in value.items()}
    return value


added = [name for name in defaults if name not in current["Operations"]]
if not added:
    print("The operation allowlist already lists every operation this release knows; nothing changed.")
    sys.exit(0)
for name in added:
    current["Operations"][name] = localise(defaults[name])

fd, tmp = tempfile.mkstemp(prefix=".operation-allowlist.", suffix=".tmp", dir=str(target.parent))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(current, indent=2) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chown(tmp, 0, 0)
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)
except BaseException:
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    raise
print("Added to the operation allowlist: " + ", ".join(added) + ". Existing entries were not changed.")
print("The queue signer and the broker read the list on every request; no restart is needed.")
PYMERGE
