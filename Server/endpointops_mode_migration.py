#!/usr/bin/env python3
"""One-shot upgrade migration for the Workgroup/Domain -> Standard/Enterprise rename.

Nothing at runtime accepts the old names. This module rewrites the state a
deployed server already holds:

- the server config: keys, Deployment.Mode/AllowedModes, installed paths and
  store paths, artifact types, role names, and the free-text Notes;
- the on-disk data directory `<DataDir>/workgroup` -> `<DataDir>/standard`;
- the role name `WorkgroupAdmin` -> `StandardAdmin` on local users.

Every function is idempotent: once a config carries no old names it is
returned unchanged, so running this on every toolkit update and every server
start costs nothing after the first.

Free-text labels the operator chose (DefaultEndpointGroup, group and tag
names) are left alone: enrolled endpoint records already carry them, and
renaming the config's copy alone would split the fleet across two groups.
"""
from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any, List, Tuple

LEGACY_DATA_SUBDIR = "workgroup"
CURRENT_DATA_SUBDIR = "standard"

_MODE_VALUES = {"workgroup": "Standard", "domain": "Enterprise"}
_ROLE_VALUES = {"workgroupadmin": "StandardAdmin"}
# Keys whose string values are operator-chosen labels, never identifiers.
_LABEL_KEYS = {"DefaultEndpointGroup", "Group", "Groups", "Tags", "Tag", "Name", "DisplayName", "ClientName"}

_DOMAIN_MODE_PHRASES = [
    (re.compile(r"\bDomain([- ])mode"), r"Enterprise\1mode"),
    (re.compile(r"\bdomain([- ])mode"), r"enterprise\1mode"),
    (re.compile(r"\bDomain (and|or) Standard\b"), r"Enterprise \1 Standard"),
    (re.compile(r"\bStandard (and|or) Domain\b"), r"Standard \1 Enterprise"),
    (re.compile(r"\bDomain disables\b"), "Enterprise disables"),
]


def _rename_word(text: str) -> str:
    return text.replace("Workgroup", "Standard").replace("workgroup", "standard").replace("WORKGROUP", "STANDARD")


def _is_identifier_like(value: str) -> bool:
    # Paths, file names, URLs and hyphenated/dotted identifiers such as the
    # signed ArtifactType 'workgroup-agent' or 'com.endpointops.workgroup.agent'.
    return bool(re.search(r"[\\/.]|-agent\b|^[A-Za-z]+-[A-Za-z-]+$", value))


def _is_note_key(key: str) -> bool:
    return key == "Notes" or key.endswith("Note") or key.endswith("Notes")


def _migrate_string(key: str, value: str, parents: Tuple[str, ...]) -> str:
    lowered = value.strip().lower()
    if parents[-1:] == ("Deployment",) and key == "Mode" and lowered in _MODE_VALUES:
        return _MODE_VALUES[lowered]
    if key == "AllowedModes" and lowered in _MODE_VALUES:
        return _MODE_VALUES[lowered]
    if lowered in _ROLE_VALUES:
        return _ROLE_VALUES[lowered] if value[:1].isupper() else _ROLE_VALUES[lowered].lower()
    if key in _LABEL_KEYS:
        return value
    if _is_note_key(key):
        out = _rename_word(value)
        for pattern, replacement in _DOMAIN_MODE_PHRASES:
            out = pattern.sub(replacement, out)
        return out
    if "orkgroup" in value or "ORKGROUP" in value:
        if _is_identifier_like(value):
            return _rename_word(value)
    return value


def _merge_legacy(current: Any, legacy: Any) -> Any:
    """Both an old and a new key exist. The new one was almost certainly
    backfilled from the template with defaults, the old one holds what the
    operator actually configured -- so the legacy value wins, recursively."""
    if isinstance(current, dict) and isinstance(legacy, dict):
        merged = dict(current)
        for k, v in legacy.items():
            merged[k] = _merge_legacy(merged[k], v) if k in merged else v
        return merged
    return legacy


def _migrate_node(node: Any, key: str, parents: Tuple[str, ...], changes: List[str]) -> Any:
    if isinstance(node, dict):
        out: dict = {}
        renamed = []
        for k, v in node.items():
            new_k = _rename_word(k)
            new_v = _migrate_node(v, new_k, parents + (new_k,), changes)
            if new_k == k:
                out[k] = new_v
            else:
                renamed.append((k, new_k, new_v))
        # Legacy keys are applied after every current key is in place, so a
        # legacy value always merges over a template-backfilled one.
        for k, new_k, new_v in renamed:
            changes.append(f"key {'.'.join(parents + (k,))} -> {new_k}")
            out[new_k] = _merge_legacy(out[new_k], new_v) if new_k in out else new_v
        return out
    if isinstance(node, list):
        return [_migrate_node(item, key, parents, changes) for item in node]
    if isinstance(node, str):
        # parents ends with this value's own key; the owning object is one up.
        new = _migrate_string(key, node, parents[:-1])
        if new != node:
            changes.append(f"value {'.'.join(parents)}: {node!r} -> {new!r}")
        return new
    return node


def migrate_config(cfg: dict) -> Tuple[dict, List[str]]:
    """Return (migrated config, list of human-readable changes). Pure."""
    changes: List[str] = []
    migrated = _migrate_node(cfg, "", (), changes)
    return migrated, changes


def migrate_roles(users: Any) -> Tuple[Any, int]:
    """Rewrite the legacy role on local user records. Returns (users, count)."""
    count = 0
    if not isinstance(users, list):
        return users, 0
    for user in users:
        if not isinstance(user, dict) or not isinstance(user.get("Roles"), list):
            continue
        roles = []
        for role in user["Roles"]:
            lowered = str(role).strip().lower()
            if lowered in _ROLE_VALUES:
                role = _ROLE_VALUES[lowered] if str(role)[:1].isupper() else _ROLE_VALUES[lowered].lower()
                count += 1
            if role not in roles:
                roles.append(role)
        user["Roles"] = roles
    return users, count


def migrate_data_dir(data_dir: Path) -> str:
    """Move <DataDir>/workgroup to <DataDir>/standard. Never merges two live
    trees and never deletes: if both exist, both are left for an operator."""
    legacy = Path(data_dir) / LEGACY_DATA_SUBDIR
    current = Path(data_dir) / CURRENT_DATA_SUBDIR
    if not legacy.exists():
        return "none"
    if current.exists() and any(current.iterdir()):
        return f"conflict: both {legacy} and {current} exist; left both untouched"
    if current.exists():
        current.rmdir()
    shutil.move(str(legacy), str(current))
    return f"moved {legacy} -> {current}"


def migrate_config_file(config_path: Path) -> List[str]:
    """Migrate a config file in place, keeping a one-time backup beside it."""
    config_path = Path(config_path)
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    migrated, changes = migrate_config(cfg)
    if changes:
        backup = config_path.with_name(config_path.name + ".pre-mode-rename")
        if not backup.exists():
            shutil.copy2(config_path, backup)
        tmp = config_path.with_name(config_path.name + ".mode-rename.tmp")
        tmp.write_text(json.dumps(migrated, indent=2) + "\n", encoding="utf-8")
        shutil.copymode(config_path, tmp)
        tmp.replace(config_path)
    return changes


def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print("usage: endpointops_mode_migration.py CONFIG_JSON [DATA_DIR]", file=sys.stderr)
        return 2
    changes = migrate_config_file(Path(argv[1]))
    print(f"Mode-rename config migration: {len(changes)} change(s)")
    for line in changes:
        print(f"  {line}")
    if len(argv) > 2:
        print(f"Mode-rename data directory: {migrate_data_dir(Path(argv[2]))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
