"""Restore rehearsal: prove the newest backup can actually be restored, without touching live data.

A backup nobody has ever opened is a hope, not a backup. This opens the newest one the way a
real restore would (decrypt, check the manifest, unpack), into a scratch folder that is not
under the live data tree, reads it read-only, reports what it found, and always removes the
scratch copy. It never writes to DataDir, the config, the secrets folder or the datastore.

The decrypt and manifest checks are passed in by the server (the same functions a real
restore uses), so the rehearsal cannot pass an archive a real restore would refuse.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import zipfile
import io
from pathlib import Path
from typing import Any, Callable, Dict, Optional

BACKUP_GLOB = "endpointops-backup-*.eopsbackup"
DB_MEMBER = "data/endpointops.db"
ENDPOINTS_MEMBER = "data/standard/endpoints.json"
USERS_MEMBER = "data/auth/users.json"
# Decrypt needs the whole archive in memory plus the unpacked copy on disk: refuse before starting
# rather than fill the disk the live data lives on.
SCRATCH_FREE_FACTOR = 3


def newest_backup(output_dir: Path) -> Optional[Path]:
    files = []
    for p in output_dir.glob(BACKUP_GLOB):
        try:
            files.append((p.stat().st_mtime, p))
        except OSError:
            continue
    return max(files, key=lambda x: x[0])[1] if files else None


def _count_list(zf: zipfile.ZipFile, member: str, key: str, skip_retired: bool = False) -> Optional[int]:
    """Items under `key` in a JSON member, or None when the archive does not hold that file."""
    try:
        raw = zf.read(member)
    except KeyError:
        return None
    data = json.loads(raw.decode("utf-8"))
    items = data.get(key) if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise ValueError(f"{member} has no '{key}' list")
    return sum(1 for i in items if isinstance(i, dict) and not (skip_retired and i.get("Retired")))


def _check_db(db_file: Path, expected: Dict[str, Any]) -> Dict[str, Any]:
    uri = "file:" + db_file.as_posix() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10)
    try:
        check = conn.execute("PRAGMA integrity_check").fetchone()
        if not check or str(check[0]).lower() != "ok":
            raise ValueError(f"datastore integrity check said: {str(check[0])[:120] if check else 'nothing'}")
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        mismatched = []
        for t in tables:
            if t in expected:
                n = conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                if int(n) != int(expected[t]):
                    mismatched.append(f"{t}: archive has {n}, backup recorded {expected[t]}")
        missing = [t for t in expected if t not in tables]
        if missing or mismatched:
            raise ValueError("datastore does not match what the backup recorded (" + "; ".join(mismatched + [f"{t}: table missing" for t in missing])[:300] + ")")
        return {"Tables": len(tables)}
    finally:
        conn.close()


def rehearse(output_dir: Path, passphrase: str, scratch_parent: Path,
             decrypt: Callable[[bytes, str], bytes], validate: Callable[[bytes], Dict[str, Any]]) -> Dict[str, Any]:
    """Run one rehearsal. Always returns a dict: Ok, Summary (the one line to show), Stage (where it
    stopped on failure), plus Endpoints/Users/BackupFile/BackupAt on success. ScratchRemoved says
    whether the scratch copy is gone, which is also reported when it is not."""
    result: Dict[str, Any] = {"Ok": False, "Stage": "find", "Summary": "", "ScratchRemoved": True}
    scratch: Optional[Path] = None
    try:
        archive = newest_backup(output_dir)
        if archive is None:
            result["Summary"] = f"No backup file was found in {output_dir}. Take a backup first (Backup & restore), then run this again."
            return result
        result["BackupFile"] = archive.name
        result["BackupAt"] = _mtime_iso(archive)
        size = archive.stat().st_size
        result["Stage"] = "space"
        scratch_parent.mkdir(parents=True, exist_ok=True)
        free = shutil.disk_usage(str(scratch_parent)).free
        if free < size * SCRATCH_FREE_FACTOR:
            result["Summary"] = (f"Not enough free space to rehearse: {free // (1024 * 1024)} MB free, about {size * SCRATCH_FREE_FACTOR // (1024 * 1024)} MB needed. "
                                 "Free disk space and run it again; nothing was unpacked.")
            return result
        result["Stage"] = "decrypt"
        if len(passphrase) < 12:
            result["Summary"] = "No backup passphrase is available. Set the scheduled-backup passphrase file, or type the passphrase here."
            return result
        zip_bytes = decrypt(archive.read_bytes(), passphrase)
        result["Stage"] = "manifest"
        manifest = validate(zip_bytes)
        result["Stage"] = "unpack"
        scratch = Path(tempfile.mkdtemp(prefix="rehearsal-", dir=str(scratch_parent)))
        scratch.chmod(0o700)
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            members = {i.filename for i in zf.infolist()}
            if DB_MEMBER not in members:
                raise ValueError(f"the archive holds no datastore ({DB_MEMBER})")
            zf.extract(DB_MEMBER, str(scratch))
            result["Stage"] = "datastore"
            result["Datastore"] = _check_db(scratch / DB_MEMBER, manifest.get("DatastoreTableRowCounts") or {})
            result["Stage"] = "contents"
            endpoints = _count_list(zf, ENDPOINTS_MEMBER, "Endpoints", skip_retired=True)
            users = _count_list(zf, USERS_MEMBER, "Users")
        result.update(Endpoints=endpoints, Users=users, Ok=True, Stage="done")
        result["Summary"] = "Readable: " + ", ".join([
            f"{endpoints} endpoints" if endpoints is not None else "no endpoint list in this backup",
            f"{users} users" if users is not None else "no user list in this backup"]) + "."
        return result
    except Exception as exc:
        msg = str(exc)[:300] or exc.__class__.__name__
        result["Summary"] = f"Not restorable at the '{result['Stage']}' step: {msg}"
        result["Ok"] = False
        return result
    finally:
        if scratch is not None:
            shutil.rmtree(scratch, ignore_errors=True)
            result["ScratchRemoved"] = not scratch.exists()
            if not result["ScratchRemoved"]:
                result["Summary"] += f" The scratch copy at {scratch} could not be deleted; remove it by hand."


def _mtime_iso(p: Path) -> str:
    import datetime as dt
    return dt.datetime.fromtimestamp(p.stat().st_mtime, tz=dt.timezone.utc).isoformat(timespec="seconds")
