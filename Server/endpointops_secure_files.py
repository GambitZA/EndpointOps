#!/usr/bin/env python3
"""Creating a file that is never readable by anyone else, and claiming a
generated secret exactly once.

Two mechanisms:

  write-restricted: os.open(O_CREAT|O_EXCL, 0o600) so the mode is part of
  creating the file, never applied by a later chmod.

  claim-once: os.link() so the first writer wins and the file appears at its
  final path only once complete; concurrent first-run callers cannot each
  generate a different secret.

Not used by endpointops-privileged-helper.py. That helper is installed
root-owned outside this package and imports nothing local, so that nothing the
unprivileged web account can reach decides what it does. It keeps its own copy.
"""
from __future__ import annotations

import os
import stat
import threading
from pathlib import Path
from typing import Optional

# Owner read/write only. The default for every secret this module writes.
OWNER_ONLY_FILE_MODE = 0o600
# Owner-only directory, for the parents of those secrets.
OWNER_ONLY_DIR_MODE = 0o700


def restricted_temp_path(path: Path) -> Path:
    """A sibling temp path unique per process AND per thread.

    The thread id is part of the name: with only the pid, concurrent threads of
    one process would collide on the same temp path.
    """
    return path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")


def write_restricted_bytes(tmp: Path, data: bytes, mode: int = OWNER_ONLY_FILE_MODE) -> None:
    """Create `tmp` at `mode` and write `data` into it, durably.

    os.open(O_CREAT|O_EXCL|O_WRONLY, mode) rather than write_bytes()-then-chmod:
    the restrictive mode is part of creating the file, so the content never
    exists at the process umask's mode, and there is no separate chmod step
    whose failure could be swallowed. Measured before this approach: the
    datastore master key and both ACME keys all existed at 0o644 with readable
    contents in the window before their chmod.

    O_EXCL also means a leftover temp file from an interrupted run is refused
    rather than silently reused, and a symlink planted at this path is not
    followed. Any pre-existing temp file is removed first so a genuine
    leftover cannot wedge every future write.

    The mode is also applied explicitly afterwards, because os.open()'s mode
    argument is masked by the umask and would otherwise not give an exact
    result. Verified rather than assumed: if what is on disk ends up looser
    than requested, this raises instead of continuing.
    """
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    fd = os.open(str(tmp), os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.chmod(tmp, mode)
    except (OSError, NotImplementedError):
        pass
    if hasattr(os, "getuid"):
        actual = stat.S_IMODE(os.stat(tmp).st_mode)
        if actual & ~mode:
            raise PermissionError(
                f"could not restrict {tmp} to {oct(mode)} before publishing it (it is "
                f"{oct(actual)}) -- refusing to publish a secret at a looser mode than asked for"
            )


def assert_dir_not_group_or_world_accessible(directory: Path, mode: int = OWNER_ONLY_DIR_MODE) -> None:
    """Re-tighten `directory` to `mode`, and refuse to continue if it is
    reachable by group or other and cannot be tightened.

    mkdir(mode=...) only applies its mode when it CREATES the directory, so a
    secrets directory that already existed -- made by an installer, an earlier
    version, or restored from a backup -- kept whatever permissions it had and
    nothing re-checked. Measured: a pre-existing 0o755 secrets directory was
    still 0o755 after a key was written into it.

    Raises only when the permissions are ACTUALLY unsafe, not merely because
    chmod failed: on a filesystem with no Unix mode semantics (a Windows dev
    checkout, a CIFS mount) chmod is a no-op and the mode read back is
    meaningless, so failing on the call itself would break those hosts for no
    security gain.
    """
    try:
        directory.chmod(mode)
    except (OSError, NotImplementedError):
        pass
    if not hasattr(os, "getuid"):
        return
    try:
        actual = stat.S_IMODE(directory.stat().st_mode)
    except OSError:
        return
    if actual & ~mode:
        raise PermissionError(
            f"secrets directory {directory} is mode {oct(actual)}, which is reachable beyond its "
            f"owner, and it could not be tightened to {oct(mode)} -- refusing to write a secret into it"
        )


def tighten_existing_file(path: Path, mode: int = OWNER_ONLY_FILE_MODE) -> None:
    """Bring an already-existing secret file down to `mode` if it is looser.

    A secret is typically only written when missing, so a permissive mode
    would otherwise persist through every later start; this re-checks it.
    """
    if not hasattr(os, "getuid"):
        return
    try:
        actual = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return
    if not actual & ~mode:
        return
    try:
        path.chmod(mode)
    except (OSError, NotImplementedError) as exc:
        raise PermissionError(
            f"{path} is mode {oct(actual)} and could not be tightened to {oct(mode)} ({exc}) -- "
            f"refusing to use a secret other accounts can read"
        ) from exc


def _prepare_parent(path: Path, parent_mode: Optional[int]) -> None:
    if parent_mode is None:
        path.parent.mkdir(parents=True, exist_ok=True)
        return
    # Checked before AND after the mkdir: before, so an existing over-permissive
    # directory is refused rather than written into; after, because mkdir only
    # applies its mode when it actually creates the directory.
    assert_dir_not_group_or_world_accessible(path.parent, parent_mode)
    path.parent.mkdir(parents=True, exist_ok=True, mode=parent_mode)
    assert_dir_not_group_or_world_accessible(path.parent, parent_mode)


def publish_replacing(
    path: Path,
    data: bytes,
    mode: int = OWNER_ONLY_FILE_MODE,
    parent_mode: Optional[int] = None,
) -> None:
    """Write `data` to `path`, replacing whatever is there, atomically.

    Replace semantics, for callers that are deliberately overwriting an
    existing secret -- a key rotation committing a new key, the `.rotating`
    marker it writes first, or recovery finishing an interrupted rotation.
    Giving those first-writer-wins semantics would make a rotation silently
    keep the old key, which is worse than any race it would prevent.

    The mode is correct before the file is visible under its real name, so
    there is no window at the final path.
    """
    _prepare_parent(path, parent_mode)
    tmp = restricted_temp_path(path)
    try:
        write_restricted_bytes(tmp, data, mode)
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def publish_first_writer_wins(
    path: Path,
    data: bytes,
    mode: int = OWNER_ONLY_FILE_MODE,
    parent_mode: Optional[int] = None,
) -> bool:
    """Publish `data` at `path` only if nothing is there yet. True if this
    caller published, False if someone else got there first.

    For generate-on-first-use secrets, where the alternative is not untidy but
    catastrophic: concurrent callers each generate a DIFFERENT value, and with
    replace semantics the last writer's lands on disk while data may already
    have been encrypted under an earlier one. Measured at 10 of 10 trials for
    the ACME keys and 11 of 25 for the agent CA pair.

    os.link() fails with EEXIST rather than overwriting, which is what makes
    the choice atomic, and also means the file appears at its final path only
    once it is complete -- so a crash mid-write cannot leave a truncated
    secret behind either. A caller that loses must discard its own value and
    read back what is on disk; it is the winner's that everything else will
    have used.
    """
    _prepare_parent(path, parent_mode)
    tmp = restricted_temp_path(path)
    try:
        write_restricted_bytes(tmp, data, mode)
        try:
            os.link(str(tmp), str(path))
            return True
        except FileExistsError:
            return False
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
