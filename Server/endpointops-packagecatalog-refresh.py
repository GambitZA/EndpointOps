#!/usr/bin/env python3
"""Periodic ingestion of the WinGet community repository's package index into
the local package catalogue, so Core can offer a package search bar instead of
requiring an admin to already know a package identifier.

Runs unattended on a timer (endpointops-packagecatalog-refresh.timer/.service).
It is the second place in this codebase that reaches out to the internet on its
own schedule -- the other is endpointops-wingetcache-refresh.py. Both are held
to the same "do the least possible with what you fetch" standard, but what they
fetch differs in kind, which is why this one can be simpler.

What this job ingests is IDENTITY ONLY -- package identifier, display name,
moniker, publisher where present, and a version string for display. It never
ingests, stages or stores anything executable, any installer URL or any hash.
This is a design constraint:

  * The endpoint resolves InstallerUrl/InstallerSha256 for itself by calling
    `winget show --id <id> --version <v> --exact`, and that remains the SOLE
    trust anchor for whatever installer bytes a mirror later serves back. If
    this catalogue supplied a URL or a hash, Core would become a second trust
    anchor for installer bytes -- precisely what Conform's design exists to
    avoid ("Core itself is never trusted to authorize a remediation on its
    own").
  * The upstream index does not carry a URL or a hash anyway, so the honest
    implementation is also the only available one.

Because of that, and unlike the prerequisite artifacts the sibling job stages,
this job does NOT verify Microsoft's Authenticode signature on the
downloaded archive, and does not sign anything with this platform's own trust
key. Such a check cannot be made to work reliably on Linux (osslsigncode trips
on an unhandled critical certificate extension in Microsoft's chain and does
not apply Authenticode's timestamp grace period for the short-lived leaf). The
mitigation that makes an unverified download
acceptable in THIS job is that nothing it produces is executable and nothing it
produces becomes a trust anchor. The worst a hostile archive can achieve is
wrong display strings in a search box -- and the identifier an admin picks from
it is still independently resolved by winget on the endpoint, and still has to
be inside a policy the operator signed with their own key.

Separately from the catalogue, this module also holds the resolver behind
Core's installer-candidate lookup (resolve_installer_candidates). That is the
one place an InstallerUrl and InstallerSha256 appear, and it is not a trust
anchor: the pair is shown to the operator, who signs it into a Package.Ensure
policy or does not. The catalogue tables above still
hold identity only, and nothing the resolver returns is stored.

Fail-safe behaviour, since an unattended job that quietly breaks search is
worse than one that fails loudly:

  * Every fetch and parse failure leaves the PREVIOUS catalogue in place. The
    datastore layer enforces this too (replace_package_catalog_for_source
    treats an empty batch as a no-op rather than a wipe), but this job also
    refuses to call it at all unless it has a plausible result.
  * Download and extraction are both size-capped, so a hostile or corrupt
    archive cannot exhaust disk or memory.
  * The upstream index schema is introspected rather than assumed. Two known
    shapes are supported; an unrecognised one is a loud no-op, not a guess.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import tempfile
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Same sys.path idiom the other scripts here use: a
# direct script run puts this directory on sys.path[0], but an importlib
# harness does not, so make the sibling import robust either way.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import endpointops_datastore  # noqa: E402

DEFAULT_CONFIG_PATH = Path("/etc/endpointops/EndpointOps.config.json")
DEFAULT_LOG_PATH = Path("/var/log/endpointops-app/packagecatalog-refresh.log")
DEFAULT_DATA_DIR = Path("/var/lib/endpointops-app")

# The WinGet community repository's pre-indexed source (Microsoft.PreIndexed.Package): an MSIX (a ZIP)
# whose payload is a single SQLite index. The repository has no live search API, hence the periodic ingest.
DEFAULT_WINGET_INDEX_URL = "https://cdn.winget.microsoft.com/cache/source2.msix"

# Cap on the index archive size. Download aborts the moment the cap is passed, so the excess is never written.
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024

# Separate, larger cap for the extracted SQLite file, checked against the ZIP
# member's declared uncompressed size BEFORE extraction so a compression bomb
# is refused rather than written out and then measured.
MAX_INDEX_DB_BYTES = 512 * 1024 * 1024

HTTP_TIMEOUT_SECONDS = 180
USER_AGENT = "endpointops-packagecatalog-refresh"

# Installer-candidate resolution. The v1 index is the only one that carries the path data needed to locate a
# package's merged manifest on the CDN; v2 has none.
DEFAULT_WINGET_V1_INDEX_URL = "https://cdn.winget.microsoft.com/cache/source.msix"
DEFAULT_WINGET_MANIFEST_BASE_URL = "https://cdn.winget.microsoft.com/cache"
V1_INDEX_FILENAME = "winget-v1-index.db"
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_INSTALLER_CANDIDATES = 32
MAX_PATHPART_DEPTH = 32
VALID_ARCHITECTURES = {"x64", "x86", "arm64", "arm", "neutral"}
SHA256_HEX = re.compile(r"^[0-9A-Fa-f]{64}$")


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def log(path: Path, message: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(f"{now_iso()} {message}\n")
    print(message)


def load_config(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Config not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def datastore_paths(config: Dict[str, Any], config_path: Path) -> Dict[str, Path]:
    """The two path keys endpointops_datastore needs, resolved the same way
    EndpointOpsServer.app_paths() resolves them.

    This duplicates the resolution rather than importing EndpointOpsServer,
    whose import pulls in the whole web application. The two keys below are
    the entire contract with the datastore module.
    """
    web = config.get("WebServer") if isinstance(config.get("WebServer"), dict) else {}
    paths: Dict[str, Path] = {
        "config_path": config_path,
        "config_dir": config_path.parent,
        "data_dir": Path(str(web.get("DataDir") or DEFAULT_DATA_DIR)).expanduser(),
    }
    datastore_key_file = str(web.get("DatastoreKeyFile") or "").strip()
    if datastore_key_file:
        paths["datastore_key_file"] = Path(datastore_key_file).expanduser()
    return paths


def download_capped(url: str, destination: Path, max_bytes: int) -> int:
    """Stream a URL to disk, aborting as soon as max_bytes is exceeded.

    Does not use shutil.copyfileobj, which would write an
    unbounded response. A Content-Length header is not trusted either -- it is
    checked when present as an early reject, but the running total is what
    actually enforces the cap.
    """
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    written = 0
    with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as resp:
        declared = resp.headers.get("Content-Length")
        if declared and declared.isdigit() and int(declared) > max_bytes:
            raise ValueError(f"upstream declared {declared} bytes, over the {max_bytes} cap")
        with destination.open("wb") as fh:
            while True:
                chunk = resp.read(1024 * 256)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    raise ValueError(f"download exceeded the {max_bytes} byte cap")
                fh.write(chunk)
    return written


def extract_index_db(archive: Path, destination: Path) -> None:
    """Pull the SQLite index out of the MSIX, refusing a compression bomb.

    The index has lived at Public/index.db, but the member is matched on its
    basename rather than that exact path so a future repackaging does not
    silently break ingestion. Absolute paths and parent-directory traversal in
    member names are refused outright: nothing here needs to honour a path from
    an untrusted archive, since the member is written to a destination this
    function chooses.
    """
    with zipfile.ZipFile(archive) as zf:
        candidates = [
            info
            for info in zf.infolist()
            if Path(info.filename.replace("\\", "/")).name.lower() == "index.db" and not info.is_dir()
        ]
        if not candidates:
            raise ValueError("no index.db member found in the downloaded archive")
        # Prefer the largest if a repackaging ever ships more than one, since
        # the real index is never the smaller of two.
        info = max(candidates, key=lambda i: i.file_size)
        name = info.filename.replace("\\", "/")
        if name.startswith("/") or ".." in Path(name).parts:
            raise ValueError(f"refusing archive member with an unsafe path: {info.filename!r}")
        if info.file_size > MAX_INDEX_DB_BYTES:
            raise ValueError(
                f"index.db declares {info.file_size} bytes uncompressed, over the {MAX_INDEX_DB_BYTES} cap"
            )
        written = 0
        with zf.open(info) as member, destination.open("wb") as fh:
            while True:
                chunk = member.read(1024 * 256)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_INDEX_DB_BYTES:
                    # The declared size above can be a lie; this is what
                    # actually enforces the cap.
                    raise ValueError(f"index.db extraction exceeded the {MAX_INDEX_DB_BYTES} byte cap")
                fh.write(chunk)


def _table_columns(conn: sqlite3.Connection, table: str) -> List[str]:
    try:
        return [str(r[1]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    except sqlite3.Error:
        return []


def read_winget_index(index_db: Path) -> Tuple[List[Dict[str, Any]], str]:
    """Read (package_id, package_name, moniker, publisher, latest_version)
    rows out of the upstream index.

    The schema is introspected rather than assumed, because this file's shape
    is an upstream implementation detail that has already changed once (the
    'source.msix' V1 normalised form vs the newer denormalised 'packages'
    table) and will change again without reference to this codebase. Two
    shapes are supported; anything else raises, which the caller turns into a
    no-op that keeps the previous catalogue.

    Returns (rows, shape_name) so the caller can log which path was taken --
    worth having in the log the day the schema moves a third time.
    """
    uri = f"file:{index_db.as_posix()}?mode=ro"
    # Explicit try/finally rather than `with sqlite3.connect(...)`: that
    # context manager commits or rolls back a transaction but does NOT close
    # the connection, which would leave this handle open on a file inside a
    # TemporaryDirectory that is about to be removed.
    conn = sqlite3.connect(uri, uri=True)
    try:
        conn.row_factory = sqlite3.Row
        tables = {
            str(r[0]).lower()
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view')").fetchall()
        }

        # Shape A -- denormalised single table, the newer pre-indexed form.
        if "packages" in tables:
            cols = {c.lower() for c in _table_columns(conn, "packages")}
            if "id" in cols and "name" in cols:
                select = ["id", "name"]
                select.append("moniker" if "moniker" in cols else "'' AS moniker")
                select.append("publisher" if "publisher" in cols else "'' AS publisher")
                select.append("latest_version" if "latest_version" in cols else "'' AS latest_version")
                rows = conn.execute(f"SELECT {', '.join(select)} FROM packages").fetchall()
                return (
                    [
                        {
                            "package_id": str(r["id"] or "").strip(),
                            "package_name": str(r["name"] or "").strip(),
                            "moniker": str(r["moniker"] or "").strip(),
                            "publisher": str(r["publisher"] or "").strip(),
                            "latest_version": str(r["latest_version"] or "").strip(),
                        }
                        for r in rows
                    ],
                    "packages",
                )

        # Shape B -- the normalised form, where `manifest` holds rowid
        # references into per-field tables.
        if {"manifest", "ids", "names"} <= tables:
            has_monikers = "monikers" in tables
            has_versions = "versions" in tables
            # MAX(version) is a TEXT maximum, not a semantic version comparison, so the value is approximate and
            # display-only; nothing acts on it.
            version_expr = "MAX(versions.version)" if has_versions else "''"
            moniker_expr = "MIN(monikers.moniker)" if has_monikers else "''"
            sql = f"""
                SELECT ids.id AS id,
                       MIN(names.name) AS name,
                       {moniker_expr} AS moniker,
                       {version_expr} AS latest_version
                FROM manifest
                JOIN ids ON manifest.id = ids.rowid
                JOIN names ON manifest.name = names.rowid
            """
            if has_monikers:
                sql += " LEFT JOIN monikers ON manifest.moniker = monikers.rowid"
            if has_versions:
                sql += " LEFT JOIN versions ON manifest.version = versions.rowid"
            sql += " GROUP BY ids.id"
            rows = conn.execute(sql).fetchall()
            return (
                [
                    {
                        "package_id": str(r["id"] or "").strip(),
                        "package_name": str(r["name"] or "").strip(),
                        "moniker": str(r["moniker"] or "").strip(),
                        "publisher": "",
                        "latest_version": str(r["latest_version"] or "").strip(),
                    }
                    for r in rows
                ],
                "manifest-join",
            )
    finally:
        conn.close()

    raise ValueError(
        "downloaded index.db matches no known schema shape (expected a 'packages' table "
        f"or a 'manifest'/'ids'/'names' set; found: {', '.join(sorted(tables)) or 'nothing'})"
    )


def refresh_winget_catalog(paths: Dict[str, Path], url: str, log_path: Path) -> int:
    """Fetch, parse and store. Returns a process exit code."""
    with tempfile.TemporaryDirectory(prefix="packagecatalog-refresh-") as tmpdir:
        archive = Path(tmpdir) / "source.msix"
        index_db = Path(tmpdir) / "index.db"
        try:
            size = download_capped(url, archive, MAX_ARCHIVE_BYTES)
        except Exception as exc:
            log(log_path, f"FAILED to download the WinGet index from {url}: {exc}. Previous catalogue kept.")
            return 1
        log(log_path, f"Downloaded {size} bytes from {url}.")

        try:
            extract_index_db(archive, index_db)
        except Exception as exc:
            log(log_path, f"FAILED to extract index.db: {exc}. Previous catalogue kept.")
            return 1

        try:
            rows, shape = read_winget_index(index_db)
        except Exception as exc:
            log(log_path, f"FAILED to read the WinGet index: {exc}. Previous catalogue kept.")
            return 1

        usable = [r for r in rows if r.get("package_id")]
        if not usable:
            log(log_path, f"WinGet index parsed via the '{shape}' shape but yielded no usable rows. Previous catalogue kept.")
            return 1

        try:
            written = endpointops_datastore.replace_package_catalog_for_source(paths, "winget", usable)
        except Exception as exc:
            log(log_path, f"FAILED to store the WinGet catalogue: {exc}. Previous catalogue kept.")
            return 1

        log(log_path, f"WinGet catalogue refreshed: {written} packages ingested via the '{shape}' shape.")
        return 0


class ResolveError(Exception):
    """A candidate lookup that cannot be answered. `code` is stable and is what
    the caller branches on; the message is for the operator."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def v1_index_path(paths: Dict[str, Path]) -> Path:
    return Path(paths["data_dir"]) / V1_INDEX_FILENAME


def _v1_index_is_usable(index_db: Path) -> bool:
    conn = sqlite3.connect(f"file:{index_db.as_posix()}?mode=ro", uri=True)
    try:
        tables = {
            str(r[0]).lower()
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view')").fetchall()
        }
        return {"manifest", "ids", "versions", "pathparts"} <= tables
    finally:
        conn.close()


def refresh_winget_v1_index(paths: Dict[str, Path], url: str, log_path: Path) -> int:
    """Keep a copy of the v1 index so a package's manifest can be located.

    Separate from the catalogue refresh on purpose: Microsoft may retire the v1
    index, and when it does, manifest resolution must stop with its own reason
    while package search carries on. A failure here never touches the
    catalogue, and the previous copy is kept.
    """
    target = v1_index_path(paths)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="packagecatalog-v1-") as tmpdir:
        archive = Path(tmpdir) / "source.msix"
        index_db = Path(tmpdir) / "index.db"
        try:
            download_capped(url, archive, MAX_ARCHIVE_BYTES)
            extract_index_db(archive, index_db)
            if not _v1_index_is_usable(index_db):
                raise ValueError("the downloaded index has no manifest/ids/versions/pathparts tables")
            staged = target.with_name(target.name + ".tmp")
            staged.write_bytes(index_db.read_bytes())
            os.replace(staged, target)
        except Exception as exc:
            log(log_path, f"FAILED to refresh the WinGet v1 index from {url}: {exc}. Installer candidates cannot be resolved until this succeeds; package search is unaffected.")
            return 1
    log(log_path, f"WinGet v1 index refreshed ({target.stat().st_size} bytes); installer candidates can be resolved.")
    return 0


def _version_key(version: str) -> Tuple:
    # Display ordering only: picks the default offered to the operator, who can
    # name any version explicitly. Nothing is installed from this ordering.
    parts = re.split(r"[.\-+_]", version)
    return tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in parts)


def _manifest_path(conn: sqlite3.Connection, pathpart_rowid: int) -> str:
    segments: List[str] = []
    seen = set()
    current: Optional[int] = pathpart_rowid
    while current:
        if current in seen or len(segments) >= MAX_PATHPART_DEPTH:
            raise ResolveError("index-invalid", "the v1 index has a malformed path chain.")
        seen.add(current)
        row = conn.execute("SELECT parent, pathpart FROM pathparts WHERE rowid = ?", (current,)).fetchone()
        if row is None:
            raise ResolveError("index-invalid", "the v1 index references a path part that does not exist.")
        segments.append(str(row[1] or ""))
        current = row[0] or None
    segments.reverse()
    if not segments or any(seg in ("", ".", "..") or "/" in seg or "\\" in seg for seg in segments):
        raise ResolveError("index-invalid", "the v1 index produced an unsafe manifest path.")
    return "/".join(segments)


def lookup_manifest_entry(index_db: Path, package_id: str, version: str) -> Dict[str, Any]:
    conn = sqlite3.connect(f"file:{index_db.as_posix()}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT versions.version, manifest.pathpart, manifest.hash FROM manifest "
            "JOIN ids ON manifest.id = ids.rowid JOIN versions ON manifest.version = versions.rowid "
            "WHERE ids.id = ? COLLATE NOCASE",
            (package_id,),
        ).fetchall()
        if not rows:
            raise ResolveError("not-found", f"{package_id} is not in the WinGet v1 index.")
        by_version = {str(r[0]): r for r in rows}
        ordered = sorted(by_version, key=_version_key, reverse=True)
        chosen = version or ordered[0]
        if chosen not in by_version:
            raise ResolveError("version-not-found", f"{package_id} has no version {chosen} in the index.")
        _, pathpart, digest = by_version[chosen]
        if isinstance(digest, (bytes, bytearray, memoryview)):
            digest_hex = bytes(digest).hex().upper()
        else:
            digest_hex = str(digest or "").strip().upper()
        if not SHA256_HEX.match(digest_hex):
            raise ResolveError("index-invalid", "the index carries no usable hash for that manifest.")
        return {
            "Version": chosen,
            "ManifestPath": _manifest_path(conn, int(pathpart or 0)),
            "ManifestSha256": digest_hex,
            "AvailableVersions": ordered[:50],
        }
    finally:
        conn.close()


def fetch_capped_bytes(url: str, max_bytes: int) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as resp:
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"response exceeded the {max_bytes} byte cap")
    return data


def _installer_candidates(document: Dict[str, Any]) -> List[Dict[str, str]]:
    installers = document.get("Installers")
    if not isinstance(installers, list):
        raise ResolveError("manifest-invalid", "the manifest has no Installers list.")
    out: List[Dict[str, str]] = []
    seen = set()
    for entry in installers:
        if not isinstance(entry, dict):
            continue
        url = str(entry.get("InstallerUrl") or "").strip()
        sha = str(entry.get("InstallerSha256") or "").strip()
        # A candidate that cannot be pinned (no hash) or fetched over TLS is not
        # offered at all: the operator would have nothing safe to sign.
        if not url.lower().startswith("https://") or not SHA256_HEX.match(sha):
            continue
        arch = str(entry.get("Architecture") or "").strip().lower()
        key = (url, sha.upper(), arch)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "InstallerUrl": url,
                "InstallerSha256": sha.upper(),
                "InstallerArchitecture": arch if arch in VALID_ARCHITECTURES else "",
                "InstallerType": str(entry.get("InstallerType") or document.get("InstallerType") or "").strip(),
                "Scope": str(entry.get("Scope") or "").strip(),
                "InstallerLocale": str(entry.get("InstallerLocale") or "").strip(),
            }
        )
        if len(out) >= MAX_INSTALLER_CANDIDATES:
            break
    if not out:
        raise ResolveError("no-candidates", "the manifest lists no installer with an https URL and a SHA-256.")
    return out


def resolve_installer_candidates(
    paths: Dict[str, Path],
    package_id: str,
    version: str = "",
    manifest_base_url: str = DEFAULT_WINGET_MANIFEST_BASE_URL,
    fetch=fetch_capped_bytes,
) -> Dict[str, Any]:
    """Offer an InstallerUrl/InstallerSha256 pair for the OPERATOR to review and
    sign into a Package.Ensure policy.

    This is an authoring convenience and sits outside every trust path
    nothing here is stored,
    nothing on an endpoint calls it, and the broker still refuses any staged
    file that does not match the hash the operator signed. The manifest is
    verified against the hash the index carries BEFORE it is parsed, because
    the parsed document is what decides which URL and hash get offered.
    """
    package_id = (package_id or "").strip()
    if not package_id or len(package_id) > 256:
        raise ResolveError("bad-request", "packageId is required.")
    index_db = v1_index_path(paths)
    if not index_db.is_file():
        raise ResolveError("index-missing", "The WinGet v1 index has not been downloaded yet.")
    entry = lookup_manifest_entry(index_db, package_id, (version or "").strip())

    base = manifest_base_url.rstrip("/")
    if not base.lower().startswith("https://"):
        raise ResolveError("bad-request", "the manifest base URL must be https://.")
    try:
        manifest_bytes = fetch(f"{base}/{entry['ManifestPath']}", MAX_MANIFEST_BYTES)
    except Exception as exc:
        raise ResolveError("fetch-failed", f"could not fetch the manifest: {exc}") from exc
    if hashlib.sha256(manifest_bytes).hexdigest().upper() != entry["ManifestSha256"]:
        raise ResolveError("hash-mismatch", "the fetched manifest does not match the hash in the index; it was not parsed.")

    try:
        import yaml  # imported here so the rest of this module never needs it
    except ImportError as exc:
        raise ResolveError("yaml-missing", "PyYAML is not installed on this server.") from exc
    try:
        document = yaml.safe_load(manifest_bytes.decode("utf-8-sig"))
    except Exception as exc:
        raise ResolveError("manifest-invalid", f"the manifest is not valid YAML: {exc}") from exc
    if not isinstance(document, dict):
        raise ResolveError("manifest-invalid", "the manifest is not a mapping.")
    if str(document.get("PackageIdentifier") or "").lower() != package_id.lower():
        raise ResolveError("manifest-invalid", "the manifest names a different package than the one requested.")

    return {
        "PackageId": str(document.get("PackageIdentifier")),
        "PackageVersion": entry["Version"],
        "AvailableVersions": entry["AvailableVersions"],
        "ManifestPath": entry["ManifestPath"],
        "ManifestSha256": entry["ManifestSha256"],
        "Installers": _installer_candidates(document),
    }


def main(argv) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH), help="Path to EndpointOps.config.json")
    parser.add_argument("--log", default=str(DEFAULT_LOG_PATH), help="Path to this job's own log file")
    args = parser.parse_args(argv)

    config_path = Path(args.config).expanduser()
    log_path = Path(args.log).expanduser()

    config = load_config(config_path)
    catalog = config.get("PackageCatalog") if isinstance(config.get("PackageCatalog"), dict) else {}
    # Off by default; an operator opts in.
    if not bool(catalog.get("Enabled", False)):
        log(log_path, "PackageCatalog.Enabled=false. Refresh skipped.")
        return 0

    url = str(catalog.get("WinGetIndexUrl") or "").strip() or DEFAULT_WINGET_INDEX_URL
    if not url.lower().startswith("https://"):
        # A plaintext or file:// source is refused.
        log(log_path, f"PackageCatalog.WinGetIndexUrl must be an https:// URL; got {url!r}. Refresh skipped.")
        return 1

    paths = datastore_paths(config, config_path)
    endpointops_datastore.init_datastore(paths)
    rc = refresh_winget_catalog(paths, url, log_path)
    # Best effort: the v1 index only serves installer-candidate resolution, and
    # its failure must not turn a good catalogue refresh into a failed job.
    refresh_winget_v1_index(paths, DEFAULT_WINGET_V1_INDEX_URL, log_path)
    return rc


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
