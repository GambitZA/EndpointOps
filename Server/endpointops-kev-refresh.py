#!/usr/bin/env python3
"""Periodic ingestion of CISA's Known Exploited Vulnerabilities catalogue, so
the Core can tell an operator which of their findings are being exploited in
the wild rather than only how severe they score.

Runs unattended on a timer (endpointops-kev-refresh.timer/.service). It is the
third place in this codebase that reaches out to the internet on its own
schedule; the others are endpointops-wingetcache-refresh.py and
endpointops-packagecatalog-refresh.py. Read the packagecatalog job's docstring
before changing this one -- the same "do the least possible with what you
fetch" standard applies, and for the same reason it is allowed to be simple.

What this job ingests is a LIST OF IDENTIFIERS AND DATES. CVE id, the vendor
and product strings, the date CISA added it, the remediation due date, and
whether CISA records known ransomware campaign use. It ingests nothing
executable, no URL that anything later fetches, and no hash that anything
later trusts. The worst a hostile feed can achieve is a wrong badge and a
wrong sort order in a findings table -- it cannot cause anything to be
installed, run or trusted, because nothing downstream of this table makes a
decision about bytes.

That is also why this job does not verify a signature on what it downloads:
there is nothing to verify it against (CISA publishes the catalogue as plain
JSON over HTTPS with no detached signature), and TLS to the published host is
the only authentication available. Do not "fix" that by inventing a check that
cannot work; the mitigation that makes an unverified download acceptable HERE
is that nothing it produces is executable and nothing it produces becomes a
trust anchor.

Fail-safe behaviour, since an unattended job that quietly stops flagging
exploited vulnerabilities is far worse than one that fails loudly:

  * Every fetch and parse failure leaves the PREVIOUS catalogue in place. The
    datastore layer enforces this too (replace_kev_catalog treats an empty
    batch as a no-op rather than a wipe), and this job refuses to call it at
    all unless it parsed a plausible result.
  * The download is size-capped, and the cap aborts mid-stream rather than
    after the fact, so the bytes are never fully read into memory.
  * The feed's shape is checked rather than assumed. A payload with no
    `vulnerabilities` array, or one whose entries carry no `cveID`, is a loud
    no-op rather than a wipe.
  * A catalogue that parses to zero usable entries is treated as a failed
    refresh, not as "CISA de-listed everything overnight".
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

# A direct script run puts this directory on sys.path[0] but an importlib load does not, so make the sibling import robust either way.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import endpointops_datastore  # noqa: E402

DEFAULT_CONFIG_PATH = Path("/etc/endpointops/EndpointOps.config.json")
DEFAULT_LOG_PATH = Path("/var/log/endpointops-app/kev-refresh.log")
DEFAULT_DATA_DIR = Path("/var/lib/endpointops-app")

# CISA publishes the catalogue as a single unauthenticated JSON document with no incremental feed, so a refresh replaces it wholesale.
DEFAULT_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Size ceiling: generous, but small enough that a wrong or hostile URL cannot fill the data volume.
MAX_FEED_BYTES = 64 * 1024 * 1024
READ_CHUNK_BYTES = 256 * 1024

HTTP_TIMEOUT_SECONDS = 120
USER_AGENT = "endpointops-kev-refresh"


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
    """The path keys endpointops_datastore needs, resolved exactly as
    EndpointOpsServer.app_paths() does: WebServer.DataDir, and the datastore
    key at WebServer.DatastoreKeyFile or, when unset, the module default
    (root-only /etc/endpointops-privileged/webapp-secrets/datastore.key).
    Looking for the key inside the data directory instead opened the
    datastore with a freshly generated key and failed with "file is not a
    database"."""
    web = config.get("WebServer") if isinstance(config.get("WebServer"), dict) else {}
    data_dir = Path(str(web.get("DataDir") or DEFAULT_DATA_DIR)).expanduser()
    paths: Dict[str, Path] = {"config_path": config_path, "config_dir": config_path.parent, "data_dir": data_dir}
    key_file = str(web.get("DatastoreKeyFile") or "").strip()
    if key_file:
        paths["datastore_key_file"] = Path(key_file).expanduser()
    return paths


def kev_enabled(config: Dict[str, Any]) -> bool:
    """Read-only, with a permissive default and never written back.

    Not added to the config template or backfilled into a running
    config: `Assert-ConfigSchemaNode` throws on any key present in a config and
    absent from the template, so a server that setdefaults a new block into the
    running config makes every saved config unopenable in the PowerShell
    configurator. The real on/off switch for this job is whether its systemd timer is enabled;
    this key exists only so an operator who wants it off without touching
    systemd can set it, and its absence means "on".
    """
    scanning = config.get("VulnerabilityScanning")
    if not isinstance(scanning, dict):
        return True
    kev = scanning.get("KevCatalog")
    if not isinstance(kev, dict):
        return True
    return kev.get("Enabled", True) is not False


def fetch_feed(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    chunks: List[bytes] = []
    total = 0
    with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
        while True:
            chunk = response.read(READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            # Abort mid-stream rather than after the fact, so an oversized or
            # endless response is never fully held in memory.
            if total > MAX_FEED_BYTES:
                raise ValueError(f"KEV feed exceeded the {MAX_FEED_BYTES} byte cap; aborting")
            chunks.append(chunk)
    return b"".join(chunks)


def parse_feed(raw: bytes) -> List[Dict[str, Any]]:
    """Entries in the one shape CISA publishes. An unrecognised payload raises
    rather than returning an empty list, so a schema move upstream cannot be
    mistaken for an empty catalogue by the caller."""
    document = json.loads(raw.decode("utf-8"))
    if not isinstance(document, dict):
        raise ValueError("KEV feed is not a JSON object")
    entries = document.get("vulnerabilities")
    if not isinstance(entries, list):
        raise ValueError("KEV feed has no 'vulnerabilities' array; the upstream schema may have moved")
    rows: List[Dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        cve_id = str(entry.get("cveID") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            continue
        ransomware = str(entry.get("knownRansomwareCampaignUse") or "").strip().lower()
        rows.append({
            "cve_id": cve_id,
            "vendor_project": entry.get("vendorProject"),
            "product": entry.get("product"),
            "vulnerability_name": entry.get("vulnerabilityName"),
            "date_added": entry.get("dateAdded"),
            "due_date": entry.get("dueDate"),
            # The feed uses "Known" / "Unknown" rather than a boolean. Anything
            # that is not an explicit "known" is recorded as not known, which
            # is the direction that does not overstate what CISA said.
            "known_ransomware": ransomware == "known",
        })
    if not rows:
        raise ValueError("KEV feed parsed to zero usable entries; keeping the previous catalogue")
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    parser.add_argument("--log", default=str(DEFAULT_LOG_PATH))
    parser.add_argument("--url", default=DEFAULT_KEV_URL)
    parser.add_argument("--force", action="store_true", help="Ingest even when the config switch is off.")
    args = parser.parse_args()

    log_path = Path(args.log)
    try:
        config = load_config(Path(args.config))
    except Exception as exc:
        log(log_path, f"KEV refresh aborted: {exc}")
        return 1

    if not args.force and not kev_enabled(config):
        log(log_path, "KEV refresh skipped: VulnerabilityScanning.KevCatalog.Enabled is false.")
        return 0

    paths = datastore_paths(config, Path(args.config))
    endpointops_datastore.write_run_state(paths, "kev-refresh", {"State": "running", "StartedAt": now_iso(), "EndedAt": "", "Error": ""})
    try:
        raw = fetch_feed(args.url)
        rows = parse_feed(raw)
    except Exception as exc:
        log(log_path, f"KEV refresh failed, previous catalogue kept: {exc}")
        endpointops_datastore.write_run_state(paths, "kev-refresh", {"State": "failed", "EndedAt": now_iso(), "Error": f"The catalogue could not be downloaded or read: {exc}"[:400]})
        return 1

    try:
        endpointops_datastore.init_datastore(paths)
        written = endpointops_datastore.replace_kev_catalog(paths, rows)
    except Exception as exc:
        log(log_path, f"KEV refresh could not write the catalogue, previous one kept: {exc}")
        endpointops_datastore.write_run_state(paths, "kev-refresh", {"State": "failed", "EndedAt": now_iso(), "Error": f"The catalogue was downloaded but could not be stored: {exc}"[:400]})
        return 1

    ransomware = sum(1 for row in rows if row.get("known_ransomware"))
    log(log_path, f"KEV refresh ingested {written} entr{'y' if written == 1 else 'ies'} "
                  f"({ransomware} with known ransomware campaign use).")
    endpointops_datastore.write_run_state(paths, "kev-refresh", {"State": "ok", "EndedAt": now_iso(), "Error": "", "Detail": f"{written} entries"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
