#!/usr/bin/env python3
"""Affected-version data from sources other than NVD, read for the advisories NVD already lists for a product.

NVD leaves many records without usable version ranges. The CVE record itself carries the vendor's own statement of which
versions are affected (the CNA container), and CISA adds product identifiers and ranges to many records (the ADP
container). Both are read from the public CVE List (CVE.org), one small file per advisory, only for the advisories
where NVD's ranges could not decide, and cached. The matcher in endpointops_vulnkb ranks the sources and says which one
decided; nothing here makes a verdict.

Pure parsing is separate from the network client, which takes an injectable transport and sleep so the logic can be
tested without a network.
"""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import endpointops_datastore as ds  # noqa: E402
import endpointops_vulnkb as vulnkb  # noqa: E402

CVE_LIST_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve_id}.json"
SOURCE_CNA = "cve5-cna"
SOURCE_ADP = "cve5-adp"
SOURCE_VULNCHECK = "vulncheck"
VULNCHECK_URL = "https://api.vulncheck.com/v3/index/nist-nvd2?cve={cve_id}"
VULNCHECK_ATTRIBUTION = "VulnCheck NVD++"
FETCH_KEY = "cve5|{vendor}|{product}"
VULNCHECK_FETCH_KEY = "vulncheck|{vendor}|{product}"
OK_TTL = timedelta(days=7)
ABSENT_TTL = timedelta(days=1)
ERROR_TTL = timedelta(hours=2)
MAX_FETCHES_PER_PRODUCT = 60
PACING_SECONDS = 0.25

# Names a vendor's own record uses for a product whose CPE name is not simply the same words. A product is matched by its
# normalised name or by one of these; the CPE name in a record (where CISA gives one) always wins. One line per product.
PRODUCT_ALIASES: Dict[Tuple[str, str], Tuple[str, ...]] = {
    ("microsoft", "edge_chromium"): ("microsoft edge", "microsoft edge (chromium-based)", "edge (chromium-based)"),
    ("microsoft", "windows_subsystem_for_linux"): ("windows subsystem for linux", "wsl"),
    ("google", "chrome"): ("chrome", "google chrome"),
    ("videolan", "vlc_media_player"): ("vlc media player", "vlc"),
    ("putty", "putty"): ("putty",),
}


class SourceError(Exception):
    pass


class TokenRefused(SourceError):
    pass


def norm(text: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(text or "").lower())


def cve_url(cve_id: str) -> Optional[str]:
    m = re.fullmatch(r"CVE-(\d{4})-(\d{4,})", str(cve_id or "").strip(), re.I)
    if not m:
        return None
    return CVE_LIST_URL.format(year=m.group(1), bucket=int(m.group(2)) // 1000, cve_id=f"CVE-{m.group(1)}-{m.group(2)}")


def _product_matches(vendor: str, product: str, entry: Dict[str, Any]) -> bool:
    prefix = f"cpe:2.3:a:{vendor}:{product}:".lower()
    cpes = [str(c).lower() for c in (entry.get("cpes") or []) if isinstance(c, str)]
    if any(c.startswith(prefix) for c in cpes):
        return True
    if cpes:
        return False
    their_vendor, their_product = norm(entry.get("vendor")), norm(entry.get("product"))
    names = {norm(product)} | {norm(a) for a in PRODUCT_ALIASES.get((vendor.lower(), product.lower()), ())}
    return their_product in names and (their_vendor in (norm(vendor), "n/a", "na", "") or norm(vendor) in their_vendor or their_vendor in norm(vendor))


def ranges_from_versions(versions: Iterable[Any], vendor: str, product: str, node_operator: str = "OR") -> List[Dict[str, str]]:
    """Range rows, in the same shape NVD's are kept in, from a record's versions list. Only versions marked affected are
    read; a commit-hash version scheme is skipped because it cannot be compared with a release number."""
    rows: List[Dict[str, str]] = []
    criteria = f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*"
    for v in versions or []:
        if not isinstance(v, dict) or str(v.get("status") or "affected").lower() != "affected":
            continue
        if str(v.get("versionType") or "").lower() in ("git", "commit"):
            continue
        version = str(v.get("version") or "").strip()
        less_than = str(v.get("lessThan") or "").strip()
        less_equal = str(v.get("lessThanOrEqual") or "").strip()
        row = {"criteria": criteria, "exact_version": "", "start_including": "", "start_excluding": "", "end_including": "", "end_excluding": "",
               "component_hint": "", "node_operator": node_operator, "cpe_product": product}
        started = version not in ("", "0", "*", "-", "n/a", "unspecified", "unknown")
        if less_than and less_than not in ("*", "-"):
            row["end_excluding"] = less_than
            if started and version != less_than:
                row["start_including"] = version
        elif less_equal and less_equal not in ("*", "-"):
            row["end_including"] = less_equal
            if started and version != less_equal:
                row["start_including"] = version
        elif started:
            row["exact_version"] = version
        else:
            continue
        rows.append(row)
    return rows


def parse_cve5(record: Dict[str, Any], vendor: str, product: str) -> Dict[str, List[Dict[str, str]]]:
    """{source: ranges} for one product from one CVE record: the vendor's own statement (cve5-cna) and the data CISA added
    (cve5-adp). A source with nothing for the product is left out."""
    containers = record.get("containers") if isinstance(record, dict) else None
    containers = containers if isinstance(containers, dict) else {}
    out: Dict[str, List[Dict[str, str]]] = {}
    groups = [(SOURCE_CNA, [containers.get("cna")] if isinstance(containers.get("cna"), dict) else [])]
    adp = [c for c in (containers.get("adp") or []) if isinstance(c, dict) and "cisa" in json.dumps(c.get("providerMetadata") or {}).lower()]
    groups.append((SOURCE_ADP, adp))
    for source, parts in groups:
        rows: List[Dict[str, str]] = []
        for part in parts:
            for entry in part.get("affected") or []:
                if isinstance(entry, dict) and _product_matches(vendor, product, entry):
                    rows.extend(ranges_from_versions(entry.get("versions"), vendor, product))
        if rows:
            out[source] = rows
    return out


def parse_vulncheck(record: Dict[str, Any], vendor: str, product: str) -> List[Dict[str, str]]:
    """Ranges for one product from a VulnCheck NVD++ record: its own CPE configuration (vcConfigurations), read the same way
    NVD's are. The record's plain configurations are NVD's own and add nothing, so they are not read."""
    if not isinstance(record, dict):
        return []
    cve = {"configurations": record.get("vcConfigurations") or [], "descriptions": record.get("descriptions") or []}
    return vulnkb.extract_ranges(cve, vendor, product)


def needs_enrichment(ranges: List[Dict[str, Any]]) -> bool:
    """True when NVD's rows for an advisory may not be enough to decide it: a row that names no version at all, or a bound
    that is not a dotted version number (a build number or date against a dotted product, or words)."""
    for r in ranges:
        bounds = [str(r.get(f) or "").strip() for f in ("start_including", "start_excluding", "end_including", "end_excluding")]
        bounds = [b for b in bounds if b]
        exact = str(r.get("exact_version") or "").strip()
        if not bounds and not exact:
            return True
        for value in bounds or [exact]:
            if vulnkb.classify_version(value)["scheme"] != "dotted":
                return True
    return False


# --- client ------------------------------------------------------------------

def _default_transport(url: str, timeout: int) -> Tuple[int, bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": "EndpointOps-vuln-sources", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(4_000_000)
    except urllib.error.HTTPError as exc:
        return exc.code, b""


class Cve5Client:
    def __init__(self, timeout: int = 30, transport: Optional[Callable[[str, int], Tuple[int, bytes]]] = None,
                 sleep: Callable[[float], None] = time.sleep, pacing: float = PACING_SECONDS) -> None:
        self.timeout = timeout
        self.transport = transport or _default_transport
        self.sleep = sleep
        self.pacing = pacing

    def fetch(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """The record, or None when the CVE List has no such file. Any other failure raises SourceError."""
        url = cve_url(cve_id)
        if not url:
            return None
        self.sleep(self.pacing)
        try:
            status, body = self.transport(url, self.timeout)
        except Exception as exc:
            raise SourceError(f"{type(exc).__name__}: {exc}"[:200])
        if status == 404:
            return None
        if status != 200:
            raise SourceError(f"HTTP {status}")
        try:
            doc = json.loads(body.decode("utf-8"))
        except ValueError as exc:
            raise SourceError(f"unreadable record: {exc}"[:200])
        return doc if isinstance(doc, dict) else None


def _authed_transport(url: str, headers: Dict[str, str], timeout: int) -> Tuple[int, bytes]:
    req = urllib.request.Request(url, headers=dict(headers, **{"User-Agent": "EndpointOps-vuln-sources", "Accept": "application/json"}))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(4_000_000)
    except urllib.error.HTTPError as exc:
        return exc.code, b""


class VulnCheckClient:
    """One CVE from VulnCheck NVD++ (the NVD 2.0 record plus VulnCheck's own CPE configuration). The token is sent in the
    Authorization header only and is never put in a URL, a log line or an error message."""

    def __init__(self, token: str, timeout: int = 30, transport: Optional[Callable[[str, Dict[str, str], int], Tuple[int, bytes]]] = None,
                 sleep: Callable[[float], None] = time.sleep, pacing: float = 0.5) -> None:
        self.token = str(token or "").strip()
        self.timeout = timeout
        self.transport = transport or _authed_transport
        self.sleep = sleep
        self.pacing = pacing

    def fetch(self, cve_id: str) -> Optional[Dict[str, Any]]:
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", str(cve_id or "").strip(), re.I):
            return None
        self.sleep(self.pacing)
        try:
            status, body = self.transport(VULNCHECK_URL.format(cve_id=cve_id.strip().upper()), {"Authorization": f"Bearer {self.token}"}, self.timeout)
        except Exception as exc:
            raise SourceError(f"{type(exc).__name__}"[:80])
        if status in (401, 403):
            raise TokenRefused("VulnCheck refused the token")
        if status == 429:
            raise SourceError("VulnCheck rate limit reached")
        if status == 404:
            return None
        if status != 200:
            raise SourceError(f"HTTP {status}")
        try:
            doc = json.loads(body.decode("utf-8"))
        except ValueError:
            raise SourceError("unreadable answer")
        data = doc.get("data") if isinstance(doc, dict) else None
        for item in data if isinstance(data, list) else []:
            if isinstance(item, dict) and str(item.get("id") or "").upper() == cve_id.strip().upper():
                return item
        return None


def verify_vulncheck_token(token: str, transport: Optional[Callable[[str, Dict[str, str], int], Tuple[int, bytes]]] = None) -> Dict[str, Any]:
    """One real read with the token, so a wrong one is found when it is entered and not on the next scan."""
    client = VulnCheckClient(token, timeout=20, transport=transport, sleep=lambda s: None)
    try:
        client.fetch("CVE-2021-44228")
    except TokenRefused:
        return {"verified": False, "reason": "VulnCheck refused this token. Check that you copied the whole token from your VulnCheck account (API tokens) and that it has not been revoked."}
    except SourceError as exc:
        return {"verified": False, "reason": f"The token was saved, but it could not be checked ({exc}). Check that this server can reach api.vulncheck.com."}
    return {"verified": True, "reason": ""}


def _parse_time(value: Any) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _stale(state: Optional[Dict[str, str]], now: datetime) -> bool:
    if not state:
        return True
    at = _parse_time(state.get("fetched_at"))
    if at is None:
        return True
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    ttl = {"ok": OK_TTL, "absent": ABSENT_TTL}.get(str(state.get("status")), ERROR_TTL)
    return now - at > ttl


def _read_source(paths: Dict[str, Path], fetch: Callable[[str], Optional[Dict[str, Any]]], parse: Callable[[Dict[str, Any]], Dict[str, List[Dict[str, str]]]],
                 key: str, owned: Tuple[str, ...], wanted: List[str], vendor: str, product: str, budget: int) -> Dict[str, int]:
    done = {"read": 0, "with_ranges": 0, "absent": 0, "errors": 0, "refused": 0}
    for cve_id in wanted[: max(0, int(budget))]:
        try:
            record = fetch(cve_id)
        except TokenRefused as exc:
            ds.store_vuln_source_result(paths, cve_id, key, "error", vendor, product, {}, str(exc), owned)
            done["errors"] += 1
            done["refused"] = 1
            break
        except SourceError as exc:
            ds.store_vuln_source_result(paths, cve_id, key, "error", vendor, product, {}, str(exc), owned)
            done["errors"] += 1
            if done["errors"] >= 5:
                break
            continue
        done["read"] += 1
        if record is None:
            ds.store_vuln_source_result(paths, cve_id, key, "absent", vendor, product, {}, "", owned)
            done["absent"] += 1
            continue
        found = parse(record)
        ds.store_vuln_source_result(paths, cve_id, key, "ok", vendor, product, found, "", owned)
        done["with_ranges"] += 1 if found else 0
    return done


def enrich_product(paths: Dict[str, Path], client: Optional[Cve5Client], vendor: str, product: str, budget: int = MAX_FETCHES_PER_PRODUCT,
                   now: Optional[datetime] = None, vulncheck: Optional[VulnCheckClient] = None) -> Dict[str, Any]:
    """Reads, for the advisories of one product that NVD's ranges cannot settle, what the CVE record's vendor and CISA
    containers say (client) and what VulnCheck NVD++ says (vulncheck, only when a token is configured). A failed read keeps
    what is stored and is retried sooner than a good one is refreshed."""
    now = now or datetime.now(timezone.utc)
    nvd = {cve: ranges for cve, ranges in ds.list_vuln_kb_ranges(paths, vendor, product).items() if ranges and needs_enrichment(ranges)}
    done: Dict[str, Any] = {"candidates": len(nvd), "read": 0, "with_ranges": 0, "absent": 0, "errors": 0, "refused": 0}
    if client is not None:
        key = FETCH_KEY.format(vendor=vendor, product=product)
        state = ds.vuln_source_fetch_state(paths, key)
        wanted = [cve for cve in nvd if _stale(state.get(cve), now)]
        done.update(_read_source(paths, client.fetch, lambda rec: parse_cve5(rec, vendor, product), key, (SOURCE_CNA, SOURCE_ADP), wanted, vendor, product, budget))
    if vulncheck is not None:
        key = VULNCHECK_FETCH_KEY.format(vendor=vendor, product=product)
        state = ds.vuln_source_fetch_state(paths, key)
        wanted = [cve for cve in nvd if _stale(state.get(cve), now)]
        vc = _read_source(paths, vulncheck.fetch, lambda rec: ({SOURCE_VULNCHECK: rows} if (rows := parse_vulncheck(rec, vendor, product)) else {}), key, (SOURCE_VULNCHECK,), wanted, vendor, product, budget)
        done["vulncheck"] = vc
    return done
