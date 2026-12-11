#!/usr/bin/env python3
"""Vulnerability engine: a local range cache and a typed, three-outcome matcher.

Instead of asking NVD for a verdict per
(vendor, product, version) and trusting it, the server keeps the raw affected
ranges for each identified product and compares them to the installed version
itself. The comparison is typed, so a range that is about a component's build
number is never compared with a product version as if both were the same kind of
number; that case is *unresolved*, a work item with a reason, not a finding and
not a pass.

Pure logic (version classification, range extraction, evaluation) is separated
from I/O (the NVD client, the datastore) so the logic can be tested without a
network or a database. The NVD client takes an injectable transport and sleep.
"""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import endpointops_datastore as ds  # noqa: E402

NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_PAGE_SIZE = 2000
# NVD rejects a last-modified window wider than 120 days; stay well inside it.
NVD_MAX_INCREMENTAL_DAYS = 100
# Re-reading a day before the last sync tolerates clock skew and records that
# NVD modified while a previous sync was running.
NVD_INCREMENTAL_OVERLAP = timedelta(days=1)

STATE_AFFECTED = "affected"
STATE_NOT_AFFECTED = "not_affected"
STATE_UNRESOLVED = "unresolved"

REASON_COMPONENT_BUILD = "component-build"
REASON_SCHEME_MISMATCH = "scheme-mismatch"
REASON_UNPARSEABLE = "version-unparseable"
REASON_NO_BOUNDS = "no-version-bounds"
REASON_KB_NOT_SYNCED = "kb-not-synced"
# When several ranges are unresolved, the case reports the most informative reason.
_REASON_PRIORITY = [REASON_COMPONENT_BUILD, REASON_SCHEME_MISMATCH, REASON_UNPARSEABLE, REASON_NO_BOUNDS]


# --- version model -----------------------------------------------------------

_DOTTED = re.compile(r"^\d+(?:\.\d+)+$")
_INTEGER = re.compile(r"^\d+$")
_DATE8 = re.compile(r"^(\d{4})(\d{2})(\d{2})$")


def classify_version(raw: Any) -> Dict[str, Any]:
    """{scheme, parts, raw}. Schemes: dotted (2+ numeric parts), integer,
    date (YYYYMMDD), unknown. Nothing is guessed: a version with letters or no
    digits is unknown and is never compared."""
    text = str(raw if raw is not None else "").strip()
    if text[:1] in ("v", "V") and text[1:2].isdigit():
        text = text[1:]
    if not text or text in ("*", "-"):
        return {"scheme": "unknown", "parts": (), "raw": text}
    if _DOTTED.match(text):
        return {"scheme": "dotted", "parts": tuple(int(p) for p in text.split(".")), "raw": text}
    if _INTEGER.match(text):
        m = _DATE8.match(text)
        if m and 1900 <= int(m.group(1)) <= 2999 and 1 <= int(m.group(2)) <= 12 and 1 <= int(m.group(3)) <= 31:
            return {"scheme": "date", "parts": (int(text),), "raw": text}
        return {"scheme": "integer", "parts": (int(text),), "raw": text}
    return {"scheme": "unknown", "parts": (), "raw": text}


def compare_parts(a: Tuple[int, ...], b: Tuple[int, ...]) -> int:
    """Numeric, left to right, with the shorter side zero-padded, so 15.1.12 and
    15.1.12.0 are equal."""
    size = max(len(a), len(b))
    pa = a + (0,) * (size - len(a))
    pb = b + (0,) * (size - len(b))
    return (pa > pb) - (pa < pb)


# --- range extraction --------------------------------------------------------

def split_cpe(criteria: str) -> List[str]:
    """Splits a CPE 2.3 formatted string on unescaped colons."""
    parts: List[str] = []
    current: List[str] = []
    escaped = False
    for ch in str(criteria or ""):
        if escaped:
            current.append(ch)
            escaped = False
        elif ch == "\\":
            current.append(ch)
            escaped = True
        elif ch == ":":
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return parts


_HINTS = (
    ("engine", re.compile(r"\b(?:detection|scan(?:ning)?|parsing|antivirus|av)\s+engine\b|\bengine\b", re.I)),
    ("module", re.compile(r"\bmodule\b", re.I)),
    ("signature", re.compile(r"\b(?:signature|pattern)\b", re.I)),
    ("driver", re.compile(r"\bdriver\b|\.sys\b", re.I)),
    ("build", re.compile(r"\bbuild\b", re.I)),
)


def component_hint(description: str) -> str:
    """The component a description appears to be about, for display and for the
    resolution loop to start from. Informational: it never changes an outcome."""
    text = str(description or "")
    for name, pattern in _HINTS:
        if pattern.search(text):
            return name
    return ""


def english_description(cve: Dict[str, Any]) -> str:
    for d in cve.get("descriptions") or []:
        if isinstance(d, dict) and str(d.get("lang")) == "en":
            return str(d.get("value") or "")
    return ""


def extract_ranges(cve: Dict[str, Any], vendor: str, product: str) -> List[Dict[str, str]]:
    """One row per cpeMatch that is vulnerable=true for exactly this vendor and
    product. A match that is vulnerable=false is a platform or companion
    reference, not a claim that this product is affected. Version bounds are
    kept as the source wrote them; nothing is rewritten into a guessed value."""
    vendor_key, product_key = str(vendor).lower(), str(product).lower()
    hint = component_hint(english_description(cve))
    rows: List[Dict[str, str]] = []
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            operator = str(node.get("operator") or "")
            for match in node.get("cpeMatch") or []:
                if match.get("vulnerable") is not True:
                    continue
                criteria = str(match.get("criteria") or "")
                parts = split_cpe(criteria)
                if len(parts) < 6 or parts[0] != "cpe" or parts[2] != "a":
                    continue
                if parts[3].lower() != vendor_key or parts[4].lower() != product_key:
                    continue
                version_field = parts[5]
                exact = "" if version_field in ("*", "-", "") else version_field
                rows.append({
                    "criteria": criteria,
                    "exact_version": exact,
                    "start_including": str(match.get("versionStartIncluding") or ""),
                    "start_excluding": str(match.get("versionStartExcluding") or ""),
                    "end_including": str(match.get("versionEndIncluding") or ""),
                    "end_excluding": str(match.get("versionEndExcluding") or ""),
                    "component_hint": hint,
                    "node_operator": operator,
                })
    return rows


def cve_vector(cve: Dict[str, Any]) -> str:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries and isinstance(entries[0], dict):
            vector = str(((entries[0].get("cvssData") or {}).get("vectorString")) or "")
            if vector:
                return vector
    return ""


def cve_references(cve: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        {"url": str(r.get("url")), "tags": list(r.get("tags") or [])}
        for r in (cve.get("references") or []) if isinstance(r, dict) and r.get("url")
    ]


# --- evaluation --------------------------------------------------------------

_BOUND_FIELDS = ("start_including", "start_excluding", "end_including", "end_excluding")


def evaluate_range(installed: Dict[str, Any], rng: Dict[str, Any]) -> Dict[str, Any]:
    """One range against one installed version. {result: 'match' | 'no_match' |
    'unresolved', reason}. A range is compared only if every version it names is
    the same kind of number as the installed one."""
    bounds = [(f, str(rng.get(f) or "").strip()) for f in _BOUND_FIELDS if str(rng.get(f) or "").strip()]
    exact = str(rng.get("exact_version") or "").strip()
    if not bounds and not exact:
        return {"result": "unresolved", "reason": REASON_NO_BOUNDS}
    if installed["scheme"] == "unknown":
        return {"result": "unresolved", "reason": REASON_UNPARSEABLE}
    named = [(f, classify_version(v)) for f, v in bounds] if bounds else [("exact_version", classify_version(exact))]
    if any(c["scheme"] == "unknown" for _f, c in named):
        return {"result": "unresolved", "reason": REASON_UNPARSEABLE}
    for _f, c in named:
        if c["scheme"] != installed["scheme"]:
            about_component = installed["scheme"] == "dotted" and c["scheme"] in ("integer", "date")
            return {"result": "unresolved", "reason": REASON_COMPONENT_BUILD if about_component else REASON_SCHEME_MISMATCH}
    if not bounds:
        return {"result": "match" if compare_parts(installed["parts"], named[0][1]["parts"]) == 0 else "no_match", "reason": ""}
    for field, c in named:
        order = compare_parts(installed["parts"], c["parts"])
        ok = {"start_including": order >= 0, "start_excluding": order > 0, "end_including": order <= 0, "end_excluding": order < 0}[field]
        if not ok:
            return {"result": "no_match", "reason": ""}
    return {"result": "match", "reason": ""}


def evaluate_cve(installed_raw: Any, ranges: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The outcome for one CVE against one installed version:
    affected when a comparable range matches; not_affected when every range was
    comparable and none matched; unresolved when no comparable range matched and
    at least one range could not be compared."""
    installed = classify_version(installed_raw)
    unresolved: List[Tuple[str, Dict[str, Any]]] = []
    for rng in ranges:
        outcome = evaluate_range(installed, rng)
        if outcome["result"] == "match":
            fixed = ""
            if str(rng.get("end_excluding") or "") and classify_version(rng.get("end_excluding"))["scheme"] == installed["scheme"]:
                fixed = str(rng.get("end_excluding"))
            return {"state": STATE_AFFECTED, "reason": "", "needs": "", "fixed_version": fixed, "criteria": str(rng.get("criteria") or "")}
        if outcome["result"] == "unresolved":
            unresolved.append((outcome["reason"], rng))
    if unresolved:
        reasons = [r for r, _rng in unresolved]
        reason = next((r for r in _REASON_PRIORITY if r in reasons), reasons[0])
        chosen = next(rng for r, rng in unresolved if r == reason)
        needs = str(chosen.get("component_hint") or "") if reason == REASON_COMPONENT_BUILD else ""
        return {"state": STATE_UNRESOLVED, "reason": reason, "needs": needs, "fixed_version": "", "criteria": str(chosen.get("criteria") or "")}
    return {"state": STATE_NOT_AFFECTED, "reason": "", "needs": "", "fixed_version": "", "criteria": ""}


def classify_triples(paths: Dict[str, Path], triples: Iterable[Tuple[str, str, str]], mode: str) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    """For each (cpe_vendor, cpe_product, version): which engine answers it and,
    for the local one, what it found. source is 'local' (the range cache has
    synced and the matcher ran), 'legacy' (the caller should ask NVD, as before:
    mode 'legacy', or mode 'auto' for a product whose cache has not synced yet)
    or 'unsynced' (mode 'local' and no sync has succeeded: reported as a case,
    never as clean)."""
    out: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    ranges_cache: Dict[Tuple[str, str], Optional[Dict[str, List[Dict[str, Any]]]]] = {}
    for triple in triples:
        vendor, product, version = triple
        if mode == "legacy":
            out[triple] = {"source": "legacy", "results": []}
            continue
        key = (vendor, product)
        if key not in ranges_cache:
            state = ds.get_vuln_kb_product(paths, vendor, product)
            ranges_cache[key] = ds.list_vuln_kb_ranges(paths, vendor, product) if state and state.get("last_synced_at") else None
        ranges = ranges_cache[key]
        if ranges is None:
            out[triple] = {"source": "unsynced" if mode == "local" else "legacy", "results": []}
        else:
            out[triple] = {"source": "local", "results": evaluate_installed(ranges, version)}
    return out


def evaluate_installed(ranges_by_cve: Dict[str, List[Dict[str, Any]]], installed_raw: Any) -> List[Dict[str, Any]]:
    """Every cached CVE for a product against one installed version. Not-affected
    results are omitted; the caller sees only what needs reporting."""
    out = []
    for cve_id, ranges in ranges_by_cve.items():
        if not ranges:
            continue
        result = evaluate_cve(installed_raw, ranges)
        if result["state"] != STATE_NOT_AFFECTED:
            result["cve_id"] = cve_id
            out.append(result)
    return out


# A product whose cases are mostly "the source names the product and no version"
# is very often mapped to the wrong CPE product (a legacy product name that NVD
# lists without versions, while the software actually installed is another
# product). The thresholds keep a product with a handful of such records quiet.
IDENTITY_FLAG_MIN_CASES = 20
IDENTITY_FLAG_SHARE = 0.8


def identity_red_flags(summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Products whose open cases are overwhelmingly no-version-bounds, with a
    plain-language next action. Never an outcome: it only points a person at the
    mapping, which the engine cannot verify on its own."""
    flags = []
    for item in summary.get("byProduct") or []:
        total = int(item.get("total") or 0)
        bounded = int((item.get("reasons") or {}).get(REASON_NO_BOUNDS, 0))
        if total >= IDENTITY_FLAG_MIN_CASES and bounded / total >= IDENTITY_FLAG_SHARE:
            flags.append({
                "vendor": item["vendor"], "product": item["product"], "cases": total, "noVersionBounds": bounded,
                "message": (
                    f"{bounded} of {total} open cases for {item['vendor']}:{item['product']} are records that name the product "
                    "with no version at all. That usually means this CPE product is not the software that is installed (for "
                    "example a legacy product name). Check the app's CPE vendor and product on the curated list."
                ),
            })
    return flags


def coverage_headline(coverage: Dict[str, Any], open_cases: int) -> str:
    """One sentence that keeps "nothing was assessed" from reading as "no
    vulnerabilities"."""
    products = int(coverage.get("products") or 0)
    identified = int(coverage.get("identified") or 0)
    assessed = int(coverage.get("assessed") or 0)
    if products == 0:
        return "No endpoint has reported installed software, so nothing was assessed. That is not the same as no vulnerabilities."
    if identified == 0:
        return f"None of the {products} products reported by your endpoints is on the curated list, so none was assessed."
    if assessed < identified:
        return f"{identified - assessed} of {identified} identified products have not synced their vulnerability data yet, so they are not assessed."
    tail = f" {open_cases} open case(s) could not be decided from the data." if open_cases else ""
    return f"{assessed} of {products} products are assessed.{tail}"


# --- NVD client --------------------------------------------------------------

class NvdError(Exception):
    pass


def _default_transport(url: str, headers: Dict[str, str], timeout: int) -> Tuple[int, bytes]:
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read() if hasattr(exc, "read") else b""
    except Exception as exc:
        raise NvdError(f"NVD request failed: {exc}") from exc


def _nvd_timestamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


class NvdClient:
    """Fetches the CVE set for one product. One request returns up to 2000
    records, and NVD has no batch mode, so requests are paced: roughly 6.5
    seconds apart without an API key, 0.7 with one."""

    def __init__(self, api_key: str = "", transport: Optional[Callable[[str, Dict[str, str], int], Tuple[int, bytes]]] = None,
                 sleep: Callable[[float], None] = time.sleep, timeout: int = 30, pacing: Optional[float] = None):
        self.api_key = api_key or ""
        self.transport = transport or _default_transport
        self.sleep = sleep
        self.timeout = timeout
        self.pacing = pacing if pacing is not None else (0.7 if self.api_key else 6.5)
        self.requests_made = 0

    def fetch_product(self, vendor: str, product: str, modified_since: Optional[datetime] = None,
                      now: Optional[datetime] = None) -> List[Dict[str, Any]]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        end = now or datetime.now(timezone.utc)
        cves: List[Dict[str, Any]] = []
        start_index = 0
        while True:
            params: Dict[str, Any] = {
                "virtualMatchString": f"cpe:2.3:a:{vendor}:{product}",
                "resultsPerPage": NVD_PAGE_SIZE,
                "startIndex": start_index,
            }
            if modified_since is not None:
                params["lastModStartDate"] = _nvd_timestamp(modified_since)
                params["lastModEndDate"] = _nvd_timestamp(end)
            status, body = self.transport(f"{NVD_CVE_API}?{urllib.parse.urlencode(params)}", headers, self.timeout)
            self.requests_made += 1
            if status != 200:
                raise NvdError(f"NVD answered HTTP {status} for {vendor}:{product}")
            try:
                payload = json.loads(body.decode("utf-8"))
            except Exception as exc:
                raise NvdError(f"NVD returned a body that is not JSON for {vendor}:{product}: {exc}") from exc
            page = [v.get("cve") for v in payload.get("vulnerabilities") or [] if isinstance(v, dict) and isinstance(v.get("cve"), dict)]
            cves.extend(page)
            total = int(payload.get("totalResults") or 0)
            start_index += int(payload.get("resultsPerPage") or len(page) or 0)
            if not page or start_index >= total:
                return cves
            self.sleep(self.pacing)


# --- inventory ---------------------------------------------------------------

def normalize_name(name: Any) -> str:
    return " ".join(str(name or "").strip().lower().split())


def build_inventory_snapshot(records: Iterable[Dict[str, Any]], platforms: Tuple[str, ...] = ("windows",)) -> List[Dict[str, Any]]:
    """Collapses the InstalledSoftware of every endpoint on the given platforms
    into distinct products with per-version endpoint counts. An endpoint that
    lists the same product and version twice (a per-user and a per-machine
    install) counts once. Only Windows is covered: identity comes from the
    curated app list, which is Windows-only, and Linux packages are matched by
    OSV against their own ecosystem rather than by name."""
    products: Dict[str, Dict[str, Any]] = {}
    for rec in records:
        endpoint = str(rec.get("Endpoint") or rec.get("Hostname") or "").strip()
        platform = str(rec.get("Platform") or "").strip().lower()
        if platform not in platforms:
            continue
        seen = set()
        for item in rec.get("InstalledSoftware") or []:
            if not isinstance(item, dict):
                continue
            display = str(item.get("Name") or "").strip()
            version = str(item.get("Version") or "").strip()
            key = normalize_name(display)
            if not key or not version or (key, version) in seen:
                continue
            seen.add((key, version))
            entry = products.setdefault(key, {"name_key": key, "display_name": display, "platform": platform, "versions": {}, "endpoints": set()})
            entry["versions"][version] = entry["versions"].get(version, 0) + 1
            entry["endpoints"].add(endpoint or id(rec))
    return [
        {"name_key": e["name_key"], "display_name": e["display_name"], "platform": e["platform"], "versions": e["versions"], "endpoint_count": len(e["endpoints"])}
        for e in sorted(products.values(), key=lambda x: x["name_key"])
    ]


def refresh_inventory(paths: Dict[str, Path], records: Iterable[Dict[str, Any]],
                      resolve_identity: Callable[[str, str], Optional[Tuple[str, str]]],
                      candidate_status: Callable[[str], str]) -> Dict[str, Any]:
    """Updates the inventory with only what changed, then (re)resolves identity.
    resolve_identity(display_name, platform) -> (cpe_vendor, cpe_product) or None.
    candidate_status(name_key) -> 'candidate' | 'no-match' | '' for software that
    discovery has seen but an administrator has not approved."""
    snapshot = build_inventory_snapshot(records)
    delta = ds.sync_software_inventory(paths, snapshot)
    identities = []
    for item in snapshot:
        resolved = resolve_identity(item["display_name"], item["platform"])
        if resolved:
            identities.append((item["name_key"], resolved[0], resolved[1], "curated"))
        else:
            identities.append((item["name_key"], "", "", candidate_status(item["name_key"]) or "unmapped"))
    identity_changed = ds.set_software_product_identities(paths, identities)
    return {"products": len(snapshot), "delta": delta, "identity_changed": identity_changed}


# --- sync --------------------------------------------------------------------

def _parse_time(value: Any) -> Optional[datetime]:
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def sync_product(paths: Dict[str, Path], client: NvdClient, vendor: str, product: str,
                 severity_fn: Callable[[str], Tuple[str, Optional[float]]] = lambda vector: ("", None),
                 now: Optional[datetime] = None, force_full: bool = False) -> Dict[str, Any]:
    """First sync (or a forced or long-overdue one) pulls the product's whole CVE
    set and replaces what is cached. Later syncs ask only for CVEs modified since
    the last success and merge them. A failure leaves the cache as it was and
    records the error; it never marks the product synced."""
    now = now or datetime.now(timezone.utc)
    state = ds.get_vuln_kb_product(paths, vendor, product)
    last = _parse_time(state.get("last_synced_at")) if state else None
    full = force_full or last is None or (now - last) > timedelta(days=NVD_MAX_INCREMENTAL_DAYS)
    mode = "full" if full else "incremental"
    try:
        raw = client.fetch_product(vendor, product, modified_since=None if full else last - NVD_INCREMENTAL_OVERLAP, now=now)
    except Exception as exc:
        # Any failure to fetch, not only NvdError: the product keeps what it holds,
        # the error is recorded where an administrator can see it, and the cycle
        # carries on with the next product.
        ds.record_vuln_kb_attempt(paths, vendor, product, ok=False, mode=mode, error=str(exc))
        return {"vendor": vendor, "product": product, "mode": mode, "ok": False, "error": str(exc), "fetched": 0}
    stored_cves = []
    details = []
    for cve in raw:
        cve_id = str(cve.get("id") or "").strip()
        if not cve_id or str(cve.get("vulnStatus") or "") == "Rejected":
            continue
        ranges = extract_ranges(cve, vendor, product)
        if not ranges:
            continue
        stored_cves.append({
            "cve_id": cve_id, "last_modified": str(cve.get("lastModified") or ""), "vuln_status": str(cve.get("vulnStatus") or ""),
            "description": english_description(cve), "ranges": ranges,
        })
        details.append((cve_id, cve, ranges))
    result = ds.store_vuln_kb_cves(paths, vendor, product, stored_cves, replace_all=full)
    for cve_id, cve, ranges in details:
        vector = cve_vector(cve)
        label, score = severity_fn(vector)
        fixed = next((str(r["end_excluding"]) for r in ranges if r.get("end_excluding") and classify_version(r["end_excluding"])["scheme"] == "dotted"), "")
        ds.upsert_vulnerability_detail(
            paths, cve_id, cve_id, vector, english_description(cve), cve_references(cve), label, score,
            fixed_versions_json=json.dumps({f"NVD:{vendor}:{product}": fixed}) if fixed else "", merge_fixed_versions=True,
        )
    ds.record_vuln_kb_attempt(paths, vendor, product, ok=True, mode=mode)
    return {"vendor": vendor, "product": product, "mode": mode, "ok": True, "fetched": len(raw), "stored": result["stored"], "removed": result["removed"]}


def products_due_for_sync(paths: Dict[str, Path], max_age_hours: float, now: Optional[datetime] = None,
                          limit: int = 25) -> List[Dict[str, Any]]:
    """Identified products whose cache is missing, never synced, or older than
    max_age_hours, most widely deployed first."""
    now = now or datetime.now(timezone.utc)
    due = []
    for item in ds.identified_cpe_products(paths):
        state = ds.get_vuln_kb_product(paths, item["cpe_vendor"], item["cpe_product"])
        last = _parse_time(state.get("last_synced_at")) if state else None
        if last is None or (now - last) > timedelta(hours=max_age_hours):
            due.append(item)
    return due[: max(1, int(limit))]


def run_kb_cycle(paths: Dict[str, Path], records: Iterable[Dict[str, Any]], client: NvdClient,
                 resolve_identity: Callable[[str, str], Optional[Tuple[str, str]]],
                 candidate_status: Callable[[str], str],
                 severity_fn: Callable[[str], Tuple[str, Optional[float]]] = lambda vector: ("", None),
                 log: Callable[[str], None] = lambda message: None,
                 max_age_hours: float = 24.0, max_products: int = 25, force_full: bool = False,
                 now: Optional[datetime] = None) -> Dict[str, Any]:
    """Inventory delta, identity, then sync every product that is due."""
    inventory = refresh_inventory(paths, records, resolve_identity, candidate_status)
    log(f"Vulnerability knowledge base: inventory has {inventory['products']} product(s); delta {inventory['delta']}.")
    synced: List[Dict[str, Any]] = []
    if force_full:
        due = ds.identified_cpe_products(paths)[: max(1, int(max_products))]
    else:
        due = products_due_for_sync(paths, max_age_hours, now=now, limit=max_products)
    for index, item in enumerate(due):
        if index:
            client.sleep(client.pacing)
        try:
            outcome = sync_product(paths, client, item["cpe_vendor"], item["cpe_product"], severity_fn=severity_fn, now=now, force_full=force_full)
        except Exception as exc:
            outcome = {"vendor": item["cpe_vendor"], "product": item["cpe_product"], "mode": "", "ok": False, "error": f"unexpected: {exc}", "fetched": 0}
        synced.append(outcome)
        if outcome["ok"]:
            log(f"Vulnerability knowledge base: synced {item['cpe_vendor']}:{item['cpe_product']} ({outcome['mode']}, {outcome['fetched']} fetched, {outcome['stored']} with ranges).")
        else:
            log(f"Vulnerability knowledge base: sync of {item['cpe_vendor']}:{item['cpe_product']} failed, existing data kept: {outcome['error']}")
    return {"inventory": inventory, "synced": synced, "coverage": ds.software_coverage(paths)}
