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
import endpointops_vulnidentity as vulnidentity  # noqa: E402

NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CPE_API = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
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
REASON_QUALIFIED = "version-qualified"
REASON_NO_VERSION = "version-unknown"
REASON_RELEASE = "release-no-fix-build"
# When several ranges are unresolved, the case reports the most informative reason.
_REASON_PRIORITY = [REASON_COMPONENT_BUILD, REASON_SCHEME_MISMATCH, REASON_UNPARSEABLE, REASON_QUALIFIED, REASON_RELEASE, REASON_NO_BOUNDS]


# --- version model -----------------------------------------------------------

_DOTTED = re.compile(r"^\d+(?:\.\d+)+$")
_INTEGER = re.compile(r"^\d+$")
_DATE8 = re.compile(r"^(\d{4})(\d{2})(\d{2})$")
_SUFFIXED = re.compile(r"^(\d+(?:\.\d+)*)(?:[-_.]?([a-z]+)[-_.]?(\d*))?$", re.I)
# A pre-release sorts below the release it precedes; a patch letter (OpenSSL 1.0.2k, 7.3a) sorts above it.
_PRERELEASE_RANK = {"dev": -5, "snapshot": -5, "nightly": -5, "canary": -5, "alpha": -4, "beta": -3, "preview": -2, "pre": -2, "rc": -1}


def _suffix_parts(word: str, number: str) -> Optional[Tuple[int, ...]]:
    """The trailing parts a version suffix adds, or None when it is not something that can be ordered."""
    word = word.lower()
    if word in _PRERELEASE_RANK:
        return (_PRERELEASE_RANK[word], int(number or 0))
    if word in ("a", "b") and number:
        return (_PRERELEASE_RANK["alpha" if word == "a" else "beta"], int(number))
    if len(word) <= 2 and not number:
        return tuple(ord(ch) - 96 for ch in word)
    return None


def classify_version(raw: Any) -> Dict[str, Any]:
    """{scheme, parts, raw}. Schemes: dotted (2+ numeric parts, or numeric parts with a pre-release or patch-letter
    suffix), integer, date (YYYYMMDD), unknown. Reported versions are normalised first (a leading v, an epoch, commas
    as separators, a build number in parentheses). Nothing is guessed: a version that still has words in it that
    cannot be ordered, or no digits, is unknown and is never compared."""
    text = str(raw if raw is not None else "").strip()
    if not text or text in ("*", "-"):
        return {"scheme": "unknown", "parts": (), "raw": ""}
    cleaned = _normalize_reported(text)
    if not cleaned:
        return {"scheme": "unknown", "parts": (), "raw": text}
    if _DOTTED.match(cleaned):
        return {"scheme": "dotted", "parts": tuple(int(p) for p in cleaned.split(".")), "raw": cleaned}
    if _INTEGER.match(cleaned):
        m = _DATE8.match(cleaned)
        if m and 1900 <= int(m.group(1)) <= 2999 and 1 <= int(m.group(2)) <= 12 and 1 <= int(m.group(3)) <= 31:
            return {"scheme": "date", "parts": (int(cleaned),), "raw": cleaned}
        return {"scheme": "integer", "parts": (int(cleaned),), "raw": cleaned}
    m = _SUFFIXED.match(cleaned)
    if m and m.group(2):
        tail = _suffix_parts(m.group(2), m.group(3) or "")
        if tail is not None:
            return {"scheme": "dotted", "parts": tuple(int(p) for p in m.group(1).split(".")) + tail, "raw": cleaned}
    return {"scheme": "unknown", "parts": (), "raw": cleaned}


def _normalize_reported(text: str) -> str:
    return vulnidentity.normalize_version(text)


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
                    "description": english_description(cve),
                    "cpe_product": parts[4],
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

# Plain-language cause and next action for every reason a CVE can be left undecided, shown wherever a case is shown.
REASON_GUIDE: Dict[str, Dict[str, str]] = {
    REASON_COMPONENT_BUILD: {
        "cause": "NVD gives the fixed version of a component (an engine or a module) as a build number, which cannot be compared with this product's own version.",
        "next": "EndpointOps looks for a field the agent already reports that carries that build and proposes a rule; approve it under Needs review. Until then this advisory stays open rather than being called clean.",
    },
    REASON_NO_BOUNDS: {
        "cause": "NVD lists this product as affected without naming a version, and the advisory text does not give one either.",
        "next": "Open the advisory, compare it with the installed version, and mark it not affected if it does not apply. EndpointOps rechecks it whenever NVD updates the record.",
    },
    REASON_UNPARSEABLE: {
        "cause": "The installed version or the version NVD lists is written in a form that cannot be ordered (it contains words other than a pre-release tag or a patch letter).",
        "next": "EndpointOps keeps trying as version formats are learned. If it matters now, check the advisory by hand.",
    },
    REASON_SCHEME_MISMATCH: {
        "cause": "NVD lists this product's affected versions in a different kind of number than the installed version (for example a date against a dotted version).",
        "next": "Check the advisory by hand. EndpointOps treats it as open, not clean.",
    },
    REASON_QUALIFIED: {
        "cause": "NVD lists this version with a qualifier (a service pack or update tag) that the installed version does not carry.",
        "next": "Check whether the qualifier applies to your install; EndpointOps cannot tell from the version alone.",
    },
    REASON_KB_NOT_SYNCED: {
        "cause": "The vulnerability data for this product has not downloaded yet.",
        "next": "EndpointOps retries automatically. If it persists, check the server can reach services.nvd.nist.gov and that an NVD API key is configured.",
    },
    REASON_RELEASE: {
        "cause": "NVD lists this whole release of the product (for example Visio 2016) as affected and does not say which build fixes it. Office security updates are cumulative within a release, so the installed build cannot be compared.",
        "next": "Make sure the app is fully updated (File > Account > Update Options > Update Now), then check the advisory in Microsoft's release notes and mark it not affected if your build is newer than its fix.",
    },
    REASON_NO_VERSION: {
        "cause": "The agent did not report a version for this app (its installer leaves the version empty) and the name carries none.",
        "next": "Update the app so it records a version, or add a file-version probe for it. Until then it cannot be compared with advisories.",
    },
}


PRODUCT_GUIDE: Dict[Tuple[str, str, str], Dict[str, str]] = {
    ("microsoft", "365_apps", REASON_NO_BOUNDS): {
        "cause": "NVD lists Microsoft 365 Apps as affected by these advisories without naming a build. Microsoft fixes them per update channel (Current, Monthly Enterprise, Semi-Annual Enterprise) and the fixing build differs by channel, which NVD does not carry, so the installed build alone cannot decide them.",
        "next": "Keep Microsoft 365 Apps on the Current or Monthly Enterprise channel and fully updated (File > Account > Update Options > Update Now). To check one advisory, compare the installed build with the channel table in Microsoft's Office release notes (learn.microsoft.com/officeupdates), and mark the advisory not affected once your build is at or past the fix.",
    },
}


def reason_guide(reason: str, vendor: str = "", product: str = "") -> Dict[str, str]:
    special = PRODUCT_GUIDE.get((str(vendor), str(product), str(reason)))
    if special:
        return dict(special)
    return dict(REASON_GUIDE.get(reason) or {"cause": "The engine could not decide this advisory from the data.", "next": "Check the advisory by hand."})


_DESC_END_EXCL = re.compile(r"\b(?:before|prior to|earlier than|below|older than)\s+(?:version\s+|versions\s+)?v?(\d+(?:\.\d+)+[a-z]?)", re.I)
_DESC_END_INCL = re.compile(r"\b(?:through|up to and including|up to|before and including)\s+(?:version\s+|versions\s+)?v?(\d+(?:\.\d+)+[a-z]?)|v?(\d+(?:\.\d+)+[a-z]?)\s+and\s+(?:earlier|prior|below|before)\b", re.I)
_DESC_RANGE = re.compile(r"\bversions?\s+v?(\d+(?:\.\d+)+[a-z]?)\s+(?:through|to|-)\s+v?(\d+(?:\.\d+)+[a-z]?)", re.I)
_DESC_START = re.compile(r"\b(?:from|starting (?:with|in|at)|beginning (?:with|in)|since)\s+(?:version\s+)?v?(\d+(?:\.\d+)+[a-z]?)", re.I)


def derive_bounds_from_description(description: Any, product: Any = "") -> List[Tuple[str, str]]:
    """Version bounds written in a CVE description, for a record whose configuration names the product with no
    version at all. Used only when the description names the product and every bound it gives is unambiguous (one end).
    [] when nothing safe can be read. The result is flagged as description-derived wherever it is reported."""
    text = " ".join(str(description or "").split())
    if not text:
        return []
    tokens = [t for t in re.findall(r"[a-z0-9]+", str(product or "").lower().replace("\\", "")) if len(t) >= 3]
    if tokens and not any(t in text.lower() for t in tokens):
        return []
    ranged = _DESC_RANGE.search(text)
    if ranged:
        return [("start_including", ranged.group(1)), ("end_including", ranged.group(2))]
    excl = {m.group(1) for m in _DESC_END_EXCL.finditer(text)}
    incl = {(m.group(1) or m.group(2)) for m in _DESC_END_INCL.finditer(text)}
    if len(excl) + len(incl) != 1:
        return []
    bounds: List[Tuple[str, str]] = []
    start = {m.group(1) for m in _DESC_START.finditer(text)}
    if len(start) == 1:
        bounds.append(("start_including", next(iter(start))))
    if excl:
        bounds.append(("end_excluding", next(iter(excl))))
    else:
        bounds.append(("end_including", next(iter(incl))))
    return bounds


_PRERELEASE_WORDS = re.compile(r"^(?:alpha|beta|preview|pre|rc|dev|snapshot|nightly|canary|a\d|b\d|rc\d|beta\d|alpha\d)", re.I)


def _qualifier(criteria: Any) -> str:
    """The update field of a CPE ('preview1', 'sp1'), or '' when it is a wildcard or not applicable."""
    parts = split_cpe(str(criteria or ""))
    value = parts[6] if len(parts) > 6 else ""
    return "" if value in ("*", "-") else value


_OFFICE_PRODUCTS = {"visio", "project", "office", "word", "excel", "outlook", "powerpoint", "access", "publisher", "onenote"}
_YEAR_MAJOR = {2000: 9, 2002: 10, 2003: 11, 2007: 12, 2010: 14, 2013: 15, 2016: 16, 2019: 16, 2021: 16, 2024: 16}
# The 16.0 build numbers a perpetual release can carry. A 16.0 build outside its window cannot be that release.
_YEAR_BUILD_WINDOW = {2016: (0, 6000), 2019: (10000, 12000), 2021: (14000, 15000), 2024: (17000, 18000)}
_CHANNEL_BUILD = re.compile(r"^(2[0-6]\d\d)\.(\d+)\.(\d+)$")


def _office_channel_build(value: str) -> str:
    """Microsoft writes a Click-to-Run build as 'version.build.revision' (2401.17231.20236); the agent reports it as
    16.0.17231.20236. The two are the same build."""
    found = _CHANNEL_BUILD.match(str(value or "").strip())
    return f"16.0.{found.group(2)}.{found.group(3)}" if found else value


def _release_year_verdict(installed: Dict[str, Any], rng: Dict[str, Any], exact: str) -> Optional[Dict[str, Any]]:
    """NVD names an Office product's release by year (Visio 2016) and never by build, while the agent reports 16.0.x.
    The year decides what it safely can: an installed major version that belongs to another release is not that release,
    and a 16.0 build that lies outside the window a perpetual release was ever built in is not it either. What remains
    (the install could be that release) is left open with its own cause, never called clean."""
    year_match = re.fullmatch(r"((?:19|20)\d\d)(?:_[a-z0-9_]+)?", exact or "", re.I)
    year = int(year_match.group(1)) if year_match else 0
    parts = split_cpe(str(rng.get("criteria") or ""))
    vendor, product = (parts[3], parts[4]) if len(parts) > 4 else ("", str(rng.get("cpe_product") or ""))
    if not year or year not in _YEAR_MAJOR or product not in _OFFICE_PRODUCTS or vendor not in ("microsoft", "") or installed["scheme"] != "dotted":
        return None
    major = installed["parts"][0] if installed["parts"] else 0
    if major != _YEAR_MAJOR[year]:
        return {"result": "no_match", "reason": "", "basis": "", "fixed": ""}
    if major == 16:
        build = installed["parts"][2] if len(installed["parts"]) > 2 else None
        low, high = _YEAR_BUILD_WINDOW[year]
        if build is not None and not (low <= build < high):
            return {"result": "no_match", "reason": "", "basis": "", "fixed": ""}
    return {"result": "unresolved", "reason": REASON_RELEASE, "basis": "", "fixed": ""}


_LEADING_NUMBERS = re.compile(r"\d+(?:\.\d+)*")


def _numeric_prefix(text: Any) -> Optional[Tuple[int, ...]]:
    found = _LEADING_NUMBERS.match(str(text or "").strip())
    return tuple(int(p) for p in found.group(0).split(".")) if found else None


def _prefix_verdict(installed: Dict[str, Any], field: str, raw: str) -> Optional[bool]:
    """A version that carries words that cannot be ordered (0.4.3-ac3, 2.0.1-twoflower) still has numbers in front, and
    a tail only decides the order between versions whose numbers are the same. So when the installed version's numbers
    differ from the bound's, the bound is decided without ordering the tail: True when the bound is satisfied, False
    when it is not. None when the numbers are the same, or either side has none, and the tail would decide."""
    if installed["scheme"] not in ("dotted", "integer"):
        return None
    ours, theirs = _numeric_prefix(installed["raw"]), _numeric_prefix(raw)
    if ours is None or theirs is None:
        return None
    order = compare_parts(ours, theirs)
    if order == 0:
        return None
    if field == "exact_version":
        return False
    return {"start_including": order > 0, "start_excluding": order > 0, "end_including": order < 0, "end_excluding": order < 0}[field]


def evaluate_range(installed: Dict[str, Any], rng: Dict[str, Any]) -> Dict[str, Any]:
    """One range against one installed version. {result: 'match' | 'no_match' |
    'unresolved', reason, basis, fixed}. A range is compared only if every version it names is
    the same kind of number as the installed one. An installed lone integer (a product reported as 11) is compared
    with dotted bounds as a one-part dotted version; the other way round (a dotted product against a build-number
    bound) is a component, not the product. A record that names the product with no version is decided from the
    advisory text when the text gives an unambiguous bound; the result then says basis 'description'."""
    bounds = [(f, str(rng.get(f) or "").strip()) for f in _BOUND_FIELDS if str(rng.get(f) or "").strip()]
    exact = str(rng.get("exact_version") or "").strip()
    basis = ""
    if not bounds and not exact:
        derived = derive_bounds_from_description(rng.get("description"), rng.get("cpe_product") or rng.get("product") or _product_from_criteria(rng.get("criteria")))
        if not derived:
            return {"result": "unresolved", "reason": REASON_NO_BOUNDS, "basis": "", "fixed": ""}
        bounds, basis = derived, "description"
    if installed["scheme"] == "unknown":
        return {"result": "unresolved", "reason": REASON_UNPARSEABLE, "basis": basis, "fixed": ""}
    if exact and not bounds:
        verdict = _release_year_verdict(installed, rng, exact)
        if verdict:
            return verdict
    if installed["scheme"] == "dotted" and tuple(installed["parts"][:2]) == (16, 0):
        bounds = [(f, _office_channel_build(v)) for f, v in bounds]
        exact = _office_channel_build(exact)
    if exact and not bounds:
        qualifier = _qualifier(rng.get("criteria"))
        if qualifier:
            if _PRERELEASE_WORDS.match(qualifier):
                installed_is_pre = any(p < 0 for p in installed["parts"][1:]) if len(installed["parts"]) > 1 else False
                if not installed_is_pre:
                    return {"result": "no_match", "reason": "", "basis": basis, "fixed": ""}
            else:
                return {"result": "unresolved", "reason": REASON_QUALIFIED, "basis": basis, "fixed": ""}
    named = [(f, classify_version(v)) for f, v in bounds] if bounds else [("exact_version", classify_version(exact))]
    undecided_fixed = ""
    for f, c in [(f, c) for f, c in named if c["scheme"] == "unknown"]:
        verdict = _prefix_verdict(installed, f, c["raw"])
        if verdict is None:
            reason = REASON_QUALIFIED if (f == "exact_version" and _numeric_prefix(c["raw"]) is not None and installed["scheme"] in ("dotted", "integer")) else REASON_UNPARSEABLE
            return {"result": "unresolved", "reason": reason, "basis": basis, "fixed": ""}
        if not verdict:
            return {"result": "no_match", "reason": "", "basis": basis, "fixed": ""}
        if f == "end_excluding":
            undecided_fixed = c["raw"]
    named = [(f, c) for f, c in named if c["scheme"] != "unknown"]
    if not named:
        return {"result": "match", "reason": "", "basis": basis, "fixed": undecided_fixed}
    for _f, c in named:
        if c["scheme"] != installed["scheme"]:
            if installed["scheme"] == "integer" and c["scheme"] == "dotted":
                continue
            about_component = installed["scheme"] == "dotted" and c["scheme"] in ("integer", "date")
            return {"result": "unresolved", "reason": REASON_COMPONENT_BUILD if about_component else REASON_SCHEME_MISMATCH, "basis": basis, "fixed": ""}
    if not bounds:
        return {"result": "match" if compare_parts(installed["parts"], named[0][1]["parts"]) == 0 else "no_match", "reason": "", "basis": basis, "fixed": ""}
    for field, c in named:
        order = compare_parts(installed["parts"], c["parts"])
        ok = {"start_including": order >= 0, "start_excluding": order > 0, "end_including": order <= 0, "end_excluding": order < 0}[field]
        if not ok:
            return {"result": "no_match", "reason": "", "basis": basis, "fixed": ""}
    fixed = next((c["raw"] for f, c in named if f == "end_excluding"), "") or undecided_fixed
    return {"result": "match", "reason": "", "basis": basis, "fixed": fixed}


def _product_from_criteria(criteria: Any) -> str:
    parts = split_cpe(str(criteria or ""))
    return parts[4] if len(parts) > 4 else ""


def evaluate_cve(installed_raw: Any, ranges: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The outcome for one CVE against one installed version:
    affected when a comparable range matches; not_affected when every range was
    comparable and none matched; unresolved when no comparable range matched and
    at least one range could not be compared. An affected result carries basis
    ('' for a range NVD wrote, 'description' when the bound came from the advisory text)."""
    installed = classify_version(installed_raw)
    unresolved: List[Tuple[str, Dict[str, Any]]] = []
    for rng in ranges:
        outcome = evaluate_range(installed, rng)
        if outcome["result"] == "match":
            return {"state": STATE_AFFECTED, "reason": "", "needs": "", "fixed_version": outcome["fixed"], "criteria": str(rng.get("criteria") or ""), "basis": outcome["basis"]}
        if outcome["result"] == "unresolved":
            unresolved.append((outcome["reason"], rng))
    if unresolved:
        reasons = [r for r, _rng in unresolved]
        reason = next((r for r in _REASON_PRIORITY if r in reasons), reasons[0])
        chosen = next(rng for r, rng in unresolved if r == reason)
        needs = str(chosen.get("component_hint") or "") if reason == REASON_COMPONENT_BUILD else ""
        return {"state": STATE_UNRESOLVED, "reason": reason, "needs": needs, "fixed_version": "", "criteria": str(chosen.get("criteria") or ""), "basis": ""}
    return {"state": STATE_NOT_AFFECTED, "reason": "", "needs": "", "fixed_version": "", "criteria": "", "basis": ""}


# Who decides when sources give different answers about the same advisory and product, first wins: the vendor's own record,
# then the data CISA adds to it, then NVD, then VulnCheck NVD++ (which fills the records NVD has not analysed). A source whose ranges could not be compared (unresolved) never decides.
SOURCE_PRIORITY = ("vendor", "cve5-cna", "cve5-adp", "nvd", "vulncheck")


def evaluate_cve_layered(installed_raw: Any, nvd_ranges: List[Dict[str, Any]], extra: Optional[Dict[str, List[Dict[str, Any]]]] = None) -> Dict[str, Any]:
    """evaluate_cve over every source that holds ranges for this advisory and product. The highest-ranked source that
    reached a verdict decides; the result says which one did (source), and conflict is True when another source that also
    reached a verdict said something different, so the disagreement is visible and not averaged away. When no source could
    decide, the NVD result stands, with its reason."""
    outcomes: List[Tuple[str, Dict[str, Any]]] = []
    if nvd_ranges:
        outcomes.append(("nvd", evaluate_cve(installed_raw, nvd_ranges)))
    for name, ranges in (extra or {}).items():
        if ranges:
            outcomes.append((name, evaluate_cve(installed_raw, ranges)))
    if not outcomes:
        return {"state": STATE_NOT_AFFECTED, "reason": "", "needs": "", "fixed_version": "", "criteria": "", "basis": "", "source": "nvd", "conflict": False}
    decided = [(n, r) for n, r in outcomes if r["state"] != STATE_UNRESOLVED]
    if not decided:
        name, result = next(((n, r) for n, r in outcomes if n == "nvd"), outcomes[0])
        return dict(result, source=name, conflict=False)
    decided.sort(key=lambda pair: SOURCE_PRIORITY.index(pair[0]) if pair[0] in SOURCE_PRIORITY else len(SOURCE_PRIORITY))
    name, result = decided[0]
    conflict = any(r["state"] != result["state"] for _n, r in decided[1:])
    return dict(result, source=name, conflict=conflict)


def classify_triples(paths: Dict[str, Path], triples: Iterable[Tuple[str, str, str]], mode: str) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    """For each (cpe_vendor, cpe_product, version): which engine answers it and,
    for the local one, what it found. source is 'local' (the range cache has
    synced and the matcher ran), 'legacy' (the caller should ask NVD, as before:
    mode 'legacy', or mode 'auto' for a product whose cache has not synced yet)
    or 'unsynced' (mode 'local' and no sync has succeeded: reported as a case,
    never as clean)."""
    out: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    ranges_cache: Dict[Tuple[str, str], Optional[Dict[str, List[Dict[str, Any]]]]] = {}
    extra_cache: Dict[Tuple[str, str], Dict[str, Dict[str, List[Dict[str, Any]]]]] = {}
    for triple in triples:
        vendor, product, version = triple
        if mode == "legacy":
            out[triple] = {"source": "legacy", "results": []}
            continue
        key = (vendor, product)
        if key not in ranges_cache:
            state = ds.get_vuln_kb_product(paths, vendor, product)
            ranges_cache[key] = ds.list_vuln_kb_ranges(paths, vendor, product) if state and state.get("last_synced_at") else None
            extra_cache[key] = ds.list_vuln_source_ranges(paths, vendor, product) if ranges_cache[key] is not None else {}
        ranges = ranges_cache[key]
        if ranges is None:
            out[triple] = {"source": "unsynced" if mode == "local" else "legacy", "results": []}
        else:
            extra = extra_cache.get(key) or {}
            results = evaluate_installed(ranges, version, extra)
            out[triple] = {"source": "local", "results": results, "decided": _any_decided(ranges, version, results, extra)}
    return out


def _any_decided(ranges_by_cve: Dict[str, List[Dict[str, Any]]], installed_raw: Any, results: List[Dict[str, Any]],
                 extra: Optional[Dict[str, Dict[str, List[Dict[str, Any]]]]] = None) -> bool:
    """True when the cached records for a product say something about this version: it matched an advisory, or at least
    one advisory was ruled out on a comparison. False for a product with no cached advisories, or whose advisories were
    all left undecided: the case where a sibling CPE product should be tried."""
    if any(r["state"] == STATE_AFFECTED for r in results):
        return True
    for cve_id, ranges in ranges_by_cve.items():
        if ranges and evaluate_cve_layered(installed_raw, ranges, (extra or {}).get(cve_id))["state"] == STATE_NOT_AFFECTED:
            return True
    return False


def evaluate_installed(ranges_by_cve: Dict[str, List[Dict[str, Any]]], installed_raw: Any,
                       extra: Optional[Dict[str, Dict[str, List[Dict[str, Any]]]]] = None) -> List[Dict[str, Any]]:
    """Every cached CVE for a product against one installed version. Not-affected
    results are omitted; the caller sees only what needs reporting."""
    out = []
    for cve_id, ranges in ranges_by_cve.items():
        if not ranges:
            continue
        result = evaluate_cve_layered(installed_raw, ranges, (extra or {}).get(cve_id))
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
    pending = int(coverage.get("pending_identity") or 0)
    unmapped = int(coverage.get("unmapped") or 0)
    out_of_scope = int(coverage.get("out_of_scope") or 0)
    if products == 0 and out_of_scope == 0:
        return "No endpoint has reported installed software, so nothing was assessed. That is not the same as no vulnerabilities."
    if products == 0:
        return f"All {out_of_scope} software entries reported are drivers or system components outside this scan, so nothing was assessed."
    if identified == 0:
        return f"None of the {products} products reported by your endpoints has been identified yet, so none was assessed."
    parts = []
    if assessed < identified:
        parts.append(f"{identified - assessed} of {identified} identified products have not downloaded their vulnerability data yet, so they are not assessed.")
    else:
        parts.append(f"{assessed} of {products} products are assessed.")
    if pending:
        parts.append(f"{pending} are still being identified and are retried automatically.")
    if unmapped:
        parts.append(f"{unmapped} could not be matched to a known product (each lists why).")
    if open_cases:
        parts.append(f"{open_cases} open case(s) could not be decided from the data.")
    return " ".join(parts)


# --- NVD client --------------------------------------------------------------

class NvdError(Exception):
    pass


# NVD answers a rate-limited request with 403 (and sometimes 429), and is intermittently 5xx under load; all of these are
# retried with a growing wait. Anything else (a 404 for a malformed query) is final.
RETRY_STATUSES = (403, 429, 500, 502, 503, 504)
MAX_ATTEMPTS = 4
MAX_WAIT_SECONDS = 120.0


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
    """Fetches the CVE set for one product and looks products up in the CPE dictionary. One request returns up to 2000
    records, and NVD has no batch mode, so requests are paced: roughly 6.5 seconds apart without an API key, 0.7 with
    one. A refused or failed request is retried with a growing wait before it is reported as a failure."""

    def __init__(self, api_key: str = "", transport: Optional[Callable[[str, Dict[str, str], int], Tuple[int, bytes]]] = None,
                 sleep: Callable[[float], None] = time.sleep, timeout: int = 30, pacing: Optional[float] = None,
                 clock: Callable[[], float] = time.monotonic):
        self.api_key = api_key or ""
        self.transport = transport or _default_transport
        self.sleep = sleep
        self.clock = clock
        self.timeout = timeout
        self.pacing = pacing if pacing is not None else (0.7 if self.api_key else 6.5)
        self.requests_made = 0
        self.retries = 0
        self._last_request: Optional[float] = None

    def _headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers

    def _get(self, url: str, what: str, final_statuses: Tuple[int, ...] = ()) -> Tuple[int, bytes]:
        """One request with pacing and retry. Returns (status, body) for a 200 or for a status in final_statuses; raises
        NvdError once the attempts are used up or on a final failure."""
        last = ""
        for attempt in range(MAX_ATTEMPTS):
            if self._last_request is not None:
                wait = self.pacing - (self.clock() - self._last_request)
                if wait > 0:
                    self.sleep(wait)
            try:
                status, body = self.transport(url, self._headers(), self.timeout)
                self._last_request = self.clock()
                self.requests_made += 1
            except NvdError as exc:
                self._last_request = self.clock()
                status, body, last = -1, b"", str(exc)
            if status == 200 or status in final_statuses:
                return status, body
            if status != -1:
                last = f"NVD answered HTTP {status} for {what}"
            if status != -1 and status not in RETRY_STATUSES:
                raise NvdError(last)
            if attempt + 1 < MAX_ATTEMPTS:
                self.retries += 1
                self.sleep(min(MAX_WAIT_SECONDS, max(self.pacing, 2.0) * (2 ** attempt)))
        raise NvdError(f"{last} (gave up after {MAX_ATTEMPTS} attempts)")

    def fetch_product(self, vendor: str, product: str, modified_since: Optional[datetime] = None,
                      now: Optional[datetime] = None) -> List[Dict[str, Any]]:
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
            _status, body = self._get(f"{NVD_CVE_API}?{urllib.parse.urlencode(params)}", f"{vendor}:{product}")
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

    def search_dictionary(self, keyword: str) -> List[Dict[str, Any]]:
        """CPE dictionary rows (application CPEs only) for a free-text name: [{vendor, product, title, deprecated}]."""
        params = {"keywordSearch": keyword, "resultsPerPage": 100}
        _status, body = self._get(f"{NVD_CPE_API}?{urllib.parse.urlencode(params)}", f"the product name '{keyword}'")
        try:
            payload = json.loads(body.decode("utf-8"))
        except Exception as exc:
            raise NvdError(f"NVD returned a body that is not JSON for the product name '{keyword}': {exc}") from exc
        out = []
        for entry in payload.get("products") or []:
            cpe = entry.get("cpe") if isinstance(entry, dict) else None
            if not isinstance(cpe, dict):
                continue
            parts = split_cpe(str(cpe.get("cpeName") or ""))
            if len(parts) < 6 or parts[2] != "a":
                continue
            titles = cpe.get("titles") or []
            title = next((str(t.get("title")) for t in titles if isinstance(t, dict) and str(t.get("lang")) == "en"), "")
            out.append({"vendor": parts[3], "product": parts[4], "title": title, "deprecated": bool(cpe.get("deprecated"))})
        return out

    def cpe_exists(self, vendor: str, product: str) -> bool:
        """Whether NVD's dictionary has this vendor:product. A query NVD rejects as malformed counts as not existing."""
        params = {"cpeMatchString": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*", "resultsPerPage": 1}
        status, body = self._get(f"{NVD_CPE_API}?{urllib.parse.urlencode(params)}", f"{vendor}:{product}", final_statuses=(400, 404))
        if status != 200:
            return False
        try:
            return int(json.loads(body.decode("utf-8")).get("totalResults") or 0) > 0
        except Exception:
            return False


# --- inventory ---------------------------------------------------------------

def normalize_name(name: Any) -> str:
    return " ".join(str(name or "").strip().lower().split())


def build_inventory_snapshot(records: Iterable[Dict[str, Any]], platforms: Tuple[str, ...] = ("windows",)) -> List[Dict[str, Any]]:
    """Collapses the InstalledSoftware of every endpoint on the given platforms
    into distinct products with per-version endpoint counts. An endpoint that
    lists the same product and version twice (a per-user and a per-machine
    install) counts once. Only Windows is covered: identity comes from the
    catalogue, the curated list and the NVD dictionary, which describe Windows
    applications, and Linux packages are matched by OSV against their own
    ecosystem rather than by name. An entry with no version is kept (as version
    ''), so software that reports none is counted and explained, not dropped;
    the publisher is kept because it is the strongest evidence for identity."""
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
            if not key or (key, version) in seen:
                continue
            seen.add((key, version))
            entry = products.setdefault(key, {"name_key": key, "display_name": display, "platform": platform, "publisher": "", "versions": {}, "endpoints": set()})
            if not entry["publisher"]:
                entry["publisher"] = str(item.get("Publisher") or "").strip()
            entry["versions"][version] = entry["versions"].get(version, 0) + 1
            entry["endpoints"].add(endpoint or id(rec))
    return [
        {"name_key": e["name_key"], "display_name": e["display_name"], "platform": e["platform"], "publisher": e["publisher"],
         "versions": e["versions"], "endpoint_count": len(e["endpoints"])}
        for e in sorted(products.values(), key=lambda x: x["name_key"])
    ]


WAITING_CAUSE = ("This product is waiting its turn: EndpointOps looks up a limited number of new products per run so it stays inside NVD's rate limits.")
WAITING_NEXT = "No action needed. It continues automatically on the next run."


def refresh_inventory(paths: Dict[str, Path], records: Iterable[Dict[str, Any]], resolver: "vulnidentity.IdentityResolver",
                      lookup_budget: int = 40, now: Optional[datetime] = None,
                      record_suggestion: Optional[Callable[[Dict[str, Any], Dict[str, Any]], None]] = None,
                      log: Callable[[str], None] = lambda message: None) -> Dict[str, Any]:
    """Updates the inventory with only what changed, then resolves identity for every product.

    Local rules (an administrator's row, the built-in catalogue, the not-an-application rules) are applied to every
    product every run, so a new row or catalogue entry takes effect at once. Products no local rule resolves are looked
    up on the network, most widely installed first, at most lookup_budget per run; a lookup that could not finish is
    retried later with backoff (pending), one that found nothing is rechecked on a slow schedule (unmapped, with the
    cause and the next action). An identity resolved by the dictionary is kept, not looked up again."""
    now = now or datetime.now(timezone.utc)
    snapshot = build_inventory_snapshot(records)
    delta = ds.sync_software_inventory(paths, snapshot)
    rows = ds.software_identity_map(paths)
    counts = {"local": 0, "looked_up": 0, "resolved": 0, "pending": 0, "unmapped": 0, "waiting": 0, "excluded": 0}
    budget = max(0, int(lookup_budget))
    remote_cache: Dict[Tuple[str, str], Dict[str, Any]] = {}
    changed = 0
    for item in sorted(snapshot, key=lambda s: (-int(s["endpoint_count"]), s["name_key"])):
        key, row = item["name_key"], rows.get(item["name_key"])
        decision = resolver.resolve_local(item["display_name"], item["publisher"])
        if decision:
            counts["local"] += 1
            counts["excluded"] += 1 if decision["status"] == vulnidentity.STATUS_EXCLUDED else 0
        elif not vulnidentity.due_for_remote(row, now):
            continue
        else:
            cache_key = (vulnidentity.clean_product_name(item["display_name"])["core"], vulnidentity.normalize_publisher(item["publisher"]))
            if cache_key in remote_cache:
                decision = dict(remote_cache[cache_key])
            elif budget <= 0:
                waiting = {"status": vulnidentity.STATUS_PENDING, "vendor": "", "product": "", "source": "", "confidence": None, "cause": WAITING_CAUSE,
                           "next_action": WAITING_NEXT, "attempts": int((row or {}).get("identity_attempts") or 0),
                           "next_attempt_at": "", "catalogue_id": ""}
                counts["waiting"] += 1
                changed += 1 if ds.set_software_product_resolution(paths, key, waiting) else 0
                continue
            else:
                budget -= 1
                counts["looked_up"] += 1
                decision = resolver.resolve_remote(item["display_name"], item["publisher"], previous={"attempts": (row or {}).get("identity_attempts") or 0}, now=now)
                remote_cache[cache_key] = dict(decision)
            if decision["status"] == vulnidentity.STATUS_AUTO:
                counts["resolved"] += 1
                log(f"Vulnerability knowledge base: identified '{item['display_name']}' as {decision['vendor']}:{decision['product']} ({decision['source']}, confidence {decision['confidence']}).")
            elif decision["status"] == vulnidentity.STATUS_PENDING:
                counts["pending"] += 1
            else:
                counts["unmapped"] += 1
                if decision.get("suggestion") and record_suggestion:
                    try:
                        record_suggestion(item, decision)
                    except Exception:
                        pass
        changed += 1 if ds.set_software_product_resolution(paths, key, decision) else 0
    return {"products": len(snapshot), "delta": delta, "identity_changed": changed, "identity": counts}


def plan_installed_item(item: Dict[str, Any], identity_row: Optional[Dict[str, Any]], catalogue: "vulnidentity.Catalogue") -> Dict[str, Any]:
    """What the scan should do with one InstalledSoftware entry: {kind: 'skip' | 'assess' | 'case', triple, case}.
    An entry whose product is identified is assessed at its effective version (read from the name where the installer's
    own version is not the product's); an identified entry with no version anywhere is a case with a plain cause. An
    entry that is not identified is not a per-endpoint case: it is tracked once, as a product, with its cause."""
    if not identity_row or str(identity_row.get("identity_status") or "") not in ("curated", "auto"):
        return {"kind": "skip"}
    vendor, product = str(identity_row.get("cpe_vendor") or ""), str(identity_row.get("cpe_product") or "")
    if not vendor or not product:
        return {"kind": "skip"}
    entry = next((e for e in catalogue.products if e["id"] == identity_row.get("catalogue_id")), None)
    resolved = vulnidentity.effective_version(entry, item.get("Name"), item.get("Version"))
    if resolved["problem"]:
        guide = reason_guide(REASON_NO_VERSION)
        return {"kind": "case", "case": {
            "target": f"nvd:{vendor}:{product}:version", "reason_code": REASON_NO_VERSION, "needs": "version",
            "detail": {"package": product, "version": "", "vendor": vendor, "app": str(item.get("Name") or ""), "cause": guide["cause"], "next": guide["next"]},
        }}
    siblings = [(str(v), str(p), resolved["version"]) for v, p in ((entry or {}).get("cpe_siblings") or [])]
    return {"kind": "assess", "triple": (vendor, product, resolved["version"]), "siblings": siblings}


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


def sibling_products(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    """Sibling CPE products of identified software (Zoom's advisories are filed under several product names), so their
    advisories are cached and can be tried when the primary product holds none that apply to the installed version."""
    catalogue = vulnidentity.default_catalogue()
    found: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for row in ds.software_identity_map(paths).values():
        if str(row.get("identity_status") or "") not in ("curated", "auto"):
            continue
        entry = next((e for e in catalogue.products if e["id"] == row.get("catalogue_id")), None)
        for vendor, product in (entry or {}).get("cpe_siblings") or []:
            found.setdefault((str(vendor), str(product)), {"cpe_vendor": str(vendor), "cpe_product": str(product), "inventory_entries": 1, "endpoint_count": 0})
    return list(found.values())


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
                 resolver: "vulnidentity.IdentityResolver",
                 severity_fn: Callable[[str], Tuple[str, Optional[float]]] = lambda vector: ("", None),
                 log: Callable[[str], None] = lambda message: None,
                 max_age_hours: float = 24.0, max_products: int = 25, force_full: bool = False,
                 now: Optional[datetime] = None, identity_budget: int = 40,
                 record_suggestion: Optional[Callable[[Dict[str, Any], Dict[str, Any]], None]] = None,
                 enrich: Optional[Callable[[str, str], Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Inventory delta, identity resolution, then sync every product that is due. enrich(vendor, product), when given, reads
    the other sources for the advisories NVD's ranges cannot settle; its failure never fails the sync."""
    inventory = refresh_inventory(paths, records, resolver, lookup_budget=identity_budget, now=now, record_suggestion=record_suggestion, log=log)
    log(f"Vulnerability knowledge base: inventory has {inventory['products']} product(s); delta {inventory['delta']}; identity {inventory['identity']}.")
    synced: List[Dict[str, Any]] = []
    if force_full:
        due = ds.identified_cpe_products(paths)[: max(1, int(max_products))]
    else:
        due = products_due_for_sync(paths, max_age_hours, now=now, limit=max_products)
    seen_due = {(d["cpe_vendor"], d["cpe_product"]) for d in due}
    for sib in sibling_products(paths):
        if (sib["cpe_vendor"], sib["cpe_product"]) in seen_due:
            continue
        state = ds.get_vuln_kb_product(paths, sib["cpe_vendor"], sib["cpe_product"])
        last = _parse_time(state.get("last_synced_at")) if state else None
        if force_full or last is None or ((now or datetime.now(timezone.utc)) - last) > timedelta(hours=max_age_hours):
            due.append(sib)
            seen_due.add((sib["cpe_vendor"], sib["cpe_product"]))
    for index, item in enumerate(due):
        try:
            outcome = sync_product(paths, client, item["cpe_vendor"], item["cpe_product"], severity_fn=severity_fn, now=now, force_full=force_full)
        except Exception as exc:
            outcome = {"vendor": item["cpe_vendor"], "product": item["cpe_product"], "mode": "", "ok": False, "error": f"unexpected: {exc}", "fetched": 0}
        synced.append(outcome)
        if outcome["ok"]:
            log(f"Vulnerability knowledge base: synced {item['cpe_vendor']}:{item['cpe_product']} ({outcome['mode']}, {outcome['fetched']} fetched, {outcome['stored']} with ranges).")
        else:
            log(f"Vulnerability knowledge base: sync of {item['cpe_vendor']}:{item['cpe_product']} failed, existing data kept: {outcome['error']}")
    enriched: List[Dict[str, Any]] = []
    if enrich is not None:
        for item in ds.identified_cpe_products(paths) + sibling_products(paths):
            state = ds.get_vuln_kb_product(paths, item["cpe_vendor"], item["cpe_product"])
            if not state or not state.get("last_synced_at"):
                continue
            try:
                outcome = enrich(item["cpe_vendor"], item["cpe_product"])
            except Exception as exc:
                log(f"Vulnerability knowledge base: other sources for {item['cpe_vendor']}:{item['cpe_product']} could not be read, NVD data alone is used: {exc}")
                continue
            if outcome and outcome.get("candidates"):
                enriched.append(dict(outcome, vendor=item["cpe_vendor"], product=item["cpe_product"]))
                log(f"Vulnerability knowledge base: other sources for {item['cpe_vendor']}:{item['cpe_product']}: {outcome['candidates']} advisory(ies) needed them, {outcome['read']} read, {outcome['with_ranges']} gave version ranges, {outcome['errors']} failed.")
    return {"inventory": inventory, "synced": synced, "enriched": enriched, "coverage": ds.software_coverage(paths)}


COALESCE_THRESHOLD = 5


def coalesce_cases(cases: List[Dict[str, Any]], threshold: int = COALESCE_THRESHOLD) -> List[Dict[str, Any]]:
    """One case per (product, reason) instead of one per CVE once a product has more than `threshold` undecided advisories
    for the same reason. A vendor that publishes a thousand records naming a product with no version would otherwise bury
    every other case; the aggregate keeps the count and the first CVE ids so nothing is hidden, and it reopens or closes
    with the underlying records because it is rebuilt on every scan."""
    groups: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for case in cases:
        detail = case.get("detail") or {}
        if detail.get("cve_id"):
            groups.setdefault((str(detail.get("vendor") or ""), str(detail.get("package") or ""), str(case.get("reason_code") or "")), []).append(case)
    out: List[Dict[str, Any]] = []
    folded = set()
    for (vendor, product, reason), members in groups.items():
        if len(members) <= threshold:
            continue
        folded.update(id(m) for m in members)
        first = members[0]["detail"]
        guide = reason_guide(reason, vendor, product)
        out.append({
            "target": f"nvd:{vendor}:{product}:*{reason}", "reason_code": reason, "needs": str(members[0].get("needs") or ""),
            "detail": {"package": product, "vendor": vendor, "version": first.get("version", ""), "count": len(members),
                       "cve_ids": sorted(m["detail"]["cve_id"] for m in members)[:25],
                       "cause": f"{len(members)} advisories for this product are undecided for the same reason. {guide['cause']}", "next": guide["next"]},
        })
    return [c for c in cases if id(c) not in folded] + out
