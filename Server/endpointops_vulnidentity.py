#!/usr/bin/env python3
"""Autonomous identity and version resolution for the vulnerability engine.

An installed Windows application arrives as a display name, a publisher and a
version string. To be assessed it needs a CPE identity (vendor:product) and a
version that can be compared with NVD's affected ranges. This module resolves
both without an administrator, in a fixed order, and says plainly why anything
it could not resolve was left:

  1. an administrator's curated row (always wins),
  2. the built-in catalogue (vuln-identity-catalogue.json),
  3. a rule that the entry is not an application with its own feed (an SDK
     piece, a driver), counted apart rather than called "unmapped",
  4. the package catalogue the server already holds (winget), which supplies a
     canonical publisher and name,
  5. the NVD CPE dictionary, with candidates scored on product-token coverage
     and on agreement between the CPE vendor and the publisher or the name.

Pure logic only: every network or datastore read is a callable passed in, so the
whole decision can be tested offline. Retry timing is part of the decision: a
lookup that could not finish is retried with exponential backoff; a lookup that
finished and found nothing is rechecked on a slow schedule, because the CPE
dictionary and the catalogue both grow.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

CATALOGUE_FILE = Path(__file__).resolve().with_name("vuln-identity-catalogue.json")

STATUS_CURATED = "curated"
STATUS_AUTO = "auto"
STATUS_PENDING = "candidate"
STATUS_UNMAPPED = "unmapped"
STATUS_EXCLUDED = "excluded"

# A name must score at least this to be applied without a person, and must also pass the structural checks in score_candidate.
AUTO_ACCEPT_CONFIDENCE = 0.85
# Below this a candidate is not even offered to an administrator as a suggestion.
SUGGEST_CONFIDENCE = 0.55

RETRY_BASE = timedelta(minutes=15)
RETRY_CAP = timedelta(hours=24)
RECHECK_NOT_FOUND = (timedelta(days=3), timedelta(days=7), timedelta(days=14))


# --- name and publisher cleaning --------------------------------------------

_MARKS = re.compile(r"[®™©]|\((?:r|tm|c)\)", re.I)
_ARCH = re.compile(r"\(\s*(?:(?:64|32)-bit\s+)?(?:x64|x86|arm64)(?:\s+[a-z]{2}-[a-z]{2})?\s*\)|\(\s*(?:x64|x86|x86_64|amd64|arm64|64-bit|32-bit|win64|win32)(?:\s+(?:edition|version))?\s*\)|\s[-–]\s*(?:x64|x86|arm64)\b|\b(?:x64|x86|arm64)\s+edition\b|\b64-bit\b|\b32-bit\b", re.I)
_LANG = re.compile(r"\s[-–]\s*[a-z]{2}-[a-z]{2}\s*$|\(\s*[a-z]{2}-[a-z]{2}\s*\)\s*$|\s+[a-z]{2}-[a-z]{2}\s*$", re.I)
_PUBLISHER_NOISE = re.compile(
    r"\b(?:inc|llc|ltd|limited|corp|corporation|co|company|gmbh|ag|sa|s\.?r\.?o|spol|bv|pty|plc|foundation|software|systems|project|the|group|technologies|technology|development|community|international)\b\.?", re.I)
_VERSION_IN_NAME = re.compile(r"(?<![\w.])v?(\d+(?:\.\d+){1,3})(?![\w])")
_WORD = re.compile(r"[a-z0-9]+")


def _squash(text: str) -> str:
    return " ".join(str(text or "").replace(" ", " ").split())


def clean_product_name(name: Any) -> Dict[str, Any]:
    """{core, text, version}. core is the lower-case name without trademark marks, architecture and language tags and
    without any version written in the name (which is returned separately). text keeps the version for catalogue
    patterns that need it."""
    text = _squash(_MARKS.sub("", str(name or ""))).lower()
    text = _squash(_ARCH.sub(" ", text))
    previous = None
    while previous != text:
        previous = text
        text = _squash(_LANG.sub("", text)).strip(" -–,;")
    found = _VERSION_IN_NAME.search(text)
    version = found.group(1) if found else ""
    core = _squash(_VERSION_IN_NAME.sub(" ", text)).strip(" -–,;")
    core = re.sub(r"\b(?:release|version|ver)\s*$", "", core).strip(" -–,;")
    core = re.sub(r"\b(?:release|version)\b", " ", core)
    return {"core": _squash(core), "text": text, "version": version}


def normalize_publisher(publisher: Any) -> str:
    text = _squash(_MARKS.sub("", str(publisher or ""))).lower()
    text = _PUBLISHER_NOISE.sub(" ", text)
    return _squash(re.sub(r"[^a-z0-9 ]+", " ", text))


def name_tokens(text: str) -> List[str]:
    return _WORD.findall(str(text or "").lower().replace("+", " plus ").replace(".net", " dotnet "))


# --- version normalisation ---------------------------------------------------

def normalize_version(raw: Any) -> str:
    """A reported version reduced to something comparable, or '' when nothing usable is there. Handles a leading v,
    an epoch (1:2.3.4), commas and underscores used as separators, a build number in parentheses (6.2.5 (47421)),
    build metadata (+build5) and trailing words (2.4 final). A pre-release or patch-letter suffix is kept, because the
    comparer understands it."""
    text = _squash(str(raw if raw is not None else ""))
    if not text or text in ("-", "*", "unknown", "n/a", "none"):
        return ""
    text = re.sub(r"\([^)]*\)", " ", text)
    text = _squash(text)
    text = re.sub(r"^(?:version|ver\.?|v)\s*(?=\d)", "", text, flags=re.I)
    text = re.sub(r"^\d+:(?=\d)", "", text)
    if re.fullmatch(r"\d+(?:\s*,\s*\d+)+", text):
        text = re.sub(r"\s*,\s*", ".", text)
    token = text.split(" ")[0]
    token = token.split("+")[0]
    if re.fullmatch(r"\d+(?:_\d+)+", token):
        token = token.replace("_", ".")
    if re.fullmatch(r"\d+(?:\.\d+)*(?:[-_.]?[a-z]+[-_.]?\d*)?", token, re.I):
        return token
    found = re.match(r"\d+(?:\.\d+)*", token)
    return found.group(0) if found else ""


def version_from_name(name: Any) -> str:
    return clean_product_name(name)["version"]


def effective_version(entry: Optional[Dict[str, Any]], display_name: Any, reported: Any) -> Dict[str, str]:
    """The version to compare for one installed entry. {version, basis, problem}. basis says where it came from
    (installed, name); problem is '' or 'no-version' (nothing usable anywhere). The catalogue entry, when there is one,
    says which source is trustworthy for that product."""
    mode = str((entry or {}).get("version") or "installed")
    from_name = version_from_name(display_name)
    installed = normalize_version(reported)
    chosen, basis = "", ""
    if mode == "name":
        chosen, basis = (from_name, "name") if from_name else (installed, "installed")
    elif mode == "name-or-installed":
        chosen, basis = (installed, "installed") if installed else (from_name, "name")
        if from_name and installed and _numeric_prefix(from_name) != _numeric_prefix(installed) and _is_msi_style(installed):
            chosen, basis = from_name, "name"
    else:
        chosen, basis = (installed, "installed") if installed else (from_name, "name")
    if not chosen:
        return {"version": "", "basis": "", "problem": "no-version"}
    max_parts = int((entry or {}).get("max_parts") or 0)
    if max_parts and re.fullmatch(r"\d+(?:\.\d+)+", chosen):
        chosen = ".".join(chosen.split(".")[:max_parts])
    return {"version": chosen, "basis": basis, "problem": ""}


def _numeric_prefix(version: str) -> Tuple[int, ...]:
    found = re.match(r"\d+(?:\.\d+)*", version or "")
    return tuple(int(p) for p in found.group(0).split(".")) if found else ()


def _is_msi_style(version: str) -> bool:
    """An installer-database version whose third part is a build counter, not the product's own patch level (for
    example 3.12.10150 for Python 3.12.10)."""
    parts = _numeric_prefix(version)
    return len(parts) >= 3 and parts[2] >= 1000


# --- catalogue ---------------------------------------------------------------

class Catalogue:
    def __init__(self, data: Optional[Dict[str, Any]] = None):
        data = data if data is not None else json.loads(CATALOGUE_FILE.read_text(encoding="utf-8"))
        self.products: List[Dict[str, Any]] = []
        for entry in data.get("Products") or []:
            compiled = dict(entry)
            compiled["_name"] = [re.compile(p, re.I) for p in entry.get("name") or []]
            self.products.append(compiled)
        self.excluded: List[Dict[str, Any]] = []
        for entry in data.get("Excluded") or []:
            compiled = dict(entry)
            compiled["_name"] = [re.compile(p, re.I) for p in entry.get("name") or []]
            self.excluded.append(compiled)

    def match(self, display_name: Any, publisher: Any = "") -> Optional[Dict[str, Any]]:
        cleaned = clean_product_name(display_name)
        publisher_norm = normalize_publisher(publisher)
        for entry in self.products:
            if not any(p.search(cleaned["text"]) or p.search(cleaned["core"]) for p in entry["_name"]):
                continue
            wanted = [str(x).lower() for x in entry.get("publisher") or []]
            if wanted and publisher_norm and not any(w in publisher_norm for w in wanted):
                continue
            return entry
        return None

    def cpe_for(self, entry: Dict[str, Any], display_name: Any) -> Tuple[str, str]:
        alt = entry.get("cpe_alt")
        if isinstance(alt, dict):
            nv = _numeric_prefix(version_from_name(display_name))
            if nv and nv[0] <= int(alt.get("max_major") or 0):
                return str(alt["cpe"][0]), str(alt["cpe"][1])
        return str(entry["cpe"][0]), str(entry["cpe"][1])

    def exclusion(self, display_name: Any, publisher: Any = "") -> Optional[Dict[str, Any]]:
        cleaned = clean_product_name(display_name)
        publisher_norm = normalize_publisher(publisher)
        for entry in self.excluded:
            if not any(p.search(cleaned["text"]) or p.search(cleaned["core"]) for p in entry["_name"]):
                continue
            wanted = [str(x).lower() for x in entry.get("publisher") or []]
            if wanted and not any(w in publisher_norm for w in wanted):
                continue
            return entry
        return None


_CATALOGUE: Optional[Catalogue] = None


def default_catalogue() -> Catalogue:
    global _CATALOGUE
    if _CATALOGUE is None:
        _CATALOGUE = Catalogue()
    return _CATALOGUE


# --- scoring NVD dictionary candidates --------------------------------------

def _cpe_tokens(component: str) -> List[str]:
    return _WORD.findall(str(component or "").lower().replace("\\", "").replace("+", " plus ").replace(".net", " dotnet "))


def _vendor_agrees(vendor: str, publisher_norm: str, name_toks: List[str]) -> bool:
    vendor_toks = _cpe_tokens(vendor)
    if not vendor_toks:
        return False
    vendor_flat = "".join(vendor_toks)
    publisher_toks = _WORD.findall(publisher_norm)
    publisher_flat = "".join(publisher_toks)
    if publisher_flat and (vendor_flat == publisher_flat or publisher_flat.startswith(vendor_flat) or vendor_flat.startswith(publisher_flat) and len(publisher_flat) >= 4):
        return True
    if publisher_toks and set(vendor_toks) <= set(publisher_toks):
        return True
    return set(vendor_toks) <= set(name_toks)


def score_candidate(core_name: str, publisher: str, candidate: Dict[str, Any]) -> Dict[str, Any]:
    """How well one CPE dictionary product explains an installed name. containment is the share of the CPE product's
    own words found in the name; coverage is the share of the name's words (excluding the vendor's) the product
    accounts for; vendor says whether the CPE vendor agrees with the publisher or is named in the name. An identity is
    only auto-accepted when containment is complete and the vendor agrees, so a close-sounding product from an
    unrelated vendor is never taken."""
    name_toks = name_tokens(core_name)
    prod_toks = _cpe_tokens(candidate.get("product", ""))
    vend_toks = set(_cpe_tokens(candidate.get("vendor", "")))
    publisher_norm = normalize_publisher(publisher)
    if not name_toks or not prod_toks:
        return {"score": 0.0, "containment": 0.0, "coverage": 0.0, "vendor_ok": False}
    name_set = set(name_toks)
    containment = len([t for t in prod_toks if t in name_set]) / len(prod_toks)
    explained = [t for t in name_toks if t not in vend_toks]
    coverage = (len([t for t in explained if t in set(prod_toks)]) / len(explained)) if explained else 1.0
    vendor = _vendor_agrees(candidate.get("vendor", ""), publisher_norm, name_toks)
    score = 0.5 * containment + 0.3 * coverage + 0.2 * (1.0 if vendor else 0.0)
    return {"score": round(score, 4), "containment": containment, "coverage": coverage, "vendor_ok": vendor}


def best_dictionary_candidate(core_name: str, publisher: str, results: Iterable[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Groups dictionary rows by (vendor, product), scores each, and returns the best with its scores. Ties go to the
    entry with more dictionary rows (a product with a long version history is the real one) and to one that is not
    deprecated."""
    grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for row in results or []:
        key = (str(row.get("vendor") or ""), str(row.get("product") or ""))
        if not key[0] or not key[1]:
            continue
        item = grouped.setdefault(key, {"vendor": key[0], "product": key[1], "title": str(row.get("title") or ""), "rows": 0, "deprecated": 0})
        item["rows"] += 1
        item["deprecated"] += 1 if row.get("deprecated") else 0
    best, best_key = None, None
    for item in grouped.values():
        scored = score_candidate(core_name, publisher, item)
        item.update(scored)
        key = (item["score"], item["rows"] - item["deprecated"], item["rows"])
        if best is None or key > best_key:
            best, best_key = item, key
    return best


def acceptable(candidate: Optional[Dict[str, Any]]) -> bool:
    return bool(candidate and candidate["score"] >= AUTO_ACCEPT_CONFIDENCE and candidate["containment"] >= 1.0 and candidate["vendor_ok"])


# --- package catalogue (winget) candidates ----------------------------------

def package_id_candidates(package_id: str, publisher: str = "") -> List[Tuple[str, str]]:
    """CPE vendor:product guesses from a package-manager id such as Google.Chrome or 7zip.7zip. A guess is only ever
    a candidate: it is checked against the NVD dictionary before it is used."""
    parts = [p for p in re.split(r"\.", str(package_id or "")) if p]
    if len(parts) < 2:
        return []
    vendor_raw, product_raw = parts[0], "_".join(parts[1:])
    guesses: List[Tuple[str, str]] = []
    for vendor in dict.fromkeys([vendor_raw.lower(), "".join(_cpe_tokens(publisher)), vendor_raw.lower().replace("-", "")]):
        if not vendor:
            continue
        for product in dict.fromkeys([product_raw.lower(), product_raw.lower().replace("_", "-"), product_raw.lower().replace("_", "")]):
            guesses.append((vendor, product))
    return guesses


# --- the resolver ------------------------------------------------------------

def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def _parse(value: Any) -> Optional[datetime]:
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def retry_delay(attempts: int) -> timedelta:
    return min(RETRY_CAP, RETRY_BASE * (2 ** max(0, attempts)))


def recheck_delay(not_found_attempts: int) -> timedelta:
    return RECHECK_NOT_FOUND[min(max(0, not_found_attempts - 1), len(RECHECK_NOT_FOUND) - 1)]


class LookupUnavailable(Exception):
    """The NVD dictionary could not be reached or kept refusing: retry later, do not conclude anything."""


class IdentityResolver:
    """Resolves one product at a time. Collaborators (all optional so each can be absent in a test or on an offline
    server):
      curated(display_name) -> (vendor, product) | None
      dictionary_search(keyword) -> [{vendor, product, title, deprecated}]   (raises LookupUnavailable)
      cpe_exists(vendor, product) -> bool                                      (raises LookupUnavailable)
      package_lookup(core_name) -> [{package_id, package_name, publisher}]
    """

    def __init__(self, catalogue: Optional[Catalogue] = None,
                 curated: Optional[Callable[[str], Optional[Tuple[str, str]]]] = None,
                 dictionary_search: Optional[Callable[[str], List[Dict[str, Any]]]] = None,
                 cpe_exists: Optional[Callable[[str, str], bool]] = None,
                 package_lookup: Optional[Callable[[str], List[Dict[str, Any]]]] = None):
        self.catalogue = catalogue or default_catalogue()
        self.curated = curated
        self.dictionary_search = dictionary_search
        self.cpe_exists = cpe_exists
        self.package_lookup = package_lookup

    # Local decisions need no network and are recomputed every cycle, so an administrator's row or a new catalogue entry
    # takes effect at once.
    def resolve_local(self, display_name: str, publisher: str = "") -> Optional[Dict[str, Any]]:
        if self.curated:
            hit = self.curated(display_name)
            if hit:
                return {"status": STATUS_CURATED, "vendor": hit[0], "product": hit[1], "source": "curated", "confidence": 1.0,
                        "cause": "", "next_action": "", "attempts": 0, "next_attempt_at": "", "catalogue_id": ""}
        entry = self.catalogue.match(display_name, publisher)
        if entry:
            vendor, product = self.catalogue.cpe_for(entry, display_name)
            return {"status": STATUS_AUTO, "vendor": vendor, "product": product, "source": "catalogue", "confidence": 0.99,
                    "cause": "", "next_action": "", "attempts": 0, "next_attempt_at": "", "catalogue_id": entry["id"]}
        excluded = self.catalogue.exclusion(display_name, publisher)
        if excluded:
            return {"status": STATUS_EXCLUDED, "vendor": "", "product": "", "source": "catalogue", "confidence": 1.0,
                    "cause": excluded["cause"], "next_action": excluded["next_action"], "attempts": 0, "next_attempt_at": "",
                    "catalogue_id": excluded["id"]}
        return None

    def resolve_remote(self, display_name: str, publisher: str, previous: Optional[Dict[str, Any]] = None,
                       now: Optional[datetime] = None) -> Dict[str, Any]:
        """One network resolution attempt. Always returns a decision: auto when a candidate is accepted, candidate
        (retry soon, backoff) when the lookup could not finish, unmapped (recheck later) when it finished and nothing
        fits, with the cause and next action in plain words."""
        now = now or datetime.now(timezone.utc)
        attempts = int((previous or {}).get("attempts") or 0) + 1
        cleaned = clean_product_name(display_name)
        core = cleaned["core"]
        if len(name_tokens(core)) == 0 or not re.search(r"[a-z]{2}", core):
            return self._unmapped(attempts, now, "The name has no words a product can be looked up by.", "Add a curated row for it under Settings > Vulnerability scanning if it matters.", None)
        if self.dictionary_search is None:
            return self._pending(attempts, now, "This server has no way to query the NVD product dictionary yet.", "EndpointOps retries automatically. Check the server can reach services.nvd.nist.gov.")
        try:
            publisher_hint = publisher
            candidate, tried = None, []
            for hit in self._catalogue_candidates(core):
                tried.append(hit["package_id"])
                if not publisher_hint:
                    publisher_hint = hit.get("publisher", "")
                for vendor, product in package_id_candidates(hit["package_id"], hit.get("publisher", "")):
                    if self.cpe_exists and self.cpe_exists(vendor, product):
                        scored = score_candidate(core, publisher_hint, {"vendor": vendor, "product": product})
                        if scored["vendor_ok"] and scored["containment"] >= 0.5:
                            candidate = {"vendor": vendor, "product": product, "title": hit.get("package_name", ""), "rows": 1, "deprecated": 0,
                                         **scored, "score": max(scored["score"], 0.9)}
                            break
                if candidate:
                    break
            queries = self._queries(core, publisher_hint)
            best_seen = candidate
            for query in queries:
                if candidate and acceptable(candidate):
                    break
                found = best_dictionary_candidate(core, publisher_hint, self.dictionary_search(query))
                if found and (best_seen is None or found["score"] > best_seen["score"]):
                    best_seen = found
                if acceptable(found):
                    candidate = found
                    break
        except LookupUnavailable as exc:
            return self._pending(attempts, now, f"The NVD product dictionary could not be reached ({exc}).", "EndpointOps retries automatically with increasing waits. Check the server can reach services.nvd.nist.gov, and that an NVD API key is configured to avoid rate limits.")
        if candidate and acceptable(candidate):
            return {"status": STATUS_AUTO, "vendor": candidate["vendor"], "product": candidate["product"], "source": "dictionary",
                    "confidence": round(float(candidate["score"]), 3), "cause": "", "next_action": "", "attempts": attempts,
                    "next_attempt_at": "", "catalogue_id": ""}
        if best_seen and best_seen["score"] >= SUGGEST_CONFIDENCE:
            guess = f"{best_seen['vendor']}:{best_seen['product']} ({round(best_seen['score'] * 100)}% match)"
            decision = self._unmapped(
                attempts, now,
                f"The closest NVD product is {guess}, which is not close enough to apply without a person: the vendor or the product name does not agree with what is installed.",
                f"Approve {best_seen['vendor']}:{best_seen['product']} if it is the same software (Settings > Vulnerability scanning > Discover new apps), or add a curated row.",
                best_seen)
            return decision
        return self._unmapped(
            attempts, now,
            "No product in the NVD dictionary matches this name and publisher. Software that is not tracked by NVD cannot be assessed against it.",
            "No action needed unless this is software you rely on: add a curated row with its CPE vendor and product if you know it.", None)

    def _catalogue_candidates(self, core: str) -> List[Dict[str, Any]]:
        if not self.package_lookup:
            return []
        try:
            return [r for r in self.package_lookup(core) or [] if r.get("package_id")][:3]
        except Exception:
            return []

    @staticmethod
    def _queries(core: str, publisher: str) -> List[str]:
        queries = [core]
        publisher_norm = normalize_publisher(publisher)
        first = publisher_norm.split(" ")[0] if publisher_norm else ""
        if first and first not in name_tokens(core):
            queries.append(f"{first} {core}")
        words = core.split(" ")
        if len(words) > 2:
            queries.append(" ".join(words[:2]))
        return list(dict.fromkeys(q for q in queries if q))

    @staticmethod
    def _pending(attempts: int, now: datetime, cause: str, next_action: str) -> Dict[str, Any]:
        return {"status": STATUS_PENDING, "vendor": "", "product": "", "source": "", "confidence": None, "cause": cause, "next_action": next_action,
                "attempts": attempts, "next_attempt_at": _iso(now + retry_delay(attempts - 1)), "catalogue_id": ""}

    @staticmethod
    def _unmapped(attempts: int, now: datetime, cause: str, next_action: str, best: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        return {"status": STATUS_UNMAPPED, "vendor": "", "product": "", "source": "", "confidence": (best or {}).get("score"), "cause": cause,
                "next_action": next_action, "attempts": attempts, "next_attempt_at": _iso(now + recheck_delay(attempts)), "catalogue_id": "",
                "suggestion": ({"vendor": best["vendor"], "product": best["product"], "title": best.get("title", ""), "confidence": best["score"]} if best else None)}


def due_for_remote(row: Optional[Dict[str, Any]], now: Optional[datetime] = None) -> bool:
    """Whether a product that no local rule resolved should be looked up now: never tried, or its backoff has elapsed.
    An auto identity from an earlier lookup is kept as it is."""
    if not row:
        return True
    status = str(row.get("identity_status") or "")
    if status == STATUS_AUTO and str(row.get("identity_source") or "") == "dictionary":
        return False
    if status not in (STATUS_PENDING, STATUS_UNMAPPED, "no-match", ""):
        # Curated, excluded or catalogue-resolved earlier, but no local rule matches now (the row or the entry is gone):
        # look it up afresh.
        return True
    due = _parse(row.get("identity_next_attempt_at"))
    return due is None or due <= (now or datetime.now(timezone.utc))
