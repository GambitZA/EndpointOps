"""Software watch list: a deny list and an optional allow list of installed
software, evaluated against the inventory the agents already report.

This is detection only. A match is a read-only finding; nothing here removes,
blocks or changes software on an endpoint. Removal and hold-back stay with the
existing Software rules (UninstallList.csv and Exclusions.csv) and required
software stays with ComplianceSoftware.csv; those lists are not read or changed
by this module, so the two features cannot break each other.

Patterns are shell-style globs (``*`` and ``?``) matched case-insensitively
against the whole name or publisher. They are deliberately not regular
expressions: an operator-typed regex is a way to hang the server.

The list is off by default. An endpoint that has not reported a software
inventory is listed as "not evaluated" with the reason, never counted as clean.
"""
from __future__ import annotations

import fnmatch
import re
from typing import Any, Dict, Iterable, List, Optional

MAX_PATTERNS = 200
MAX_PATTERN_LEN = 128
MAX_FINDINGS = 2000
LIST_KEYS = ("DenyNames", "DenyPublishers", "AllowNames", "AllowPublishers")

NOT_COLLECTED = ("This endpoint has not reported a software inventory (collection is off by default and older agents do not send it), "
                 "so the list could not be checked against it. Turn on software inventory and wait for its next check-in.")


def default_settings() -> Dict[str, Any]:
    return {"Enabled": False, "AllowListEnabled": False, "DenyNames": [], "DenyPublishers": [], "AllowNames": [], "AllowPublishers": []}


def _pattern_list(value: Any, key: str) -> List[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{key} must be a list of patterns.")
    out: List[str] = []
    seen = set()
    for item in value:
        text = " ".join(str(item if item is not None else "").split())
        if not text:
            continue
        if len(text) > MAX_PATTERN_LEN:
            raise ValueError(f"A pattern in {key} is longer than {MAX_PATTERN_LEN} characters.")
        if re.fullmatch(r"[*?\s]+", text):
            raise ValueError(f"A pattern in {key} would match everything; give it some text to match.")
        if text.lower() in seen:
            continue
        seen.add(text.lower())
        out.append(text)
    if len(out) > MAX_PATTERNS:
        raise ValueError(f"{key} can hold at most {MAX_PATTERNS} patterns.")
    return out


def validate_settings(body: Any) -> Dict[str, Any]:
    """Normalised settings from operator input, or ValueError naming what to fix."""
    if not isinstance(body, dict):
        raise ValueError("Settings must be an object.")
    result = default_settings()
    result["Enabled"] = body.get("Enabled") is True
    result["AllowListEnabled"] = body.get("AllowListEnabled") is True
    for key in LIST_KEYS:
        result[key] = _pattern_list(body.get(key), key)
    if result["AllowListEnabled"] and not (result["AllowNames"] or result["AllowPublishers"]):
        raise ValueError("The allow list is switched on but has no patterns, which would flag every installed item. Add at least one allow pattern or switch it off.")
    return result


def stored_settings(stored: Any) -> Dict[str, Any]:
    """Settings read back from storage. A stored value that no longer validates
    falls back to off rather than guessing."""
    try:
        return validate_settings(stored if isinstance(stored, dict) else {})
    except ValueError:
        return default_settings()


def _matches(patterns: Iterable[str], text: str) -> Optional[str]:
    lowered = text.lower()
    for pattern in patterns:
        if fnmatch.fnmatchcase(lowered, pattern.lower()):
            return pattern
    return None


def _endpoint_name(record: Dict[str, Any]) -> str:
    for key in ("Endpoint", "ComputerName", "Hostname"):
        name = " ".join(str(record.get(key) or "").split())[:128]
        if name:
            return name
    return "unknown-endpoint"


def evaluate(records: List[Dict[str, Any]], settings: Dict[str, Any]) -> Dict[str, Any]:
    """Findings for every endpoint with a reported inventory, plus the endpoints
    that could not be checked and why."""
    settings = stored_settings(settings)
    result: Dict[str, Any] = {"Enabled": settings["Enabled"], "AllowListEnabled": settings["AllowListEnabled"],
                              "Evaluated": 0, "NotEvaluated": [], "Findings": [], "Truncated": False,
                              "Counts": {"Denied": 0, "NotAllowed": 0}}
    if not settings["Enabled"]:
        return result
    allow_on = settings["AllowListEnabled"]
    for record in records:
        host = _endpoint_name(record)
        raw = record.get("InstalledSoftware")
        collected = str(record.get("SoftwareInventoryCollectedAt") or "").strip()
        if not isinstance(raw, list) or (not raw and not collected):
            result["NotEvaluated"].append({"Endpoint": host, "Reason": NOT_COLLECTED})
            continue
        result["Evaluated"] += 1
        has_publishers = any(isinstance(i, dict) and str(i.get("Publisher") or "").strip() for i in raw)
        for item in raw:
            if not isinstance(item, dict):
                continue
            name = " ".join(str(item.get("Name") or "").split())
            if not name:
                continue
            publisher = " ".join(str(item.get("Publisher") or "").split())
            version = " ".join(str(item.get("Version") or "").split())[:128]
            kind = rule = ""
            hit = _matches(settings["DenyNames"], name)
            if hit:
                kind, rule = "Denied", "name " + hit
            elif publisher:
                hit = _matches(settings["DenyPublishers"], publisher)
                if hit:
                    kind, rule = "Denied", "publisher " + hit
            if not kind and allow_on:
                ok = _matches(settings["AllowNames"], name) or (publisher and _matches(settings["AllowPublishers"], publisher))
                # With no publisher reported, a publisher allow pattern cannot be tested, so
                # the item is not flagged on a guess; the endpoint is listed as partly checked.
                undecidable = not publisher and bool(settings["AllowPublishers"])
                if not ok and not undecidable:
                    kind, rule = "NotAllowed", "not on the allow list"
            if not kind:
                continue
            result["Counts"][kind] += 1
            if len(result["Findings"]) >= MAX_FINDINGS:
                result["Truncated"] = True
                continue
            result["Findings"].append({"Endpoint": host, "Name": name, "Version": version, "Publisher": publisher, "Kind": kind, "Rule": rule})
        if settings["DenyPublishers"] or settings["AllowPublishers"]:
            if not has_publishers:
                result["NotEvaluated"].append({"Endpoint": host, "Reason": "This endpoint reports no publisher for its software, so publisher patterns could not be checked; name patterns were."})
    return result
