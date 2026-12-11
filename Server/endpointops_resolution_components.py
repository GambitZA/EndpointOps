"""Resolving `component-build` cases.

A `component-build` case means a vulnerability range is written in build numbers of a
component (a detection engine, a module), not in the product's own version, so the product
version cannot be compared with it. This module finds out, from data the agents already
report, which reported field holds that component's build, and proves it before anything
trusts it.

Nothing here executes on an endpoint and nothing here changes a result. It reads values
the agents have already sent, tests each candidate field with checks that can fail, and
returns a proposal with its evidence. An administrator approves or rejects the proposal
(a data rule: it reinterprets data already collected); only an approved rule is ever used
by the scan. A component whose build no reported field carries is not guessed at: it is
returned as needing a new probe type, which is a developer's release, not a console action.

Pure functions, no database and no network.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import endpointops_vulnkb as vulnkb

# Candidate fields, per component hint, in the order they are tried. Fixed and short on
# purpose: a candidate is a field the agent already reports, never something inferred.
# A hint with no entry (module, driver, build) has no reported field to try, so its case is
# handed to the release pass as a capability request.
CANDIDATE_FIELDS: Dict[str, List[str]] = {
    "engine": ["EPPPatternVersion", "DefenderEngineVersion", "DefenderSignatureVersion"],
    "signature": ["EPPPatternVersion", "DefenderSignatureVersion"],
}

# Fields that carry the date a component build was published, used to test that a build
# number rises with time.
DATE_FIELDS = ("EPPPatternDate", "DefenderSignatureLastUpdated")

MIN_ENDPOINTS = 3          # fewer than this and "consistent across endpoints" cannot be tested
MIN_PARSED_SHARE = 0.9     # the share of endpoints whose value must parse as the bound's kind of number
MAX_INVERSION_SHARE = 0.1  # the share of dated pairs allowed to run against the date
MAX_VALUES_KEPT = 200      # evidence is a sample, not the fleet


def hint_candidates(hint: str) -> List[str]:
    return list(CANDIDATE_FIELDS.get(str(hint or "").strip().lower(), []))


def needs_new_probe(hint: str) -> bool:
    """True when no field the agents report could carry this component, so the only way
    forward is a probe type built and signed through the release pass."""
    return not hint_candidates(hint)


def component_bound_scheme(ranges: Sequence[Dict[str, Any]], installed_scheme: str = "dotted") -> Optional[str]:
    """The kind of number (integer or date) the component-build ranges of a CVE are written
    in, or None when they disagree or there are none. These are the ranges that cannot be
    compared with a dotted product version."""
    schemes = set()
    for rng in ranges:
        named = [str(rng.get(f) or "").strip() for f in ("start_including", "start_excluding", "end_including", "end_excluding")]
        named = [v for v in named if v] or [str(rng.get("exact_version") or "").strip()]
        kinds = {vulnkb.classify_version(v)["scheme"] for v in named if v}
        if len(kinds) == 1:
            only = next(iter(kinds))
            if installed_scheme == "dotted" and only in ("integer", "date"):
                schemes.add(only)
    return next(iter(schemes)) if len(schemes) == 1 else None


def _parse_date(value: Any) -> Optional[datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        pass
    for fmt in ("%d/%m/%Y", "%m/%d/%Y", "%Y%m%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(text.split(" ")[0], fmt)
        except ValueError:
            continue
    return None


def collect_values(records: Iterable[Dict[str, Any]], is_product_installed, field: str) -> List[Dict[str, Any]]:
    """One row per endpoint that has the product installed and reports a non-empty value for
    `field`: {endpoint, value, date}. `is_product_installed(record)` decides the first part."""
    out: List[Dict[str, Any]] = []
    for rec in records:
        if not is_product_installed(rec):
            continue
        value = str(rec.get(field) or "").strip()
        if not value:
            continue
        date = None
        for date_field in DATE_FIELDS:
            date = _parse_date(rec.get(date_field))
            if date:
                break
        out.append({"endpoint": str(rec.get("Endpoint") or rec.get("Hostname") or "").strip(), "value": value, "date": date})
    return out


def _digits(value: str) -> int:
    return len(str(value).strip())


def check_candidate(values: Sequence[Dict[str, Any]], bound_scheme: str, bound_samples: Sequence[str]) -> Dict[str, Any]:
    """Test one candidate field. Each check can fail:

    - parses: the values are the same kind of number as the range's bounds (a dotted value
      such as 1.1.2605.1 cannot be a build number written as an integer);
    - plausible: the values are about the size of the bounds, so a version counter is not
      mistaken for a build counter;
    - consistent: enough endpoints report it, and nearly all parse;
    - tracks_date: where endpoints also report when the build was published, the number
      rises with the date. `not_tested` when no dates are reported, which does not fail the
      candidate but is shown to the person approving it;
    - splits_fleet: the endpoints do not all report one value, so the field can tell
      endpoints apart. Informational.
    The candidate passes when parses, plausible and consistent hold and tracks_date has not
    failed."""
    checks: Dict[str, Dict[str, Any]] = {}
    total = len(values)
    parsed: List[Tuple[int, Dict[str, Any]]] = []
    for row in values:
        c = vulnkb.classify_version(row["value"])
        if c["scheme"] == bound_scheme:
            parsed.append((int(row["value"]), row))
    share = (len(parsed) / total) if total else 0.0
    checks["consistent"] = {
        "ok": total >= MIN_ENDPOINTS and share >= MIN_PARSED_SHARE,
        "detail": f"{total} endpoint(s) report it, {len(parsed)} as a {bound_scheme} number" + ("" if total >= MIN_ENDPOINTS else f"; at least {MIN_ENDPOINTS} are needed"),
    }
    checks["parses"] = {"ok": bool(parsed) and share >= MIN_PARSED_SHARE, "detail": f"{len(parsed)} of {total} read as a {bound_scheme} number"}

    bound_digits = {_digits(b) for b in bound_samples if str(b).strip()}
    if parsed and bound_digits:
        lo, hi = min(bound_digits) - 1, max(bound_digits) + 1
        inside = sum(1 for _n, row in parsed if lo <= _digits(row["value"]) <= hi)
        checks["plausible"] = {"ok": inside / len(parsed) >= MIN_PARSED_SHARE, "detail": f"{inside} of {len(parsed)} are {lo}-{hi} digits long, like the range bounds"}
    else:
        checks["plausible"] = {"ok": False, "detail": "nothing to compare with the range bounds"}

    dated = sorted([(row["date"], n) for n, row in parsed if row.get("date")], key=lambda p: p[0])
    if len(dated) >= MIN_ENDPOINTS and len({d for d, _n in dated}) >= 2:
        pairs = inversions = 0
        for i in range(len(dated)):
            for j in range(i + 1, len(dated)):
                if dated[i][0] == dated[j][0]:
                    continue
                pairs += 1
                if dated[i][1] > dated[j][1]:
                    inversions += 1
        ok = pairs > 0 and inversions / pairs <= MAX_INVERSION_SHARE
        checks["tracks_date"] = {"ok": ok, "tested": True, "detail": f"{inversions} of {pairs} dated pairs run against the date"}
    else:
        checks["tracks_date"] = {"ok": True, "tested": False, "detail": "not tested: too few endpoints report the date the build was published"}

    distinct = len({n for n, _row in parsed})
    checks["splits_fleet"] = {"ok": distinct > 1, "informational": True, "detail": f"{distinct} distinct value(s) across {len(parsed)} endpoint(s)"}

    passed = all(checks[k]["ok"] for k in ("parses", "plausible", "consistent", "tracks_date"))
    return {"passed": passed, "checks": checks}


def propose_for_case(hint: str, records: Sequence[Dict[str, Any]], is_product_installed, bound_scheme: str, bound_samples: Sequence[str]) -> Dict[str, Any]:
    """Try every candidate field for `hint` in order. Returns {attempts, proposal}: attempts is
    one entry per field tried (including the ones that found nothing, as the loop requires),
    proposal is the first that passed, or None. `needs_probe` is true when there was no
    candidate field to try."""
    attempts: List[Dict[str, Any]] = []
    proposal: Optional[Dict[str, Any]] = None
    fields = hint_candidates(hint)
    for field in fields:
        values = collect_values(records, is_product_installed, field)
        result = check_candidate(values, bound_scheme, bound_samples)
        attempts.append({"field": field, "passed": result["passed"], "checks": result["checks"], "endpoints": len(values)})
        if result["passed"] and proposal is None:
            proposal = {
                "field": field, "scheme": bound_scheme, "hint": str(hint).strip().lower(), "checks": result["checks"],
                "endpoints": len(values),
                "sample": [{"endpoint": v["endpoint"], "value": v["value"], "date": v["date"].date().isoformat() if v.get("date") else ""} for v in values[:10]],
            }
    return {"attempts": attempts, "proposal": proposal, "needs_probe": not fields}


def apply_rule(field: str, record: Dict[str, Any], ranges: Sequence[Dict[str, Any]], scheme: str) -> Optional[Dict[str, Any]]:
    """Evaluate one CVE's component-build ranges against an endpoint's value of the approved
    field. Returns the vulnkb outcome (affected / not_affected), or None when the endpoint
    does not report the field or reports it as the wrong kind of number, in which case the
    case stays open rather than being guessed."""
    value = str(record.get(field) or "").strip()
    if not value or vulnkb.classify_version(value)["scheme"] != scheme:
        return None
    comparable = []
    for rng in ranges:
        named = [str(rng.get(f) or "").strip() for f in ("start_including", "start_excluding", "end_including", "end_excluding")]
        named = [v for v in named if v] or [str(rng.get("exact_version") or "").strip()]
        if named and all(vulnkb.classify_version(v)["scheme"] == scheme for v in named if v):
            comparable.append(rng)
    if not comparable:
        return None
    return vulnkb.evaluate_cve(value, comparable)


def _bound_values(ranges: Sequence[Dict[str, Any]]) -> List[str]:
    out: List[str] = []
    for rng in ranges:
        for f in ("start_including", "start_excluding", "end_including", "end_excluding", "exact_version"):
            v = str(rng.get(f) or "").strip()
            if v:
                out.append(v)
    return out


def _summarise_attempt(attempt: Dict[str, Any]) -> str:
    failed = [name for name, c in attempt["checks"].items() if not c["ok"] and not c.get("informational")]
    if attempt["passed"]:
        return f"{attempt['field']}: passed every check across {attempt['endpoints']} endpoint(s)"
    if not attempt["endpoints"]:
        return f"{attempt['field']}: no endpoint with this product reports it"
    return f"{attempt['field']}: failed {', '.join(failed)} ({attempt['endpoints']} endpoint(s))"


def generate_proposals(paths: Dict[str, Any], records: Sequence[Dict[str, Any]], is_installed) -> Dict[str, Any]:
    """Work every open component-build case: group them by (vendor, product, component),
    test the candidate fields, log each test on each case, and record at most one proposal per
    group for an administrator to decide. `is_installed(record, vendor, product)` says whether
    an endpoint has the product. Never changes a case's state, a finding or a count."""
    import endpointops_datastore as ds

    cases = [c for c in ds.list_resolution_cases(paths, domain="vulnerability", state="open", limit=20000)
             if c.get("reason_code") == vulnkb.REASON_COMPONENT_BUILD]
    groups: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for case in cases:
        detail = case.get("detail") or {}
        vendor, product, hint = str(detail.get("vendor") or ""), str(detail.get("package") or ""), str(case.get("needs") or "").strip().lower()
        if vendor and product:
            groups.setdefault((vendor, product, hint), []).append(case)

    proposed = needs_probe = 0
    for (vendor, product, hint), members in sorted(groups.items()):
        kb = ds.list_vuln_kb_ranges(paths, vendor, product)
        ranges: List[Dict[str, Any]] = []
        for case in members:
            ranges.extend(kb.get(str((case.get("detail") or {}).get("cve_id") or ""), []))
        scheme = component_bound_scheme(ranges)
        if scheme is None:
            note = "the ranges name builds in more than one kind of number, so no single field can be tested"
            result = {"attempts": [], "proposal": None, "needs_probe": False}
            entries = [{"by": "engine", "action": "probe", "note": note}]
        else:
            result = propose_for_case(hint, records, lambda rec, v=vendor, p=product: is_installed(rec, v, p), scheme, _bound_values(ranges))
            if result["needs_probe"]:
                entries = [{"by": "engine", "action": "probe", "note": f"no field the agents report can carry the {hint or 'component'} build: a new probe type is needed (capability request)"}]
                needs_probe += 1
            else:
                entries = [{"by": "engine", "action": "probe", "note": _summarise_attempt(a)} for a in result["attempts"]]
        for case in members:
            last = (case.get("attempts") or [])[-len(entries):] if entries else []
            if [e.get("note") for e in last] != [e["note"] for e in entries]:
                ds.append_resolution_attempts(paths, case["id"], entries)
        if result["proposal"]:
            p = result["proposal"]
            made = ds.propose_resolution_rule(paths, "vulnerability", vendor, product, hint, p["field"], p["scheme"], {
                "checks": p["checks"], "endpoints": p["endpoints"], "sample": p["sample"], "cases": len(members),
                "tried": [{"field": a["field"], "passed": a["passed"]} for a in result["attempts"]]})
            proposed += 1 if made["created"] else 0
    return {"groups": len(groups), "proposed": proposed, "needs_probe": needs_probe}


RETEST_DEMOTE_AFTER = 3   # consecutive failed re-tests before an approved rule is withdrawn


def retest_rules(paths: Dict[str, Any], records: Sequence[Dict[str, Any]], is_installed) -> Dict[str, Any]:
    """Re-test every approved rule on today's data. The same checks that
    justified the proposal are run again: a vendor that changes what a field holds (a registry layout, a
    renamed counter) makes them fail, and a rule that no longer describes the data must stop being used.
    A rule is withdrawn after RETEST_DEMOTE_AFTER failed re-tests in a row, not after one, because one
    scan with few endpoints online is not evidence. A re-test with no endpoint that has the product proves
    nothing either way, so it is skipped rather than counted. Withdrawal is the same state an administrator
    sets by hand, recorded as the engine with the reason, so the cases it had closed open again at the next
    scan; the engine never approves anything."""
    import endpointops_datastore as ds

    tested = skipped = 0
    demoted: List[Dict[str, Any]] = []
    for (vendor, product, hint), rule in sorted(ds.approved_resolution_rules(paths).items()):
        ranges = [r for rs in ds.list_vuln_kb_ranges(paths, vendor, product).values() for r in rs]
        scheme = rule["scheme"]
        comparable = [r for r in ranges if component_bound_scheme([r]) == scheme]
        values = collect_values(records, lambda rec, v=vendor, p=product: is_installed(rec, v, p), rule["field"])
        if not values or not comparable:
            skipped += 1
            continue
        result = check_candidate(values, scheme, _bound_values(comparable))
        tested += 1
        failed = [name for name, c in result["checks"].items() if not c["ok"] and not c.get("informational")]
        summary = "passed every check" if result["passed"] else "failed " + ", ".join(failed)
        history = ds.record_resolution_rule_check(paths, rule["id"], result["passed"], f"{summary} across {len(values)} endpoint(s)")
        trailing = 0
        for passed in reversed(history):
            if passed:
                break
            trailing += 1
        if trailing >= RETEST_DEMOTE_AFTER:
            why = f"withdrawn automatically: the checks failed {trailing} re-tests in a row ({summary})"
            out = ds.decide_resolution_rule(paths, rule["id"], "demoted", "engine", why)
            demoted.append({"id": rule["id"], "vendor": vendor, "product": product, "hint": hint, "field": rule["field"], "reason": why, "version": out["version"]})
    return {"tested": tested, "skipped": skipped, "demoted": demoted}
