"""The expiry radar: one list of everything that will stop working or stop being
supported, each with a date, how long is left and the one thing to do about it.

This module is pure. It takes already-collected facts and returns the list, so
it needs no server, datastore or clock. The collector that
gathers the facts lives in ``EndpointOpsServer.py``.

Severity is derived from the number of whole days left and nothing else:

    expired   the date has passed
    critical  7 days or fewer
    warning   30 days or fewer
    info      90 days or fewer
    ok        later than that (reported in counts, not listed by default)

Two rules keep the list honest. A date that cannot be read is itself reported
(as a warning) rather than dropped, because an item that vanishes when its data
is malformed looks exactly like an item that is healthy. And end-of-life answers
of "unknown" are reported as unknown, never folded into "supported".
"""
from __future__ import annotations

import datetime as _dt
import math
from typing import Any, Dict, Iterable, List, Optional

import endpointops_eol_data as eol

SEVERITY_RANK = {"expired": 0, "critical": 1, "warning": 2, "info": 3, "ok": 4}
CRITICAL_DAYS = 7
WARNING_DAYS = 30
INFO_DAYS = 90
# How many endpoint names an aggregate item carries as examples.
EXAMPLE_LIMIT = 5

EXCLUSION_KINDS = {
    "windows": "WindowsAppUpdates.Exclusions",
    "linux": "LinuxAppUpdates.Exclusions",
    "macos": "MacOSAppUpdates.Exclusions",
}


def severity_for_days(days_left: Optional[int]) -> str:
    if days_left is None:
        return "warning"
    if days_left < 0:
        return "expired"
    if days_left <= CRITICAL_DAYS:
        return "critical"
    if days_left <= WARNING_DAYS:
        return "warning"
    if days_left <= INFO_DAYS:
        return "info"
    return "ok"


def parse_moment(value: Any, end_of_day: bool = False) -> Optional[_dt.datetime]:
    """An aware UTC datetime from an ISO-8601 date or timestamp, or None.

    A bare date means "through the end of that day" for things that lapse on a
    date (support ends, review dates), which ``end_of_day`` expresses; a full
    timestamp is taken exactly."""
    if isinstance(value, _dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=_dt.timezone.utc)
    text = str(value or "").strip()
    if not text:
        return None
    try:
        if len(text) == 10:
            day = _dt.datetime.fromisoformat(text).replace(tzinfo=_dt.timezone.utc)
            return day.replace(hour=23, minute=59, second=59) if end_of_day else day
        parsed = _dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=_dt.timezone.utc)


def days_until(moment: _dt.datetime, now: _dt.datetime) -> int:
    """Whole days left, rounded toward the past: a moment later today is 0 days
    left, and one that has already passed is negative."""
    return math.floor((moment - now).total_seconds() / 86400)


def _item(item_id: str, category: str, title: str, subject: str, due: Optional[_dt.datetime], now: _dt.datetime,
          detail: str, next_action: str, tab: str, count: Optional[int] = None, examples: Optional[List[str]] = None,
          severity: Optional[str] = None) -> Dict[str, Any]:
    days = days_until(due, now) if due is not None else None
    return {
        "Id": item_id,
        "Category": category,
        "Title": title,
        "Subject": subject,
        "Due": due.date().isoformat() if due is not None else "",
        "DaysLeft": days,
        "Severity": severity or severity_for_days(days),
        "Detail": detail,
        "NextAction": next_action,
        "Tab": tab,
        "Count": count,
        "Examples": list(examples or [])[:EXAMPLE_LIMIT],
    }


def _unreadable(item_id: str, category: str, title: str, subject: str, now: _dt.datetime, what: str, next_action: str, tab: str) -> Dict[str, Any]:
    return _item(item_id, category, title, subject, None, now, f"{what} could not be read, so its date is unknown.", next_action, tab, severity="warning")


def certificate_items(certificates: Iterable[Dict[str, Any]], now: _dt.datetime) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for cert in certificates:
        label = str(cert.get("Label") or "Certificate")
        subject = str(cert.get("Subject") or "")
        tab = str(cert.get("Tab") or "security")
        action = str(cert.get("NextAction") or "Renew or replace the certificate before it expires.")
        not_after = cert.get("NotAfter")
        item_id = "cert:" + str(cert.get("Key") or label).lower().replace(" ", "-")
        if not_after is None:
            out.append(_unreadable(item_id, "certificate", label, subject, now, str(cert.get("Error") or "The certificate"), action, tab))
            continue
        out.append(_item(item_id, "certificate", label, subject, not_after, now,
                         f"Valid until {not_after.date().isoformat()}.", action, tab))
    return out


def policy_items(policies: Iterable[Dict[str, Any]], now: _dt.datetime) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for policy in policies:
        pid = str(policy.get("id") or "")
        capability = str(policy.get("capability") or "policy")
        title = f"Conform policy {pid[:8] or '?'} ({capability})"
        enabled = bool(policy.get("enabled", True))
        due = parse_moment(policy.get("expires_at"))
        action = "Sign a new version of the policy with a later expiry, or let it lapse on purpose."
        if due is None:
            out.append(_unreadable(f"policy:{pid}", "policy", title, capability, now, "The policy's expiry", action, "conformstatus"))
            continue
        detail = f"Endpoints stop applying this policy after {due.date().isoformat()}."
        if not enabled:
            detail = "Suspended. " + detail
        out.append(_item(f"policy:{pid}", "policy", title, capability, due, now, detail, action, "conformstatus"))
    return out


def licence_items(licence: Optional[Dict[str, Any]], now: _dt.datetime) -> List[Dict[str, Any]]:
    if not isinstance(licence, dict):
        return []
    raw = licence.get("validUntil")
    if raw in (None, ""):
        return []  # a perpetual licence has no date to count down to
    due = parse_moment(raw, end_of_day=True)
    action = "Renew the Conform licence with the Licensing Authority."
    if due is None:
        return [_unreadable("licence", "licence", "Conform licence", "", now, "The licence's end date", action, "licensing")]
    return [_item("licence", "licence", "Conform licence", str(licence.get("tier") or ""), due, now,
                  f"Valid until {due.date().isoformat()}.", action, "licensing")]


def exclusion_items(live: Dict[str, List[str]], reviews: Dict[str, Dict[str, Any]], now: _dt.datetime) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    unreviewed: List[str] = []
    for kind, names in live.items():
        where = EXCLUSION_KINDS.get(kind, kind)
        for name in names:
            key = f"{kind}|{name}"
            review = reviews.get(key) if isinstance(reviews, dict) else None
            raw = (review or {}).get("review_by") if isinstance(review, dict) else None
            if not raw:
                unreviewed.append(f"{name} ({kind})")
                continue
            due = parse_moment(raw, end_of_day=True)
            action = "Decide whether the exclusion is still needed: remove it, or set a new review date."
            title = f"Update exclusion review: {name}"
            reason = str((review or {}).get("reason") or "").strip()
            owner = str((review or {}).get("owner") or "").strip()
            context = " ".join(part for part in (f"Reason: {reason}." if reason else "", f"Owner: {owner}." if owner else "") if part)
            if due is None:
                out.append(_unreadable(f"exclusion:{key}", "exclusion-review", title, where, now, "The review date", action, "winget"))
                continue
            out.append(_item(f"exclusion:{key}", "exclusion-review", title, where, due, now,
                             (f"In {where}. Review due {due.date().isoformat()}. " + context).strip(), action, "winget"))
    if unreviewed:
        out.append(_item("exclusions:no-review", "exclusion-review", f"{len(unreviewed)} exclusion(s) have no review date", "",
                         None, now, "An exclusion with no review date stays in force indefinitely without anyone being asked about it again.",
                         "Set a review date on each exclusion so it comes back to be reviewed.", "winget",
                         count=len(unreviewed), examples=unreviewed, severity="info"))
    return out


def eol_items(endpoints: Iterable[Dict[str, Any]], now: _dt.datetime) -> tuple:
    """(items, summary) for operating systems and matched products across the fleet."""
    today = now.date()
    os_groups: Dict[tuple, Dict[str, Any]] = {}
    product_groups: Dict[tuple, Dict[str, Any]] = {}
    summary = {"Supported": 0, "EndOfLife": 0, "Unknown": 0, "Total": 0}
    unknown_hosts: List[str] = []
    for record in endpoints:
        if not isinstance(record, dict):
            continue
        host = str(record.get("ComputerName") or record.get("Hostname") or record.get("Name") or "?")
        summary["Total"] += 1
        answer = eol.os_status(record, today)
        if answer["Status"] == eol.UNKNOWN:
            summary["Unknown"] += 1
            unknown_hosts.append(host)
        else:
            summary["EndOfLife" if answer["Status"] == eol.END_OF_LIFE else "Supported"] += 1
            group = os_groups.setdefault((answer["Name"], answer["EndOfLife"]), {"answer": answer, "hosts": []})
            group["hosts"].append(host)
        software = record.get("InstalledSoftware")
        if isinstance(software, list):
            seen = set()
            for entry in software:
                name = entry.get("Name") if isinstance(entry, dict) else entry
                product = eol.product_status(str(name or ""), today)
                if product is None or product["Name"] in seen:
                    continue
                seen.add(product["Name"])
                group = product_groups.setdefault((product["Name"], product["EndOfLife"]), {"answer": product, "hosts": []})
                group["hosts"].append(host)

    items: List[Dict[str, Any]] = []
    for (name, end), group in os_groups.items():
        answer = group["answer"]
        due = parse_moment(end, end_of_day=True)
        hosts = group["hosts"]
        precision = " (the vendor gives this date as a month)" if answer["Precision"] == "month" else ""
        verb = "ended" if answer["Status"] == eol.END_OF_LIFE else "ends"
        detail = f"Support for {name} {verb} on {end}{precision}. Source: {answer['Source']}."
        if answer["Note"]:
            detail += " " + answer["Note"]
        items.append(_item(f"eol:os:{name}:{end}", "eol", f"{name}: {len(hosts)} endpoint(s)", name, due, now, detail,
                           "Plan the upgrade or replacement before the date, then confirm it in Endpoint Inventory.", "endpoints",
                           count=len(hosts), examples=hosts))
    for (name, end), group in product_groups.items():
        answer = group["answer"]
        due = parse_moment(end, end_of_day=True)
        hosts = group["hosts"]
        verb = "ended" if answer["Status"] == eol.END_OF_LIFE else "ends"
        items.append(_item(f"eol:product:{name}:{end}", "eol", f"{name} installed on {len(hosts)} endpoint(s)", name, due, now,
                           f"Support for {name} {verb} on {end}. Source: {answer['Source']}.",
                           "Replace or remove the product, or add a Conform policy that does.", "endpoints",
                           count=len(hosts), examples=hosts))
    if unknown_hosts:
        items.append(_item("eol:os:unknown", "eol", f"{len(unknown_hosts)} endpoint(s) with no end-of-life answer", "",
                           None, now,
                           "Their operating system is not in the end-of-life table, or the endpoint did not report enough to match it. "
                           "This is not a statement that they are supported.",
                           "Check these endpoints' operating systems by hand.", "endpoints",
                           count=len(unknown_hosts), examples=unknown_hosts, severity="info"))
    return items, summary


def identity_assurance(record: Dict[str, Any]) -> str:
    """How an endpoint's agent credential could be held: ``tpm2`` (a TPM 2.0 is
    present, so a hardware-bound key is possible), ``tpm-older`` (a TPM below 2.0),
    ``none`` (the agent reported no TPM), or ``unknown`` (it did not say, which is
    not the same as none). Today every endpoint's credential is held in software;
    this reports which could be bound to hardware, and changes nothing."""
    present = str(record.get("HardwareTpm") or "").strip().lower()
    spec = str(record.get("HardwareTpmSpecVersion") or "").strip()
    if present == "absent":
        return "none"
    if present == "present":
        return "tpm2" if spec.startswith("2") else ("tpm-older" if spec else "unknown")
    return "unknown"


def identity_items(endpoints: Iterable[Dict[str, Any]], now: _dt.datetime) -> tuple:
    counts = {"tpm2": 0, "tpm-older": 0, "none": 0, "unknown": 0}
    examples: List[str] = []
    for record in endpoints:
        if not isinstance(record, dict):
            continue
        level = identity_assurance(record)
        counts[level] += 1
        if level in ("none", "tpm-older"):
            examples.append(str(record.get("ComputerName") or record.get("Hostname") or record.get("Name") or "?"))
    lacking = counts["none"] + counts["tpm-older"]
    items: List[Dict[str, Any]] = []
    if lacking:
        items.append(_item("identity:tpm", "identity", f"{lacking} endpoint(s) cannot hold their agent credential in a TPM 2.0", "", None, now,
                           f"No TPM: {counts['none']}. Older than TPM 2.0: {counts['tpm-older']}. Not reported: {counts['unknown']}. "
                           "Every endpoint's agent credential is currently held in software; this lists the ones that could not be bound to hardware later.",
                           "Plan these endpoints' replacement, or accept that their credential stays software-held.", "endpoints",
                           count=lacking, examples=examples, severity="info"))
    return items, counts


def discovery_items(summary: Optional[Dict[str, Any]], now: _dt.datetime) -> List[Dict[str, Any]]:
    """Unmanaged devices on the LAN, and labelled ones whose review date has come."""
    if not isinstance(summary, dict) or not summary.get("Enabled"):
        return []
    items: List[Dict[str, Any]] = []
    unknown = summary.get("Unknown") or []
    if unknown:
        examples = [f"{', '.join(d.get('Ips') or [])} ({d.get('Mac')})" for d in unknown]
        items.append(_item("discovery:unmanaged", "discovery", f"{len(unknown)} device(s) on the network have no agent", "",
                           None, now, "Seen in the neighbour tables of enrolled endpoints. Printers and phones appear too, so label the ones you know.",
                           "Open Endpoint Inventory, review the list and label the known devices.", "endpoints",
                           count=len(unknown), examples=examples, severity="info"))
    for device in summary.get("Labelled") or []:
        due = parse_moment(device.get("ReviewBy"), end_of_day=True)
        title = f"Review the label on {device.get('Label')}"
        if due is None:
            items.append(_unreadable(f"discovery:label:{device.get('Mac')}", "discovery", title, str(device.get("Mac")), now, "The review date", "Confirm the device is still expected, then set a new date.", "endpoints"))
            continue
        items.append(_item(f"discovery:label:{device.get('Mac')}", "discovery", title, str(device.get("Mac")), due, now,
                           f"{device.get('Label')} ({', '.join(device.get('Ips') or [])}). Review due {due.date().isoformat()}.",
                           "Confirm the device is still expected, then set a new review date.", "endpoints"))
    return items


def source_error_item(source: str, error_kind: str, now: _dt.datetime) -> Dict[str, Any]:
    """A source the collector could not read, reported as its own warning: an
    empty source looks exactly like a healthy one, so it must say it failed."""
    return _item(f"data:source:{source}", "data", f"Could not read {source}", "", None, now,
                 f"The radar could not collect {source} ({error_kind}), so items from it are missing.",
                 "Check the server log for the underlying error.", "troubleshooting", severity="warning")


def table_age_item(now: _dt.datetime) -> List[Dict[str, Any]]:
    age = eol.table_age_days(now.date())
    if age <= eol.TABLE_MAX_AGE_DAYS:
        return []
    return [_item("data:eol-table-age", "data", "The end-of-life table is out of date", "", None, now,
                  f"The table that answers the end-of-life questions above was written on {eol.AS_OF}, {age} days ago, and may "
                  "not know about newer releases or changed dates.",
                  "Update EndpointOps; the table ships with each release.", "about", severity="warning")]


def eol_data_item(state: Dict[str, Any], now: _dt.datetime) -> Dict[str, Any]:
    """A signed end-of-life data file that was shipped but refused, reported so the
    fall back to the built-in table is visible rather than silent."""
    return _item("data:eol-data-rejected", "data", "The signed end-of-life data was not used", "", None, now,
                 str(state.get("Reason") or "The signed end-of-life data file could not be verified, so only the built-in table is used."),
                 str(state.get("Action") or "Reinstall the release to restore the shipped file."), "about", severity="info")


def build_radar(now: _dt.datetime, *, certificates: Iterable[Dict[str, Any]] = (), policies: Iterable[Dict[str, Any]] = (),
                licence: Optional[Dict[str, Any]] = None, live_exclusions: Optional[Dict[str, List[str]]] = None,
                exclusion_reviews: Optional[Dict[str, Dict[str, Any]]] = None,
                endpoints: Iterable[Dict[str, Any]] = (), extra_items: Iterable[Dict[str, Any]] = (),
                discovery: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The whole radar. ``now`` must be timezone-aware."""
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    items: List[Dict[str, Any]] = []
    items += certificate_items(certificates, now)
    items += policy_items(policies, now)
    items += licence_items(licence, now)
    items += exclusion_items(live_exclusions or {}, exclusion_reviews or {}, now)
    endpoint_list = list(endpoints)
    eol_list, eol_summary = eol_items(endpoint_list, now)
    items += eol_list
    identity_list, identity_counts = identity_items(endpoint_list, now)
    items += identity_list
    items += table_age_item(now)
    items += discovery_items(discovery, now)
    items += list(extra_items)
    items.sort(key=lambda i: (SEVERITY_RANK.get(i["Severity"], 9), i["DaysLeft"] if i["DaysLeft"] is not None else 10 ** 6, i["Title"]))
    counts = {name: 0 for name in SEVERITY_RANK}
    for item in items:
        counts[item["Severity"]] = counts.get(item["Severity"], 0) + 1
    return {
        "GeneratedAt": now.replace(microsecond=0).isoformat(),
        "EolTableAsOf": eol.AS_OF,
        "Items": items,
        "Counts": counts,
        "Eol": eol_summary,
        "Identity": identity_counts,
    }
