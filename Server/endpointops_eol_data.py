"""End-of-life dates for operating systems and a few products, and the lookups
that turn an endpoint record into one of three answers.

Every lookup returns a status of exactly one of:

    supported     the vendor still publishes security fixes for it
    end-of-life   the vendor's published date has passed
    unknown       this table has no entry, or the record does not say enough

``unknown`` is deliberately a first-class answer and is never rendered as
supported. A table like this can only ever cover the products it was written for,
so silence must not read as health.

The table ships inside the release and makes no network call, so it works on an
isolated Core. Its own age is reported (``table_age_days``) because a stale table
is the one way this feature can mislead without anything looking wrong.

Dates come from the vendors' published lifecycle pages as understood on
``AS_OF``. Entries whose vendor date is given only as a month carry
``precision="month"`` and are stored as that month's last day. This module is
informational: nothing in the product gates or acts on an end-of-life answer.
"""
from __future__ import annotations

import datetime as _dt
import re
from typing import Any, Dict, List, Optional, Tuple

AS_OF = "2026-11-07"
# A table older than this is reported as a finding in its own right.
TABLE_MAX_AGE_DAYS = 180

SUPPORTED = "supported"
END_OF_LIFE = "end-of-life"
UNKNOWN = "unknown"

_WINDOWS_SOURCE = "Microsoft Windows lifecycle"
_SERVER_SOURCE = "Microsoft Windows Server lifecycle"


def _d(text: str) -> _dt.date:
    return _dt.date.fromisoformat(text)


# Windows client builds. (name, home/pro end, enterprise/education end)
_WINDOWS_CLIENT: Dict[int, Tuple[str, str, str]] = {
    10240: ("Windows 10 1507", "2017-05-09", "2017-05-09"),
    10586: ("Windows 10 1511", "2017-10-10", "2017-10-10"),
    14393: ("Windows 10 1607", "2018-04-10", "2019-04-09"),
    15063: ("Windows 10 1703", "2018-10-09", "2019-10-08"),
    16299: ("Windows 10 1709", "2019-04-09", "2020-10-13"),
    17134: ("Windows 10 1803", "2019-11-12", "2021-05-11"),
    17763: ("Windows 10 1809", "2020-11-10", "2021-05-11"),
    18362: ("Windows 10 1903", "2020-12-08", "2020-12-08"),
    18363: ("Windows 10 1909", "2021-05-11", "2022-05-10"),
    19041: ("Windows 10 2004", "2021-12-14", "2021-12-14"),
    19042: ("Windows 10 20H2", "2022-05-10", "2023-05-09"),
    19043: ("Windows 10 21H1", "2022-12-13", "2022-12-13"),
    19044: ("Windows 10 21H2", "2023-06-13", "2024-06-11"),
    19045: ("Windows 10 22H2", "2025-10-14", "2025-10-14"),
    22000: ("Windows 11 21H2", "2023-10-10", "2024-10-08"),
    22621: ("Windows 11 22H2", "2024-10-08", "2025-10-14"),
    22631: ("Windows 11 23H2", "2025-11-11", "2026-11-10"),
    26100: ("Windows 11 24H2", "2026-10-13", "2027-10-12"),
    26200: ("Windows 11 25H2", "2027-10-12", "2028-10-10"),
}

# Long-term servicing channel editions run on an older build for years beyond
# the general-availability dates above. Keyed by build; only the ones that are
# common enough to matter.
_WINDOWS_LTSC: Dict[int, Tuple[str, str]] = {
    17763: ("Windows 10 Enterprise LTSC 2019", "2029-01-09"),
    19044: ("Windows 10 Enterprise LTSC 2021", "2027-01-12"),
}

# Windows Server by build: (name, end of extended support)
_WINDOWS_SERVER: Dict[int, Tuple[str, str]] = {
    7601: ("Windows Server 2008 R2", "2020-01-14"),
    9200: ("Windows Server 2012", "2023-10-10"),
    9600: ("Windows Server 2012 R2", "2023-10-10"),
    14393: ("Windows Server 2016", "2027-01-12"),
    17763: ("Windows Server 2019", "2029-01-09"),
    20348: ("Windows Server 2022", "2031-10-14"),
    26100: ("Windows Server 2025", "2034-11-14"),
}

# Linux distributions: (display name pattern, regex over the reported OS string,
# {release: (name, end date, precision)}). The end date is the last date the vendor
# publishes fixes for the release without a paid extension.
_LINUX: List[Tuple[str, "re.Pattern[str]", Dict[str, Tuple[str, str, str]]]] = [
    ("Ubuntu", re.compile(r"\bubuntu\b.*?(\d{2}\.\d{2})", re.I), {
        "16.04": ("Ubuntu 16.04 LTS", "2021-04-30", "month"),
        "18.04": ("Ubuntu 18.04 LTS", "2023-05-31", "month"),
        "20.04": ("Ubuntu 20.04 LTS", "2025-05-31", "month"),
        "22.04": ("Ubuntu 22.04 LTS", "2027-04-30", "month"),
        "24.04": ("Ubuntu 24.04 LTS", "2029-04-30", "month"),
    }),
    ("Debian", re.compile(r"\bdebian\b[^\d]*(\d{1,2})\b", re.I), {
        "9": ("Debian 9", "2022-06-30", "day"),
        "10": ("Debian 10", "2024-06-30", "day"),
        "11": ("Debian 11", "2026-08-31", "day"),
        "12": ("Debian 12", "2028-06-30", "day"),
        "13": ("Debian 13", "2030-06-30", "day"),
    }),
    ("Red Hat family", re.compile(r"\b(?:red hat enterprise linux|rhel|rocky linux|almalinux|centos(?: linux)?(?! stream))\b[^\d]*(\d{1,2})(?:\.\d+)?", re.I), {
        "7": ("RHEL / CentOS 7 family", "2024-06-30", "day"),
        "8": ("RHEL 8 family", "2029-05-31", "day"),
        "9": ("RHEL 9 family", "2032-05-31", "day"),
        "10": ("RHEL 10 family", "2035-05-31", "day"),
    }),
]

# Products matched against installed-software display names. The pattern must be
# specific enough that a match is not a guess; a name that matches nothing is
# not evaluated at all (it does not become "supported").
_PRODUCTS: List[Tuple[str, "re.Pattern[str]", str, str, str]] = [
    ("Microsoft Office 2013", re.compile(r"\bmicrosoft office\b.*\b2013\b", re.I), "2023-04-11", "day", "Microsoft Office lifecycle"),
    ("Microsoft Office 2016", re.compile(r"\bmicrosoft office\b.*\b2016\b", re.I), "2025-10-14", "day", "Microsoft Office lifecycle"),
    ("Microsoft Office 2019", re.compile(r"\bmicrosoft office\b.*\b2019\b", re.I), "2025-10-14", "day", "Microsoft Office lifecycle"),
    ("Adobe Flash Player", re.compile(r"\badobe flash player\b", re.I), "2020-12-31", "day", "Adobe end-of-life announcement"),
    ("Internet Explorer 11", re.compile(r"\binternet explorer\b.*\b11\b", re.I), "2022-06-15", "day", "Microsoft Internet Explorer lifecycle"),
    ("Python 3.8", re.compile(r"^python 3\.8\.\d+", re.I), "2024-10-07", "day", "Python release schedule"),
    ("Python 3.9", re.compile(r"^python 3\.9\.\d+", re.I), "2025-10-31", "day", "Python release schedule"),
    ("Python 3.10", re.compile(r"^python 3\.10\.\d+", re.I), "2026-10-31", "day", "Python release schedule"),
]


# Verified entries from the signed data file (endpointops_eol_signed), consulted
# before the built-in products. Replaced as one tuple so a reader never sees a
# half-built table. Empty means the built-in table answers alone.
_OVERLAY: Tuple[str, Tuple[Dict[str, Any], ...]] = ("", ())


def set_overlay(as_of: str, products: List[Dict[str, Any]]) -> None:
    """Install verified signed-file products, or clear them with an empty list."""
    global _OVERLAY
    _OVERLAY = (as_of, tuple(products)) if products else ("", ())


def overlay_as_of() -> str:
    return _OVERLAY[0]


def table_age_days(today: Optional[_dt.date] = None) -> int:
    today = today or _dt.datetime.now(_dt.timezone.utc).date()
    as_of = max(_OVERLAY[0], AS_OF)
    return (today - _d(as_of)).days


def _status(end: _dt.date, today: _dt.date) -> str:
    return END_OF_LIFE if end < today else SUPPORTED


def _result(status: str, name: str = "", end: Optional[str] = None, source: str = "", precision: str = "day", note: str = "") -> Dict[str, Any]:
    return {"Status": status, "Name": name, "EndOfLife": end or "", "Source": source, "Precision": precision, "Note": note}


def _build_number(record: Dict[str, Any]) -> Optional[int]:
    raw = str(record.get("WindowsBuildNumber") or "").strip()
    if not raw:
        # Some reports carry only a dotted version such as 10.0.19045.
        match = re.search(r"\b\d+\.\d+\.(\d{4,6})\b", str(record.get("WindowsBuild") or ""))
        raw = match.group(1) if match else ""
    try:
        return int(raw)
    except ValueError:
        return None


def os_status(record: Dict[str, Any], today: Optional[_dt.date] = None) -> Dict[str, Any]:
    """The end-of-life answer for one endpoint record's operating system."""
    today = today or _dt.datetime.now(_dt.timezone.utc).date()
    platform = str(record.get("Platform") or "").strip().lower()
    os_text = str(record.get("OS") or "").strip()
    os_lower = os_text.lower()

    if platform.startswith("win") or "windows" in os_lower:
        build = _build_number(record)
        if build is None:
            return _result(UNKNOWN, os_text, note="No Windows build number was reported.")
        if "server" in os_lower:
            entry = _WINDOWS_SERVER.get(build)
            if not entry:
                return _result(UNKNOWN, os_text, note=f"Windows Server build {build} is not in this table.")
            name, end = entry
            return _result(_status(_d(end), today), name, end, _SERVER_SOURCE)
        if "ltsc" in os_lower or "ltsb" in os_lower:
            entry = _WINDOWS_LTSC.get(build)
            if entry:
                name, end = entry
                return _result(_status(_d(end), today), name, end, _WINDOWS_SOURCE)
            return _result(UNKNOWN, os_text, note=f"Long-term servicing build {build} is not in this table.")
        entry = _WINDOWS_CLIENT.get(build)
        if not entry:
            return _result(UNKNOWN, os_text, note=f"Windows build {build} is not in this table.")
        name, home_pro, ent_edu = entry
        # The reported caption names the edition. Enterprise and Education are
        # supported longer than Home and Pro for the same build; when the edition
        # is not reported the earlier date is used and the answer says so.
        if re.search(r"\b(enterprise|education)\b", os_lower):
            return _result(_status(_d(ent_edu), today), name, ent_edu, _WINDOWS_SOURCE, note="Enterprise and Education edition.")
        if re.search(r"\b(home|pro|professional)\b", os_lower):
            return _result(_status(_d(home_pro), today), name, home_pro, _WINDOWS_SOURCE, note="Home and Pro edition.")
        note = "Edition not reported, so the Home and Pro date is used. Enterprise and Education editions are supported longer."
        return _result(_status(_d(home_pro), today), name, home_pro, _WINDOWS_SOURCE, note=note)

    if platform.startswith("lin") or any(token in os_lower for token in ("ubuntu", "debian", "red hat", "rhel", "rocky", "almalinux", "centos")):
        for family, pattern, releases in _LINUX:
            match = pattern.search(os_text)
            if not match:
                continue
            release = match.group(1)
            entry = releases.get(release)
            if not entry:
                return _result(UNKNOWN, os_text, note=f"{family} release {release} is not in this table.")
            name, end, precision = entry
            note = "The vendor gives this date as a month." if precision == "month" else ""
            return _result(_status(_d(end), today), name, end, f"{family} release schedule", precision, note)
        return _result(UNKNOWN, os_text, note="This Linux distribution is not in this table.")

    if platform.startswith("mac") or platform.startswith("darwin") or "macos" in os_lower:
        return _result(UNKNOWN, os_text, note="Apple publishes no support end dates, so none is reported.")

    return _result(UNKNOWN, os_text, note="Operating system not recognised.")


def product_status(display_name: str, today: Optional[_dt.date] = None) -> Optional[Dict[str, Any]]:
    """The answer for one installed-software display name, or None when the name
    matches no entry (it is then not evaluated, never reported as supported)."""
    today = today or _dt.datetime.now(_dt.timezone.utc).date()
    text = str(display_name or "").strip()
    if not text or len(text) > 300:
        return None
    for entry in _OVERLAY[1]:
        if entry["Pattern"].search(text):
            return _result(_status(_d(entry["EndOfLife"]), today), entry["Name"], entry["EndOfLife"], entry["Source"], entry["Precision"])
    for name, pattern, end, precision, source in _PRODUCTS:
        if pattern.search(text):
            return _result(_status(_d(end), today), name, end, source, precision)
    return None
