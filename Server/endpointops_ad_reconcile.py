"""Active Directory computer objects, reconciled against enrolled endpoints.

Pure functions only: parsing ``ldapsearch`` LDIF output, deciding which AD
objects to ignore, and comparing what is left with the endpoint inventory. The
server module runs the actual query (through the same ``ldapsearch`` command and
bind settings the console's LDAP sign-in already uses) and passes the text here.

The result is a set of hints, not a verdict. AD is full of stale objects, and
``lastLogonTimestamp`` is only replicated about every 14 days, so a machine that
logged on yesterday can still show a date up to two weeks old. The reconciliation
says so wherever it reports an age, and a hostname match is by short name only.

Every ignored OU carries a reason and an expiry. An expired ignore stops
ignoring, so an exclusion cannot quietly become permanent.
"""
from __future__ import annotations

import base64
import datetime as _dt
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

# userAccountControl flag: the account is disabled.
UAC_ACCOUNTDISABLE = 0x2
# lastLogonTimestamp is a Windows FILETIME: 100 ns ticks since 1601-01-01 UTC.
_FILETIME_EPOCH = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc)
LAST_LOGON_LAG_NOTE = (
    "lastLogonTimestamp is replicated only about every 14 days, so an age shown here can be up to two weeks out of date."
)
MAX_IGNORE_RULES = 100
MAX_IGNORE_DAYS = 365 * 2

ATTRIBUTES = ["sAMAccountName", "cn", "dnsHostName", "operatingSystem", "userAccountControl", "lastLogonTimestamp", "whenCreated"]
COMPUTER_FILTER = "(&(objectCategory=computer)(objectClass=computer))"

_DN_ALLOWED = re.compile(r"^[^\x00-\x1f\x7f]{1,500}$")


def parse_ldif(text: str) -> List[Dict[str, Any]]:
    """Entries from ``ldapsearch -LLL`` output: ``{"dn": str, "attrs": {lowercase name: [values]}}``.

    Handles folded lines (a continuation starts with one space), base64 values
    (``name:: value``), and blank-line separated entries. Anything it cannot read
    is skipped rather than raising: a malformed entry must not discard the rest."""
    entries: List[Dict[str, Any]] = []
    logical: List[str] = []
    for raw in str(text or "").splitlines():
        if raw.startswith(" ") and logical:
            logical[-1] += raw[1:]
        else:
            logical.append(raw)
    current: Optional[Dict[str, Any]] = None
    for line in logical + [""]:
        if not line.strip():
            if current and current.get("dn"):
                entries.append(current)
            current = None
            continue
        if line.startswith("#"):
            continue
        if ":" not in line:
            continue
        name, _, rest = line.partition(":")
        value: str
        if rest.startswith(":"):
            try:
                value = base64.b64decode(rest[1:].strip(), validate=False).decode("utf-8", "replace")
            except Exception:
                continue
        else:
            value = rest.lstrip()
        name = name.strip().lower()
        if name == "dn":
            current = {"dn": value, "attrs": {}}
        elif current is not None:
            current["attrs"].setdefault(name, []).append(value)
    return entries


def _first(entry: Dict[str, Any], name: str) -> str:
    values = entry["attrs"].get(name.lower()) or [""]
    return str(values[0]).strip()


def _filetime_to_datetime(value: str) -> Optional[_dt.datetime]:
    try:
        ticks = int(str(value).strip())
    except ValueError:
        return None
    if ticks <= 0 or ticks >= 0x7FFFFFFFFFFFFFFF:
        return None  # 0 and the maximum both mean "never"
    try:
        return _FILETIME_EPOCH + _dt.timedelta(microseconds=ticks // 10)
    except OverflowError:
        return None


def normalise_dn(dn: str) -> str:
    """Case-folded DN with whitespace around separators removed, for suffix comparison."""
    return ",".join(part.strip() for part in str(dn or "").lower().split(","))


def computer_from_entry(entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """One AD computer object as a plain dict, or None when it has no usable name."""
    sam = _first(entry, "sAMAccountName").rstrip("$")
    name = (sam or _first(entry, "cn")).strip()
    if not name:
        return None
    try:
        uac = int(_first(entry, "userAccountControl") or "0")
    except ValueError:
        uac = 0
    parent = entry["dn"].split(",", 1)[1] if "," in entry["dn"] else ""
    last = _filetime_to_datetime(_first(entry, "lastLogonTimestamp"))
    return {
        "Name": name,
        "Key": name.split(".")[0].lower(),
        "DnsHostName": _first(entry, "dnsHostName"),
        "OperatingSystem": _first(entry, "operatingSystem"),
        "Enabled": not bool(uac & UAC_ACCOUNTDISABLE),
        "LastLogon": last.isoformat() if last else "",
        "Dn": entry["dn"],
        "Ou": parent,
    }


def validate_settings(raw: Any, today: Optional[_dt.date] = None) -> Dict[str, Any]:
    """Cleaned discovery settings. Raises ValueError with a message safe to show."""
    today = today or _dt.datetime.now(_dt.timezone.utc).date()
    if not isinstance(raw, dict):
        raise ValueError("Settings must be an object.")
    search_base = str(raw.get("SearchBase") or "").strip()
    if search_base and not _DN_ALLOWED.match(search_base):
        raise ValueError("SearchBase must be a distinguished name without control characters.")
    try:
        stale_days = int(raw.get("StaleDays", 90))
        max_objects = int(raw.get("MaxObjects", 5000))
    except (TypeError, ValueError):
        raise ValueError("StaleDays and MaxObjects must be whole numbers.") from None
    if not 1 <= stale_days <= 3650:
        raise ValueError("StaleDays must be between 1 and 3650.")
    if not 100 <= max_objects <= 50000:
        raise ValueError("MaxObjects must be between 100 and 50000.")
    rules_in = raw.get("IgnoredOUs") or []
    if not isinstance(rules_in, list):
        raise ValueError("IgnoredOUs must be a list.")
    if len(rules_in) > MAX_IGNORE_RULES:
        raise ValueError(f"At most {MAX_IGNORE_RULES} ignored OUs are allowed.")
    rules: List[Dict[str, str]] = []
    for index, rule in enumerate(rules_in, 1):
        if not isinstance(rule, dict):
            raise ValueError(f"Ignored OU {index} must be an object.")
        dn = str(rule.get("Dn") or "").strip()
        reason = str(rule.get("Reason") or "").strip()
        expires = str(rule.get("ExpiresOn") or "").strip()
        if not dn or not _DN_ALLOWED.match(dn):
            raise ValueError(f"Ignored OU {index} needs a distinguished name without control characters.")
        if not reason:
            raise ValueError(f"Ignored OU {index} ({dn}) needs a reason, so it can be reviewed later.")
        if len(reason) > 300:
            raise ValueError(f"Ignored OU {index} reason is longer than 300 characters.")
        if len(expires) != 10:
            raise ValueError(f"Ignored OU {index} ({dn}) needs an expiry date in the form YYYY-MM-DD.")
        try:
            when = _dt.date.fromisoformat(expires)
        except ValueError:
            raise ValueError(f"Ignored OU {index} ({dn}) has an expiry that is not a real date.") from None
        if when > today + _dt.timedelta(days=MAX_IGNORE_DAYS):
            raise ValueError(f"Ignored OU {index} ({dn}) expires more than two years away; an ignore that long is not being reviewed.")
        rules.append({"Dn": dn, "Reason": reason, "ExpiresOn": when.isoformat()})
    return {
        "Enabled": bool(raw.get("Enabled", False)),
        "SearchBase": search_base,
        "IgnoreDisabled": bool(raw.get("IgnoreDisabled", True)),
        "StaleDays": stale_days,
        "MaxObjects": max_objects,
        "IgnoredOUs": rules,
    }


def _active_rules(settings: Dict[str, Any], today: _dt.date) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    active, expired = [], []
    for rule in settings.get("IgnoredOUs") or []:
        try:
            when = _dt.date.fromisoformat(str(rule.get("ExpiresOn") or ""))
        except ValueError:
            expired.append(rule)  # an unreadable expiry never ignores anything
            continue
        (active if when >= today else expired).append(rule)
    return active, expired


def ou_ignored(dn: str, rules: Iterable[Dict[str, str]]) -> Optional[Dict[str, str]]:
    """The first rule whose DN is a suffix of the object's DN, on a DN boundary."""
    target = normalise_dn(dn)
    for rule in rules:
        suffix = normalise_dn(rule.get("Dn", ""))
        if suffix and (target == suffix or target.endswith("," + suffix)):
            return rule
    return None


def _endpoint_key(record: Dict[str, Any]) -> str:
    name = str(record.get("ComputerName") or record.get("Hostname") or record.get("Name") or record.get("Endpoint") or "").strip()
    return name.split(".")[0].lower()


def reconcile(computers: List[Dict[str, Any]], endpoints: List[Dict[str, Any]], settings: Dict[str, Any],
              now: _dt.datetime, truncated: bool = False) -> Dict[str, Any]:
    today = now.date()
    active_rules, expired_rules = _active_rules(settings, today)
    stale_after = _dt.timedelta(days=int(settings.get("StaleDays") or 90))

    endpoint_by_key: Dict[str, Dict[str, Any]] = {}
    for record in endpoints:
        if isinstance(record, dict):
            key = _endpoint_key(record)
            if key:
                endpoint_by_key.setdefault(key, record)

    ignored = {"Disabled": 0, "Ou": 0}
    in_ad_no_agent: List[Dict[str, Any]] = []
    matched_keys = set()
    both = 0
    seen_keys = set()
    for computer in computers:
        key = computer["Key"]
        seen_keys.add(key)
        if key in endpoint_by_key:
            both += 1
            matched_keys.add(key)
            continue
        if settings.get("IgnoreDisabled", True) and not computer["Enabled"]:
            ignored["Disabled"] += 1
            continue
        rule = ou_ignored(computer["Dn"], active_rules)
        if rule is not None:
            ignored["Ou"] += 1
            continue
        last = None
        if computer["LastLogon"]:
            try:
                last = _dt.datetime.fromisoformat(computer["LastLogon"])
            except ValueError:
                last = None
        stale = last is not None and (now - last) > stale_after
        in_ad_no_agent.append({**computer, "Stale": stale, "NeverLoggedOn": last is None})

    agent_not_in_ad: List[Dict[str, Any]] = []
    not_expected = 0
    for key, record in endpoint_by_key.items():
        if key in seen_keys:
            continue
        platform = str(record.get("Platform") or "").strip().lower()
        if platform and not platform.startswith("win"):
            not_expected += 1  # Linux and macOS endpoints are not normally domain-joined
            continue
        agent_not_in_ad.append({"Name": str(record.get("ComputerName") or record.get("Hostname") or key),
                                "Platform": str(record.get("Platform") or ""), "OS": str(record.get("OS") or "")})

    in_ad_no_agent.sort(key=lambda c: (c["Stale"], c["Name"].lower()))
    agent_not_in_ad.sort(key=lambda c: c["Name"].lower())
    return {
        "GeneratedAt": now.replace(microsecond=0).isoformat(),
        "Truncated": bool(truncated),
        "AdComputers": len(computers),
        "Both": both,
        "InAdNoAgent": in_ad_no_agent,
        "AgentNotInAd": agent_not_in_ad,
        "NonWindowsNotExpected": not_expected,
        "Ignored": ignored,
        "ExpiredIgnores": expired_rules,
        "Notes": [
            LAST_LOGON_LAG_NOTE,
            "Machines are matched by short host name only; two machines with the same short name in different domains would match each other.",
        ] + (["The directory returned more objects than the limit, so this list is incomplete. Raise MaxObjects or narrow the search base."] if truncated else []),
    }
