"""Fleet findings and reports built from data the agents already send.

Three read-only views, all pure functions over already-collected facts so they
need no server or a clock:

    hardware findings   low disk free space and low battery health, against
                        thresholds the operator turns on
    local administrators  which accounts are local administrators across the
                        fleet, flagging any not on an optional expected list
    device age          an estimate from the BIOS release date, with a
                        "replace soon" state over a configurable age

What is and is not collected decides what these can say, and they say so:

    BIOS release date         collected (HardwareInventory.BiosReleaseDate)
    disk free space           NOT collected by any current agent
    battery health            NOT collected (only charge percent is)
    local administrators      only where a LocalAdmin.Audit Conform policy ran

A field nobody reports is never read as healthy. The result carries a coverage
count and, when the count is zero, a plain statement that this agent version
does not collect the field. Nothing here changes anything on an endpoint.
"""
from __future__ import annotations

import datetime as _dt
import fnmatch
import json
import re
from typing import Any, Dict, Iterable, List, Optional

SETTINGS_DOC = "fleet-report-settings"
MAX_ENTRIES = 200
MAX_TEXT = 128

DEFAULT_SETTINGS: Dict[str, Any] = {
    "Findings": {
        "DiskFree": {"Enabled": False, "MinFreePercent": 10, "MinFreeGb": 5},
        "Battery": {"Enabled": False, "MinHealthPercent": 60},
    },
    "LocalAdmins": {"Default": [], "Sites": []},
    "Lifecycle": {"ReplaceAfterYears": 5, "ApproachingMonths": 12},
}

NOT_COLLECTED = "Not collected by this agent version"


def _copy_defaults() -> Dict[str, Any]:
    return json.loads(json.dumps(DEFAULT_SETTINGS))


def _num(value: Any, name: str, low: float, high: float, integer: bool = True) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a number.") from None
    if number != number or number < low or number > high:
        raise ValueError(f"{name} must be between {low:g} and {high:g}.")
    return int(number) if integer else number


def _bool(value: Any, name: str) -> bool:
    if isinstance(value, bool):
        return value
    raise ValueError(f"{name} must be true or false.")


def _names(value: Any, name: str) -> List[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a list.")
    if len(value) > MAX_ENTRIES:
        raise ValueError(f"{name} has more than {MAX_ENTRIES} entries.")
    out: List[str] = []
    for item in value:
        text = str(item or "").strip()
        if not text:
            continue
        if len(text) > MAX_TEXT or re.search(r"[\x00-\x1f]", text):
            raise ValueError(f"{name} has an entry that is too long or has control characters.")
        if text.lower() not in [x.lower() for x in out]:
            out.append(text)
    return out


def validate_settings(raw: Any) -> Dict[str, Any]:
    """The settings with every field checked and filled in. Raises ValueError
    with a message that is safe to show an administrator. Unknown keys are
    dropped rather than stored."""
    out = _copy_defaults()
    if raw is None:
        return out
    if not isinstance(raw, dict):
        raise ValueError("Settings must be an object.")
    findings = raw.get("Findings")
    if isinstance(findings, dict):
        disk = findings.get("DiskFree")
        if isinstance(disk, dict):
            d = out["Findings"]["DiskFree"]
            if "Enabled" in disk:
                d["Enabled"] = _bool(disk["Enabled"], "Disk free-space findings")
            if "MinFreePercent" in disk:
                d["MinFreePercent"] = _num(disk["MinFreePercent"], "Minimum free space percent", 1, 90)
            if "MinFreeGb" in disk:
                d["MinFreeGb"] = _num(disk["MinFreeGb"], "Minimum free space in GB", 0, 100000)
        bat = findings.get("Battery")
        if isinstance(bat, dict):
            b = out["Findings"]["Battery"]
            if "Enabled" in bat:
                b["Enabled"] = _bool(bat["Enabled"], "Battery health findings")
            if "MinHealthPercent" in bat:
                b["MinHealthPercent"] = _num(bat["MinHealthPercent"], "Minimum battery health percent", 1, 99)
    admins = raw.get("LocalAdmins")
    if isinstance(admins, dict):
        out["LocalAdmins"]["Default"] = _names(admins.get("Default"), "Expected administrators")
        sites = admins.get("Sites")
        if sites is not None:
            if not isinstance(sites, list):
                raise ValueError("Sites must be a list.")
            if len(sites) > 50:
                raise ValueError("There are more than 50 sites.")
            seen: List[str] = []
            for site in sites:
                if not isinstance(site, dict):
                    raise ValueError("Each site must be an object.")
                name = str(site.get("Name") or "").strip()
                if not name or len(name) > 64:
                    raise ValueError("Each site needs a name of up to 64 characters.")
                if name.lower() in seen:
                    raise ValueError(f"The site name {name} is used twice.")
                seen.append(name.lower())
                match = _names(site.get("Match"), f"Site {name} computer names")
                if not match:
                    raise ValueError(f"Site {name} needs at least one computer name pattern, for example HQ-*.")
                out["LocalAdmins"]["Sites"].append({"Name": name, "Match": match, "Expected": _names(site.get("Expected"), f"Site {name} expected administrators")})
    life = raw.get("Lifecycle")
    if isinstance(life, dict):
        if "ReplaceAfterYears" in life:
            out["Lifecycle"]["ReplaceAfterYears"] = _num(life["ReplaceAfterYears"], "Replace after (years)", 1, 20, integer=False)
        if "ApproachingMonths" in life:
            out["Lifecycle"]["ApproachingMonths"] = _num(life["ApproachingMonths"], "Warn this many months before", 0, 60)
    return out


def _host(record: Dict[str, Any]) -> str:
    return str(record.get("Endpoint") or record.get("Hostname") or record.get("ComputerName") or "").strip()


def _hardware(record: Dict[str, Any]) -> Dict[str, Any]:
    hw = record.get("HardwareInventory")
    return hw if isinstance(hw, dict) else {}


def _int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# ----------------------------------------------------------------- findings
def hardware_findings(records: Iterable[Dict[str, Any]], settings: Dict[str, Any]) -> Dict[str, Any]:
    """Disk free-space and battery-health findings.

    Each check reports its own state: off, not-collected (no endpoint reports the
    field), or evaluated, with how many endpoints it could be evaluated on. An
    endpoint that does not report the field is counted in coverage, never judged."""
    records = list(records)
    conf = settings.get("Findings", {})
    disk_cfg, bat_cfg = conf.get("DiskFree", {}), conf.get("Battery", {})
    findings: List[Dict[str, Any]] = []
    disk_seen = bat_seen = 0

    for rec in records:
        hw, host = _hardware(rec), _host(rec)
        if disk_cfg.get("Enabled"):
            reported = False
            for disk in hw.get("Disks") or []:
                if not isinstance(disk, dict):
                    continue
                free, size = _int(disk.get("FreeBytes")), _int(disk.get("CapacityBytes") or disk.get("SizeBytes"))
                if free is None or not size or size <= 0 or free < 0 or free > size:
                    continue
                reported = True
                pct = free * 100.0 / size
                gb = free / (1024 ** 3)
                if pct < disk_cfg["MinFreePercent"] or gb < disk_cfg["MinFreeGb"]:
                    label = str(disk.get("Model") or "a disk")
                    findings.append({
                        "Endpoint": host, "Kind": "disk-free", "Severity": "warning" if pct >= disk_cfg["MinFreePercent"] / 2 else "critical",
                        "Title": f"{host}: low free space on {label}",
                        "Detail": f"{gb:.1f} GB free of {size / (1024 ** 3):.0f} GB ({pct:.0f}%). The limit is {disk_cfg['MinFreePercent']}% and {disk_cfg['MinFreeGb']} GB.",
                        "Cause": "The disk is close to full, so updates, logs and user files can start failing.",
                        "NextAction": "Free space on the disk or add storage, then wait for the next check-in. Raise or lower the limits under Reports, Disk and battery findings.",
                        "Value": round(pct, 1)})
            if reported:
                disk_seen += 1
        if bat_cfg.get("Enabled") and hw.get("BatteryPresent") is not False:
            design, full = _int(hw.get("BatteryDesignCapacityMwh")), _int(hw.get("BatteryFullChargeCapacityMwh"))
            health = _int(hw.get("BatteryHealthPercent"))
            if health is None and design and full is not None and design > 0 and full >= 0:
                health = int(round(min(full, design) * 100.0 / design))
            if health is not None and 0 <= health <= 100:
                bat_seen += 1
                if health < bat_cfg["MinHealthPercent"]:
                    findings.append({
                        "Endpoint": host, "Kind": "battery-health", "Severity": "warning",
                        "Title": f"{host}: battery is worn",
                        "Detail": f"The battery holds {health}% of its original capacity. The limit is {bat_cfg['MinHealthPercent']}%.",
                        "Cause": "Batteries lose capacity with age and charge cycles, so runtime on battery is shorter than it was.",
                        "NextAction": "Plan a battery replacement for this device, or move it to a role that stays plugged in.",
                        "Value": health})

    total = len(records)

    def state(enabled: bool, seen: int) -> str:
        if not enabled:
            return "off"
        if total == 0:
            return "no-endpoints"
        return "evaluated" if seen else "not-collected"

    checks = {
        "DiskFree": {"State": state(bool(disk_cfg.get("Enabled")), disk_seen), "Evaluated": disk_seen, "Total": total},
        "Battery": {"State": state(bool(bat_cfg.get("Enabled")), bat_seen), "Evaluated": bat_seen, "Total": total},
    }
    for check in checks.values():
        if check["State"] == "not-collected":
            check["Message"] = (NOT_COLLECTED + ". No endpoint reported this value, so nothing was judged. "
                                "It will start to appear when endpoints run an agent version that sends it.")
        elif check["State"] == "evaluated" and check["Evaluated"] < total:
            check["Message"] = f"{total - check['Evaluated']} of {total} endpoints did not report this value and were not judged."
    findings.sort(key=lambda f: (f["Severity"] != "critical", f["Value"], f["Endpoint"].lower()))
    return {"Findings": findings, "Checks": checks}


# ---------------------------------------------------------- local administrators
_EXTRAS_RE = re.compile(r"not in the allowed list:\s*(.*?)\.\s+This capability only reports", re.S)


def _admin_state(run: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The accounts one LocalAdmin.Audit run reveals: {Members, Complete}. A run
    that failed on unexpected accounts names only those, so it is Complete=False."""
    for key in ("after_state_json", "before_state_json"):
        try:
            state = json.loads(run.get(key) or "null")
        except (TypeError, ValueError):
            state = None
        if isinstance(state, dict) and isinstance(state.get("Members"), list):
            return {"Members": [str(m) for m in state["Members"] if str(m).strip()], "Complete": True}
    match = _EXTRAS_RE.search(str(run.get("last_error") or ""))
    if match:
        return {"Members": [x.strip() for x in match.group(1).split(",") if x.strip()], "Complete": False}
    return None


def _is_expected(account: str, expected: List[str]) -> bool:
    low = account.lower()
    for entry in expected:
        e = entry.lower()
        if e == low:
            return True
        if "\\" not in e and "\\" in low and low.rsplit("\\", 1)[1] == e:
            return True
    return False


def expected_for(host: str, settings: Dict[str, Any]) -> Optional[List[str]]:
    """The expected-administrators list for one computer: the first site whose
    pattern matches, else the default. None means no list applies, so nothing is
    flagged."""
    admins = settings.get("LocalAdmins", {})
    for site in admins.get("Sites", []):
        if any(fnmatch.fnmatchcase(host.lower(), p.lower()) for p in site.get("Match", [])):
            return list(site.get("Expected", []))
    default = admins.get("Default", [])
    return list(default) if default else None


def local_admin_report(runs: Iterable[Dict[str, Any]], endpoints: Iterable[str], settings: Dict[str, Any]) -> Dict[str, Any]:
    """Ranked local administrators across the fleet.

    `runs` holds the latest LocalAdmin.Audit remediation run per endpoint (with
    an `endpoint_identity`); `endpoints` is every endpoint name, so coverage can
    be stated. An endpoint without a usable run is listed as not reporting."""
    names = [str(n) for n in endpoints]
    accounts: Dict[str, Dict[str, Any]] = {}
    covered: List[str] = []
    partial: List[str] = []
    for run in runs:
        host = str(run.get("endpoint_identity") or "").strip()
        state = _admin_state(run)
        if not host or state is None:
            continue
        covered.append(host)
        if not state["Complete"]:
            partial.append(host)
        expected = expected_for(host, settings)
        for account in state["Members"]:
            row = accounts.setdefault(account.lower(), {"Account": account, "Endpoints": [], "UnexpectedOn": []})
            row["Endpoints"].append(host)
            if expected is not None and not _is_expected(account, expected):
                row["UnexpectedOn"].append(host)
    ranked = list(accounts.values())
    ranked.sort(key=lambda r: (not r["UnexpectedOn"], -len(r["Endpoints"]), r["Account"].lower()))
    for row in ranked:
        row["Count"] = len(row["Endpoints"])
        row["Flagged"] = bool(row["UnexpectedOn"])
        row["Endpoints"].sort(key=str.lower)
        row["UnexpectedOn"].sort(key=str.lower)
    any_list = bool(settings.get("LocalAdmins", {}).get("Default") or settings.get("LocalAdmins", {}).get("Sites"))
    covered_set = {c.lower() for c in covered}
    result: Dict[str, Any] = {
        "Accounts": ranked,
        "ExpectedConfigured": any_list,
        "Coverage": {"Reporting": len(covered_set), "Total": len(names), "PartialOn": sorted(partial, key=str.lower),
                     "NotReporting": sorted([n for n in names if n.lower() not in covered_set], key=str.lower)},
        "State": "ok" if covered_set else "not-collected",
    }
    if not covered_set:
        total = len(names)
        result["Message"] = ((f"{total} endpoint{'s are' if total != 1 else ' is'} checking in, but none has run a local administrator audit, so this list is empty. " if total else "")
                             + "Local administrators are collected only by a Conform policy that uses the local administrator audit (LocalAdmin.Audit), which runs on Windows endpoints "
                             "with a Conform licence and only ever reports. Create that policy to start collecting.")
    return result


# ------------------------------------------------------------------- lifecycle
_VIRTUAL = ("vmware", "qemu", "virtualbox", "innotek", "xen", "parallels", "bochs", "kvm", "hyper-v", "virtual machine", "amazon ec2", "google compute")


def parse_bios_date(value: Any) -> Optional[_dt.date]:
    text = str(value or "").strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y", "%d/%m/%Y", "%Y%m%d"):
        try:
            return _dt.datetime.strptime(text[:10] if fmt != "%Y%m%d" else text[:8], fmt).date()
        except ValueError:
            continue
    return None


def _add_months(day: _dt.date, months: int) -> _dt.date:
    index = day.year * 12 + day.month - 1 + months
    year, month = divmod(index, 12)
    month += 1
    last = [31, 29 if year % 4 == 0 and (year % 100 or year % 400 == 0) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1]
    return _dt.date(year, month, min(day.day, last))


def lifecycle_report(records: Iterable[Dict[str, Any]], settings: Dict[str, Any], today: Optional[_dt.date] = None) -> Dict[str, Any]:
    """Device age from the BIOS release date. States: replace-soon, approaching,
    ok, virtual, not-reported, unreadable. The BIOS date is an estimate of build
    date: a firmware update can make a device look newer than it is."""
    today = today or _dt.datetime.now(_dt.timezone.utc).date()
    life = settings.get("Lifecycle", {})
    years = float(life.get("ReplaceAfterYears", 5))
    approach = int(life.get("ApproachingMonths", 12))
    whole = int(years)
    due_offset = _dt.timedelta(days=round((years - whole) * 365.25))
    items: List[Dict[str, Any]] = []
    for rec in records:
        hw, host = _hardware(rec), _host(rec)
        maker = str(hw.get("Manufacturer") or rec.get("HardwareManufacturer") or "")
        model = str(hw.get("Model") or rec.get("HardwareModel") or "")
        raw = hw.get("BiosReleaseDate") or rec.get("HardwareBiosReleaseDate")
        row: Dict[str, Any] = {"Endpoint": host, "Manufacturer": maker, "Model": model, "BiosDate": str(raw or ""), "AgeYears": None, "ReplaceBy": "", "State": "not-reported"}
        if any(v in (maker + " " + model).lower() for v in _VIRTUAL):
            row["State"] = "virtual"
            row["NextAction"] = "A virtual machine has no hardware age. Nothing to replace."
        elif not str(raw or "").strip():
            row["NextAction"] = "This endpoint has not reported a BIOS date. Turn on hardware inventory (HardwareInventory) so it can be estimated."
        else:
            date = parse_bios_date(raw)
            if date is None or date > today or date.year < 1995:
                row["State"] = "unreadable"
                row["NextAction"] = "The BIOS date is not a usable date, so the age cannot be estimated. Check the device in its firmware setup."
            else:
                age = (today - date).days / 365.25
                due = _add_months(date, whole * 12) + due_offset
                row["AgeYears"] = round(age, 1)
                row["ReplaceBy"] = due.isoformat()
                if today >= due:
                    row["State"] = "replace-soon"
                    row["NextAction"] = "Plan a replacement. Check warranty and condition first: the BIOS date is an estimate."
                elif today >= _add_months(due, -approach):
                    row["State"] = "approaching"
                    row["NextAction"] = "Add it to next year's replacement budget."
                else:
                    row["State"] = "ok"
                    row["NextAction"] = ""
        items.append(row)
    order = {"replace-soon": 0, "approaching": 1, "ok": 2, "unreadable": 3, "not-reported": 4, "virtual": 5}
    items.sort(key=lambda r: (order[r["State"]], -(r["AgeYears"] or 0), r["Endpoint"].lower()))
    counts = {k: 0 for k in order}
    for row in items:
        counts[row["State"]] += 1
    return {"Items": items, "Counts": counts, "ReplaceAfterYears": years, "ApproachingMonths": approach, "Total": len(items),
            "Note": "Age is estimated from the BIOS release date. A firmware update can make a device look newer than it is."}
