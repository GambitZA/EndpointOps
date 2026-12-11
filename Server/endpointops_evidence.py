"""Framework evidence: a deterministic mapping from what EndpointOps measures to
the controls in a published framework, with an explicit list of what it does not
measure.

This is configuration evidence, not an assessment. The module never says an
organisation "complies" with, "meets" or "is certified against" anything: a
control is reported as Evidenced, Partly evidenced, Gaps found, or Not evidenced
by EndpointOps, and the report states that deciding compliance needs an assessor
and the controls this tool cannot see. A control with no data behind it is Not
evidenced, never Evidenced.

The module is pure: it takes endpoint records, a few server facts and a clock, so
it needs no server. Operating-system support comes from the
end-of-life table (``endpointops_eol_data``), so it inherits that table's own
"unknown is not supported" rule.
"""
from __future__ import annotations

import datetime as _dt
from typing import Any, Callable, Dict, List, Optional

import endpointops_eol_data as eol

EVIDENCED = "Evidenced"
PARTLY = "Partly evidenced"
GAPS = "Gaps found"
NOT_EVIDENCED = "Not evidenced by EndpointOps"

# An endpoint that has not checked in for longer than this is not "reporting".
REPORTING_WINDOW_DAYS = 14

_PASS = {"PASS", "PASSED", "OK", "TRUE", "YES", "COMPLIANT", "INSTALLED", "ENABLED", "PROTECTED"}
_FAIL = {"FAIL", "FAILED", "FALSE", "NO", "NONCOMPLIANT", "NON-COMPLIANT", "MISSING", "ERROR", "DISABLED", "UNPROTECTED", "NOT INSTALLED"}

DISCLAIMER = (
    "This document is evidence of configuration state collected by EndpointOps. It is not an assessment of, "
    "or a certificate for, any framework or law. Whether an organisation meets a framework is for a qualified "
    "assessor to decide, and several controls below are ones this tool cannot see at all; those are listed as "
    "not evidenced rather than left out."
)


def _status(value: Any) -> str:
    text = str(value if value is not None else "").strip().upper()
    if text in _PASS:
        return "pass"
    if text in _FAIL:
        return "fail"
    return "unknown"


def _parse(value: Any) -> Optional[_dt.datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = _dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=_dt.timezone.utc)


def reporting_records(records: List[Dict[str, Any]], now: _dt.datetime) -> List[Dict[str, Any]]:
    """Records that have checked in within the reporting window. An endpoint that
    went quiet is not evidence of anything, so it is excluded from every ratio
    rather than counted as a pass or a failure."""
    out = []
    for record in records:
        if not isinstance(record, dict):
            continue
        seen = _parse(record.get("LastRun") or record.get("LastCheckIn"))
        if seen is not None and (now - seen) <= _dt.timedelta(days=REPORTING_WINDOW_DAYS):
            out.append(record)
    return out


def _tally(records: List[Dict[str, Any]], read: Callable[[Dict[str, Any]], str]) -> Dict[str, int]:
    counts = {"pass": 0, "fail": 0, "unknown": 0}
    for record in records:
        counts[read(record)] += 1
    return counts


def _ratio_result(counts: Dict[str, int], total: int, what: str) -> Dict[str, Any]:
    if total == 0:
        return {"Status": NOT_EVIDENCED, "Detail": "No endpoint has reported in the last "
                f"{REPORTING_WINDOW_DAYS} days, so there is nothing to measure."}
    detail = f"{counts['pass']} of {total} reporting endpoints {what}; {counts['fail']} do not; {counts['unknown']} did not report this."
    if counts["fail"]:
        return {"Status": GAPS, "Detail": detail}
    if counts["unknown"]:
        return {"Status": PARTLY, "Detail": detail}
    return {"Status": EVIDENCED, "Detail": detail}


def _signal(key: str, what: str) -> Callable[[List[Dict[str, Any]], Dict[str, Any]], Dict[str, Any]]:
    def evaluate(reporting: List[Dict[str, Any]], facts: Dict[str, Any]) -> Dict[str, Any]:
        return _ratio_result(_tally(reporting, lambda r: _status(r.get(key))), len(reporting), what)
    return evaluate


def _disk_encryption(reporting: List[Dict[str, Any]], facts: Dict[str, Any]) -> Dict[str, Any]:
    def read(record: Dict[str, Any]) -> str:
        states = {_status(record.get("BitLocker")), _status(record.get("DiskEncryption"))}
        if "pass" in states:
            return "pass"
        return "fail" if "fail" in states else "unknown"
    return _ratio_result(_tally(reporting, read), len(reporting), "report disk encryption on")


def _anti_malware(reporting: List[Dict[str, Any]], facts: Dict[str, Any]) -> Dict[str, Any]:
    def read(record: Dict[str, Any]) -> str:
        value = record.get("EPPInstalled")
        if value is None or str(value).strip() == "":
            return "unknown"
        return _status(value)
    return _ratio_result(_tally(reporting, read), len(reporting), "have an endpoint protection product installed")


def _os_support(reporting: List[Dict[str, Any]], facts: Dict[str, Any]) -> Dict[str, Any]:
    today = (facts.get("Now") or _dt.datetime.now(_dt.timezone.utc)).date()

    def read(record: Dict[str, Any]) -> str:
        answer = eol.os_status(record, today)["Status"]
        return {eol.SUPPORTED: "pass", eol.END_OF_LIFE: "fail"}.get(answer, "unknown")
    result = _ratio_result(_tally(reporting, read), len(reporting), "run an operating system its vendor still supports")
    result["Detail"] += f" End-of-life table as of {eol.AS_OF}."
    return result


def _inventory(reporting: List[Dict[str, Any]], facts: Dict[str, Any]) -> Dict[str, Any]:
    total = facts.get("TotalEndpoints", len(reporting))
    if not reporting:
        return {"Status": NOT_EVIDENCED, "Detail": "No endpoint has reported recently."}
    stale = max(0, int(total) - len(reporting))
    detail = f"{len(reporting)} endpoints reported in the last {REPORTING_WINDOW_DAYS} days; {stale} enrolled endpoints have not."
    return {"Status": PARTLY if stale else EVIDENCED, "Detail": detail}


def _software_inventory(reporting: List[Dict[str, Any]], facts: Dict[str, Any]) -> Dict[str, Any]:
    def read(record: Dict[str, Any]) -> str:
        software = record.get("InstalledSoftware")
        return "pass" if isinstance(software, list) and software else "unknown"
    return _ratio_result(_tally(reporting, read), len(reporting), "report an installed-software list")


def _fact(key: str, true_detail: str, false_detail: str) -> Callable[[List[Dict[str, Any]], Dict[str, Any]], Dict[str, Any]]:
    def evaluate(reporting: List[Dict[str, Any]], facts: Dict[str, Any]) -> Dict[str, Any]:
        value = facts.get(key)
        if value is None:
            return {"Status": NOT_EVIDENCED, "Detail": "This server setting could not be read."}
        return {"Status": EVIDENCED if value else GAPS, "Detail": true_detail if value else false_detail}
    return evaluate


def _not_measured(reason: str) -> Callable[[List[Dict[str, Any]], Dict[str, Any]], Dict[str, Any]]:
    def evaluate(reporting: List[Dict[str, Any]], facts: Dict[str, Any]) -> Dict[str, Any]:
        return {"Status": NOT_EVIDENCED, "Detail": reason}
    return evaluate


_CONSOLE_MFA = _fact("ConsoleAuthentication", "Sign-in to this console is required (multi-factor for local accounts). This covers the management console only, not the endpoints' own logins.",
                     "Sign-in to this console is switched off.")
_STEP_UP = _fact("StepUpForDestructive", "Destructive console actions need a fresh authenticator code.", "Destructive console actions do not need a fresh authenticator code.")
_LOG_FORWARDING = _fact("LogForwarding", "Audit events are forwarded off this server.", "Audit events are not forwarded off this server.")
_BACKUPS = _fact("ScheduledBackups", "Scheduled, passphrase-protected backups of this server are switched on. This does not show that a restore has been tested.",
                 "Scheduled backups of this server are switched off.")
_SIGNED_UPDATES = _fact("SignedAgentUpdates", "Agent updates must carry a valid offline signature.", "Agent updates are not required to be signed.")

# framework id -> (title, scope note, controls). A control is
# (id, title, evaluate-or-None). A None evaluator is listed as not measured, with its reason.
FRAMEWORKS: Dict[str, Dict[str, Any]] = {
    "essential8": {
        "Title": "ASD Essential Eight (configuration signals)",
        "Scope": "Maps the strategies EndpointOps can see. It does not assign a maturity level.",
        "Controls": [
            ("E8-OS", "Patch operating systems", _os_support),
            ("E8-APP", "Patch applications", _not_measured("Application patch levels are reported on the Vulnerabilities page, not in this fleet summary.")),
            ("E8-MFA", "Multi-factor authentication", _CONSOLE_MFA),
            ("E8-BACKUP", "Regular backups", _BACKUPS),
            ("E8-ADMIN", "Restrict administrative privileges", _not_measured("Local administrator membership is checked by a LocalAdmin.Audit Conform policy; its per-endpoint results are in Conform status, not here.")),
            ("E8-APPCTL", "Application control", _not_measured("EndpointOps does not read application-control policy.")),
            ("E8-MACRO", "Configure Microsoft Office macro settings", _not_measured("EndpointOps does not read Office macro settings.")),
            ("E8-HARDEN", "User application hardening", _not_measured("EndpointOps does not read browser or application hardening settings.")),
        ],
    },
    "cisig1": {
        "Title": "CIS Controls v8, Implementation Group 1 (configuration signals)",
        "Scope": "A subset of the safeguards EndpointOps can see.",
        "Controls": [
            ("CIS-1.1", "Establish and maintain a detailed enterprise asset inventory", _inventory),
            ("CIS-2.1", "Establish and maintain a software inventory", _software_inventory),
            ("CIS-3.6", "Encrypt data on end-user devices", _disk_encryption),
            ("CIS-4.1", "Establish and maintain a secure configuration process (Secure Boot signal only)", _signal("SecureBoot", "report Secure Boot on")),
            ("CIS-7.3", "Perform automated operating system patch management (vendor support signal only)", _os_support),
            ("CIS-8.2", "Collect audit logs", _LOG_FORWARDING),
            ("CIS-10.1", "Deploy and maintain anti-malware software", _anti_malware),
            ("CIS-11.2", "Perform automated backups", _BACKUPS),
            ("CIS-5.4", "Restrict administrator privileges to dedicated administrator accounts", _not_measured("Administrator membership is checked by a LocalAdmin.Audit Conform policy, not in this summary.")),
        ],
    },
    "popia": {
        "Title": "POPIA section 19: security measures (technical safeguards)",
        "Scope": "Technical safeguards only. Personal-information inventories, operator agreements and breach notification are outside what this tool measures.",
        "Controls": [
            ("POPIA-ENC", "Encryption of devices that may hold personal information", _disk_encryption),
            ("POPIA-MAL", "Protection against malicious software", _anti_malware),
            ("POPIA-PATCH", "Keeping systems on vendor-supported releases", _os_support),
            ("POPIA-ACCESS", "Access control to the management console", _CONSOLE_MFA),
            ("POPIA-STEPUP", "Extra authentication for destructive administrative actions", _STEP_UP),
            ("POPIA-LOG", "Audit logging kept off the server", _LOG_FORWARDING),
            ("POPIA-INTEGRITY", "Integrity of software delivered to endpoints", _SIGNED_UPDATES),
            ("POPIA-RECOVER", "Ability to restore after loss", _BACKUPS),
            ("POPIA-PII", "Register of where personal information is held", _not_measured("EndpointOps does not know where personal information is stored.")),
            ("POPIA-BREACH", "Breach notification procedure", _not_measured("A procedure is a document and a decision, not a configuration this tool can read.")),
        ],
    },
}


def framework_ids() -> List[str]:
    return sorted(FRAMEWORKS)


def build_evidence(framework: str, records: List[Dict[str, Any]], facts: Dict[str, Any], now: _dt.datetime) -> Dict[str, Any]:
    """The evidence report for one framework. Raises KeyError for an unknown id."""
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    spec = FRAMEWORKS[framework]
    all_records = [r for r in records if isinstance(r, dict)]
    reporting = reporting_records(all_records, now)
    facts = dict(facts or {})
    facts.setdefault("Now", now)
    facts.setdefault("TotalEndpoints", len(all_records))
    controls: List[Dict[str, Any]] = []
    for control_id, title, evaluate in spec["Controls"]:
        result = evaluate(reporting, facts)
        controls.append({"Id": control_id, "Title": title, "Status": result["Status"], "Detail": result["Detail"]})
    summary = {EVIDENCED: 0, PARTLY: 0, GAPS: 0, NOT_EVIDENCED: 0}
    for control in controls:
        summary[control["Status"]] += 1
    return {
        "Framework": framework,
        "Title": spec["Title"],
        "Scope": spec["Scope"],
        "GeneratedAt": now.replace(microsecond=0).isoformat(),
        "EndpointsEnrolled": len(all_records),
        "EndpointsReporting": len(reporting),
        "ReportingWindowDays": REPORTING_WINDOW_DAYS,
        "Controls": controls,
        "Summary": summary,
        "Disclaimer": DISCLAIMER,
    }
