"""One-page report briefs: what each report says, before any drawing.

Every brief is a plain dict that the server's page writer turns into one A4 page:

    Headline    one sentence that gives the verdict, with a tone
    Numbers     exactly four figures, each with its change against the previous period
    Decisions   at most three items, each naming the cause, who or what is affected and where to fix it
    Sections    exceptions only: identical rows are collapsed and the rest is left to the CSV export
    Notes       oddities and confidence labels
    Disclaimer  optional closing line

The module is pure: it takes already-collected data and a clock and returns dicts.

Two rules run through it. "Not measured" is a gap in measurement and is never counted as a failure
or shown as healthy. And a quiet period says so in one line instead of printing empty tables.
"""
from __future__ import annotations

import datetime as _dt
import json
from typing import Any, Dict, Iterable, List, Optional, Tuple

import endpointops_health_insights as hi

MAX_DECISIONS = 3

SETTING_KEYS = {
    "PatchedTargetPercent": "ReportPatchedTargetPercent",
    "FixTargetDays": "ReportFixTargetDays",
    "MatterMinimumSeverity": "ReportMatterMinimumSeverity",
    "MatterNeedsExploit": "ReportMatterNeedsExploit",
}
DEFAULT_SETTINGS: Dict[str, Any] = {
    "PatchedTargetPercent": 95,
    "FixTargetDays": 14,
    "MatterMinimumSeverity": "High",
    "MatterNeedsExploit": True,
}
SEVERITIES = ("Critical", "High", "Medium", "Low")
_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

# One endpoint that accounts for this share of a week's fixes, or of the open findings that matter, is called out.
ODDITY_SHARE = 0.5
ODDITY_MIN_COUNT = 20
ODDITY_MIN_FINDINGS = 10


def _truthy(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value if value is not None else "").strip().lower()
    if text in {"true", "1", "yes", "on"}:
        return True
    if text in {"false", "0", "no", "off"}:
        return False
    return default


def report_settings(dashboard: Any) -> Dict[str, Any]:
    """The report settings from the Dashboard section, with an unusable value replaced by its default."""
    d = dashboard if isinstance(dashboard, dict) else {}
    out = dict(DEFAULT_SETTINGS)
    try:
        pct = int(d.get(SETTING_KEYS["PatchedTargetPercent"], out["PatchedTargetPercent"]))
        if 1 <= pct <= 100:
            out["PatchedTargetPercent"] = pct
    except (TypeError, ValueError):
        pass
    try:
        days = int(d.get(SETTING_KEYS["FixTargetDays"], out["FixTargetDays"]))
        if 1 <= days <= 365:
            out["FixTargetDays"] = days
    except (TypeError, ValueError):
        pass
    sev = str(d.get(SETTING_KEYS["MatterMinimumSeverity"], out["MatterMinimumSeverity"]) or "").strip().capitalize()
    if sev in SEVERITIES:
        out["MatterMinimumSeverity"] = sev
    out["MatterNeedsExploit"] = _truthy(d.get(SETTING_KEYS["MatterNeedsExploit"]), out["MatterNeedsExploit"])
    return out


def validate_report_settings(dashboard: Any) -> None:
    """Refuses, rather than quietly replaces, a report setting that cannot be used. Raises ValueError with a message safe to show."""
    if not isinstance(dashboard, dict):
        return
    key = "Dashboard." + SETTING_KEYS["PatchedTargetPercent"]
    raw = dashboard.get(SETTING_KEYS["PatchedTargetPercent"])
    if raw is not None:
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or int(raw) != raw or not 1 <= int(raw) <= 100:
            raise ValueError(f"{key} must be a whole number from 1 to 100 (the share of endpoints that should have nothing that matters open).")
    key = "Dashboard." + SETTING_KEYS["FixTargetDays"]
    raw = dashboard.get(SETTING_KEYS["FixTargetDays"])
    if raw is not None:
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or int(raw) != raw or not 1 <= int(raw) <= 365:
            raise ValueError(f"{key} must be a whole number of days from 1 to 365.")
    key = "Dashboard." + SETTING_KEYS["MatterMinimumSeverity"]
    raw = dashboard.get(SETTING_KEYS["MatterMinimumSeverity"])
    if raw is not None and str(raw).strip().capitalize() not in SEVERITIES:
        raise ValueError(f"{key} must be one of: {', '.join(SEVERITIES)}.")
    key = "Dashboard." + SETTING_KEYS["MatterNeedsExploit"]
    raw = dashboard.get(SETTING_KEYS["MatterNeedsExploit"])
    if raw is not None and not isinstance(raw, bool):
        raise ValueError(f"{key} must be true or false.")


def _plural(n: int, one: str, many: Optional[str] = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _date(now: _dt.datetime) -> str:
    return f"{now.day} {now.strftime('%b %Y')}"


def _parse(value: Any) -> Optional[_dt.datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = _dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=_dt.timezone.utc)


def _name(record: Dict[str, Any]) -> str:
    return str(record.get("Endpoint") or record.get("ComputerName") or record.get("Hostname") or "Unnamed endpoint").strip()


def _list_names(names: List[str], total: int, limit: int = 3) -> str:
    shown = names[:limit]
    rest = max(0, total - len(shown))
    if not shown:
        return _plural(total, "endpoint")
    if rest:
        return ", ".join(shown) + f" and {rest} more"
    return ", ".join(shown[:-1]) + (" and " if len(shown) > 1 else "") + shown[-1]


def _num(label: str, value: Any, change: str, tone: str = "mute") -> Dict[str, Any]:
    return {"Label": label, "Value": str(value), "Change": change, "Tone": tone}


def _move(now_value: float, before: Optional[float], unit: str, up_is_good: Optional[bool], earlier: str = "") -> Tuple[str, str]:
    """('up 3 points from 91%', tone). No earlier figure is said in words and never drawn as no change."""
    if before is None:
        return "No earlier figure to compare with", "mute"
    diff = round(now_value - before, 1)
    if diff == 0:
        return f"Unchanged{earlier}", "mute"
    word = "up" if diff > 0 else "down"
    amount = abs(diff)
    amount_text = str(int(amount)) if float(amount).is_integer() else str(amount)
    text = f"{word.capitalize()} {amount_text}{unit} on the previous period{earlier}"
    if up_is_good is None:
        return text, "mute"
    good = (diff > 0) == up_is_good
    return text, "good" if good else "warn"


def _brief(kind: str, title: str, period: str, now: _dt.datetime, headline: str, tone: str, numbers: List[Dict[str, Any]],
           decisions: List[Dict[str, str]], sections: List[Dict[str, Any]], notes: List[str], disclaimer: str = "") -> Dict[str, Any]:
    return {"Kind": kind, "Title": title, "Period": period, "GeneratedAt": now.replace(microsecond=0).isoformat(),
            "Headline": {"Text": headline, "Tone": tone}, "Numbers": numbers[:4],
            "Decisions": decisions[:MAX_DECISIONS], "Sections": sections, "Notes": notes, "Disclaimer": disclaimer}


def _decision(title: str, cause: str, affected: str, fix: str, where: str = "") -> Dict[str, str]:
    return {"Title": title, "Cause": cause, "Affected": affected, "Fix": fix, "Where": where}


def _section(title: str, columns: List[Tuple[str, int]], rows: List[List[str]], empty: str, export: str = "", lines: int = 1) -> Dict[str, Any]:
    return {"Title": title, "Columns": [list(c) for c in columns], "Rows": rows, "Empty": empty, "ExportNote": export, "Lines": lines}


def _cause_decisions(causes: Dict[str, Any], total: int) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    for item in causes.get("Items") or []:
        count = int(item.get("Count") or 0)
        affected = f"{count} of {_plural(total, 'endpoint')}"
        names = item.get("Examples") or []
        if names:
            affected += ": " + _list_names(list(names), count)
        out.append(_decision(str(item.get("Cause") or ""), str(item.get("Why") or item.get("Cause") or ""), affected, str(item.get("NextAction") or ""), str(item.get("Where") or "")))
    return out


CHECKS = (("BitLocker", "Disk encryption"), ("SecureBoot", "Secure Boot"), ("RequiredSoftware", "Required software"))


def _measured(value: Any) -> bool:
    text = str(value if value is not None else "").strip().upper()
    return text in hi._PASS or text in hi._FAIL


def _unmeasured_note(records: List[Dict[str, Any]]) -> str:
    parts = []
    for key, label in CHECKS:
        n = sum(1 for r in records if not _measured(r.get(key)))
        if n:
            parts.append(f"{label} ({n})")
    if not parts:
        return ""
    return ("Not measured on some endpoints: " + ", ".join(parts) + ". That is a gap in measurement, not a failure: "
            "these are not counted as failing and not counted as passing.")


def _problems(record: Dict[str, Any]) -> List[str]:
    out = [f"{label} failing" if key != "RequiredSoftware" else "Required software missing" for key, label in CHECKS if hi._failing(record.get(key))]
    if str(record.get("Status") or "").strip().lower() == "failed":
        out.append("Last update run failed")
    if not out and str(record.get("Compliance") or "") == "Non-compliant":
        out.append("Non-compliant (open the endpoint for the failing check)")
    return out


def executive_brief(records: List[Dict[str, Any]], trend: Optional[Dict[str, Any]], now: _dt.datetime, totals: Optional[Dict[str, Any]] = None,
                    source: str = "") -> Dict[str, Any]:
    records = [r for r in records if isinstance(r, dict)]
    totals = totals or {}
    total = int(totals.get("Endpoints", len(records)) or 0)
    comp = int(totals.get("Compliant", sum(1 for r in records if str(r.get("Compliance")) == "Compliant")) or 0)
    non = int(totals.get("NonCompliant", sum(1 for r in records if str(r.get("Compliance")) == "Non-compliant")) or 0)
    failed = int(totals.get("Failed", sum(1 for r in records if str(r.get("Status")) == "Failed")) or 0)
    silent = sum(1 for r in records if hi._seen(r) is None or (now - hi._seen(r)).total_seconds() > 24 * 3600)
    pct = round(100.0 * comp / total, 1) if total else 0.0
    t = trend if isinstance(trend, dict) and trend.get("Known") else None
    period = "Fleet position on %s" % _date(now)
    since = _parse(t.get("From")) if t else None
    if since:
        period = "Changes against %s" % _date(since)
    unknown = max(total - comp - non, 0)

    if total == 0:
        headline, tone = "No endpoint records were available, so there is nothing to report.", "mute"
    elif non == 0 and failed == 0 and unknown == 0:
        headline, tone = f"All {_plural(total, 'endpoint')} passed their checks.", "good"
    elif non == 0 and failed == 0:
        headline, tone = (f"No endpoint is failing, but {_plural(unknown, 'endpoint')} {'has' if unknown == 1 else 'have'} no compliance result yet. "
                          "That is not measured, not passing."), "warn"
    else:
        need = sum(1 for r in records if _problems(r))
        need = need or max(non, failed)
        headline = f"{need} of {_plural(total, 'endpoint')} need attention; {round(pct)}% are compliant."
        tone = "bad" if pct < 80 else "warn"
    if t and total and since:
        d = round(pct - float(t.get("ConformantFrom") or 0), 1)
        if d:
            headline += f" Compliance is {'up' if d > 0 else 'down'} {abs(d):g} points since {_date(since)}."

    def tr(key_from: str, cur: float, up_good: Optional[bool], unit: str = "") -> Tuple[str, str]:
        return _move(cur, float(t[key_from]) if t and t.get(key_from) is not None else None, unit, up_good)

    c1 = tr("TotalFrom", total, None)
    c2 = tr("ConformantFrom", pct, True, " points")
    c3 = tr("FailedFrom", failed, False)
    c4 = tr("SilentFrom", silent, False)
    numbers = [
        _num("Endpoints", total, c1[0], c1[1]),
        _num("Compliant", f"{round(pct)}%" if total else "None", c2[0], c2[1] if total else "mute"),
        _num("Failed runs", failed, c3[0], c3[1] if failed or t else "mute"),
        _num("Not checked in (24h)", silent, c4[0], c4[1] if silent or t else "mute"),
    ]

    causes = hi.top_causes(records, now) if records else {"Known": False, "Items": []}
    decisions = _cause_decisions(causes, total)

    groups: Dict[Tuple[str, ...], List[str]] = {}
    for r in records:
        p = _problems(r)
        if p:
            groups.setdefault(tuple(p), []).append(_name(r))
    rows = []
    for problem, names in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        names.sort(key=str.lower)
        rows.append([_list_names(names, len(names)), str(len(names)), "; ".join(problem)])
    section = _section("Exceptions", [("Endpoints", 5), ("Count", 1), ("What is wrong", 5)], rows,
                       "No exceptions. Every endpoint that reported passed its checks.",
                       "Identical endpoints are grouped. The endpoint CSV export lists every endpoint.")
    notes: List[str] = []
    n = _unmeasured_note(records)
    if n:
        notes.append(n)
    exc = sum(len(v) for v in groups.values())
    if exc >= 10 and groups:
        problem, names = max(groups.items(), key=lambda kv: len(kv[1]))
        if len(names) / exc >= 0.8:
            notes.append(f"Most exceptions share one cause ({'; '.join(problem)}): {len(names)} of {exc}. Fixing it once clears them together.")
    return _brief("executive", "Executive summary", period, now, headline, tone, numbers, decisions, [section], notes)


def weekly_brief(report: Dict[str, Any], now: Optional[_dt.datetime] = None) -> Dict[str, Any]:
    now = now or _parse(report.get("GeneratedAt")) or _dt.datetime.now(_dt.timezone.utc)
    days = int(report.get("PeriodDays") or 7)
    t = report.get("Trend") or {}
    causes = report.get("Causes") or {}
    fixed = report.get("Fixed") or {}
    expiring = report.get("Expiring") or {}
    stalled = report.get("Stalled")
    known = bool(t.get("Known"))
    period = f"Last {days} days to {_date(now)}"

    if known:
        c = _move(float(t["ConformantTo"]), float(t["ConformantFrom"]), " points", True)
        f = _move(float(t["FailedTo"]), float(t["FailedFrom"]), "", False)
        s = _move(float(t.get("SilentTo") or 0), float(t["SilentFrom"]) if t.get("SilentFrom") is not None else None, "", False)
        n1 = _num("Compliant", f"{round(float(t['ConformantTo']))}%", c[0], c[1])
        n2 = _num("Failed", t["FailedTo"], f[0], f[1])
        n3 = _num("Not checked in", t.get("SilentTo", 0), s[0], s[1])
    else:
        short = "Not measured: needs two days of history"
        n1, n2, n3 = _num("Compliant", "Not measured", short), _num("Failed", "Not measured", short), _num("Not checked in", "Not measured", short)
    if fixed.get("Known"):
        cur = int(fixed.get("Total") or 0)
        prev = fixed.get("PreviousTotal")
        ch = _move(cur, float(prev) if prev is not None else None, "", True)
        n4 = _num("Fixed by Conform", cur, ch[0], ch[1] if cur or prev else "mute")
    else:
        n4 = _num("Fixed by Conform", "Not measured", "Not measured: " + str(fixed.get("Note") or "the fix history could not be read."))

    decisions: List[Dict[str, str]] = []
    if stalled:
        decisions.append(_decision("An agent update has stopped moving", str(stalled.get("Cause") or ""), "The agent update rollout", str(stalled.get("NextAction") or ""), "Deploy agents, Update ring"))
    for item in expiring.get("Items") or []:
        if item.get("Severity") in ("expired", "critical"):
            when = "has expired" if item.get("Severity") == "expired" else (f"expires in {item.get('DaysLeft')} days" if item.get("DaysLeft") is not None else "expires soon")
            decisions.append(_decision(str(item.get("Title") or ""), f"{item.get('Title')} {when}.", str(item.get("Title") or ""), str(item.get("NextAction") or ""), "Needs attention, Expiry radar"))
    total = int(causes.get("Total") or 0)
    decisions += _cause_decisions(causes, total)

    quiet = not decisions and not (fixed.get("Known") and fixed.get("Total")) and causes.get("Known") and known
    if not causes.get("Known"):
        headline, tone = "The endpoint list could not be read, so this report cannot say how the week went.", "warn"
    elif quiet:
        headline, tone = "A quiet week: nothing needs a decision and nothing was fixed.", "good"
    elif decisions:
        n = len(decisions)
        headline = f"{_plural(n, 'item')} need{'s' if n == 1 else ''} a decision" + (
            f"; the {MAX_DECISIONS} most urgent are below, starting with: {decisions[0]['Title'].lower()}." if n > MAX_DECISIONS else f", starting with: {decisions[0]['Title'].lower()}.")
        tone = "bad" if stalled or (known and t.get("Direction") == "down") else "warn"
    else:
        headline, tone = "Nothing needs a decision this week.", "good"

    rows = [[str(x.get("Fix") or ""), str(x.get("Count") or 0), str(x.get("Endpoints") or 0)] for x in (fixed.get("Items") or [])]
    sections = [_section("Fixed this week", [("What was fixed", 6), ("Fixes", 1), ("Endpoints", 1)], rows,
                         "No verified fixes were recorded this week." if fixed.get("Known") else str(fixed.get("Note") or "Not measured."),
                         "Only fixes Conform verified are counted." if rows else "")]
    shown = {d["Title"] for d in decisions}
    later = [x for x in expiring.get("Items") or [] if str(x.get("Title") or "") not in shown]
    if later or expiring.get("More"):
        er = []
        for x in later:
            when = "expired" if x.get("Severity") == "expired" else (f"in {x.get('DaysLeft')} days" if x.get("DaysLeft") is not None else "date unknown")
            er.append([str(x.get("Title") or ""), when, str(x.get("NextAction") or "")])
        sections.append(_section("Expiring soon", [("What", 4), ("When", 2), ("Next step", 6)], er, "", "More are in the Expiry radar." if expiring.get("More") else ""))

    notes: List[str] = []
    busiest = fixed.get("Busiest") if isinstance(fixed.get("Busiest"), dict) else None
    ft = int(fixed.get("Total") or 0)
    if busiest and busiest.get("Count", 0) >= ODDITY_MIN_COUNT and ft and busiest["Count"] / ft >= ODDITY_SHARE and int(fixed.get("Endpoints") or 0) > 1:
        notes.append(f"One endpoint ({busiest.get('Endpoint')}) accounts for {busiest['Count']} of the {ft} fixes. "
                     "Repeated fixes on one machine usually mean something keeps undoing them.")
    elif busiest and busiest.get("Count", 0) >= ODDITY_MIN_COUNT and int(fixed.get("Endpoints") or 0) == 1:
        notes.append(f"All {busiest['Count']} fixes were on one endpoint ({busiest.get('Endpoint')}). "
                     "Repeated fixes on one machine usually mean something keeps undoing them.")
    if report.get("Scope") != "full":
        notes.append("Certificates, policies, the licence and exclusions are left out: they need an admin role.")
    return _brief("weekly", "Weekly health", period, now, headline, tone, [n1, n2, n3, n4], decisions, sections, notes)


def _fixed_versions(raw: Any) -> List[str]:
    value = raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw) if raw.strip() else []
        except ValueError:
            value = [raw]
    if isinstance(value, dict):
        value = list(value.values())
    out: List[str] = []
    for item in value if isinstance(value, list) else []:
        text = str(item.get("version") if isinstance(item, dict) and item.get("version") else item).strip()
        if text and text not in out:
            out.append(text)
    return out


def vulnerability_brief(data: Dict[str, Any], settings: Dict[str, Any], now: _dt.datetime) -> Dict[str, Any]:
    """data: Known, Note, Findings (flat rows), Cves (one row per advisory, known-exploited first), KevIds, KevKnown, Assessed,
    Previous (None or CriticalHigh, Affected), Names (identity to name), CoverageGaps."""
    s = dict(DEFAULT_SETTINGS)
    s.update(settings or {})
    target, days = int(s["PatchedTargetPercent"]), int(s["FixTargetDays"])
    min_rank = _RANK.get(str(s["MatterMinimumSeverity"]), 3)
    kev_known = bool(data.get("KevKnown"))
    needs_exploit = bool(s["MatterNeedsExploit"]) and kev_known
    kev = set(data.get("KevIds") or [])
    names = data.get("Names") or {}
    period = f"Open findings on {_date(now)}"

    def matters(label: Any, vid: Any) -> bool:
        return _RANK.get(str(label or ""), 0) >= min_rank and (not needs_exploit or str(vid) in kev)

    rule = f"{s['MatterMinimumSeverity']} or higher" + (" and known to be exploited" if needs_exploit else "")
    notes: List[str] = []
    if bool(s["MatterNeedsExploit"]) and not kev_known:
        notes.append("Not measured: the known-exploited catalogue has not been downloaded, so every finding at "
                     f"{s['MatterMinimumSeverity']} or higher is treated as mattering. Run the catalogue refresh on the Vulnerabilities page.")
    elif needs_exploit:
        notes.append("Reachability is not measured. Known to be exploited (the CISA catalogue) is the signal used, not whether the flaw can be reached on each endpoint.")

    if not data.get("Known"):
        note = str(data.get("Note") or "Vulnerability scanning has not produced results.")
        short = "Not measured"
        return _brief("vulnerability", "Vulnerability brief", period, now,
                      "Vulnerability results are not available, so this brief cannot say the fleet is clean.", "warn",
                      [_num("Patched", short, "Not measured"), _num("Critical and high", short, "Not measured"),
                       _num(f"Past {days} days", short, "Not measured"), _num("Endpoints affected", short, "Not measured")],
                      [_decision("Vulnerability results are missing", note, "The whole fleet", "Turn on vulnerability scanning and run a scan, then export this brief again.", "Vulnerabilities, Run scan now")],
                      [], notes)

    findings = [f for f in data.get("Findings") or [] if isinstance(f, dict)]
    matter_f = [f for f in findings if matters(f.get("severity_label"), f.get("vuln_id"))]
    assessed = int(data.get("Assessed") or 0)
    hit = {str(f.get("endpoint_identity")) for f in matter_f}
    cutoff = now - _dt.timedelta(days=days)
    overdue_keys, oldest = set(), 0
    for f in matter_f:
        seen = _parse(f.get("first_seen_at"))
        if seen:
            oldest = max(oldest, (now - seen).days)
            if seen < cutoff:
                overdue_keys.add((f.get("endpoint_identity"), f.get("vuln_id")))
    crit_high = sum(1 for f in findings if _RANK.get(str(f.get("severity_label") or ""), 0) >= 3)
    affected = len({str(f.get("endpoint_identity")) for f in findings})
    prev = data.get("Previous") if isinstance(data.get("Previous"), dict) else None

    if assessed > 0:
        patched = max(0.0, 100.0 * (assessed - len(hit)) / assessed)
        short = max(0, -(-int(target * assessed) // 100) - (assessed - len(hit)))
        ptone = "good" if patched >= target else ("bad" if patched < target - 10 else "warn")
        pchange = "Target %d%% met" % target if patched >= target else f"Target {target}%: {_plural(short, 'endpoint')} short"
        n1 = _num("Patched", f"{round(patched)}%", pchange, ptone)
    else:
        patched = None
        n1 = _num("Patched", "Not measured", "Not measured: no endpoint has been assessed")
    ch = _move(crit_high, float(prev["CriticalHigh"]) if prev and prev.get("CriticalHigh") is not None else None, "", False)
    n2 = _num("Critical and high", crit_high, ch[0], ch[1])
    n3 = _num(f"Past {days}-day target", len(overdue_keys), f"Oldest open: {_plural(oldest, 'day')}" if matter_f else "Nothing that matters is open",
              "bad" if overdue_keys else "good" if not matter_f else "mute")
    ch = _move(affected, float(prev["Affected"]) if prev and prev.get("Affected") is not None else None, "", False)
    n4 = _num("Endpoints affected", affected, ch[0], ch[1])

    cves = [c for c in data.get("Cves") or [] if isinstance(c, dict) and matters(c.get("severity_label"), c.get("vuln_id"))]
    by_vuln: Dict[str, List[Dict[str, Any]]] = {}
    for f in matter_f:
        by_vuln.setdefault(str(f.get("vuln_id")), []).append(f)

    def package_of(vid: str) -> str:
        pk = by_vuln.get(vid) or []
        return str(pk[0].get("package_name") or "an installed package") if pk else "an installed package"

    decisions: List[Dict[str, str]] = []
    for c in cves[:MAX_DECISIONS]:
        vid = str(c.get("vuln_id"))
        label = str(c.get("cve_id") or vid)
        exploited = vid in kev or bool(c.get("kev_listed"))
        summary = " ".join(str(c.get("summary") or "").split())
        cause = f"{c.get('severity_label') or 'Unrated'}{', known to be exploited' if exploited else ''}." + (f" {summary}" if summary else "")
        fixes = _fixed_versions(c.get("fixed_versions_json"))
        pkg = package_of(vid)
        fix = (f"Update {pkg} to {fixes[0]} or later." if fixes else f"No fixed version is published yet for {pkg}. Reduce exposure or record the risk, then check again after the next scan.")
        n = int(c.get("affected_endpoint_count") or 0)
        decisions.append(_decision(f"{label} in {pkg}", cause, _plural(n, "endpoint"), fix, "Vulnerabilities, search the advisory"))

    rest = cves[MAX_DECISIONS:]
    groups: Dict[str, Dict[str, Any]] = {}
    for c in rest:
        vid = str(c.get("vuln_id"))
        g = groups.setdefault(package_of(vid), {"worst": 0, "label": "", "cves": 0, "eps": set()})
        g["cves"] += 1
        r = _RANK.get(str(c.get("severity_label") or ""), 0)
        if r > g["worst"]:
            g["worst"], g["label"] = r, str(c.get("severity_label"))
        for f in by_vuln.get(vid, []):
            g["eps"].add(str(f.get("endpoint_identity")))
    rows = [[pkg, g["label"] or "Unrated", str(g["cves"]), str(len(g["eps"]))]
            for pkg, g in sorted(groups.items(), key=lambda kv: (-kv[1]["worst"], -kv[1]["cves"], kv[0].lower()))]
    section = _section("Also open", [("Package", 6), ("Worst", 2), ("Advisories", 2), ("Endpoints", 2)], rows,
                       "Nothing else that matters is open.", "Findings are grouped by package. The findings export lists every one." if rows else "")

    if not matter_f:
        lower = len(findings)
        headline = f"Nothing that matters is open ({rule}: no match)." + (f" {_plural(lower, 'lower-priority finding')} remain." if lower else "")
        tone = "good"
    else:
        exploited_n = sum(1 for c in cves if str(c.get("vuln_id")) in kev)
        short_txt = ""
        if patched is not None and patched < target:
            short_txt = f", and {round(patched)}% of endpoints are patched against a {target}% target"
        headline = f"{_plural(len(cves), 'open advisory', 'open advisories')} matter ({rule}){short_txt}."
        tone = "bad" if (exploited_n or (patched is not None and patched < target - 10)) else "warn"

    if hit and matter_f:
        per: Dict[str, int] = {}
        for f in matter_f:
            per[str(f.get("endpoint_identity"))] = per.get(str(f.get("endpoint_identity")), 0) + 1
        who, count = max(per.items(), key=lambda kv: (kv[1], kv[0]))
        if count >= ODDITY_MIN_FINDINGS and count / len(matter_f) >= ODDITY_SHARE and len(per) > 1:
            notes.append(f"One endpoint ({names.get(who, who)}) holds {count} of the {len(matter_f)} open findings that matter. "
                         "Check whether it is a test or build machine, or has simply missed its updates.")
    gaps = data.get("CoverageGaps")
    if gaps:
        notes.append(f"{_plural(int(gaps), 'Windows endpoint')} could not be assessed. They are not measured, which is not the same as clean.")
    return _brief("vulnerability", "Vulnerability brief", period, now, headline, tone, [n1, n2, n3, n4], decisions, [section], notes)


_FIX_HINTS = (
    ("OS", "Upgrade the endpoints on unsupported operating systems, then export again."),
    ("MFA", "Turn on multi-factor sign-in for console users in Settings, Security."),
    ("ACCESS", "Turn on multi-factor sign-in for console users in Settings, Security."),
    ("BACKUP", "Turn on scheduled backups in Settings, Backup."),
    ("LOG", "Turn on log forwarding in Settings, Logging."),
    ("ENC", "Turn on disk encryption on the endpoints named in the detail."),
    ("MAL", "Install or repair the security product on the endpoints named in the detail."),
    ("INTEGRITY", "Pin the agent update signing key in Settings, Agent updates."),
    ("STEPUP", "Turn on step-up sign-in for destructive actions in Settings, Security."),
    ("INVENTORY", "Check the agents are reporting; see Needs attention, Quiet endpoints."),
)


def _fix_hint(control_id: str) -> str:
    up = control_id.upper()
    for key, text in _FIX_HINTS:
        if up.endswith("-" + key) or up.endswith(key):
            return text
    return "Fix what the detail names, then export again."


def evidence_brief(evidence: Dict[str, Any], now: Optional[_dt.datetime] = None) -> Dict[str, Any]:
    now = now or _parse(evidence.get("GeneratedAt")) or _dt.datetime.now(_dt.timezone.utc)
    controls = [c for c in evidence.get("Controls") or [] if isinstance(c, dict)]
    summary = evidence.get("Summary") or {}
    order = ("Evidenced", "Partly evidenced", "Gaps found", "Not evidenced by EndpointOps")
    counts = {k: int(summary.get(k, sum(1 for c in controls if c.get("Status") == k))) for k in order}
    total = len(controls)
    reporting, enrolled = evidence.get("EndpointsReporting"), evidence.get("EndpointsEnrolled")
    period = f"{reporting} of {enrolled} enrolled endpoints reported in the last {evidence.get('ReportingWindowDays')} days"
    gaps, partly, noev = counts["Gaps found"], counts["Partly evidenced"], counts["Not evidenced by EndpointOps"]
    if total == 0:
        headline, tone = "This framework has no controls to report on.", "mute"
    else:
        headline = f"EndpointOps has evidence for {counts['Evidenced']} of {_plural(total, 'control')}."
        extra = []
        if gaps:
            extra.append(f"{gaps} show{'s' if gaps == 1 else ''} gaps")
        if partly:
            extra.append(f"{partly} {'is' if partly == 1 else 'are'} partly evidenced")
        if noev:
            extra.append(f"{noev} {'is' if noev == 1 else 'are'} not measured by EndpointOps")
        if extra:
            text = ", ".join(extra)
            headline += " " + text[:1].upper() + text[1:] + "."
        tone = "bad" if gaps else "warn" if (partly or noev) else "good"
    none = "No earlier export"
    numbers = [_num("Evidenced", counts["Evidenced"], none, "good" if counts["Evidenced"] else "mute"),
               _num("Partly evidenced", partly, none, "warn" if partly else "mute"),
               _num("Gaps found", gaps, none, "bad" if gaps else "mute"),
               _num("Not measured", noev, none, "mute")]
    decisions = []
    for c in sorted((c for c in controls if c.get("Status") in ("Gaps found", "Partly evidenced")), key=lambda c: 0 if c.get("Status") == "Gaps found" else 1):
        detail = " ".join(str(c.get("Detail") or "").split())
        decisions.append(_decision(f"{c.get('Id')}  {c.get('Title')}", detail, f"{reporting} of {enrolled} endpoints reporting", _fix_hint(str(c.get("Id") or "")),
                                   "Needs attention, or the setting named in the detail"))
    shown = {d["Title"] for d in decisions[:MAX_DECISIONS]}
    rows = []
    for c in controls:
        if c.get("Status") == "Evidenced" or f"{c.get('Id')}  {c.get('Title')}" in shown:
            continue
        rows.append([str(c.get("Id") or ""), str(c.get("Title") or ""), "Not measured" if c.get("Status") == "Not evidenced by EndpointOps" else str(c.get("Status")),
                     " ".join(str(c.get("Detail") or "").split())])
    sections = [_section("Other controls without full evidence", [("Control", 3), ("Title", 4), ("Status", 2), ("Detail", 6)], rows,
                         "Every other control has evidence.", "", lines=2)]
    ok = [str(c.get("Id")) for c in controls if c.get("Status") == "Evidenced"]
    notes = []
    if ok:
        notes.append(f"{_plural(len(ok), 'control')} evidenced and left out of the lists above: " + ", ".join(ok) + ".")
    if noev:
        notes.append("Not measured means EndpointOps cannot see that control. It is a gap in measurement, not a failure.")
    if evidence.get("Scope"):
        notes.append(str(evidence["Scope"]))
    return _brief("evidence", str(evidence.get("Title") or "Framework evidence"), period, now, headline, tone, numbers, decisions, sections, notes,
                  "Configuration evidence only. This is not an assessment or a certificate: whether an organisation meets a framework is for a qualified assessor to decide.")


def endpoint_brief(record: Dict[str, Any], now: _dt.datetime, findings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Single endpoint. findings, when given: {"Matter": n, "Known": bool}."""
    name = _name(record)
    seen = hi._seen(record)
    hours = int((now - seen).total_seconds() // 3600) if seen else None
    passing, failing, unmeasured = [], [], []
    for key, label in CHECKS + (("DiskEncryption", "Disk encryption (volumes)"),):
        value = record.get(key)
        if hi._failing(value):
            failing.append((key, label))
        elif _measured(value):
            passing.append(label)
        else:
            unmeasured.append(label)
    reboot = str(record.get("RebootRequired") or "").strip().lower() in {"true", "yes", "required", "1"}
    run_failed = str(record.get("Status") or "").strip().lower() == "failed"
    stale = hours is None or hours > 24
    os_text = str(record.get("OS") or record.get("OperatingSystem") or "").strip() or "operating system not reported"
    period = f"{os_text}. Last check-in: " + (seen.strftime("%d %b %Y %H:%M UTC") if seen else "never reported")
    if failing or run_failed:
        headline, tone = f"{name} needs attention: " + ("; ".join(label + " failing" for _, label in failing) or "its last update run failed") + ".", "bad"
    elif stale:
        headline, tone = (f"{name} has not checked in for {hours // 24} days, so its state is unknown." if hours is not None else f"{name} has never checked in, so its state is unknown."), "warn"
    elif unmeasured:
        headline, tone = f"{name} has no failing check, but {_plural(len(unmeasured), 'check')} could not be measured.", "warn"
    else:
        headline, tone = f"{name} passed every check.", "good"
    na = "Not tracked per endpoint"
    numbers = [_num("Checks passing", len(passing), na), _num("Checks failing", len(failing), na, "bad" if failing else "mute"),
               _num("Not measured", len(unmeasured), na), _num("Hours since check-in", hours if hours is not None else "Never", na, "warn" if stale else "mute")]
    causes = {k: (t, a, w) for k, t, a, w in hi.CHECK_CAUSES}
    decisions = []
    for key, _label in failing:
        t, a, w = causes.get(key, (key + " is failing", "Open the endpoint for detail.", "Endpoint details"))
        decisions.append(_decision(t, t, name, a, w))
    if run_failed:
        decisions.append(_decision("The last update run failed", "The last update run failed.", name, "Read the endpoint's agent log for the failing step.", "Endpoint details, Agent log"))
    if reboot:
        decisions.append(_decision("A restart is waiting", "An update needs a restart to finish.", name, "Restart the endpoint, or let the maintenance window do it.", "Needs attention"))
    if stale and len(decisions) < MAX_DECISIONS:
        decisions.append(_decision("No recent check-in", "The agent has not reported in the last 24 hours.", name,
                                   "Check the machine is on and the agent is running. Quiet endpoints shows a likely reason.", "Needs attention, Quiet endpoints"))
    rows = [[label, "Failing", "See the decision list above"] for _, label in failing]
    rows += [[label, "Not measured", "The agent has not reported it. A gap in measurement, not a failure."] for label in unmeasured]
    sections = [_section("Checks that need a look", [("Check", 3), ("Result", 2), ("Meaning", 7)], rows, "Every check passes.", "")]
    notes = []
    if passing:
        notes.append(f"Passing: {', '.join(passing)}.")
    if findings is not None:
        if findings.get("Known"):
            notes.append(f"{_plural(int(findings.get('Matter') or 0), 'open finding')} matter on this endpoint in the Vulnerability brief.")
        else:
            notes.append("Vulnerability findings are not measured for this endpoint.")
    return _brief("endpoint", f"Endpoint: {name}", period, now, headline, tone, numbers, decisions, sections, notes)
