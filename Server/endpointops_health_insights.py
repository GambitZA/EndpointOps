"""Three read-only health aids built only from facts the server already holds.

    stalled_ring     a staged agent-update ring that has not moved for N days, with the cause and the next step
    quiet_reasons    a labelled guess at why a silent endpoint is silent
    weekly_report    the one-page weekly health summary (trend, top causes, expiring things, what was fixed)

The module is pure: it takes already-collected data and returns plain dicts, so it needs no
server, datastore or clock. The collectors that gather the data live in EndpointOpsServer.py.

Two rules run through all of it. A fact that cannot be read is said to be unreadable, never shown as
empty or healthy. And nothing is guessed from data that was not collected: when the evidence does not
point anywhere, the answer is "unknown".
"""
from __future__ import annotations

import datetime as _dt
import html as _html
import ipaddress
import textwrap
from typing import Any, Dict, Iterable, List, Optional, Tuple

STALL_DEFAULT_DAYS = 7
STALL_MIN_DAYS = 1
STALL_MAX_DAYS = 90
# An endpoint silent longer than this is not guessed at: a laptop that has been quiet for a month is
# more likely gone than asleep, and the data collected cannot tell those apart.
ASLEEP_MAX_HOURS = 14 * 24
LAPTOP_CHASSIS = ("laptop", "notebook", "portable", "hand held", "tablet", "convertible", "detachable")


def _parse(value: Any) -> Optional[_dt.datetime]:
    raw = str(value or "").strip()
    if not raw:
        return None
    try:
        dt = _dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=_dt.timezone.utc)


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def stall_days(agent_update_config: Any) -> int:
    """Configured threshold (AgentUpdate.StalledRingDays), 7 when absent or unusable, kept within 1..90."""
    cfg = agent_update_config if isinstance(agent_update_config, dict) else {}
    try:
        value = int(cfg.get("StalledRingDays", STALL_DEFAULT_DAYS))
    except (TypeError, ValueError):
        value = STALL_DEFAULT_DAYS
    return max(STALL_MIN_DAYS, min(STALL_MAX_DAYS, value))


def last_progress(state: Dict[str, Any]) -> Tuple[Optional[_dt.datetime], str]:
    """When the rollout last moved: its last start, advance or resume, else the time it started."""
    best: Optional[_dt.datetime] = None
    for entry in state.get("History") or []:
        if isinstance(entry, dict) and str(entry.get("Action") or "") in ("start", "advance", "resume"):
            at = _parse(entry.get("At"))
            if at and (best is None or at > best):
                best = at
    if best is not None:
        return best, "history"
    started = _parse(state.get("StartedAt"))
    return started, "started" if started else ""


def stalled_ring(state: Dict[str, Any], progress: Dict[str, Any], now: _dt.datetime, days: int, fleet_paused: bool = False) -> Dict[str, Any]:
    """The stall finding for the active rollout.

    State is one of: none (no active rollout), ok (moved recently), complete (final ring fully updated),
    stalled, unknown (no readable time to measure from; said, not guessed)."""
    out: Dict[str, Any] = {"State": "none", "ThresholdDays": days}
    if not state.get("Active"):
        return out
    stages = state.get("Stages") or []
    idx = max(0, min(int(state.get("CurrentStage") or 0), max(0, len(stages) - 1)))
    ring = str((stages[idx] if stages else {}).get("Name") or f"ring {idx + 1}")
    overall = (progress or {}).get("overall") or {}
    eligible = int(overall.get("eligible") or 0)
    done = int(overall.get("eligibleOnTarget") or 0)
    errored = int(overall.get("errored") or 0)
    target = str(state.get("TargetVersion") or "")
    out.update({"Ring": ring, "TargetVersion": target, "Eligible": eligible, "Updated": done})
    if eligible and done >= eligible and idx >= len(stages) - 1:
        out.update({"State": "complete", "Cause": "Every endpoint in the final ring is on v" + target + ".",
                    "NextAction": "Nothing to do. You can close the rollout from Deploy Agents."})
        return out
    since, source = last_progress(state)
    if since is None:
        out.update({"State": "unknown", "Cause": "The rollout has no readable start or advance time, so how long it has been waiting cannot be worked out.",
                    "NextAction": "Open Deploy Agents and check the ring by eye. Starting a new rollout records a fresh time."})
        return out
    age_days = (now - since.astimezone(_dt.timezone.utc)).total_seconds() / 86400
    out.update({"Since": since.astimezone(_dt.timezone.utc).replace(microsecond=0).isoformat(), "StalledDays": int(age_days)})
    if age_days < days:
        out["State"] = "ok"
        return out
    out["State"] = "stalled"
    waiting = _plural(int(age_days), "day")
    if fleet_paused:
        out["Cause"] = f"The ring '{ring}' has not moved for {waiting}. The fleet-wide rollout pause is on, so no agent updates are going out."
        out["NextAction"] = "Resume the fleet rollout from Deploy Agents once it is safe, or halt the staged rollout."
    elif state.get("Paused"):
        reason = str(state.get("PauseReason") or "").strip()
        out["Cause"] = f"The ring '{ring}' has not moved for {waiting}. The rollout is paused" + (f" ({reason})" if reason else "") + "."
        out["NextAction"] = "Resume the rollout from Deploy Agents when you are ready, or halt it if it should be abandoned."
    elif errored > 0:
        out["Cause"] = f"The ring '{ring}' has not moved for {waiting}. {_plural(errored, 'endpoint')} in it report a failed update."
        out["NextAction"] = "Read the failing endpoints' agent logs, fix the cause, then advance the ring."
    elif eligible and done >= eligible:
        out["Cause"] = f"The ring '{ring}' has not moved for {waiting}. All {eligible} of its endpoints are updated and nobody has widened the rollout."
        out["NextAction"] = "Check the ring is healthy, then advance to the next ring from Deploy Agents."
    elif eligible:
        out["Cause"] = (f"The ring '{ring}' has not moved for {waiting}. {done} of {eligible} endpoints in it are updated; the rest have not taken the update. "
                        "The usual causes are that they are switched off or offline, or that agent self-update is blocked.")
        out["NextAction"] = "Open Endpoint Inventory, look at the silent endpoints in this ring, and bring them online or check their agent logs."
    else:
        out["Cause"] = f"The ring '{ring}' has not moved for {waiting}, and no endpoint currently falls in it."
        out["NextAction"] = "Advance to the next ring from Deploy Agents, or halt the rollout."
    return out


def _is_laptop(endpoint: Dict[str, Any]) -> Optional[bool]:
    """True/False when the hardware inventory says, None when it was not collected."""
    hw = endpoint.get("HardwareInventory") if isinstance(endpoint.get("HardwareInventory"), dict) else {}
    chassis = str(hw.get("ChassisType") or endpoint.get("HardwareChassisType") or "").strip().lower()
    if hw.get("BatteryPresent") is True:
        return True
    if chassis:
        return any(word in chassis for word in LAPTOP_CHASSIS)
    if hw.get("BatteryPresent") is False:
        return False
    return None


def _site(ip: Any) -> Optional[str]:
    """The /24 (IPv4) or /64 (IPv6) the source address sits in, or None when it is absent or unreadable."""
    raw = str(ip or "").strip()
    if not raw:
        return None
    try:
        addr = ipaddress.ip_address(raw)
        net = ipaddress.ip_network(f"{addr}/{24 if addr.version == 4 else 64}", strict=False)
        return str(net)
    except ValueError:
        return None


def _seen(endpoint: Dict[str, Any]) -> Optional[_dt.datetime]:
    for key in ("LastCheckIn", "UpdatedAt"):
        dt = _parse(endpoint.get(key))
        if dt:
            return dt.astimezone(_dt.timezone.utc)
    return None


GUESS_LABELS = {
    "asleep": "Asleep or switched off",
    "off-network": "Off the network",
    "agent-stopped": "Agent stopped",
    "credentials-rejected": "Credentials rejected",
    "unknown": "Unknown",
}


def quiet_reasons(endpoints: Iterable[Dict[str, Any]], now: _dt.datetime, stale_hours: int, require_client_cert: bool = False) -> Dict[str, Any]:
    """For each endpoint with no check-in inside the stale window, the likeliest reason from what was collected.

    Evidence used, and nothing else: its client certificate's expiry,
    the network it last reported from compared with what other endpoints on that network are doing, and
    its hardware chassis. Every reason is a guess and is labelled one."""
    # Retired endpoints are decommissioned: they are not expected to check in, so they are not listed.
    rows = [e for e in endpoints if isinstance(e, dict) and not e.get("Retired")]
    live = rows
    by_site: Dict[str, List[Dict[str, Any]]] = {}
    for e in live:
        site = _site(e.get("LastSourceIp"))
        if site:
            by_site.setdefault(site, []).append(e)
    limit = stale_hours * 3600

    def is_quiet(e: Dict[str, Any]) -> bool:
        seen = _seen(e)
        return seen is None or (now - seen).total_seconds() > limit

    silent: List[Dict[str, Any]] = []
    counts = {k: 0 for k in GUESS_LABELS}
    for e in rows:
        if not is_quiet(e):
            continue
        seen = _seen(e)
        hours = None if seen is None else int((now - seen).total_seconds() // 3600)
        name = str(e.get("Hostname") or e.get("ComputerName") or e.get("Endpoint") or e.get("AgentId") or "Unidentified endpoint")
        reason, basis = "unknown", ""
        if seen is None:
            basis = "The last check-in time is missing or unreadable, so nothing can be said about why it is quiet."
        else:
            site = _site(e.get("LastSourceIp"))
            peers = [p for p in by_site.get(site, []) if p is not e] if site else []
            online = [p for p in peers if not is_quiet(p)]
            not_after = _parse(e.get("ClientCertNotAfter"))
            laptop = _is_laptop(e)
            if require_client_cert and not_after and not_after < now:
                reason = "credentials-rejected"
                basis = f"Its client certificate expired on {not_after.date().isoformat()} and this server requires one, so check-ins are likely refused."
            elif len(peers) >= 2 and not online:
                reason = "off-network"
                basis = f"All {len(peers)} other endpoints last seen on the same network ({site}) are quiet too, so the network or site is the likelier cause than this machine."
            elif hours is not None and hours > ASLEEP_MAX_HOURS:
                basis = f"Quiet for {hours // 24} days. That is too long to guess from the data collected."
            elif laptop is True:
                reason = "asleep"
                basis = "It is a laptop, so it is most likely asleep, switched off or away from the network."
            elif online:
                reason = "agent-stopped"
                basis = f"{_plural(len(online), 'other endpoint')} on the same network ({site}) is checking in, so the network is working. The agent may have stopped, or the machine may be switched off."
            else:
                basis = "The data collected does not say. It has no peers on the same network to compare with" + ("" if laptop is not None else " and its hardware type was not reported") + "."
        counts[reason] += 1
        silent.append({"Endpoint": name, "Reason": reason, "Label": GUESS_LABELS[reason], "Guess": reason != "unknown",
                       "Basis": basis, "LastCheckIn": seen.replace(microsecond=0).isoformat() if seen else "", "SilentHours": hours})
    silent.sort(key=lambda r: (r["SilentHours"] is None, -(r["SilentHours"] or 0), r["Endpoint"].lower()))
    return {"StaleHours": stale_hours, "Total": len(rows), "Silent": silent, "Counts": counts}


CHECK_CAUSES = (
    ("BitLocker", "Disk encryption is failing", "Turn on BitLocker or apply a BitLocker policy from Conform."),
    ("SecureBoot", "Secure Boot is failing", "Secure Boot is a firmware setting, so it has to be turned on at the device."),
    ("RequiredSoftware", "Required software is missing", "Install the software, or change the required list if it should not be required."),
)
_PASS = {"PASS", "PASSED", "OK", "TRUE", "YES", "COMPLIANT", "INSTALLED", "ENABLED", "PROTECTED"}
_FAIL = {"FAIL", "FAILED", "FALSE", "NO", "NONCOMPLIANT", "NON-COMPLIANT", "MISSING", "ERROR", "DISABLED", "UNPROTECTED"}


def _failing(value: Any) -> bool:
    return str(value or "").strip().upper() in _FAIL


def trend(history: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Fleet conformance now against the oldest day in the window. Fewer than two days is said, not drawn."""
    rows = [r for r in history if isinstance(r, dict) and int(r.get("total") or 0) > 0]
    if len(rows) < 2:
        return {"Known": False, "Days": len(rows), "Note": "There are fewer than two days of recorded history, so there is no trend yet. A day is recorded the first time the console is opened on it."}
    first, last = rows[0], rows[-1]
    pct = lambda r: round(100.0 * int(r.get("ok") or 0) / int(r["total"]), 1)
    delta = round(pct(last) - pct(first), 1)
    return {"Known": True, "From": first.get("day"), "To": last.get("day"), "ConformantFrom": pct(first), "ConformantTo": pct(last),
            "Delta": delta, "Direction": "up" if delta > 0 else "down" if delta < 0 else "flat",
            "FailedFrom": int(first.get("failed") or 0), "FailedTo": int(last.get("failed") or 0),
            "SilentTo": int(last.get("stale") or 0), "OpenCasesTo": last.get("open_cases")}


def top_causes(records: List[Dict[str, Any]], now: _dt.datetime, stale_hours: int = 24, limit: int = 3) -> Dict[str, Any]:
    """The three most common reasons endpoints are not healthy right now, counted from the current records."""
    if not records:
        return {"Known": False, "Items": [], "Note": "No endpoint records were available."}
    counts: List[Dict[str, Any]] = []
    for key, title, action in CHECK_CAUSES:
        n = sum(1 for r in records if _failing(r.get(key)))
        if n:
            counts.append({"Cause": title, "Count": n, "NextAction": action})
    silent = 0
    for r in records:
        seen = _seen(r)
        if seen is None or (now - seen).total_seconds() > stale_hours * 3600:
            silent += 1
    if silent:
        counts.append({"Cause": "Endpoints have not checked in for over %d hours" % stale_hours, "Count": silent,
                       "NextAction": "Check the machine is on and the agent is running. Quiet endpoints shows a likely reason for each."})
    reboot = sum(1 for r in records if str(r.get("RebootRequired") or "").strip().lower() in {"true", "yes", "required", "1"})
    if reboot:
        counts.append({"Cause": "A restart is waiting", "Count": reboot, "NextAction": "Restart the endpoints, or let the maintenance window do it."})
    failed = sum(1 for r in records if str(r.get("Status") or "").strip().lower() == "failed")
    if failed:
        counts.append({"Cause": "The last update run failed", "Count": failed, "NextAction": "Read the endpoint's agent log for the failing step."})
    counts.sort(key=lambda c: -c["Count"])
    return {"Known": True, "Items": counts[:limit], "Total": len(records), "Note": "" if counts else "No failing control, silent endpoint or failed run was reported."}


def expiring(items: List[Dict[str, Any]], limit: int = 6) -> Dict[str, Any]:
    keep = [i for i in items if i.get("Severity") in ("expired", "critical", "warning")]
    return {"Known": True, "Items": [{"Title": str(i.get("Title") or ""), "Due": str(i.get("Due") or ""), "DaysLeft": i.get("DaysLeft"),
                                      "Severity": i.get("Severity"), "NextAction": str(i.get("NextAction") or "")} for i in keep[:limit]],
            "More": max(0, len(keep) - limit)}


def fixed(runs: List[Dict[str, Any]], since: _dt.datetime, now: _dt.datetime) -> Dict[str, Any]:
    """Verified Conform remediations completed in the window, grouped by what was fixed."""
    groups: Dict[str, Dict[str, Any]] = {}
    for run in runs:
        at = _parse(run.get("completed_at"))
        if not at or at < since or at > now:
            continue
        g = groups.setdefault(str(run.get("capability") or "unnamed fix"), {"Fix": str(run.get("capability") or "unnamed fix"), "Count": 0, "_eps": set()})
        g["Count"] += 1
        g["_eps"].add(str(run.get("endpoint_identity") or ""))
    items = sorted(({"Fix": g["Fix"], "Count": g["Count"], "Endpoints": len(g["_eps"])} for g in groups.values()), key=lambda g: (-g["Count"], g["Fix"]))
    return {"Known": True, "Items": items[:6], "Total": sum(g["Count"] for g in items), "More": max(0, len(items) - 6)}


def unreadable(what: str, error: str) -> Dict[str, Any]:
    return {"Known": False, "Items": [], "Note": f"{what} could not be read ({error}). Nothing is shown for it rather than a blank that looks healthy. Try the report again; if it keeps failing, check the server log."}


def weekly_report(now: _dt.datetime, sections: Dict[str, Dict[str, Any]], scope: str, stalled: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {"Title": "Weekly health report", "GeneratedAt": now.replace(microsecond=0).isoformat(), "PeriodDays": 7, "Scope": scope,
            "Trend": sections["trend"], "Causes": sections["causes"], "Expiring": sections["expiring"], "Fixed": sections["fixed"],
            "Stalled": stalled if stalled and stalled.get("State") == "stalled" else None}


def _wrap(text: str, width: int = 104, indent: str = "  ") -> List[str]:
    """One indented line per paragraph: the PDF writer wraps it to the page, so the text is never cut."""
    return [indent + " ".join(str(text).split())]


def pdf_lines(report: Dict[str, Any]) -> List[str]:
    """Plain lines for the PDF, which wraps them and continues on further pages. Long sections are cut with a visible 'more' line, never silently."""
    L: List[str] = [f"Generated {report['GeneratedAt']} UTC. Covers the last {report['PeriodDays']} days.", ""]
    t = report["Trend"]
    L.append("TREND")
    if t.get("Known"):
        word = {"up": "up", "down": "down", "flat": "unchanged"}[t["Direction"]]
        L += _wrap(f"Conformant endpoints {t['ConformantFrom']}% on {t['From']}, {t['ConformantTo']}% on {t['To']} ({word}{'' if t['Direction'] == 'flat' else ' ' + str(abs(t['Delta'])) + ' points'}). "
                   f"Failed {t['FailedFrom']} to {t['FailedTo']}; silent now {t['SilentTo']}.")
    else:
        L += _wrap(t.get("Note", "Not available."))
    L += ["", "TOP CAUSES"]
    c = report["Causes"]
    if c.get("Items"):
        for i, x in enumerate(c["Items"], 1):
            L += _wrap(f"{i}. {x['Cause']}: {x['Count']} endpoint(s). {x['NextAction']}")
    else:
        L += _wrap(c.get("Note") or "None.")
    L += ["", "EXPIRING OR EXPIRED"]
    e = report["Expiring"]
    if e.get("Items"):
        for x in e["Items"]:
            when = "expired" if x["Severity"] == "expired" else (f"in {x['DaysLeft']} days" if x["DaysLeft"] is not None else "date unknown")
            L += _wrap(f"{x['Title']} ({when}). {x['NextAction']}")
        if e.get("More"):
            L.append(f"  and {e['More']} more in the Expiry radar.")
    else:
        L += _wrap(e.get("Note") or "Nothing is expired or due within 30 days.")
    L += ["", "FIXED THIS WEEK"]
    f = report["Fixed"]
    if f.get("Known") and f.get("Items"):
        for x in f["Items"]:
            L += _wrap(f"{x['Fix']}: {x['Count']} verified fix(es) on {x['Endpoints']} endpoint(s).")
        if f.get("More"):
            L.append(f"  and {f['More']} more kinds of fix.")
    elif f.get("Known"):
        L += _wrap("No verified fixes were recorded in the last 7 days.")
    else:
        L += _wrap(f.get("Note", "Not available."))
    if report.get("Stalled"):
        L += ["", "ALSO NEEDS A LOOK"] + _wrap(report["Stalled"]["Cause"] + " " + report["Stalled"]["NextAction"])
    if report["Scope"] != "full":
        L += ["", "Certificates, policies, the licence and exclusions are left out: they need an admin role."]
    return L


def render_html(report: Dict[str, Any]) -> str:
    esc = _html.escape

    def sec(title: str, body: str) -> str:
        return f"<section><h2>{esc(title)}</h2>{body}</section>"

    def lst(items: List[str]) -> str:
        return "<ol>" + "".join(f"<li>{i}</li>" for i in items) + "</ol>" if items else ""

    t = report["Trend"]
    if t.get("Known"):
        word = {"up": "up", "down": "down", "flat": "unchanged"}[t["Direction"]]
        tb = (f"<p>Conformant endpoints: <b>{t['ConformantFrom']}%</b> on {esc(str(t['From']))}, <b>{t['ConformantTo']}%</b> on {esc(str(t['To']))} "
              f"({word}{'' if t['Direction'] == 'flat' else ' ' + str(abs(t['Delta'])) + ' points'}). Failed {t['FailedFrom']} to {t['FailedTo']}; silent now {t['SilentTo']}.</p>")
    else:
        tb = f"<p class=\"warn\">{esc(t.get('Note', 'Not available.'))}</p>"
    c = report["Causes"]
    cb = lst([f"<b>{esc(x['Cause'])}</b>: {x['Count']} endpoint(s). {esc(x['NextAction'])}" for x in c.get("Items", [])]) or f"<p class=\"{'' if c.get('Known') else 'warn'}\">{esc(c.get('Note') or 'None.')}</p>"
    e = report["Expiring"]
    eb = ""
    if e.get("Items"):
        rows = []
        for x in e["Items"]:
            when = "expired" if x["Severity"] == "expired" else (f"in {x['DaysLeft']} days" if x["DaysLeft"] is not None else "date unknown")
            rows.append(f"<b>{esc(x['Title'])}</b> ({esc(when)}). {esc(x['NextAction'])}")
        eb = lst(rows) + (f"<p>and {e['More']} more in the Expiry radar.</p>" if e.get("More") else "")
    else:
        eb = f"<p class=\"{'' if e.get('Known', True) else 'warn'}\">{esc(e.get('Note') or 'Nothing is expired or due within 30 days.')}</p>"
    f = report["Fixed"]
    if f.get("Known") and f.get("Items"):
        fb = lst([f"{esc(x['Fix'])}: {x['Count']} verified fix(es) on {x['Endpoints']} endpoint(s)." for x in f["Items"]])
    elif f.get("Known"):
        fb = "<p>No verified fixes were recorded in the last 7 days.</p>"
    else:
        fb = f"<p class=\"warn\">{esc(f.get('Note', 'Not available.'))}</p>"
    extra = ""
    if report.get("Stalled"):
        extra = sec("Also needs a look", f"<p>{esc(report['Stalled']['Cause'])} {esc(report['Stalled']['NextAction'])}</p>")
    foot = "" if report["Scope"] == "full" else "<p class=\"mut\">Certificates, policies, the licence and exclusions are left out: they need an admin role.</p>"
    css = ("body{font:14px/1.45 system-ui,Segoe UI,Arial,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem;color:#1b1f24;background:#fff}"
           "h1{font-size:1.4rem;margin:0 0 .2rem}h2{font-size:1rem;margin:1.2rem 0 .3rem;border-bottom:1px solid #d0d7de;padding-bottom:.2rem}"
           ".mut{color:#57606a}.warn{color:#8a4600}ol{padding-left:1.2rem;margin:.3rem 0}@media print{body{margin:0}}")
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{esc(report['Title'])}</title><style>{css}</style></head><body><h1>{esc(report['Title'])}</h1>"
            f"<p class=\"mut\">Generated {esc(report['GeneratedAt'])} UTC. Covers the last {report['PeriodDays']} days.</p>"
            + sec("Trend", tb) + sec("Top causes", cb) + sec("Expiring or expired", eb) + sec("Fixed this week", fb) + extra + foot + "</body></html>")
