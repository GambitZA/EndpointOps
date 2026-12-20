"""The self-check: one pass/fail list answering "is EndpointOps healthy?".

Pure. It takes facts the server already gathered and returns the rows, so it can
run without a server, a clock or systemd. The collector lives in
``EndpointOpsServer.py`` (collect_selfcheck_facts).

Every row has a status, a one-line cause and a next action. Statuses:

    pass     checked and fine
    warn     works, but will become a problem
    fail     broken now
    off      a feature the operator has not switched on (not a fault)
    unknown  the check could not be made; this is never shown as healthy

A source that could not be read is ``unknown`` with the reason, never ``pass``:
an absent answer looks exactly like a healthy one otherwise.
"""
from __future__ import annotations

import datetime as _dt
from typing import Any, Dict, List, Optional

STATUS_RANK = {"fail": 0, "unknown": 1, "warn": 2, "pass": 3, "off": 4}

# Mirrors Server/*.timer.
TIMER_UNITS = [
    "endpointops-acme-renew",
    "endpointops-conform-license-poll",
    "endpointops-conform-ticket-refresh",
    "endpointops-kev-refresh",
    "endpointops-metrics-sample",
    "endpointops-packagecatalog-refresh",
    "endpointops-retention",
    "endpointops-scheduled-backup",
    "endpointops-third-party-app-discovery",
    "endpointops-vuln-kb-sync",
    "endpointops-vulnerability-scan",
    "endpointops-wingetcache-refresh",
]

OVERDUE_GRACE = _dt.timedelta(minutes=15)
DISK_WARN_USED_PCT = 85
DISK_FAIL_USED_PCT = 95
DISK_FAIL_FREE_BYTES = 512 * 1024 * 1024
BACKUP_WARN_HOURS = 36
BACKUP_FAIL_HOURS = 24 * 7
TRUST_WARN_DAYS = 30
LICENCE_STALE_HOURS = 6


def _row(rid: str, title: str, status: str, cause: str, action: str = "") -> Dict[str, Any]:
    return {"Id": rid, "Title": title, "Status": status, "Cause": cause, "Action": action}


def _unknown(rid: str, title: str, what: str, err: Any) -> Dict[str, Any]:
    return _row(rid, title, "unknown", f"{what} could not be read: {str(err)[:200] or 'no reason given'}.",
                "Re-run the check. If it keeps failing, open the server log and look for the error named here.")


def _ago(now: _dt.datetime, then: _dt.datetime) -> str:
    secs = int((now - then).total_seconds())
    if secs < 0:
        return "in the future"
    if secs < 3600:
        return f"{max(1, secs // 60)} min ago"
    if secs < 86400 * 2:
        return f"{secs // 3600} h ago"
    return f"{secs // 86400} days ago"


def _fmt(t: _dt.datetime) -> str:
    return t.strftime("%Y-%m-%d %H:%M UTC")


def check_clock(f: Dict[str, Any], now: _dt.datetime) -> Dict[str, Any]:
    c = f.get("clock")
    title = "Server clock"
    if not isinstance(c, dict):
        return _unknown("clock", title, "The clock facts", "not collected")
    floor = c.get("release_floor")
    if isinstance(floor, _dt.datetime) and now < floor:
        return _row("clock", title, "fail", f"The server clock reads {_fmt(now)}, which is earlier than this release ({_fmt(floor)}). Certificates, tokens and schedules will misbehave.",
                    "Set the correct time (timedatectl set-ntp true), then restart the web service.")
    synced = c.get("ntp_synchronized")
    if synced is False:
        return _row("clock", title, "warn", "The clock is not synchronised with a time source, so it will drift.",
                    "Enable time sync on the server (timedatectl set-ntp true) and check it can reach its time server.")
    if synced is None:
        return _row("clock", title, "unknown", f"The sync state could not be read ({str(c.get('ntp_error') or 'timedatectl is unavailable')[:160]}); the date itself is later than this release.",
                    "Confirm time sync by hand with timedatectl status.")
    return _row("clock", title, "pass", f"Synchronised with a time source; now {_fmt(now)}.")


def check_disks(f: Dict[str, Any], now: _dt.datetime) -> List[Dict[str, Any]]:
    out = []
    for d in f.get("disks") or []:
        label = str(d.get("label") or "volume")
        rid = "disk-" + label.lower().replace(" ", "-")
        title = f"Disk space: {label}"
        if d.get("error"):
            out.append(_unknown(rid, title, f"The {label} volume", d["error"]))
            continue
        total, free = int(d.get("total") or 0), int(d.get("free") or 0)
        if total <= 0:
            out.append(_unknown(rid, title, f"The {label} volume", "it reported a size of zero"))
            continue
        used = 100 * (total - free) / total
        gb = free / (1024 ** 3)
        if used >= DISK_FAIL_USED_PCT or free < DISK_FAIL_FREE_BYTES:
            out.append(_row(rid, title, "fail", f"{used:.0f}% used, {gb:.1f} GB free on the {label} volume ({d.get('path')}). Updates, backups and logs fail when it fills.",
                            "Free space or grow the volume now."))
        elif used >= DISK_WARN_USED_PCT:
            out.append(_row(rid, title, "warn", f"{used:.0f}% used, {gb:.1f} GB free on the {label} volume ({d.get('path')}).",
                            "Free space or grow the volume before it fills."))
        else:
            out.append(_row(rid, title, "pass", f"{used:.0f}% used, {gb:.1f} GB free on the {label} volume."))
    return out


def check_timers(f: Dict[str, Any], now: _dt.datetime) -> List[Dict[str, Any]]:
    src = f.get("timers")
    if not isinstance(src, list):
        return [_unknown("timers", "Server timers", "The timer list", (f.get("timers_error") or "systemd was not reachable"))]
    out = []
    for t in src:
        name = str(t.get("name") or "")
        rid, title = "timer-" + name, f"Timer: {name.replace('endpointops-', '')}"
        if t.get("error"):
            out.append(_unknown(rid, title, f"The {name} timer", t["error"]))
            continue
        state = str(t.get("active_state") or "")
        if state != "active":
            if t.get("expected_on"):
                out.append(_row(rid, title, "fail", f"{name}.timer is {state or 'not loaded'}, but the setting that needs it is switched on.",
                                f"Run: systemctl enable --now {name}.timer"))
            else:
                out.append(_row(rid, title, "off", f"{name}.timer is {state or 'not loaded'}; its feature is not running on this server.",
                                f"Only if you want it: systemctl enable --now {name}.timer"))
            continue
        nxt, last = t.get("next_elapse"), t.get("last_trigger")
        result = str(t.get("service_result") or "").lower()
        if result not in ("", "success", "n/a"):
            out.append(_row(rid, title, "fail", f"The last run of {name}.service ended with '{result}'" + (f" ({_ago(now, last)})." if isinstance(last, _dt.datetime) else "."),
                            f"Read why: journalctl -u {name}.service -n 50"))
        elif isinstance(nxt, _dt.datetime) and now - nxt > OVERDUE_GRACE:
            out.append(_row(rid, title, "fail", f"Overdue: it was due {_fmt(nxt)} and has not run.",
                            f"Check systemctl status {name}.timer and restart it: systemctl restart {name}.timer"))
        elif not isinstance(nxt, _dt.datetime):
            out.append(_row(rid, title, "warn", "The timer is active but has no next run scheduled.", f"Restart it: systemctl restart {name}.timer"))
        elif not isinstance(last, _dt.datetime):
            out.append(_row(rid, title, "pass", f"Has not run since the server started; next run {_fmt(nxt)}."))
        else:
            out.append(_row(rid, title, "pass", f"Last ran {_ago(now, last)}; next run {_fmt(nxt)}."))
    return out


def check_signer(f: Dict[str, Any], now: _dt.datetime) -> Dict[str, Any]:
    s = f.get("signer")
    title = "Request signer"
    if not isinstance(s, dict) or s.get("error"):
        return _unknown("signer", title, "The signer", (s or {}).get("error") or "not collected")
    if s.get("socket_present") and s.get("service_active") is not False:
        return _row("signer", title, "pass", "The queue signer is running and its socket is present.")
    if s.get("socket_present"):
        return _row("signer", title, "warn", "The signer socket exists but its service is not reported active.", "Run: systemctl status endpointops-queue-signer.service")
    return _row("signer", title, "fail", f"The signer socket is missing ({s.get('socket_path')}). Server updates and maintenance requests cannot be signed.",
                "Run: systemctl restart endpointops-queue-signer.service, then read its journal if it stays down.")


def check_trust(f: Dict[str, Any], now: _dt.datetime) -> List[Dict[str, Any]]:
    out = []
    for p in f.get("trust") or []:
        name = str(p.get("name") or "trust file")
        rid, title = "trust-" + name.lower().replace(" ", "-"), f"Trust pins: {name}"
        state = p.get("state")
        if p.get("error"):
            out.append(_unknown(rid, title, f"The {name} file", p["error"]))
        elif state == "absent" and not p.get("required"):
            out.append(_row(rid, title, "off", f"No {name} file is installed; the feature that uses it is not set up."))
        elif state in ("absent", "unsafe", "malformed", "empty"):
            why = {"absent": "is missing", "unsafe": "has unsafe ownership or permissions (it must be root-owned and not writable by others), so the server ignores it",
                   "malformed": "could not be parsed", "empty": "holds no usable certificate"}[state]
            out.append(_row(rid, title, "fail", f"The {name} file {why}. Nothing it should vouch for will be trusted.",
                            "Reinstall the trust file as root (see SETUP-GUIDE.md, trust pins), then run this check again."))
        else:
            certs = p.get("certs") or []
            expired = [c for c in certs if isinstance(c.get("not_after"), _dt.datetime) and c["not_after"] < now]
            soon = [c for c in certs if isinstance(c.get("not_after"), _dt.datetime) and now <= c["not_after"] < now + _dt.timedelta(days=TRUST_WARN_DAYS)]
            if certs and len(expired) == len(certs):
                out.append(_row(rid, title, "fail", f"Every pinned certificate in the {name} file has expired.", "Install a trust file with a current certificate."))
            elif expired or soon:
                n = (min(c["not_after"] for c in (expired or soon)))
                out.append(_row(rid, title, "warn", f"{len(expired)} expired and {len(soon)} expiring within {TRUST_WARN_DAYS} days (earliest {_fmt(n)}).",
                                "Add the replacement certificate before the old one lapses."))
            else:
                out.append(_row(rid, title, "pass", f"{len(certs)} pinned certificate(s) or signing key(s), all in date."))
    if not out:
        out.append(_unknown("trust", "Trust pins", "The trust files", f.get("trust_error") or "none were checked"))
    return out


def check_licence(f: Dict[str, Any], now: _dt.datetime) -> Dict[str, Any]:
    l = f.get("licence")
    title = "Licence authority"
    if not isinstance(l, dict) or l.get("error"):
        return _unknown("licence", title, "The licence answer", (l or {}).get("error") or "not collected")
    if not l.get("configured"):
        return _row("licence", title, "off", "No licence authority is configured; Conform is not enabled on this server.")
    at = l.get("last_checked")
    if not isinstance(at, _dt.datetime):
        return _row("licence", title, "warn", "The licence authority has never answered this server.", "Use Test Connection in the Conform licence settings and read the error it shows.")
    if str(l.get("status") or "").lower() != "active":
        return _row("licence", title, "fail", f"It answered {_ago(now, at)} with status '{l.get('status') or 'unknown'}'.", "Resolve the licence status with the licence authority.")
    if now - at > _dt.timedelta(hours=LICENCE_STALE_HOURS):
        return _row("licence", title, "warn", f"Last answered {_ago(now, at)}; it is polled hourly, so something is stopping the poll or the connection.",
                    "Check the conform-license-poll timer above and this server's route to the authority.")
    return _row("licence", title, "pass", f"Answered {_ago(now, at)}; status active.")


def check_backup(f: Dict[str, Any], now: _dt.datetime) -> Dict[str, Any]:
    b = f.get("backup")
    title = "Backup recency"
    if not isinstance(b, dict) or b.get("error"):
        return _unknown("backup", title, "The backup folder", (b or {}).get("error") or "not collected")
    if not b.get("enabled"):
        return _row("backup", title, "warn", "Scheduled backups are off, so nothing protects the data if this disk fails.", "Turn on scheduled backups in Backup & restore.")
    newest = b.get("newest_at")
    if not isinstance(newest, _dt.datetime):
        return _row("backup", title, "fail", f"Scheduled backups are on but no backup file exists in {b.get('dir')}.",
                    "Read the backup service journal (journalctl -u endpointops-scheduled-backup.service) for why none was written.")
    age = now - newest
    if age > _dt.timedelta(hours=BACKUP_FAIL_HOURS):
        return _row("backup", title, "fail", f"The newest backup is {_ago(now, newest)}.", "Read the backup service journal and fix the failure; then take a backup by hand.")
    if age > _dt.timedelta(hours=BACKUP_WARN_HOURS):
        return _row("backup", title, "warn", f"The newest backup is {_ago(now, newest)}; it should be daily.", "Check the scheduled backup timer above.")
    return _row("backup", title, "pass", f"Newest backup {_ago(now, newest)} ({b.get('count')} kept).")


def build_selfcheck(facts: Dict[str, Any], now: Optional[_dt.datetime] = None) -> Dict[str, Any]:
    now = now or _dt.datetime.now(_dt.timezone.utc)
    rows: List[Dict[str, Any]] = []
    for fn in (check_clock, check_disks, check_timers, check_signer, check_trust, check_licence, check_backup):
        try:
            res = fn(facts, now)
        except Exception as exc:  # a broken check is itself a row, never a missing one
            res = _unknown(fn.__name__.replace("check_", ""), fn.__name__.replace("check_", "").title(), "This check", f"{exc.__class__.__name__}: {exc}")
        rows.extend(res if isinstance(res, list) else [res])
    counts = {k: 0 for k in STATUS_RANK}
    for r in rows:
        counts[r["Status"]] += 1
    worst = min((r["Status"] for r in rows if r["Status"] != "off"), key=lambda s: STATUS_RANK[s], default="pass")
    return {"Rows": rows, "Counts": counts, "Overall": worst, "GeneratedAt": now.isoformat(timespec="seconds")}
