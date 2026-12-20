"""The component list behind Core Status and the setup wizard.

Pure. It groups the rows of the self-check and the results of the troubleshooter checks into the components an
administrator sets up and watches. Each component carries a colour, a plain headline, its items, and where the
fix is: a server fix action, or a step of the setup wizard.

Colours: green is healthy, amber is working but needs attention or could not be checked, red is broken, grey is
not set up. A check that could not be made is amber, never green.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

COMPONENTS: List[Dict[str, Any]] = [
    {"Id": "access", "Label": "Administrator access", "Step": "access",
     "Description": "Who can sign in, and whether a locked-out administrator can get back in.",
     "Checks": ["setup-auth-users", "setup-break-glass", "setup-stepup-mfa"], "Rows": []},
    {"Id": "address", "Label": "Address and certificate", "Step": "address",
     "Description": "The address administrators and endpoints use to reach Core, and the certificate that secures it.",
     "Checks": ["tls-server-cert-expiry", "tls-client-cert-fleet", "setup-acme-hostname"], "Rows": ["timer-endpointops-acme-renew"]},
    {"Id": "clock", "Label": "Server clock", "Step": "",
     "Description": "Certificates, tokens and signatures all depend on the server clock being right.",
     "Checks": [], "Rows": ["clock"]},
    {"Id": "licence", "Label": "Licence", "Step": "licence",
     "Description": "The licence that allows Conform to send policy to endpoints.",
     "Checks": [], "Rows": ["licence", "timer-endpointops-conform-license-poll"]},
    {"Id": "keys", "Label": "Signing keys and trust", "Step": "signer",
     "Description": "The keys Core trusts to sign policies and updates.",
     "Checks": [], "Rows": ["trust-", "timer-endpointops-conform-ticket-refresh"]},
    {"Id": "vulnerabilities", "Label": "Vulnerability data", "Step": "vulnerabilities",
     "Description": "The data Core uses to find vulnerable software, and the key that lets it download that data quickly.",
     "Checks": ["vuln-scanning-enabled", "vuln-nvd-key", "vuln-scan-recency"],
     "Rows": ["timer-endpointops-kev-refresh", "timer-endpointops-vuln-kb-sync", "timer-endpointops-vulnerability-scan"]},
    {"Id": "packages", "Label": "Package sources and cache", "Step": "packages",
     "Description": "Where software packages come from, and the proxy and cache that serve them to endpoints.",
     "Checks": ["proxy-cache-nodes-config", "proxy-cache-node-reachability", "proxy-cache-mirror-rejections", "setup-insecure-proxy-tls"],
     "Rows": ["timer-endpointops-packagecatalog-refresh", "timer-endpointops-wingetcache-refresh"]},
    {"Id": "updates", "Label": "Server and toolkit updates", "Step": "updates",
     "Description": "Whether Core can update itself safely.",
     "Checks": ["update-toolkit-web-policy", "toolkit-last-update-status", "toolkit-git-broker"], "Rows": []},
    {"Id": "backup", "Label": "Backups and retention", "Step": "backup",
     "Description": "Whether a lost disk can be recovered from, and how long data is kept.",
     "Checks": ["toolkit-backup-health", "server-datastore-integrity"],
     "Rows": ["backup", "timer-endpointops-scheduled-backup", "timer-endpointops-retention"]},
    {"Id": "storage", "Label": "Disk space", "Step": "",
     "Description": "Free space on the volumes Core writes to.",
     "Checks": ["server-disk-space", "server-log-growth", "server-queue-writable"], "Rows": ["disk-"]},
    {"Id": "services", "Label": "Server services", "Step": "",
     "Description": "The background services that apply updates and maintenance requests.",
     "Checks": ["server-broker-active"], "Rows": ["signer"]},
    {"Id": "logs", "Label": "Log forwarding", "Step": "logs",
     "Description": "A second copy of the audit log, kept off this server.",
     "Checks": ["setup-wazuh-sanity"], "Rows": []},
]

COLOUR = {"pass": "green", "warn": "amber", "unknown": "amber", "fail": "red", "off": "grey"}
EVENT_LINE = re.compile(r"^(\S+)\s+\[(WARN|WARNING|ERROR|CRITICAL)\]\s+(.*)$")
EVENT_LIMIT = 15
EVENT_TEXT_MAX = 300
EVENT_HELP: List[Dict[str, Any]] = [
    {"Match": re.compile(r"Cache node '[^']*' has no pinned TLS certificate"),
     "Cause": "Core will not talk to a cache node until it has recorded that node's certificate, so every request to it is refused.",
     "Next": "Open the proxy and cache setup, choose the node, and run Fetch & pin now.", "Page": "updateproxycache"},
    {"Match": re.compile(r"cache node setup needed \(node-not-pinned\)"),
     "Cause": "Core will not talk to a cache node until it has recorded that node's certificate, so every request to it is refused.",
     "Next": "Open the proxy and cache setup, choose the node, and run Fetch & pin now.", "Page": "updateproxycache"},
    {"Match": re.compile(r"Invalid or missing CSRF token"),
     "Cause": "The page sent a request with a security token the server no longer accepts, usually because the sign-in session expired or the server restarted while the page stayed open.",
     "Next": "Reload the page and sign in again. If it keeps happening after a reload, copy this line and report it.", "Page": ""},
    {"Match": re.compile(r"/auth/oidc/start rejected: SSO/OIDC is not configured"),
     "Cause": "Someone opened the single sign-on address, but single sign-on is not set up on this server, so the request was turned away. Nothing is broken.",
     "Next": "If you want single sign-on, set it up in the sign-in settings. Otherwise ignore this, or remove the sign-in link or bookmark that points at it.", "Page": ""},
    {"Match": re.compile(r"/api/admin/proxy-cache/node failed: A proxy/cache node named '[^']*' already exists"),
     "Cause": "An attempt to add a cache node was refused because a node with that name is already in the list. The existing node is unchanged.",
     "Next": "Open the proxy and cache setup. Use the existing node, or choose a different name for the new one.", "Page": "updateproxycache"},
    {"Match": re.compile(r"/api/admin/conform/trust-pin/request refused: .*Operation is not present in root-owned allowlist: conform-policy-trust-pin"),
     "Cause": "This server's list of allowed privileged actions was written by an older install and does not include the Conform trust-pin action, so the signing-key request was refused and nothing was changed.",
     "Next": "As root, run the installer again, or add \"conform-policy-trust-pin\": {\"Enabled\": true} under \"Operations\" in /etc/endpointops-privileged/operation-allowlist.json and restart endpointops-queue-signer.service. Then repeat the Signing key step.", "Page": ""},
]
RANK = {"fail": 0, "unknown": 1, "warn": 2, "pass": 3, "off": 4}
HEADLINE = {
    "green": "Working",
    "amber": "Needs attention",
    "red": "Broken",
    "grey": "Not set up",
}


def _matches(row_id: str, patterns: List[str]) -> bool:
    return any(row_id == p or (p.endswith("-") and row_id.startswith(p)) for p in patterns)


def _fix(component: Dict[str, Any], item: Dict[str, Any]) -> Dict[str, Any]:
    if item.get("FixActionId"):
        return {"Kind": "server", "ActionId": item["FixActionId"]}
    if component["Step"]:
        return {"Kind": "wizard", "Step": component["Step"]}
    return {"Kind": "none"}


def _selfcheck_item(row: Dict[str, Any]) -> Dict[str, Any]:
    return {"Source": "selfcheck", "Id": row.get("Id", ""), "Title": row.get("Title", ""), "Status": row.get("Status", "unknown"),
            "Cause": row.get("Cause", ""), "Action": row.get("Action", ""), "FixActionId": ""}


def _check_item(result: Dict[str, Any]) -> Dict[str, Any]:
    return {"Source": "troubleshooter", "Id": result.get("Id", ""), "Title": result.get("Title", ""), "Status": result.get("Status", "unknown"),
            "Cause": result.get("Summary", ""), "Action": result.get("Fix", ""), "FixActionId": result.get("FixActionId", "")}


def _roll_up(items: List[Dict[str, Any]]) -> str:
    counted = [i["Status"] for i in items if i["Status"] not in ("off", "skip")]
    if counted:
        return min(counted, key=lambda s: RANK.get(s, 1))
    return "off" if items else "unknown"


def _headline(colour: str, items: List[Dict[str, Any]]) -> str:
    if colour in ("amber", "red"):
        worst = min((i for i in items if i["Status"] not in ("off", "skip", "pass")), key=lambda i: RANK.get(i["Status"], 1), default=None)
        if worst and worst.get("Cause"):
            return worst["Cause"]
    return HEADLINE[colour]


def recent_events(lines: List[str], limit: int = EVENT_LIMIT) -> List[Dict[str, Any]]:
    """The newest warnings and errors in the server log, newest first. Lines that differ only in their numbers are one event with a count."""
    grouped: Dict[str, Dict[str, Any]] = {}
    for line in lines:
        m = EVENT_LINE.match(line.strip())
        if not m:
            continue
        stamp, level, text = m.group(1), m.group(2), m.group(3)[:EVENT_TEXT_MAX]
        key = re.sub(r"\d+", "#", text)
        level = "ERROR" if level in ("ERROR", "CRITICAL") else "WARN"
        if key in grouped:
            ev = grouped.pop(key)
            ev["Count"] += 1
            ev["Last"] = stamp
            ev["Level"] = "ERROR" if "ERROR" in (ev["Level"], level) else "WARN"
            ev["Message"] = text
        else:
            ev = {"Level": level, "Message": text, "First": stamp, "Last": stamp, "Count": 1}
            for h in EVENT_HELP:
                if h["Match"].search(text):
                    ev.update(Cause=h["Cause"], Next=h["Next"], Page=h["Page"])
                    break
        grouped[key] = ev
    return list(grouped.values())[::-1][:limit]


def build_core_status(selfcheck: Optional[Dict[str, Any]], troubleshooter: Optional[Dict[str, Any]],
                      events: Optional[List[Dict[str, Any]]] = None, events_error: str = "") -> Dict[str, Any]:
    rows = list((selfcheck or {}).get("Rows") or [])
    results = list((troubleshooter or {}).get("Results") or [])
    out: List[Dict[str, Any]] = []
    for comp in COMPONENTS:
        items: List[Dict[str, Any]] = []
        for r in rows:
            if _matches(str(r.get("Id", "")), comp["Rows"]):
                items.append(_selfcheck_item(r))
        for t in results:
            if str(t.get("Id", "")) in comp["Checks"]:
                items.append(_check_item(t))
        unread = []
        if comp["Rows"] and selfcheck is None:
            unread.append("the server self-check")
        if comp["Checks"] and troubleshooter is None:
            unread.append("the diagnostic checks")
        for what in unread:
            items.append({"Source": "unread", "Id": "unread-" + comp["Id"], "Title": comp["Label"], "Status": "unknown",
                          "Cause": f"Could not read {what}.", "Action": "Refresh. If it keeps failing, look in the server log for the error.", "FixActionId": ""})
        for i in items:
            i["Fix"] = _fix(comp, i)
        status = _roll_up(items)
        colour = COLOUR.get(status, "amber")
        out.append({"Id": comp["Id"], "Label": comp["Label"], "Description": comp["Description"], "Step": comp["Step"],
                    "Status": status, "Colour": colour, "Headline": _headline(colour, items), "Items": items})
    counts = {c: sum(1 for o in out if o["Colour"] == c) for c in ("green", "amber", "red", "grey")}
    overall = "red" if counts["red"] else "amber" if counts["amber"] else "green"
    return {"Components": out, "Counts": counts, "Overall": overall, "Events": events or [], "EventsError": events_error}
