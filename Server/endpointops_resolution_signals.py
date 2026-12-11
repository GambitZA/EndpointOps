"""Resolution loop stage 5, server side.

The `agent`, `update`, `trust` and `infrastructure` domains. Each is a gap the server already
knows about from its own health checks: an endpoint that stopped checking in, a toolkit or
agent update that failed or stalled, a certificate that is expiring or expired, a cache node
that does not answer. Until now each was a line in a report that disappeared on the next run;
here each becomes a case in Needs review that names what is known and what is needed, and
closes when the next check no longer finds it.

Cases are only ever recorded, never counted as a pass or a failure, and a check that did not
produce a decisive result (skipped, errored, not run) neither opens nor closes anything: an
absence of evidence is not evidence that the gap went away.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Sequence, Tuple

DECISIVE = ("pass", "warn", "fail")
MAX_EXISTING = 20000


def _case(target: str, reason: str, needs: str, **detail: Any) -> Dict[str, Any]:
    return {"target": target, "reason_code": reason, "needs": needs, "detail": detail}


def _by_id(results: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {str(r.get("Id") or ""): r for r in results if isinstance(r, dict)}


def build_signal_cases(results: Sequence[Dict[str, Any]], ctx: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One entry per feed whose check gave a decisive result:
    {domain, prefix, cases: [(subject, case)]}. A feed whose check did not run is absent, so it
    changes nothing. `cases` is empty when the check passed, which is what closes earlier cases."""
    by_id = _by_id(results)
    feeds: List[Dict[str, Any]] = []

    r = by_id.get("agent-stale-checkins")
    if r and r.get("Status") in DECISIVE:
        health = ctx.get("health") or {}
        threshold = (health.get("Summary") or {}).get("StaleEndpointThresholdHours")
        cases = []
        for x in (health.get("StaleEndpoints") or []) if r["Status"] != "pass" else []:
            subject = str(x.get("Endpoint") or x.get("Hostname") or "").strip()
            if subject:
                cases.append((subject, _case(
                    "checkin:stale", "not-checking-in",
                    "the agent to reach the server again: check its service or scheduled task, its network path to the server, and its client certificate",
                    package="agent", vendor="", hostname=str(x.get("Hostname") or ""), last_check_in=str(x.get("LastCheckIn") or ""),
                    threshold_hours=threshold)))
        feeds.append({"domain": "agent", "prefix": "checkin:", "cases": cases})

    r = by_id.get("toolkit-last-update-status")
    if r and r.get("Status") in DECISIVE:
        cases = []
        if r["Status"] != "pass":
            stuck = r["Status"] == "warn"
            cases.append(("server", _case(
                "toolkit-update:last-run", "update-stuck" if stuck else "update-failed",
                "the cause in the toolkit update log, then run the update again" if not stuck else "the update run to finish, or its status to be cleared",
                package="toolkit update", vendor="", summary=str(r.get("Summary") or "")[:400])))
        feeds.append({"domain": "update", "prefix": "toolkit-update:", "cases": cases})

    r = by_id.get("update-rollout-health")
    if r and r.get("Status") in DECISIVE:
        cases = []
        if r["Status"] != "pass":
            cases.append(("server", _case(
                "agent-rollout:health", "rollout-errors" if r["Status"] == "fail" else "rollout-paused",
                "the failing endpoints' agent logs before the next ring" if r["Status"] == "fail" else "the rollout to be resumed or halted",
                package="staged agent rollout", vendor="", summary=str(r.get("Summary") or "")[:400])))
        feeds.append({"domain": "update", "prefix": "agent-rollout:", "cases": cases})

    r = by_id.get("update-rollout-stalled")
    if r and r.get("Status") in DECISIVE:
        cases = []
        if r["Status"] != "pass":
            cases.append(("server", _case(
                "agent-rollout-stalled:ring", "rollout-stalled", "the ring to be advanced, resumed, or its remaining endpoints brought online",
                package="staged agent rollout", vendor="", summary=str(r.get("Summary") or "")[:400])))
        feeds.append({"domain": "update", "prefix": "agent-rollout-stalled:", "cases": cases})

    r = by_id.get("proxy-cache-node-reachability")
    if r and r.get("Status") in DECISIVE:
        cases = []
        if r["Status"] != "pass":
            for node in r.get("Evidence") or []:
                if isinstance(node, dict) and node.get("Name") and node.get("Reachable") is False:
                    cases.append((f"cache-node:{node['Name']}", _case(
                        "node:unreachable", "unreachable",
                        "the node to answer a health probe from this server: check its service, the network path, DNS and the pinned certificate",
                        package="cache node", vendor="", node=str(node["Name"]), error=str(node.get("Error") or "")[:300])))
        feeds.append({"domain": "infrastructure", "prefix": "node:", "cases": cases})

    r = by_id.get("tls-server-cert-expiry")
    if r and r.get("Status") in DECISIVE:
        cases = []
        if r["Status"] != "pass":
            cases.append(("server", _case(
                "tls:server-cert", "certificate-expired" if r["Status"] == "fail" else "certificate-expiring",
                "a renewed server certificate before agents and browsers stop trusting it",
                package="server certificate", vendor="", summary=str(r.get("Summary") or "")[:400])))
        feeds.append({"domain": "trust", "prefix": "tls:", "cases": cases})

    return feeds


def sync_signal_cases(paths: Dict[str, Any], results: Sequence[Dict[str, Any]], ctx: Dict[str, Any], run_id: str = "") -> Dict[str, int]:
    """Make each decisive feed's open cases match what its check found now. Cases of a feed the
    check did not decide are untouched, and so is anything a person dismissed."""
    import endpointops_datastore as ds

    totals = {"opened": 0, "kept": 0, "closed": 0, "feeds": 0}
    for feed in build_signal_cases(results, ctx):
        domain, prefix = feed["domain"], feed["prefix"]
        current: Dict[str, List[Dict[str, Any]]] = {}
        for subject, case in feed["cases"]:
            current.setdefault(subject, []).append(case)
        existing = {c["subject"] for c in ds.list_resolution_cases(paths, domain=domain, limit=MAX_EXISTING) if str(c["target"]).startswith(prefix)}
        for subject in sorted(existing | set(current)):
            out = ds.replace_resolution_cases(paths, domain, subject, run_id, current.get(subject, []), target_prefix=prefix)
            for k in ("opened", "kept", "closed"):
                totals[k] += int(out.get(k) or 0)
        totals["feeds"] += 1
    return totals
