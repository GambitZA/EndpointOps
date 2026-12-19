"""Shaping of the recorded host and fleet figures into chart series.

Pure: takes rows read from the datastore, reads nothing. A bucket with no sample is None, never an interpolated or carried-forward
value, so a stretch where the Core was down (or a figure could not be read) shows as a gap.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

SAMPLE_INTERVAL_SECONDS = 60
RAW_KEEP_HOURS = 48
DEFAULT_RETENTION_DAYS = 90

# range -> (span seconds, bucket seconds)
RANGES: Dict[str, tuple] = {
    "1h": (3600, 60),
    "24h": (86400, 300),
    "7d": (7 * 86400, 3600),
    "30d": (30 * 86400, 7200),
}

HOST_METRICS = ("cpu_percent", "memory_percent", "disk_percent", "net_rx_bytes_per_s", "net_tx_bytes_per_s")
FLEET_METRICS = ("conformance_percent", "open_vulnerabilities", "endpoints_reporting", "endpoints_total")
SCOPES = {"host": HOST_METRICS, "fleet": FLEET_METRICS, "all": HOST_METRICS + FLEET_METRICS}


def _pct(used: Any, total: Any) -> Optional[float]:
    try:
        if total and float(total) > 0 and used is not None:
            return round(100.0 * float(used) / float(total), 1)
    except (TypeError, ValueError):
        pass
    return None


def host_values(core: Dict[str, Any]) -> Dict[str, Any]:
    """Host figures from run_core_metrics output. Anything unreadable stays None."""
    mem = core.get("memory") or {}
    volumes = core.get("volumes") or []
    data = next((v for v in volumes if "data" in str(v.get("label", ""))), volumes[0] if volumes else {})
    return {
        "cpu_percent": core.get("cpu_percent"),
        "memory_percent": _pct(mem.get("used"), mem.get("total")),
        "disk_percent": _pct(data.get("used"), data.get("total")),
        "net_rx_bytes_per_s": core.get("net_rx_bytes_per_s"),
        "net_tx_bytes_per_s": core.get("net_tx_bytes_per_s"),
    }


def fleet_values(counts: Optional[Dict[str, Any]], open_vulnerabilities: Optional[int]) -> Dict[str, Any]:
    """Fleet figures from conformance_counts_from output. Conformance is ok over total; reporting is total minus silent."""
    out: Dict[str, Any] = {"conformance_percent": None, "open_vulnerabilities": open_vulnerabilities,
                           "endpoints_reporting": None, "endpoints_total": None}
    if counts:
        total = int(counts.get("total") or 0)
        out["endpoints_total"] = total
        out["endpoints_reporting"] = total - int(counts.get("stale") or 0)
        out["conformance_percent"] = _pct(counts.get("ok"), total)
    return out


def _iso(ts: int) -> str:
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mean(values: List[Any]) -> Optional[float]:
    nums = [float(v) for v in values if v is not None]
    return round(sum(nums) / len(nums), 2) if nums else None


def build_series(data: Dict[str, Any], range_key: str, now_ts: int, scope: str, metric_columns: tuple) -> Dict[str, Any]:
    span, step = RANGES[range_key]
    metrics = [m for m in SCOPES[scope] if m in metric_columns]
    n = span // step
    last = (int(now_ts) // step) * step
    first = last - (n - 1) * step
    # Points as (ts, row): raw rows for short ranges, hourly averages for long ones (raw rows stand in for an hour not yet rolled up).
    points: List[tuple] = []
    if step < 3600:
        points = [(r["ts"], r) for r in data["raw"]]
    else:
        hourly = {r["ts"]: r for r in data["hourly"]}
        by_hour: Dict[int, List[Dict[str, Any]]] = {}
        for r in data["raw"]:
            by_hour.setdefault((r["ts"] // 3600) * 3600, []).append(r)
        for h, rows in by_hour.items():
            if h not in hourly:
                hourly[h] = {m: _mean([x.get(m) for x in rows]) for m in metric_columns}
        points = sorted(hourly.items())
    buckets: Dict[int, List[Dict[str, Any]]] = {}
    for ts, row in points:
        b = (int(ts) // step) * step
        if first <= b <= last:
            buckets.setdefault(b, []).append(row)
    times = [first + i * step for i in range(n)]
    series = {m: [_mean([r.get(m) for r in buckets.get(t, [])]) for t in times] for m in metrics}
    earliest = data.get("earliest")
    return {
        "Range": range_key,
        "Scope": scope,
        "StepSeconds": step,
        "SampleIntervalSeconds": SAMPLE_INTERVAL_SECONDS,
        "From": _iso(first),
        "To": _iso(last + step),
        "Earliest": None if earliest is None else _iso(earliest),
        "Times": [_iso(t) for t in times],
        "Series": series,
    }
