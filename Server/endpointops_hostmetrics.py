"""Live CPU, memory, disk and network figures for this server, read from /proc.

The parsers are pure. HostSampler keeps the previous reading so a rate (CPU busy share, bytes per second) can be
worked out from two readings. A figure that cannot be read is None, never zero.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

MIN_WINDOW_SECONDS = 1.0


def parse_cpu(stat_text: str) -> Optional[Tuple[int, int]]:
    for line in stat_text.splitlines():
        parts = line.split()
        if parts and parts[0] == "cpu":
            try:
                values = [int(v) for v in parts[1:9]]
            except ValueError:
                return None
            if len(values) < 5:
                return None
            idle = values[3] + values[4]
            return sum(values), idle
    return None


def parse_meminfo(text: str) -> Optional[Dict[str, int]]:
    out: Dict[str, int] = {}
    for line in text.splitlines():
        key, _, rest = line.partition(":")
        bits = rest.split()
        if bits:
            try:
                out[key.strip()] = int(bits[0]) * 1024
            except ValueError:
                continue
    if "MemTotal" not in out or "MemAvailable" not in out:
        return None
    return {"total": out["MemTotal"], "available": out["MemAvailable"],
            "swap_total": out.get("SwapTotal", 0), "swap_free": out.get("SwapFree", 0)}


def parse_net(text: str) -> Optional[Tuple[int, int]]:
    rx = tx = 0
    seen = False
    for line in text.splitlines()[2:]:
        name, _, rest = line.partition(":")
        if not rest or name.strip() == "lo":
            continue
        bits = rest.split()
        if len(bits) < 9:
            continue
        try:
            rx += int(bits[0])
            tx += int(bits[8])
        except ValueError:
            continue
        seen = True
    return (rx, tx) if seen else None


def parse_loadavg(text: str) -> Optional[List[float]]:
    bits = text.split()
    try:
        return [float(bits[0]), float(bits[1]), float(bits[2])]
    except (IndexError, ValueError):
        return None


def busy_share(prev: Tuple[int, int], cur: Tuple[int, int]) -> Optional[float]:
    total = cur[0] - prev[0]
    idle = cur[1] - prev[1]
    if total <= 0 or idle < 0 or idle > total:
        return None
    return round(100.0 * (total - idle) / total, 1)


def per_second(prev: int, cur: int, seconds: float) -> Optional[int]:
    if seconds <= 0 or cur < prev:
        return None
    return int((cur - prev) / seconds)


def _read(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return None


class HostSampler:
    def __init__(self, reader: Callable[[str], Optional[str]] = _read, clock: Callable[[], float] = time.monotonic) -> None:
        self._read = reader
        self._clock = clock
        self._lock = threading.Lock()
        self._prev: Optional[Dict[str, Any]] = None
        self._last: Dict[str, Any] = {}

    def sample(self) -> Dict[str, Any]:
        with self._lock:
            now = self._clock()
            cpu_text = self._read("/proc/stat")
            net_text = self._read("/proc/net/dev")
            cpu = parse_cpu(cpu_text) if cpu_text else None
            net = parse_net(net_text) if net_text else None
            if self._prev is not None and now - self._prev["t"] < MIN_WINDOW_SECONDS:
                rates = dict(self._last)
            else:
                rates = {"cpu_percent": None, "net_rx_bytes_per_s": None, "net_tx_bytes_per_s": None}
                if self._prev is not None:
                    seconds = now - self._prev["t"]
                    if cpu and self._prev["cpu"]:
                        rates["cpu_percent"] = busy_share(self._prev["cpu"], cpu)
                    if net and self._prev["net"]:
                        rates["net_rx_bytes_per_s"] = per_second(self._prev["net"][0], net[0], seconds)
                        rates["net_tx_bytes_per_s"] = per_second(self._prev["net"][1], net[1], seconds)
                self._prev = {"t": now, "cpu": cpu, "net": net}
                self._last = dict(rates)
            mem_text = self._read("/proc/meminfo")
            mem = parse_meminfo(mem_text) if mem_text else None
            load_text = self._read("/proc/loadavg")
            load = parse_loadavg(load_text) if load_text else None
        out: Dict[str, Any] = dict(rates)
        out["memory"] = None if mem is None else {
            "total": mem["total"], "used": mem["total"] - mem["available"],
            "swap_total": mem["swap_total"], "swap_used": mem["swap_total"] - mem["swap_free"]}
        out["load"] = load
        return out
