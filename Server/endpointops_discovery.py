"""Devices seen on the LAN that have no agent, from the neighbour tables enrolled
endpoints report.

Pure functions. Agents report passively (they read their own ARP table and never
probe), so the list is only as good as what the enrolled endpoints happened to
talk to. It is a lead to follow up, not an inventory of the network, and the
module says so in its notes.

Everything an agent sends is untrusted input: ``sanitize_report`` re-validates
every address and caps the size, so a compromised or buggy agent cannot store
arbitrary text or an unbounded list.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional

MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
MAX_ENTRIES_CEILING = 512
MAX_SELF = 16
# Entries older than this are not "currently seen" and are left out of the list.
FRESH_DAYS = 14
MAX_KNOWN = 2000
NOTES = [
    "Endpoints only report devices they have recently exchanged traffic with, so quiet devices will not appear.",
    "This lists addresses, not identities: a phone or printer appears the same way an unmanaged PC does. Label the ones you know.",
]


def normalise_mac(value: Any) -> Optional[str]:
    text = str(value or "").strip().lower().replace("-", ":")
    return text if MAC_RE.match(text) else None


def _usable_ipv4(value: Any) -> Optional[str]:
    try:
        ip = ipaddress.IPv4Address(str(value or "").strip())
    except ValueError:
        return None
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip == ipaddress.IPv4Address("255.255.255.255"):
        return None
    return str(ip)


def _usable_mac(value: Any) -> Optional[str]:
    mac = normalise_mac(value)
    if mac is None or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None
    if int(mac[:2], 16) & 1:
        return None  # multicast
    return mac


def _timestamp(value: Any) -> str:
    text = str(value or "").strip()
    try:
        parsed = _dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return ""
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed.astimezone(_dt.timezone.utc).replace(microsecond=0).isoformat()


def sanitize_report(value: Any, max_entries: int, now: _dt.datetime) -> Optional[Dict[str, Any]]:
    """The stored form of an agent's ``NetworkNeighbours`` block, or None when the
    block is unusable. An empty ``Entries`` list is a real answer (nothing seen)
    and is kept; an unusable block is not, so a malformed report cannot clear
    what was last known."""
    if not isinstance(value, dict):
        return None
    cap = max(1, min(MAX_ENTRIES_CEILING, int(max_entries)))
    entries_in = value.get("Entries")
    if not isinstance(entries_in, list):
        return None
    seen = set()
    entries: List[Dict[str, str]] = []
    for item in entries_in:
        if not isinstance(item, dict):
            continue
        ip, mac = _usable_ipv4(item.get("Ip")), _usable_mac(item.get("Mac"))
        if ip is None or mac is None or (ip, mac) in seen:
            continue
        seen.add((ip, mac))
        entries.append({"Ip": ip, "Mac": mac})
        if len(entries) >= cap:
            break
    own = value.get("Self") if isinstance(value.get("Self"), dict) else {}
    raw_ips = own.get("Ips") if isinstance(own.get("Ips"), list) else []
    raw_macs = own.get("Macs") if isinstance(own.get("Macs"), list) else []
    self_ips = [ip for ip in (_usable_ipv4(x) for x in raw_ips[:MAX_SELF * 4]) if ip][:MAX_SELF]
    self_macs = [m for m in (_usable_mac(x) for x in raw_macs[:MAX_SELF * 4]) if m][:MAX_SELF]
    collected = _timestamp(value.get("CollectedAt")) or now.replace(microsecond=0).isoformat()
    return {"CollectedAt": collected, "Self": {"Ips": sorted(set(self_ips)), "Macs": sorted(set(self_macs))}, "Entries": entries}


def _endpoint_name(endpoint: Dict[str, Any]) -> str:
    return str(endpoint.get("Hostname") or endpoint.get("ComputerName") or endpoint.get("AgentId") or "?")


def unmanaged_devices(endpoints: Iterable[Dict[str, Any]], known: Dict[str, Dict[str, Any]], now: _dt.datetime) -> Dict[str, Any]:
    """Devices that some enrolled endpoint sees and no enrolled endpoint owns.

    ``known`` maps a MAC to the operator's label for it. A device is managed when
    its MAC is one an enrolled endpoint reported as its own, or when its IP is an
    address an enrolled endpoint reported as its own or was last seen connecting
    from. Labelled devices are listed separately so the list of unknowns shrinks as
    it is worked through."""
    endpoints = list(endpoints)
    cutoff = now - _dt.timedelta(days=FRESH_DAYS)
    own_macs, own_ips = set(), set()
    reporters = 0
    for endpoint in endpoints:
        if not isinstance(endpoint, dict):
            continue
        for key in ("LastSourceIp", "SourceIp"):
            ip = _usable_ipv4(endpoint.get(key))
            if ip:
                own_ips.add(ip)
        block = endpoint.get("NetworkNeighbours")
        if isinstance(block, dict):
            own = block.get("Self") if isinstance(block.get("Self"), dict) else {}
            own_ips.update(ip for ip in (_usable_ipv4(x) for x in (own.get("Ips") if isinstance(own.get("Ips"), list) else [])) if ip)
            own_macs.update(m for m in (_usable_mac(x) for x in (own.get("Macs") if isinstance(own.get("Macs"), list) else [])) if m)

    devices: Dict[str, Dict[str, Any]] = {}
    for endpoint in endpoints:
        if not isinstance(endpoint, dict):
            continue
        block = endpoint.get("NetworkNeighbours")
        if not isinstance(block, dict):
            continue
        collected = _timestamp(block.get("CollectedAt"))
        if not collected or _dt.datetime.fromisoformat(collected) < cutoff:
            continue
        reporters += 1
        name = _endpoint_name(endpoint)
        for entry in block.get("Entries") or []:
            if not isinstance(entry, dict):
                continue
            ip, mac = _usable_ipv4(entry.get("Ip")), _usable_mac(entry.get("Mac"))
            if ip is None or mac is None or mac in own_macs or ip in own_ips:
                continue
            device = devices.setdefault(mac, {"Mac": mac, "Ips": set(), "SeenBy": set(), "LastSeen": ""})
            device["Ips"].add(ip)
            device["SeenBy"].add(name)
            device["LastSeen"] = max(device["LastSeen"], collected)

    unknown: List[Dict[str, Any]] = []
    labelled: List[Dict[str, Any]] = []
    for mac, device in devices.items():
        row = {"Mac": mac, "Ips": sorted(device["Ips"], key=lambda s: tuple(int(p) for p in s.split("."))),
               "SeenBy": sorted(device["SeenBy"])[:5], "SeenByCount": len(device["SeenBy"]), "LastSeen": device["LastSeen"]}
        label = known.get(mac) if isinstance(known, dict) else None
        if isinstance(label, dict) and label.get("label"):
            labelled.append({**row, "Label": str(label.get("label")), "ReviewBy": str(label.get("review_by") or ""), "Note": str(label.get("note") or "")})
        else:
            unknown.append(row)
    unknown.sort(key=lambda r: (-r["SeenByCount"], r["Mac"]))
    labelled.sort(key=lambda r: r["Label"].lower())
    return {"GeneratedAt": now.replace(microsecond=0).isoformat(), "Reporters": reporters, "Unknown": unknown, "Labelled": labelled, "Notes": list(NOTES)}


def validate_label(mac: Any, label: Any, review_by: Any, note: Any, today: _dt.date) -> Dict[str, str]:
    """A cleaned label entry. An empty label means "remove". Raises ValueError with a message safe to show."""
    clean_mac = _usable_mac(mac)
    if clean_mac is None:
        raise ValueError("That is not a usable unicast MAC address.")
    text = str(label or "").strip()
    if not text:
        return {"mac": clean_mac, "label": ""}
    if len(text) > 100:
        raise ValueError("A label can be at most 100 characters.")
    review = str(review_by or "").strip()
    if len(review) != 10:
        raise ValueError("A review date in the form YYYY-MM-DD is required, so a label does not hide a device forever.")
    try:
        when = _dt.date.fromisoformat(review)
    except ValueError:
        raise ValueError("The review date is not a real date.") from None
    if when > today + _dt.timedelta(days=366 * 2):
        raise ValueError("The review date is more than two years away.")
    return {"mac": clean_mac, "label": text, "review_by": when.isoformat(), "note": str(note or "").strip()[:300]}
