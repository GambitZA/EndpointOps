"""Software bill of materials export for one endpoint, in CycloneDX 1.5 and
SPDX 2.3 JSON.

This module is pure: it turns one endpoint record's ``InstalledSoftware`` list
into a document and does no I/O. It never invents data. A record whose agent did
not report a software inventory yields ``SbomUnavailable`` carrying a plain-
language cause and next action, never an empty-looking document, because an empty
SBOM reads as "this machine has no software".

What the documents contain is only what the agent reported: name, version and,
when the agent was configured to send it, the publisher (the package maintainer
or vendor on Linux, the publisher on Windows and macOS). No package URLs, hashes
or licences are written because the inventory carries none of them; SPDX licence
fields say NOASSERTION, which is the format's own word for "not known".
"""
from __future__ import annotations

import datetime as _dt
import re
import uuid
from typing import Any, Dict, List, Optional

FORMATS = ("cyclonedx", "spdx")
MAX_COMPONENTS = 10000
_TOOL_NAME = "EndpointOps"


class SbomUnavailable(Exception):
    """The endpoint has no usable software inventory. ``cause`` and ``action`` are
    both shown to the operator."""

    def __init__(self, cause: str, action: str):
        super().__init__(cause)
        self.cause = cause
        self.action = action


def _clean(value: Any, limit: int = 256) -> str:
    return " ".join(str(value or "").split())[:limit]


def inventory_items(record: Dict[str, Any]) -> List[Dict[str, str]]:
    """The endpoint's reported software as clean ``Name``/``Version``/``Publisher``
    rows, or ``SbomUnavailable`` when nothing usable was reported."""
    raw = record.get("InstalledSoftware")
    collected = _clean(record.get("SoftwareInventoryCollectedAt"))
    if not isinstance(raw, list) or (not raw and not collected):
        raise SbomUnavailable(
            "This endpoint has not reported a software inventory. Collection is off by default, and an older agent version does not send it.",
            "Turn on software inventory (SoftwareInventory.Enabled) and wait for the endpoint's next check-in.",
        )
    items: List[Dict[str, str]] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        name = _clean(entry.get("Name"))
        if not name:
            continue
        items.append({"Name": name, "Version": _clean(entry.get("Version"), 128), "Publisher": _clean(entry.get("Publisher"))})
    if not items:
        raise SbomUnavailable(
            "The endpoint reported a software inventory but it contained no named entries.",
            "Check the endpoint's agent log for an inventory error, then wait for its next check-in.",
        )
    return items[:MAX_COMPONENTS]


def _endpoint_name(record: Dict[str, Any]) -> str:
    for key in ("Endpoint", "ComputerName", "Hostname"):
        name = _clean(record.get(key), 128)
        if name:
            return name
    return "unknown-endpoint"


def _stamp(now: _dt.datetime) -> str:
    return now.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_cyclonedx(record: Dict[str, Any], now: _dt.datetime, tool_version: str = "", serial: Optional[str] = None) -> Dict[str, Any]:
    items = inventory_items(record)
    host = _endpoint_name(record)
    components = []
    for index, item in enumerate(items):
        component: Dict[str, Any] = {"type": "application", "bom-ref": f"sw-{index + 1}", "name": item["Name"]}
        if item["Version"]:
            component["version"] = item["Version"]
        if item["Publisher"]:
            component["supplier"] = {"name": item["Publisher"]}
        components.append(component)
    subject: Dict[str, Any] = {"type": "device", "bom-ref": "endpoint", "name": host}
    os_text = _clean(record.get("OS"))
    if os_text:
        subject["description"] = os_text
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _stamp(now),
            "tools": {"components": [{"type": "application", "name": _TOOL_NAME, "version": tool_version}] if tool_version else [{"type": "application", "name": _TOOL_NAME}]},
            "component": subject,
        },
        "components": components,
        "dependencies": [{"ref": "endpoint", "dependsOn": [c["bom-ref"] for c in components]}],
    }


def _spdx_token(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9.-]", "-", text)[:64] or "x"


def build_spdx(record: Dict[str, Any], now: _dt.datetime, tool_version: str = "", namespace_id: Optional[str] = None) -> Dict[str, Any]:
    items = inventory_items(record)
    host = _endpoint_name(record)
    packages: List[Dict[str, Any]] = [{
        "SPDXID": "SPDXRef-Endpoint",
        "name": host,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "primaryPackagePurpose": "DEVICE",
    }]
    relationships: List[Dict[str, str]] = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Endpoint"}]
    for index, item in enumerate(items):
        spdx_id = f"SPDXRef-Package-{index + 1}"
        package: Dict[str, Any] = {
            "SPDXID": spdx_id,
            "name": item["Name"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }
        if item["Version"]:
            package["versionInfo"] = item["Version"]
        if item["Publisher"]:
            package["supplier"] = f"Organization: {item['Publisher']}"
        packages.append(package)
        relationships.append({"spdxElementId": "SPDXRef-Endpoint", "relationshipType": "CONTAINS", "relatedSpdxElement": spdx_id})
    creator = f"Tool: {_TOOL_NAME}-{tool_version}" if tool_version else f"Tool: {_TOOL_NAME}"
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{_spdx_token(host)}-software-inventory",
        "documentNamespace": f"https://endpointops.invalid/spdx/{_spdx_token(host)}/{namespace_id or uuid.uuid4()}",
        "creationInfo": {"created": _stamp(now), "creators": [creator]},
        "packages": packages,
        "relationships": relationships,
    }


def build(fmt: str, record: Dict[str, Any], now: _dt.datetime, tool_version: str = "") -> Dict[str, Any]:
    if fmt == "cyclonedx":
        return build_cyclonedx(record, now, tool_version)
    if fmt == "spdx":
        return build_spdx(record, now, tool_version)
    raise ValueError("Format must be cyclonedx or spdx.")
