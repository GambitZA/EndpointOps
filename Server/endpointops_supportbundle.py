"""Support bundle: one file an administrator can hand to support, built from an allow-list.

Nothing is included unless it is listed here. That is the whole safety argument:

  * Settings are an allow-list of exact paths, each with a type. A value is written only if it is
    a boolean, an integer in range, or one of a fixed set of words for that path. There is no
    free-text setting in the list, so a secret typed into any setting (known or not) cannot reach
    the file, and a new secret-bearing setting added later is excluded by default.
  * Log lines are the one free-text source. Each word is kept only if it is a plain word the product
    or the operating system can itself write (endpointops_logvocab), a small number or a plain file
    path; everything else (keys, tokens, hashes, URLs, addresses, a plain word nothing in the product
    writes, anything with digits mixed into letters) becomes "[x]", and the word after a label such
    as password or token is removed whatever it looks like. A secret made only of ordinary dictionary
    words that the product also uses could still pass; that is the one accepted limit.
  * Self-check rows and versions are produced by this product from fixed templates.

The file is only built when an administrator asks for it, after seeing the preview list, and each
section can be left out. Nothing is sent anywhere.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from typing import Any, Dict, List, Optional

from endpointops_logvocab import VOCAB

BOOL, INT = "bool", "int"

# path -> BOOL | INT | (INT, lo, hi) | tuple of allowed words
CONFIG_ALLOW: Dict[str, Any] = {
    "Deployment.Mode": ("Standard", "Enterprise", "Domain", "Workgroup"),
    "Deployment.EnableStandardFeatures": BOOL,
    "Authentication.Enabled": BOOL,
    "Security.RequireStepUpForDestructive": BOOL,
    "WebServer.TlsMode": ("manual", "letsencrypt", "selfsigned", "off", "http"),
    "Backup.Enabled": BOOL,
    "Backup.ScheduledBackupEnabled": BOOL,
    "Backup.ScheduledBackupRetentionCount": (INT, 0, 1000),
    "Backup.AllowWebRestore": BOOL,
    "Dashboard.StaleAfterHours": (INT, 0, 100000),
    "AgentApi.CheckInIntervalMinutes": (INT, 0, 100000),
    "AgentUpdate.Enabled": BOOL,
    "AgentUpdate.RequireStagedRollout": BOOL,
    "VulnerabilityScanning.Enabled": BOOL,
    "VulnerabilityScanning.WindowsEnabled": BOOL,
    "Retention.EndpointReportRetentionDays": (INT, 0, 100000),
    "Conform.Enabled": BOOL,
    "Dependencies.AllowWebUpdate": BOOL,
    "ToolkitUpdate.AllowWebUpdate": BOOL,
    "UpdateProxyCache.Enabled": BOOL,
    "LogForwarding.Enabled": BOOL,
}

SECTIONS = [
    ("versions", "Versions", "The server version, the Python version and the operating system name."),
    ("config", "Settings (allow-listed)", "Only the on/off switches and numbers named in this list. No names, addresses, paths, keys, tokens or passwords."),
    ("selfcheck", "Self-check results", "The pass/fail list from 'Is EndpointOps healthy?'."),
    ("errors", "Recent errors", "The newest warning and error lines from the server log, with every word that is not a plain word, small number or file path replaced by [x]."),
]
MAX_ERROR_LINES = 100
MAX_LINE = 300

_LINE = re.compile(r"^(\S+)\s+\[(ERROR|WARN|WARNING|CRITICAL)\]\s+(.*)$")
_WORD = re.compile(r"^[A-Za-z][A-Za-z'()-]{0,23}[:,.;]?$")
_NUM = re.compile(r"^\d{1,6}[:,.;]?$")
_PATH = re.compile(r"^/(?:[A-Za-z0-9_.-]{1,24}/?){1,8}[:,.;]?$")
_CAMEL = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_LABEL = re.compile(r"^(?:password|passphrase|secret|token|key|apikey|bearer|authorization|credential|credentials)[:=]?$", re.I)


def config_snapshot(config: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for path, rule in CONFIG_ALLOW.items():
        cur: Any = config
        for part in path.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        if cur is None:
            continue
        if rule == BOOL:
            if isinstance(cur, bool):
                out[path] = cur
        elif isinstance(rule, tuple) and rule and rule[0] == INT:
            if isinstance(cur, int) and not isinstance(cur, bool) and rule[1] <= cur <= rule[2]:
                out[path] = cur
        elif isinstance(rule, tuple):
            if isinstance(cur, str) and cur in rule:
                out[path] = cur
    return out


def _known_word(w: str) -> bool:
    core = re.sub(r"[^A-Za-z]+", " ", w).split()
    parts = [p.lower() for c in core for p in _CAMEL.findall(c)]
    return bool(parts) and all(len(p) < 2 or p in VOCAB or p in ("s", "t", "d") for p in parts)


def scrub_line(line: str) -> Optional[str]:
    m = _LINE.match(line.strip())
    if not m:
        return None
    words, hide_next, out = m.group(3).split(), False, []
    for w in words:
        if hide_next:
            out.append("[x]")
            hide_next = False
            continue
        if _LABEL.match(w):
            out.append(w)
            hide_next = True
            continue
        out.append(w if ((_WORD.match(w) and _known_word(w)) or _NUM.match(w) or _PATH.match(w)) else "[x]")
    text = " ".join(out)[:MAX_LINE]
    stamp = m.group(1) if re.match(r"^\d{4}-\d{2}-\d{2}T[\d:.+-]{8,}$", m.group(1)) else "[x]"
    return f"{stamp} [{m.group(2)}] {text}"


def recent_errors(lines: List[str]) -> List[str]:
    kept = [s for s in (scrub_line(l) for l in lines) if s]
    return kept[-MAX_ERROR_LINES:]


def build_sections(config: Dict[str, Any], versions: Dict[str, Any], selfcheck: Optional[Dict[str, Any]],
                   log_lines: List[str], selfcheck_error: str = "", log_error: str = "") -> List[Dict[str, Any]]:
    """Each section: Id, Label, Description, Items (short preview strings), Content (text for the file),
    Error (why it is empty, if it could not be gathered; a failed read is never an empty section)."""
    cfg = config_snapshot(config)
    sc_rows = (selfcheck or {}).get("Rows") or []
    errs = recent_errors(log_lines)
    data = {
        "versions": ([f"{k}: {v}" for k, v in versions.items()], json.dumps(versions, indent=2, sort_keys=True), ""),
        "config": ([f"{k} = {json.dumps(v)}" for k, v in cfg.items()], json.dumps(cfg, indent=2, sort_keys=True), ""),
        "selfcheck": ([f"{r['Status']}: {r['Title']}" for r in sc_rows], json.dumps(sc_rows, indent=2, default=str), selfcheck_error),
        "errors": (errs, "\n".join(errs) + ("\n" if errs else ""), log_error),
    }
    out = []
    for sid, label, desc in SECTIONS:
        items, content, err = data[sid]
        out.append({"Id": sid, "Label": label, "Description": desc, "Items": items, "Content": content, "Error": err})
    return out


def preview(sections: List[Dict[str, Any]], item_cap: int = 200) -> List[Dict[str, Any]]:
    return [{"Id": s["Id"], "Label": s["Label"], "Description": s["Description"], "Count": len(s["Items"]),
             "Items": s["Items"][:item_cap], "Error": s["Error"]} for s in sections]


def make_zip(sections: List[Dict[str, Any]], include: Optional[List[str]], generated_at: str) -> bytes:
    chosen = [s for s in sections if include is None or s["Id"] in include]
    if not chosen:
        raise ValueError("Choose at least one section to include.")
    buf = io.BytesIO()
    listing = []
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for s in chosen:
            name = s["Id"] + (".txt" if s["Id"] == "errors" else ".json")
            body = s["Content"] if not s["Error"] else f"This section could not be gathered: {s['Error']}\n"
            raw = body.encode("utf-8")
            zf.writestr(name, raw)
            listing.append({"File": name, "Section": s["Label"], "Items": len(s["Items"]), "Sha256": hashlib.sha256(raw).hexdigest()})
        zf.writestr("README.txt", "EndpointOps support bundle\nGenerated: %s\n\nBuilt from an allow-list. It contains only the files listed in manifest.json.\n"
                    "It holds no configuration values other than the listed on/off switches and numbers, and no keys, tokens or passwords.\nLog lines keep only plain words, small numbers and file paths. Nothing was sent anywhere.\n" % generated_at)
        zf.writestr("manifest.json", json.dumps({"GeneratedAt": generated_at, "Files": listing}, indent=2))
    return buf.getvalue()
