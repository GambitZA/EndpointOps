"""Script library for Script.Run: typed parameters, script assembly and reference checks.

A library entry is a script reviewed once and then used by reference. This module
holds the pure logic shared by the server (which stores entries and checks every
submitted policy), the local signer and the command-line signer (which check a
policy's internal consistency without contacting the server): no I/O, no database,
standard library only.

The security-relevant rule is how a parameter reaches a script. Values are
validated against a typed schema and written into a generated, single-quoted
PowerShell hashtable that is placed above the stored body:

    # EndpointOps script library parameters (generated)
    $EndpointOpsParams = @{ 'Name' = 'value'; 'Count' = 5; 'Flag' = $true }
    # End of generated parameters
    <stored body, byte for byte>

A single-quoted PowerShell string is literal, so a value cannot become code, provided
nothing in it can close the quote. PowerShell treats the typographic quotes U+2018 to
U+201B as quote characters too, so those are refused along with control characters and
newlines. The assembled script is always rebuilt from the stored body and compared
byte for byte, so nobody can hand-edit the parameter block after the fact.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Tuple

PREAMBLE_HEAD = "# EndpointOps script library parameters (generated)"
PREAMBLE_TAIL = "# End of generated parameters"
PARAM_VARIABLE = "$EndpointOpsParams"
INTERPRETERS = ("PowerShell",)

PARAM_TYPES = ("text", "number", "yesno", "choice")
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,39}$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
MAX_PARAMS = 20
MAX_TEXT_LEN = 500
MAX_CHOICES = 30
DEFAULT_REVIEW_DAYS = 180

_SECRET_NAME = re.compile(r"(pass(word|wd|phrase|code)?$|pwd|secret|token|api_?key|access_?key|private_?key|credential)", re.I)

_FORBIDDEN_TEXT = re.compile("[\x00-\x1f\x7f‘’‚‛  ]")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# schema

def validate_schema(schema: Any) -> List[Dict[str, Any]]:
    """Return a cleaned copy of a parameter schema, or raise ValueError saying
    what is wrong in plain language."""
    if schema in (None, ""):
        return []
    if not isinstance(schema, list):
        raise ValueError("The parameter list must be a list.")
    if len(schema) > MAX_PARAMS:
        raise ValueError(f"A script can have at most {MAX_PARAMS} parameters.")
    clean: List[Dict[str, Any]] = []
    seen = set()
    for i, raw in enumerate(schema, start=1):
        if not isinstance(raw, dict):
            raise ValueError(f"Parameter {i} is not an object.")
        name = str(raw.get("name") or "").strip()
        if not NAME_RE.match(name):
            raise ValueError(f"Parameter {i} needs a name of letters, digits and underscores that starts with a letter (up to 40 characters).")
        if _SECRET_NAME.search(name):
            raise ValueError(f"Parameter '{name}' looks like a secret. Parameters are written into the policy in plain text, so a secret must never be one. Have the script read it on the endpoint instead.")
        if name.lower() in seen:
            raise ValueError(f"The parameter name '{name}' is used twice.")
        seen.add(name.lower())
        ptype = str(raw.get("type") or "text").strip().lower()
        if ptype not in PARAM_TYPES:
            raise ValueError(f"Parameter '{name}' has an unknown type '{ptype}'. Use one of: {', '.join(PARAM_TYPES)}.")
        item: Dict[str, Any] = {
            "name": name, "type": ptype, "label": str(raw.get("label") or name).strip()[:80] or name,
            "required": bool(raw.get("required", True)), "help": str(raw.get("help") or "").strip()[:240],
        }
        if ptype == "text":
            max_len = int(raw.get("max_len") or MAX_TEXT_LEN)
            if not 1 <= max_len <= MAX_TEXT_LEN:
                raise ValueError(f"Parameter '{name}': the longest allowed text must be between 1 and {MAX_TEXT_LEN}.")
            item["max_len"] = max_len
            pattern = str(raw.get("pattern") or "")
            if pattern:
                try:
                    re.compile(pattern)
                except re.error as exc:
                    raise ValueError(f"Parameter '{name}': the pattern is not a valid regular expression ({exc}).")
                item["pattern"] = pattern
        elif ptype == "number":
            lo, hi = raw.get("min"), raw.get("max")
            item["min"] = int(lo) if lo not in (None, "") else None
            item["max"] = int(hi) if hi not in (None, "") else None
            if item["min"] is not None and item["max"] is not None and item["min"] > item["max"]:
                raise ValueError(f"Parameter '{name}': the minimum is above the maximum.")
        elif ptype == "choice":
            choices = raw.get("choices")
            if isinstance(choices, str):
                choices = [c.strip() for c in choices.split(",") if c.strip()]
            if not isinstance(choices, list) or not choices or len(choices) > MAX_CHOICES:
                raise ValueError(f"Parameter '{name}': list between 1 and {MAX_CHOICES} choices.")
            cleaned = [str(c) for c in choices]
            for c in cleaned:
                if _FORBIDDEN_TEXT.search(c) or len(c) > 80 or not c:
                    raise ValueError(f"Parameter '{name}': a choice contains a character that is not allowed.")
            item["choices"] = cleaned
        default = raw.get("default")
        if default not in (None, ""):
            item["default"] = default
        clean.append(item)
    return clean


# values

def validate_params(schema: List[Dict[str, Any]], supplied: Any) -> Dict[str, Any]:
    """Validate supplied values against a cleaned schema. Returns the typed values
    in schema order. Raises ValueError naming the parameter and what to change."""
    supplied = supplied if isinstance(supplied, dict) else {}
    unknown = [k for k in supplied if k not in {p["name"] for p in schema}]
    if unknown:
        raise ValueError(f"The script has no parameter called '{unknown[0]}'.")
    out: Dict[str, Any] = {}
    for p in schema:
        name, ptype = p["name"], p["type"]
        label = p.get("label") or name
        value = supplied.get(name, p.get("default"))
        blank = value is None or (isinstance(value, str) and value.strip() == "")
        if blank:
            if p.get("required", True):
                raise ValueError(f"Fill in '{label}'.")
            continue
        if ptype == "text":
            text = str(value)
            if _FORBIDDEN_TEXT.search(text):
                raise ValueError(f"'{label}' contains a line break, control character or curly quote. Remove it and try again.")
            if len(text) > p.get("max_len", MAX_TEXT_LEN):
                raise ValueError(f"'{label}' is longer than {p.get('max_len', MAX_TEXT_LEN)} characters.")
            if p.get("pattern") and not re.fullmatch(p["pattern"], text):
                raise ValueError(f"'{label}' is not in the format this script expects.")
            out[name] = text
        elif ptype == "number":
            try:
                num = int(str(value).strip())
            except ValueError:
                raise ValueError(f"'{label}' must be a whole number.")
            if p.get("min") is not None and num < p["min"]:
                raise ValueError(f"'{label}' must be at least {p['min']}.")
            if p.get("max") is not None and num > p["max"]:
                raise ValueError(f"'{label}' must be at most {p['max']}.")
            out[name] = num
        elif ptype == "yesno":
            if isinstance(value, bool):
                out[name] = value
            elif str(value).strip().lower() in ("true", "yes", "1"):
                out[name] = True
            elif str(value).strip().lower() in ("false", "no", "0"):
                out[name] = False
            else:
                raise ValueError(f"'{label}' must be yes or no.")
        elif ptype == "choice":
            if str(value) not in p["choices"]:
                raise ValueError(f"'{label}' must be one of: {', '.join(p['choices'])}.")
            out[name] = str(value)
    return out


# assembly

def _literal(value: Any) -> str:
    if isinstance(value, bool):
        return "$true" if value else "$false"
    if isinstance(value, int):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"


def preamble_for(params: Dict[str, Any]) -> str:
    """The generated parameter block for typed, already validated values, or ''."""
    if not params:
        return ""
    for name in params:
        if not NAME_RE.match(name):
            raise ValueError("Invalid parameter name.")
    pairs = "; ".join(f"'{name}' = {_literal(v)}" for name, v in params.items())
    return f"{PREAMBLE_HEAD}\n{PARAM_VARIABLE} = @{{ {pairs} }}\n{PREAMBLE_TAIL}\n"


def build_script(body: bytes, params: Dict[str, Any]) -> bytes:
    """Stored body plus the generated parameter block. The body is never altered."""
    return preamble_for(params).encode("utf-8") + body


_PAIR_RE = re.compile(r"'(?P<k>[A-Za-z][A-Za-z0-9_]{0,39})' = (?P<v>\$true|\$false|-?\d+|'(?:[^']|'')*')")


def split_script(assembled: bytes) -> Tuple[Dict[str, Any], bytes]:
    """Inverse of build_script: (parameters, body). Raises ValueError if the script
    begins with the parameter header but the block is not exactly what this module
    generates, so a hand-edited block can never pass as a library script."""
    head = (PREAMBLE_HEAD + "\n").encode("utf-8")
    if not assembled.startswith(head):
        return {}, assembled
    rest = assembled[len(head):]
    line, sep, rest = rest.partition(b"\n")
    tail = (PREAMBLE_TAIL + "\n").encode("utf-8")
    if not sep or not rest.startswith(tail):
        raise ValueError("The generated parameter block is malformed.")
    body = rest[len(tail):]
    text = line.decode("utf-8")
    m = re.fullmatch(re.escape(PARAM_VARIABLE) + r" = @\{ (?P<pairs>.*) \}", text)
    if not m:
        raise ValueError("The generated parameter block is malformed.")
    pairs, pos, params = m.group("pairs"), 0, {}
    while pos < len(pairs):
        pm = _PAIR_RE.match(pairs, pos)
        if not pm:
            raise ValueError("The generated parameter block is malformed.")
        raw = pm.group("v")
        if raw == "$true":
            val: Any = True
        elif raw == "$false":
            val = False
        elif raw.startswith("'"):
            val = raw[1:-1].replace("''", "'")
        else:
            val = int(raw)
        params[pm.group("k")] = val
        pos = pm.end()
        if pos < len(pairs):
            if not pairs.startswith("; ", pos):
                raise ValueError("The generated parameter block is malformed.")
            pos += 2
    if build_script(body, params) != assembled:
        raise ValueError("The generated parameter block is not in the canonical form.")
    return params, body


# references carried in a policy

def make_reference(entry_id: str, version: int, body: bytes, params: Dict[str, Any]) -> Dict[str, Any]:
    return {"Id": entry_id, "Version": int(version), "BodySha256": sha256_hex(body), "Params": dict(params)}


def check_reference_consistency(script_bytes: bytes, reference: Any) -> Tuple[bool, str]:
    """Server-free check used by the signers: the script's own bytes agree with the
    Library reference (body hash and parameter values). Whether the entry is approved
    is the server's decision; this proves the policy is not internally contradictory."""
    if not isinstance(reference, dict):
        return False, "The library reference is not an object."
    try:
        params, body = split_script(script_bytes)
    except ValueError as exc:
        return False, str(exc)
    if sha256_hex(body) != reference.get("BodySha256"):
        return False, "The script does not match the library entry it names."
    if params != (reference.get("Params") or {}):
        return False, "The script's parameters do not match the ones recorded in the library reference."
    return True, ""


def check_against_entry(script_bytes: bytes, reference: Any, entry: Optional[Dict[str, Any]]) -> Tuple[bool, str]:
    """Server-side check: the entry exists, is active, is the named version, and the
    script rebuilds from its stored body and the validated parameters, byte for byte."""
    if not isinstance(reference, dict):
        return False, "The library reference is not an object."
    if entry is None:
        return False, f"There is no script '{reference.get('Id')}' version {reference.get('Version')} in the library."
    if entry.get("status") != "active":
        return False, f"The library script '{entry['id']}' version {entry['version']} has been revoked and can no longer be used."
    if reference.get("BodySha256") != entry["sha256"]:
        return False, "The policy names a different version of the script than the one in the library."
    try:
        params = validate_params(entry["params_schema"], reference.get("Params"))
    except ValueError as exc:
        return False, str(exc)
    if build_script(entry["body"], params) != script_bytes:
        return False, "The script in the policy is not exactly what the library entry produces for these parameters."
    return True, ""


def parse_schema_lines(text: str) -> List[Dict[str, Any]]:
    """Admin-friendly parameter entry, one per line: Name | type | Label | extra.
    type is text, number, yesno or choice. For choice the extra is a comma list; for
    number it is min..max; for text it is an optional pattern. Raises ValueError."""
    items: List[Dict[str, Any]] = []
    for n, line in enumerate((text or "").splitlines(), start=1):
        if not line.strip():
            continue
        cells = [c.strip() for c in line.split("|")]
        if len(cells) < 2:
            raise ValueError(f"Line {n}: write each parameter as  Name | type | Label | extra.")
        item: Dict[str, Any] = {"name": cells[0], "type": cells[1].lower()}
        if len(cells) > 2 and cells[2]:
            item["label"] = cells[2]
        extra = cells[3] if len(cells) > 3 else ""
        if extra:
            if item["type"] == "choice":
                item["choices"] = extra
            elif item["type"] == "number":
                lo, _, hi = extra.partition("..")
                item["min"], item["max"] = lo.strip() or None, hi.strip() or None
            elif item["type"] == "text":
                item["pattern"] = extra
        items.append(item)
    return validate_schema(items)
