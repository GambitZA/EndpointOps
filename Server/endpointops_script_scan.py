"""Static content scan for Script.Run bodies: secrets, identities, infrastructure
names, PII and financial data.

Why this exists: a Script.Run body is signed, stored in the policy table, relayed
to every in-scope endpoint, written to a temp file by the broker and echoed in the
signer's confirmation dialog. Anything typed into it -- a service-account
password, a real server name, a customer's ID number -- is copied to all of those
places and into the audit trail, and cannot be taken back without a new signed
policy version. The scan runs before signing so the operator finds out while the
fix is still free.

What this is not: a proof of safety. It is regular-expression and checksum
matching over text, so it will miss anything encoded, concatenated at run time or
fetched from elsewhere, and it will occasionally flag a harmless literal. A clean
result means "nothing recognisable", never "nothing sensitive". The real
boundaries are the signature, the execution ticket and the broker.

Pure standard library, no I/O, no execution of script content: it is imported by
the server, the local signer app and the command-line signer, and must stay that
way. Evidence is always masked before it leaves this module, so a finding can be
logged or shown without re-leaking the thing it found.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import math
import re
from datetime import date
from typing import Any, Dict, Iterable, List, Optional, Tuple

import endpointops_script_scan_rules as _rules

SCANNER_VERSION = 2

SEVERITY_HIGH = "high"      # weight 25 and over
SEVERITY_MEDIUM = "medium"  # weight 10 and over
SEVERITY_LOW = "low"        # below 10
_SEVERITY_RANK = {SEVERITY_LOW: 0, SEVERITY_MEDIUM: 1, SEVERITY_HIGH: 2}

# Lowest score for each band, highest first. A script with any prohibited
# finding is "Prohibited" regardless of score.
BANDS = ((85, "Critical"), (60, "High"), (30, "Moderate"), (10, "Low"), (0, "Minimal"))
BAND_PROHIBITED = "Prohibited"

MAX_SCAN_BYTES = 1024 * 1024  # same ceiling the broker enforces on a decoded body
MAX_FINDINGS = 300
LARGE_SCRIPT_BYTES = 100 * 1024
LONG_LINE_CHARS = 1500

# (weight, prohibited) for the content rules defined in this module. Behaviour
# rules carry their own weight in endpointops_script_scan_rules.py.
_CONTENT_META: Dict[str, Tuple[int, bool]] = {
    "SECRET-PRIVATE-KEY": (40, True), "SECRET-URL-CREDENTIALS": (35, False), "SECRET-TOKEN-FORMAT": (35, False),
    "SECRET-AUTH-HEADER": (30, False), "SECRET-SECURESTRING-LITERAL": (35, False), "SECRET-CONNECTION-STRING": (35, False),
    "SECRET-COMMAND-LINE": (35, False), "SECRET-LITERAL-ASSIGNMENT": (35, False), "SECRET-SAS-TOKEN": (35, False),
    "SECRET-PRODUCT-KEY": (25, False),
    "PII-EMAIL": (12, False), "IDENT-ACCOUNT-NAME": (12, False), "IDENT-PROFILE-PATH": (10, False),
    "PII-LABELLED-VALUE": (12, False), "PII-NATIONAL-ID": (35, False), "PII-PHONE": (4, False),
    "FIN-CARD-NUMBER": (40, True), "FIN-IBAN": (25, False),
    "INFRA-UNC-PATH": (10, False), "INFRA-HOST-PARAMETER": (10, False), "INFRA-INTERNAL-HOSTNAME": (4, False),
    "INFRA-PRIVATE-IP": (10, False), "INFRA-PUBLIC-IP": (8, False), "INFRA-DATABASE-SERVER": (12, False),
    "INFRA-CLOUD-ACCOUNT": (10, False),
    "OBFUSC-BIDI": (30, False), "OBFUSC-INVISIBLE": (15, False), "OBFUSC-HOMOGLYPH": (15, False),
    "OBFUSC-ENCODED-BLOB": (20, False), "OBFUSC-COMPRESSED-BLOB": (25, False), "OBFUSC-EMBEDDED-BINARY": (40, True),
    "OBFUSC-BYTE-ARRAY": (25, False), "OBFUSC-LONG-LINE": (8, False), "SIZE-LARGE": (10, False),
    "EXEC-DECODE-RUN": (40, True), "RUN-NO-CONTRACT": (20, False), "RUN-NO-ERROR-HANDLING": (4, False),
    "LEAK-SECRET-OUTPUT": (15, False), "LEAK-SECURESTRING-DECRYPT": (15, False),
}


def severity_for_weight(weight: int) -> str:
    return SEVERITY_HIGH if weight >= 25 else SEVERITY_MEDIUM if weight >= 10 else SEVERITY_LOW


class Finding(dict):
    """A plain dict (so it serialises as-is) with a stable key set."""


def _mask(value: str) -> str:
    """Show enough to locate the value in the script without reproducing it."""
    v = value.strip()
    if len(v) <= 4:
        return "*" * len(v)
    return f"{v[:2]}{'*' * min(len(v) - 3, 12)}{v[-1]}"


def _finding(rule: str, severity: Optional[str], category: str, line: int, title: str, fix: str,
             evidence: str = "") -> Finding:
    """`severity` is accepted for call-site readability but the weight decides it."""
    if rule in _CONTENT_META:
        weight, prohibited = _CONTENT_META[rule]
    else:
        r = _rules.BY_ID[rule]
        weight, prohibited = r.weight, r.prohibited
    return Finding(
        rule=rule, severity=severity_for_weight(weight), category=category, line=line,
        title=title, fix=fix, evidence=_mask(evidence) if evidence else "",
        weight=weight, prohibited=prohibited,
    )


# checksums

def luhn_ok(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def iban_ok(raw: str) -> bool:
    s = re.sub(r"\s+", "", raw).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    rearranged = s[4:] + s[:4]
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


def south_african_id_ok(digits: str) -> bool:
    """YYMMDD SSSS C A Z: real date, citizenship 0/1, Luhn check digit."""
    if not re.fullmatch(r"\d{13}", digits):
        return False
    yy, mm, dd = int(digits[0:2]), int(digits[2:4]), int(digits[4:6])
    if digits[10] not in "01":
        return False
    # The century is not encoded; accept either and let the date decide.
    for century in (1900, 2000):
        try:
            date(century + yy, mm, dd)
            break
        except ValueError:
            continue
    else:
        return False
    return luhn_ok(digits)


def us_ssn_ok(area: str, group: str, serial: str) -> bool:
    if area in ("000", "666") or area.startswith("9"):
        return False
    return group != "00" and serial != "0000"


_CARD_PREFIX = re.compile(r"^(4\d{12}(\d{3})?(\d{3})?|5[1-5]\d{14}|2(2[2-9]\d|[3-6]\d\d|7[01]\d|720)\d{12}|3[47]\d{13}|6011\d{12}|65\d{14}|35(2[89]|[3-8]\d)\d{12}|3(0[0-5]|[68]\d)\d{11,12})$")


def card_number_ok(digits: str) -> bool:
    return 13 <= len(digits) <= 19 and bool(_CARD_PREFIX.match(digits)) and luhn_ok(digits)


# value filters

_PLACEHOLDER = re.compile(
    r"^(<[^>]*>|\.{2,}|x{3,}|\*{3,}|#{3,}|\$null|null|none|nil|true|false|n/a|tbd|todo|changeme!?)$", re.I)
_TERMS = ("password", "passwd", "passphrase", "passcode", "pwd", "secret", "token", "apikey",
          "api_key", "api-key", "accesskey", "access_key", "access-key", "privatekey", "private_key",
          "private-key", "clientsecret", "client_secret", "client-secret", "sharedaccesskey",
          "accountkey", "credential")
# A name that merely describes where a secret lives, or how long it lasts, holds
# no secret itself: $tokenPath = 'C:\x', $passwordPolicy = 'complex'.
_NOT_A_VALUE_SUFFIX = re.compile(
    r"(path|file|dir|folder|url|uri|name|type|length|count|id|expiry|expires|lifetime|endpoint|"
    r"prefix|header|policy|required|enabled|setting|label|prompt|hint|param|complexity|history|"
    r"never|provider|store|vault|keyname)s?$", re.I)


def _key_is_secretish(key: str) -> bool:
    k = key.strip("$-/{}'\"").strip()
    low = k.lower()
    if not low or _NOT_A_VALUE_SUFFIX.search(low):
        return False
    if any(t in low for t in _TERMS):
        return True
    # Bare "pass" counts only as a whole word or a CamelCase/underscored suffix, so
    # that "bypass", "passthru" and "passed" are left alone.
    return bool(re.fullmatch(r"(?:.*[_.\-])?pass", low) or re.search(r"[a-z0-9]Pass$", k) or low == "pass")


def _literal_secret_value(raw: str) -> Optional[str]:
    """The literal behind an assignment, or None if the right-hand side is an
    expression, a variable, a prompt or a placeholder."""
    v = raw.strip().rstrip(",;")
    if not v:
        return None
    quote = v[0] if v[0] in "'\"" else ""
    if quote:
        end = v.find(quote, 1)
        v = v[1:end] if end > 0 else v[1:]
        if quote == '"':
            stripped = re.sub(r"\$\{?[\w:]+\}?|\$\([^)]*\)", "", v)
            if len(stripped.strip()) < 3:
                return None
    elif v[0] in "$@(%{[`" or v.lower().startswith(("read-host", "get-", "convertto-", "[system", "[environment")):
        return None
    v = v.strip()
    if len(v) < 3 or _PLACEHOLDER.match(v):
        return None
    if v.isdigit() and len(v) < 4:
        return None
    return v


# patterns

_KV_STRICT = re.compile(
    r"""(?P<key>[$\-/]{0,2}[\w][\w.\-]*)['"\]}]?\s*[:=]\s*(?P<val>"[^"\r\n]*"|'[^'\r\n]*'|[^\s'",;)#|&]+)""")
_PARAM_SPACE = re.compile(
    r"""(?<![\w])-(?P<key>[A-Za-z]*(?:Password|Passwd|Passphrase|Pwd|Secret|Token|ApiKey|AccessKey|PrivateKey)[A-Za-z]*)\s+(?P<val>"[^"\r\n]*"|'[^'\r\n]*'|(?!-)[A-Za-z0-9_!@#%^*+=.\-]{3,})""",
    re.I)

_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_URL_CREDS = re.compile(r"(?i)\b[a-z][a-z0-9+.\-]*://([^/\s:@'\"]+):([^/\s@'\"]+)@")
_SECURESTRING_LITERAL = re.compile(
    r"""(?i)ConvertTo-SecureString\s+(?:-String\s+)?(?P<val>"[^"\r\n]*"|'[^'\r\n]*')[^\r\n]*-AsPlainText|"""
    r"""ConvertTo-SecureString[^\r\n]*-AsPlainText[^\r\n]*?(?P<val2>"[^"\r\n]*"|'[^'\r\n]*')""")
_NATIVE_ARG = (
    (re.compile(r"(?i)\bcmdkey\b[^\r\n]*?/pass:(\S+)"), "cmdkey"),
    (re.compile(r"(?i)\bnet(?:1)?\s+use\b[^\r\n]*?\s(?!/)(\S+)\s+/user:"), "net use"),
    (re.compile(r"(?i)\bschtasks\b[^\r\n]*?/rp\s+(\S+)"), "schtasks"),
    (re.compile(r"(?i)\bpsexec(?:64)?\b[^\r\n]*?\s-p\s+(\S+)"), "psexec"),
    (re.compile(r"(?i)\bsqlcmd\b[^\r\n]*?\s-P\s+(\S+)"), "sqlcmd"),
    (re.compile(r"(?i)\bwmic\b[^\r\n]*?/password:(\S+)"), "wmic"),
    (re.compile(r"(?i)\b(?:mysql|mysqldump)\b[^\r\n]*?\s-p(\S{3,})"), "mysql"),
    (re.compile(r"(?i)\bsshpass\b[^\r\n]*?\s-p\s+(\S+)"), "sshpass"),
    (re.compile(r"(?i)\bcurl\b[^\r\n]*?(?:-u|--user)\s+['\"]?[^\s:'\"]+:([^\s'\"]+)"), "curl"),
)
_AUTH_HEADER = re.compile(r"""(?i)\b(?:bearer|basic)\s+(?P<val>[A-Za-z0-9._~+/=\-]{16,})""")
_TOKEN_FORMATS: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "an AWS access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "a GitHub token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "a Slack token"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "a Google API key"),
    (re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b"), "a Stripe live key"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), "a JSON Web Token"),
    (re.compile(r"(?i)\b(?:AccountKey|SharedAccessKey)\s*=\s*[A-Za-z0-9+/]{30,}={0,2}"), "an Azure storage or bus key"),
    (re.compile(r"\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b"), "an NTLM hash pair"),
    (re.compile(r"\b(?:\d{6}-){7}\d{6}\b"), "a BitLocker recovery password"),
)
_CONN_PASSWORD = re.compile(r"(?i)\b(?:password|pwd)\s*=\s*(?P<val>[^;\s'\"$][^;'\"]*)")

_UPN_OR_EMAIL = re.compile(r"(?<![\w.%+\-])[A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}\b")
_EMAIL_IGNORED_DOMAINS = ("example.com", "example.org", "example.net", "test.com", "invalid", "localhost",
                          "contoso.com", "fabrikam.com", "domain.com", "yourdomain.com", "company.com")
_DOMAIN_USER = re.compile(r"(?<![\w\\.:$%])([A-Za-z][A-Za-z0-9\-]{1,14})\\([A-Za-z0-9][A-Za-z0-9._\-$]{1,30})(?![\w\\])")
_DOMAIN_USER_CONTEXT = re.compile(
    r"(?i)(-credential|-user(?:name)?|-identity|-member|-principal|-account|-runas|runas|/user:|net\s+use|"
    r"add-localgroupmember|add-adgroupmember|new-scheduledtaskprincipal|userid|su\s+-)")
_NOT_A_DOMAIN = {
    "nt", "builtin", "workgroup", "hklm", "hkcu", "hkcr", "hku", "hkcc", "windows", "microsoft", "system32",
    "syswow64", "program", "programdata", "users", "software", "system", "appdata", "local", "roaming",
    "temp", "tmp", "wow6432node", "currentversion", "policies", "classes", "services", "control",
    "currentcontrolset", "env", "variable", "function", "alias", "cert", "wsman", "sqlserver", "applications",
    "root", "my", "trustedpublisher", "ca", "windowsapps", "modules", "scripts", "drivers",
}
_WELL_KNOWN_ACCOUNTS = {"system", "administrators", "users", "everyone", "authenticated users", "local service",
                        "network service", "interactive", "network", "batch", "service", "guests",
                        "remote desktop users", "administrator"}
_PROFILE_PATH = re.compile(r"(?i)\b[a-z]:\\users\\(?P<name>[^\\/'\"\s*%$<>|?:]+)\\")
_PROFILE_SAFE = {"public", "default", "default user", "all users", "defaultuser0", "administrator"}

_UNC = re.compile(r"(?<![\w\\$.:])\\\\(?P<host>[A-Za-z0-9][A-Za-z0-9.\-]{1,62})\\")
_HOST_PARAM = re.compile(
    r"""(?i)(?<![\w])-(?:ComputerName|Computer|CN|Server|SqlInstance|DomainController|HostName|Node|Cluster)\s+['"]?(?P<host>[A-Za-z0-9][A-Za-z0-9.\-]*)['"]?""")
_HOST_IGNORED = {"localhost", "local", "."}
_INTERNAL_FQDN = re.compile(
    r"(?i)\b(?P<host>[a-z0-9][a-z0-9\-]{1,62}(?:\.[a-z0-9\-]{1,62})*\.(?:local|lan|corp|internal|intranet|home|localdomain))\b")
_PRIVATE_IP = re.compile(
    r"(?<![\d.])(?P<ip>10(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|"
    r"172\.(?:1[6-9]|2\d|3[01])(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){2}|"
    r"192\.168(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){2})(?![\d.]*\d)(?!\.\d)")
_DB_CONN = re.compile(r"(?i)\b(?:Server|Data Source|Host)\s*=\s*(?P<host>[^;'\"\s$]+)\s*;[^'\"\r\n]*(?:Database|Initial Catalog)\s*=")

_PHONE = re.compile(r"(?<![\w.])\+(?:\d[ \-()]?){9,14}\d(?![\w])")
_SA_ID_CANDIDATE = re.compile(r"(?<![\d])\d{13}(?![\d])")
_SSN = re.compile(r"(?<![\d\-])(\d{3})-(\d{2})-(\d{4})(?![\d\-])")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")
_CARD = re.compile(r"(?<![\w\-])(?:\d[ \-]?){12,18}\d(?![\w\-])")
_LABELLED_PII = re.compile(
    r"""(?i)(?P<key>[$\-/]{0,2}(?:ssn|socialsecurity|passport\w*|idnumber|id_number|nationalid|taxnumber|tax_number|"""
    r"""taxid|salary|dob|dateofbirth|birthdate|iban|accountnumber|account_number|cardnumber|card_number|"""
    r"""cvv|cvc|routing\w*|swift|bic|sortcode|bankaccount\w*)[\w]*)['"\]}]?\s*[:=]\s*(?P<val>"[^"\r\n]+"|'[^'\r\n]+'|\d[\w\- ]{3,})""")


def _is_ignorable_email(addr: str) -> bool:
    domain = addr.rsplit("@", 1)[1].lower()
    return any(domain == d or domain.endswith("." + d) for d in _EMAIL_IGNORED_DOMAINS)


# scanners (one per concern, each yields findings for a single line)

_FIX_SECRET = ("Remove the value from the script and have the script read it at run time from somewhere the "
               "policy does not carry (for example an endpoint-local protected file or the credential store). "
               "If this value was ever real, treat it as exposed and rotate it. Then re-run the check.")


def _scan_secrets(line: str, n: int) -> Iterable[Finding]:
    if _PRIVATE_KEY.search(line):
        yield _finding("SECRET-PRIVATE-KEY", SEVERITY_HIGH, "secret", n,
                       "A private key is embedded in the script. Anyone who can read the policy can use it.",
                       "Delete the key block and rotate the key pair. Keep private keys on the endpoint or in a vault, "
                       "never in a signed policy. Then re-run the check.")
    for m in _URL_CREDS.finditer(line):
        yield _finding("SECRET-URL-CREDENTIALS", SEVERITY_HIGH, "secret", n,
                       "A user name and password are written into a URL, so they are sent and logged in clear text.",
                       _FIX_SECRET, m.group(2))
    for pat, what in _TOKEN_FORMATS:
        for m in pat.finditer(line):
            yield _finding("SECRET-TOKEN-FORMAT", SEVERITY_HIGH, "secret", n,
                           f"The text matches {what}.", _FIX_SECRET, m.group(0))
    for m in _AUTH_HEADER.finditer(line):
        v = m.group("val")
        if not v.startswith("$") and not _PLACEHOLDER.match(v):
            yield _finding("SECRET-AUTH-HEADER", SEVERITY_HIGH, "secret", n,
                           "A bearer or basic authorization value is written into the script.", _FIX_SECRET, v)
    for m in _SECURESTRING_LITERAL.finditer(line):
        v = _literal_secret_value(m.group("val") or m.group("val2") or "")
        if v:
            yield _finding("SECRET-SECURESTRING-LITERAL", SEVERITY_HIGH, "secret", n,
                           "A password is converted from a plain-text literal. The literal is stored in the policy.",
                           _FIX_SECRET, v)
    for m in _CONN_PASSWORD.finditer(line):
        v = _literal_secret_value(m.group("val"))
        if v:
            yield _finding("SECRET-CONNECTION-STRING", SEVERITY_HIGH, "secret", n,
                           "A connection string carries a literal password.", _FIX_SECRET, v)
    for pat, tool in _NATIVE_ARG:
        for m in pat.finditer(line):
            v = _literal_secret_value(m.group(1))
            if v:
                yield _finding("SECRET-COMMAND-LINE", SEVERITY_HIGH, "secret", n,
                               f"{tool} is given a password on its command line. It is stored in the policy and "
                               "visible in process listings and command-line audit logs.", _FIX_SECRET, v)
    seen_spans: List[Tuple[int, int]] = []
    for pat in (_PARAM_SPACE, _KV_STRICT):
        for m in pat.finditer(line):
            if any(a <= m.start() < b for a, b in seen_spans):
                continue
            if not _key_is_secretish(m.group("key")):
                continue
            v = _literal_secret_value(m.group("val"))
            if v:
                seen_spans.append((m.start(), m.end()))
                yield _finding("SECRET-LITERAL-ASSIGNMENT", SEVERITY_HIGH, "secret", n,
                               f"A literal value is assigned to '{m.group('key').strip('$-/{}')}', a name that holds a secret.",
                               _FIX_SECRET, v)


def _scan_identity(line: str, n: int, url_cred_spans: List[Tuple[int, int]]) -> Iterable[Finding]:
    for m in _UPN_OR_EMAIL.finditer(line):
        if any(a <= m.start() < b for a, b in url_cred_spans) or _is_ignorable_email(m.group(0)):
            continue
        yield _finding("PII-EMAIL", SEVERITY_MEDIUM, "pii", n,
                       "An email address or user principal name is written into the script. It identifies a real person or account.",
                       "Take the address from policy scope or from the endpoint at run time instead of typing it in, or replace it "
                       "with a role mailbox that does not name a person. Then re-run the check.", m.group(0))
    for m in _DOMAIN_USER.finditer(line):
        dom, usr = m.group(1).lower(), m.group(2).lower()
        if dom in _NOT_A_DOMAIN or usr in _WELL_KNOWN_ACCOUNTS or usr.endswith("$"):
            continue
        if not _DOMAIN_USER_CONTEXT.search(line):
            continue
        yield _finding("IDENT-ACCOUNT-NAME", SEVERITY_MEDIUM, "identity", n,
                       "A specific domain account name is written into the script, which discloses how accounts are named "
                       "in this environment and ties the policy to one account.",
                       "Resolve the account at run time (for example from the current session or an endpoint-local setting), or "
                       "use a well-known group such as BUILTIN\\Administrators. Then re-run the check.", m.group(0))
    for m in _PROFILE_PATH.finditer(line):
        name = m.group("name")
        if name.lower() in _PROFILE_SAFE:
            continue
        yield _finding("IDENT-PROFILE-PATH", SEVERITY_MEDIUM, "identity", n,
                       "A path names one user's profile folder, so the script only works for that person and discloses their account name.",
                       "Use $env:USERPROFILE, $env:PUBLIC or $env:ProgramData instead of a literal profile path. Then re-run the check.", name)
    for m in _LABELLED_PII.finditer(line):
        raw = m.group("val").strip("'\"").strip()
        if not raw or raw.startswith("$") or _PLACEHOLDER.match(raw):
            continue
        yield _finding("PII-LABELLED-VALUE", SEVERITY_MEDIUM, "pii", n,
                       f"A literal is assigned to '{m.group('key').strip('$-/')}', a name that normally holds personal or financial data.",
                       "Do not put personal or financial values in a policy. Read them from the endpoint at run time, or remove the "
                       "need for them. Then re-run the check.", raw)


def _scan_infrastructure(line: str, n: int) -> Iterable[Finding]:
    for m in _UNC.finditer(line):
        host = m.group("host")
        if host in ("?", ".") or host.lower() in _HOST_IGNORED:
            continue
        yield _finding("INFRA-UNC-PATH", SEVERITY_MEDIUM, "infrastructure", n,
                       "A network share path names a specific server.",
                       "Take the server name from a policy argument or an endpoint-local setting so the script is portable and does not "
                       "disclose your server names. Then re-run the check.", host)
    for m in _HOST_PARAM.finditer(line):
        host = m.group("host")
        if host.lower() in _HOST_IGNORED or host.lower().startswith("env:"):
            continue
        yield _finding("INFRA-HOST-PARAMETER", SEVERITY_MEDIUM, "infrastructure", n,
                       "A specific server or computer name is passed to a command.",
                       "Read the target from an endpoint-local setting instead of typing it into the script. Then re-run the check.", host)
    for m in _INTERNAL_FQDN.finditer(line):
        yield _finding("INFRA-INTERNAL-HOSTNAME", SEVERITY_LOW, "infrastructure", n,
                       "An internal-looking host name is written into the script.",
                       "If it names a real server, read it from an endpoint-local setting. If it is a harmless literal, you can ignore this. "
                       "Then re-run the check.", m.group("host"))
    for m in _PRIVATE_IP.finditer(line):
        yield _finding("INFRA-PRIVATE-IP", SEVERITY_MEDIUM, "infrastructure", n,
                       "A private IP address is written into the script, which discloses part of the internal network layout.",
                       "Use a name or an endpoint-local setting, not an address. Then re-run the check.", m.group("ip"))
    for m in _DB_CONN.finditer(line):
        host = m.group("host")
        if host.lower() in _HOST_IGNORED or host.startswith("("):
            continue
        yield _finding("INFRA-DATABASE-SERVER", SEVERITY_MEDIUM, "infrastructure", n,
                       "A database connection string names a specific server and database.",
                       "Read the connection details from an endpoint-local setting. Then re-run the check.", host)


def _scan_personal_and_financial(line: str, n: int) -> Iterable[Finding]:
    claimed: List[Tuple[int, int]] = []
    for m in _SA_ID_CANDIDATE.finditer(line):
        if south_african_id_ok(m.group(0)):
            claimed.append(m.span())
            yield _finding("PII-NATIONAL-ID", SEVERITY_HIGH, "pii", n,
                           "A 13-digit number that passes the South African ID number checks is in the script.",
                           "Remove it. An identity number must never be in a signed policy. If it is not an ID number, "
                           "break it up or read it from elsewhere so the pattern no longer matches. Then re-run the check.", m.group(0))
    for m in _SSN.finditer(line):
        if us_ssn_ok(*m.groups()):
            yield _finding("PII-NATIONAL-ID", SEVERITY_HIGH, "pii", n,
                           "A number in the format of a US Social Security number is in the script.",
                           "Remove it. A government identifier must never be in a signed policy. Then re-run the check.", m.group(0))
    for m in _CARD.finditer(line):
        if any(a <= m.start() < b for a, b in claimed):
            continue
        digits = re.sub(r"\D", "", m.group(0))
        if card_number_ok(digits):
            yield _finding("FIN-CARD-NUMBER", SEVERITY_HIGH, "financial", n,
                           "A number that passes the payment card checks is in the script.",
                           "Remove it. Card numbers must never be stored in a policy. Then re-run the check.", digits)
    for m in _IBAN.finditer(line):
        if iban_ok(m.group(0)):
            yield _finding("FIN-IBAN", SEVERITY_HIGH, "financial", n,
                           "A valid bank account number (IBAN) is in the script.",
                           "Remove it and read it from the system that owns it. Then re-run the check.", m.group(0))
    for m in _PHONE.finditer(line):
        if re.sub(r"\D", "", m.group(0)) and 10 <= len(re.sub(r"\D", "", m.group(0))) <= 15:
            yield _finding("PII-PHONE", SEVERITY_LOW, "pii", n,
                           "An international phone number is written into the script.",
                           "If it belongs to a person, remove it. Then re-run the check.", m.group(0))


# public API

_SECRET_OUTPUT_VAR = re.compile(
    r"(?i)\b(?:write-host|write-output|write-verbose|write-warning|write-information|echo|out-file|add-content|set-content|tee-object)\b"
    r"[^\r\n]*\$\{?(?:\w+:)?\w*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\w*")
_SECURESTRING_DECRYPT = re.compile(
    r"(?i)convertfrom-securestring[^\r\n]*-asplaintext|getnetworkcredential\(\)\.password|securestringtobstr|ptrtostringauto|ptrtostringbstr")
_LEAK_PATTERNS = (
    (_SECRET_OUTPUT_VAR, "LEAK-SECRET-OUTPUT",
     "A secret-named variable is written to output or a file. The result record is stored, so the secret would be too.",
     "Never print or log secrets. Log only that the step succeeded. Then re-run the check."),
    (_SECURESTRING_DECRYPT, "LEAK-SECURESTRING-DECRYPT",
     "Converts a protected secret back to plain text in memory.",
     "Pass the SecureString or credential object to the command that needs it. Then re-run the check."),
)
_SAS_TOKEN = re.compile(r"(?i)[?&]sig=[A-Za-z0-9%+/=]{20,}")
_PRODUCT_KEY = re.compile(r"\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b")
_CLOUD_ACCOUNT = re.compile(
    r"(?i)arn:aws:[a-z0-9\-]*:[a-z0-9\-]*:\d{12}:|-(?:tenantid|subscriptionid|accountid)\s+['\"]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_IPV4 = re.compile(r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d]|\.\d)")
_VERSION_CONTEXT = re.compile(r"(?i)(?:version|ver|\bv|\[version\]|assemblyversion)\W{0,4}$")
_BIDI = re.compile("[‪-‮⁦-⁩]")
_INVISIBLE = re.compile("[​-‍⁠­᠎﻿]")
_MIXED_SCRIPT_WORD = re.compile(r"\w*[A-Za-z]\w*[Ͱ-ϿЀ-ӿ]\w*|\w*[Ͱ-ϿЀ-ӿ]\w*[A-Za-z]\w*")
_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")
_BYTE_ARRAY = re.compile(r"(?i)(?:0x[0-9a-f]{2}\s*,\s*){60,}")
_DECODERS = re.compile(r"(?i)frombase64string|\b(?:deflate|gzip|brotli)stream\b|base64\s+(?:-d|--decode)\b")
_RUNNERS = re.compile(r"(?i)\b(?:invoke-expression|iex)\b|\[scriptblock\]::create|\|\s*(?:ba|z)?sh\b|\.invoke\(\s*\)|(?:^|[;&|(]\s*)eval\s|(?:^|[;&|]\s*)&\s*\$")
_HAS_ERROR_HANDLING_PS = re.compile(r"(?i)\$erroractionpreference\s*=\s*['\"]?stop|\btry\s*\{|-erroraction\s+stop")
_HAS_ERROR_HANDLING_SH = re.compile(r"(?m)^\s*set\s+-[a-z]*e|\btrap\s")
_OK_FIELD = re.compile(r"(?i)[\"']?\bok\b[\"']?\s*[:=]")


def _entropy(s: str) -> float:
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _public_ip_ok(ip: str, before: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if not addr.is_global or ip.startswith(("0.", "255.")):
        return False
    return not _VERSION_CONTEXT.search(before[-14:])


def _scan_content_extras(line: str, n: int) -> Iterable[Finding]:
    for m in _SAS_TOKEN.finditer(line):
        yield _finding("SECRET-SAS-TOKEN", None, "secret", n,
                       "A shared access signature is written into a URL. Anyone holding the URL has the access it grants.",
                       _FIX_SECRET, m.group(0))
    for m in _PRODUCT_KEY.finditer(line):
        k = m.group(0)
        if re.search(r"[A-Z]", k) and re.search(r"\d", k) and len(set(k.replace("-", ""))) > 6:
            yield _finding("SECRET-PRODUCT-KEY", None, "secret", n,
                           "The text looks like a software licence or product key.",
                           "Do not carry licence keys in a policy. Read them from an endpoint-local protected file. If this is not a key, ignore this. Then re-run the check.", k)
    for m in _CLOUD_ACCOUNT.finditer(line):
        yield _finding("INFRA-CLOUD-ACCOUNT", None, "infrastructure", n,
                       "A cloud account, tenant or subscription identifier is written into the script.",
                       "Read it from an endpoint-local setting so the policy does not disclose your cloud layout. Then re-run the check.", m.group(0))
    for m in _IPV4.finditer(line):
        if _public_ip_ok(m.group(0), line[:m.start()]):
            yield _finding("INFRA-PUBLIC-IP", None, "infrastructure", n,
                           "A public IP address is written into the script. Where the script sends data to a fixed address, that address is part of the policy forever.",
                           "Use a name you control, or read the address from an endpoint-local setting. If it is only an example, ignore this. Then re-run the check.", m.group(0))


def _scan_whole_text(lines: List[str], raw_len: int, interpreter: str, code_flags: List[bool]) -> Iterable[Finding]:
    shell = interpreter.strip().lower() in ("bash", "sh", "zsh", "dash")
    for i, line in enumerate(lines, start=1):
        if _BIDI.search(line):
            yield _finding("OBFUSC-BIDI", None, "obfuscation", i,
                           "Contains invisible text-direction controls that make code display differently from how it runs (a 'Trojan Source' attack).",
                           "Retype the line in a plain editor. Do not paste it from a web page or document. Then re-run the check.")
        if _INVISIBLE.search(line):
            yield _finding("OBFUSC-INVISIBLE", None, "obfuscation", i,
                           "Contains zero-width or invisible characters that a reader cannot see.",
                           "Retype the line in a plain editor. Then re-run the check.")
        for w in _MIXED_SCRIPT_WORD.finditer(line):
            yield _finding("OBFUSC-HOMOGLYPH", None, "obfuscation", i,
                           f"The word '{w.group(0)[:30]}' mixes Latin letters with look-alike Greek or Cyrillic letters, which can disguise one name as another.",
                           "Retype the word using only plain letters. Then re-run the check.")
            break
        flagged_blob = False
        for m in _B64_BLOB.finditer(line):
            blob = m.group(0)
            if _entropy(blob) < 4.0:
                continue
            flagged_blob = True
            try:
                head = base64.b64decode(blob[:64] + "=" * (-len(blob[:64]) % 4))[:4]
            except (binascii.Error, ValueError):
                head = b""
            if head[:2] == b"MZ" or head[:4] == b"\x7fELF" or head[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xce\xfa\xed\xfe"):
                yield _finding("OBFUSC-EMBEDDED-BINARY", None, "obfuscation", i,
                               "A program is embedded in the script as encoded data. It is a payload nobody can review.",
                               "Deliver programs through Package.Ensure with a signed installer. Remove the blob. Then re-run the check.")
            elif head[:2] == b"\x1f\x8b":
                yield _finding("OBFUSC-COMPRESSED-BLOB", None, "obfuscation", i,
                               "A compressed block of data is embedded in the script. Compression is used to hide payloads from review.",
                               "Keep the content readable, or remove it. Then re-run the check.")
            else:
                yield _finding("OBFUSC-ENCODED-BLOB", None, "obfuscation", i,
                               "A long encoded block of data is embedded in the script and cannot be reviewed.",
                               "Keep the content readable, or explain what the data is in a comment. Then re-run the check.")
            break
        if _BYTE_ARRAY.search(line):
            yield _finding("OBFUSC-BYTE-ARRAY", None, "obfuscation", i,
                           "A long array of raw bytes is written into the script. This is how shellcode and binaries are smuggled.",
                           "Remove it. Then re-run the check.")
        elif len(line) > LONG_LINE_CHARS and not flagged_blob:
            yield _finding("OBFUSC-LONG-LINE", None, "obfuscation", i,
                           "A very long line that is hard to review.", "Break it into readable lines. Then re-run the check.")
    if raw_len > LARGE_SCRIPT_BYTES:
        yield _finding("SIZE-LARGE", None, "runtime", 1,
                       f"The script is {raw_len // 1024} KB. A script this large is hard to review in full.",
                       "Split it, or move logic into a reviewed capability. Then re-run the check.")
    code_lines = [l for l, is_code in zip(lines, code_flags) if is_code]
    code_text = "\n".join(code_lines)
    if _DECODERS.search(code_text) and _RUNNERS.search(code_text):
        line_no = next((i for i, (l, c) in enumerate(zip(lines, code_flags), start=1) if c and _DECODERS.search(l)), 1)
        yield _finding("EXEC-DECODE-RUN", None, "execution", line_no,
                       "Decodes or decompresses data and also runs code from a string. This is the standard way to hide a payload.",
                       "Remove it. This is not permitted in a Script.Run policy: write the logic out in plain text. Then re-run the check.")
    if not (("beforestate" in code_text.lower()) and ("afterstate" in code_text.lower()) and _OK_FIELD.search(code_text)):
        yield _finding("RUN-NO-CONTRACT", None, "runtime", 1,
                       "The script does not appear to print the result line the broker requires (BeforeState, AfterState, Ok, Error). Without it the run is always reported as failed.",
                       'End the script by printing one JSON line, for example {"BeforeState":...,"AfterState":...,"Ok":true,"Error":null}. Then re-run the check.')
    handled = _HAS_ERROR_HANDLING_SH.search(code_text) if shell else _HAS_ERROR_HANDLING_PS.search(code_text)
    if not handled:
        yield _finding("RUN-NO-ERROR-HANDLING", None, "runtime", 1,
                       "Nothing makes the script stop on an error, so a half-applied change can still end by reporting success.",
                       ("Add 'set -euo pipefail'." if shell else "Add $ErrorActionPreference = 'Stop' and wrap the change in try/catch.") + " Then re-run the check.")


def _code_flags(lines: List[str]) -> List[bool]:
    """True for lines that are code. Comments (# lines and <# #> blocks) still
    get the content scan, because a secret in a comment is still a secret, but
    are exempt from behaviour rules."""
    flags, in_block = [], False
    for line in lines:
        stripped = line.strip()
        if in_block:
            flags.append(False)
            if "#>" in line:
                in_block = False
            continue
        if stripped.startswith("<#"):
            flags.append(False)
            if "#>" not in stripped:
                in_block = True
            continue
        flags.append(not (stripped.startswith("#") and not stripped.lower().startswith("#requires")))
    return flags


def _band_for(score: int) -> str:
    for floor, name in BANDS:
        if score >= floor:
            return name
    return BANDS[-1][1]


REPEAT_FRACTION = 0.2   # each further occurrence of the same rule adds this share of its weight
REPEAT_CAP = 2.0        # a rule can never count for more than this multiple of its weight

SCORE_METHOD = (
    "Every check has a weight, in points, set by how much harm the behaviour can do: 4 to 9 is minor, 10 to 24 is notable, "
    "25 to 35 is serious and 40 is severe.",
    "A check counts in full the first time it is hit. Each further hit of the same check adds 20% of its weight, up to "
    "double, so one noisy check cannot drown out the rest and splitting one problem into many small ones does not hide it.",
    "The points from every check are added together and capped at 100. That total is the score.",
    "The band comes from the score: 0 to 9 Minimal, 10 to 29 Low, 30 to 59 Moderate, 60 to 84 High, 85 to 100 Critical.",
    "Behaviour that is never permitted overrides all of this: the script is Prohibited, the score is 100, and it cannot be signed.",
    "The score ranks how much a reviewer should worry. It is not a probability of harm, and a low score is not proof of safety.",
)


def _score(findings: List[Finding]) -> Tuple[int, List[Dict[str, Any]], float]:
    """(score, per-rule contributions, uncapped total). Each distinct rule counts
    in full once; repeats add REPEAT_FRACTION each, capped at REPEAT_CAP times the
    weight. The contributions are the working, shown to the admin and signed into
    the policy, so the number can always be traced back to what produced it."""
    per_rule: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        e = per_rule.setdefault(f["rule"], {"rule": f["rule"], "title": f["title"], "weight": f["weight"], "count": 0})
        e["count"] += 1
    contributions = []
    total = 0.0
    for e in per_rule.values():
        w = e["weight"]
        points = min(w * REPEAT_CAP, w + REPEAT_FRACTION * w * (e["count"] - 1))
        total += points
        contributions.append({"rule": e["rule"], "title": e["title"], "weight": w, "count": e["count"], "points": round(points, 1)})
    contributions.sort(key=lambda c: (-c["points"], c["rule"]))
    return min(100, int(round(total))), contributions, total


def _recommendations(findings: List[Finding]) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        g = grouped.setdefault(f["rule"], {
            "rule": f["rule"], "category": f["category"], "severity": f["severity"], "weight": f["weight"],
            "prohibited": f["prohibited"], "title": f["title"], "fix": f["fix"], "lines": [], "count": 0})
        g["count"] += 1
        if len(g["lines"]) < 10:
            g["lines"].append(f["line"])
    return sorted(grouped.values(), key=lambda g: (not g["prohibited"], -g["weight"], g["rule"]))


def scan_script(data: Any, interpreter: str = "PowerShell") -> Dict[str, Any]:
    """Scan script bytes (or text, taken as UTF-8). Never raises on content; an
    oversized body is reported as `truncated` and only the first
    MAX_SCAN_BYTES are scanned. The hash is always over the full input."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    truncated = len(raw) > MAX_SCAN_BYTES
    text = raw[:MAX_SCAN_BYTES].decode("utf-8-sig", "replace")
    lines = text.splitlines()
    flags = _code_flags(lines)
    findings: List[Finding] = []
    seen = set()

    def add(f: Finding) -> None:
        key = (f["rule"], f["line"], f["evidence"])
        if key not in seen:
            seen.add(key)
            findings.append(f)

    for n, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        url_spans = [m.span() for m in _URL_CREDS.finditer(line)]
        for gen in (_scan_secrets(line, n), _scan_identity(line, n, url_spans), _scan_infrastructure(line, n),
                    _scan_personal_and_financial(line, n), _scan_content_extras(line, n)):
            for f in gen:
                add(f)
        if not flags[n - 1]:
            continue
        for rule in _rules.RULES:
            if rule.pattern.search(line) and (rule.check is None or rule.check(line, text)):
                add(_finding(rule.id, None, rule.category, n, rule.title, rule.fix))
        for pat, rid, title, fix in _LEAK_PATTERNS:
            if pat.search(line):
                add(_finding(rid, None, "leakage", n, title, fix))
    for f in _scan_whole_text(lines, len(raw), interpreter, flags):
        add(f)

    findings.sort(key=lambda f: (not f["prohibited"], -f["weight"], f["line"], f["rule"]))
    capped = len(findings) > MAX_FINDINGS
    findings = findings[:MAX_FINDINGS]
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in (SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW)}
    prohibited_rules = sorted({f["rule"] for f in findings if f["prohibited"]})
    computed, contributions, raw_total = _score(findings)
    score = 100 if prohibited_rules else computed
    band = BAND_PROHIBITED if prohibited_rules else _band_for(score)
    result = {
        "scanner_version": SCANNER_VERSION,
        "interpreter": interpreter,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "truncated": truncated,
        "capped": capped,
        "score": score,
        "band": band,
        "prohibited": bool(prohibited_rules),
        "prohibited_rules": prohibited_rules,
        "findings": findings,
        "recommendations": _recommendations(findings),
        "breakdown": {
            "method": list(SCORE_METHOD),
            "contributions": contributions,
            "raw_total": round(raw_total, 1),
            "capped": raw_total > 100,
            "computed_score": computed,
            "bands": [{"from": floor, "band": name} for floor, name in reversed(BANDS)],
            "overridden_by_prohibited": bool(prohibited_rules),
        },
        "counts": counts,
        "limits": ("This is pattern matching, not proof. It cannot see values that are encoded, assembled at run time "
                   "or fetched from elsewhere. The score says how much a reviewer should worry, not that nothing is wrong."),
    }
    result["assessment"] = build_assessment(result)
    return result


def build_assessment(result: Dict[str, Any]) -> Dict[str, Any]:
    """The compact record signed into the policy next to the script, so the score
    the admin accepted travels with the exact bytes it was computed from."""
    return {
        "ScannerVersion": result["scanner_version"],
        "ScriptSha256": result["sha256"],
        "Score": result["score"],
        "Band": result["band"],
        "Rules": sorted({f["rule"] for f in result["findings"]}),
        # Per-rule contributions to the score.
        "Breakdown": [{"Rule": c["rule"], "Weight": c["weight"], "Count": c["count"], "Points": c["points"]}
                      for c in result["breakdown"]["contributions"]],
    }


def verify_assessment(data: bytes, interpreter: str, assessment: Any) -> Tuple[bool, str, Dict[str, Any]]:
    """(ok, reason, fresh_result). Recomputes from the bytes, so a browser or a
    hand-edited file cannot understate the risk. A prohibited script fails no
    matter what the assessment claims."""
    fresh = scan_script(data, interpreter)
    if fresh["prohibited"]:
        return False, ("This script contains behaviour that is never permitted in a Script.Run policy: "
                       + ", ".join(fresh["prohibited_rules"]) + "."), fresh
    if not isinstance(assessment, dict) or not assessment:
        return False, "The policy carries no risk assessment for its script.", fresh
    if assessment.get("ScriptSha256") != fresh["sha256"]:
        return False, "The risk assessment was computed for a different script than the one in the policy.", fresh
    if assessment.get("ScannerVersion") == SCANNER_VERSION and (
            assessment.get("Score") != fresh["score"] or assessment.get("Band") != fresh["band"]):
        return False, (f"The risk score in the policy ({assessment.get('Score')}) does not match the score recomputed "
                       f"from the script ({fresh['score']})."), fresh
    return True, "", fresh


def decode_script_bytes_from_args(desired_args_json: Any) -> Optional[Tuple[bytes, str, Dict[str, Any]]]:
    """(script_bytes, interpreter, args) from a Script.Run policy's
    desired_args_json, or None when it is not a decodable Script.Run payload."""
    try:
        args = json.loads(desired_args_json) if isinstance(desired_args_json, str) else desired_args_json
    except (TypeError, ValueError):
        return None
    if isinstance(args, dict) and args.get("ObserveOnly") is True and isinstance(args.get("Args"), dict):
        args = args["Args"]
    if not isinstance(args, dict):
        return None
    blob = args.get("ScriptBase64")
    if not isinstance(blob, str) or not blob:
        return None
    try:
        data = base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError):
        return None
    return data, str(args.get("Interpreter") or "PowerShell"), args


# Resource ceilings a Script.Run policy may declare. The broker enforces them through the job object the script runs in; out-of-range values are refused here.
LIMIT_BOUNDS = {"MaxProcesses": (2, 4096), "MaxMemoryMB": (128, 1024 * 1024)}


def validate_limits(script_args: Any) -> Optional[str]:
    """None when the declared limits are acceptable (absent is fine), else a plain-language reason."""
    if not isinstance(script_args, dict):
        return None
    for name, (low, high) in LIMIT_BOUNDS.items():
        if name not in script_args:
            continue
        value = script_args[name]
        if isinstance(value, bool) or not isinstance(value, int):
            return f"{name} must be a whole number between {low} and {high}."
        if not low <= value <= high:
            return f"{name} must be between {low} and {high}, not {value}."
    return None


def describe_limits(script_args: Any) -> str:
    """One line for an approval window; empty when no limit is declared."""
    if not isinstance(script_args, dict):
        return ""
    parts = []
    if isinstance(script_args.get("MaxProcesses"), int):
        parts.append(f"at most {script_args['MaxProcesses']} processes at once")
    if isinstance(script_args.get("MaxMemoryMB"), int):
        parts.append(f"at most {script_args['MaxMemoryMB']} MB of memory in total")
    return ("Limits enforced while it runs: " + ", ".join(parts) + ".") if parts else ""


def decode_script_from_args(desired_args_json: Any) -> Optional[Tuple[str, str]]:
    got = decode_script_bytes_from_args(desired_args_json)
    if got is None:
        return None
    return got[0].decode("utf-8-sig", "replace"), got[1]


def summarise_for_audit(result: Dict[str, Any]) -> Dict[str, Any]:
    """Score, band and rule ids only: no line text, no evidence, safe for the audit log."""
    return {
        "ScriptRiskScore": result["score"],
        "ScriptRiskBand": result["band"],
        "ScriptRiskRules": sorted({f["rule"] for f in result["findings"]}),
        "ScriptSha256": result.get("sha256"),
    }
