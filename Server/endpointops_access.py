"""Access and trust helpers: the active-session registry, the break-glass
account record and read-only API tokens.

Pure storage and decision logic. Nothing here knows about HTTP; the handler in
``EndpointOpsServer.py`` owns routing, role checks, step-up and audit, and calls
into this module. Every store is a small JSON file under ``<data_dir>/auth``
written atomically with mode 0600.

Design rules that hold for all three features:

* Fail closed. A store that cannot be read or parsed is treated as "no valid
  token / no known session", never as "allowed".
* A session registry is a LIST of sessions for display and bulk revocation. It
  is never consulted to decide that a session is valid, so a missing or
  corrupt registry cannot lock anyone out or let anyone in; validity stays with
  the signed cookie plus the revocation stores that already exist.
* API tokens are stored only as a SHA-256 digest. The token carries 256 bits of
  randomness, so a fast hash is sufficient (nothing to brute force) and the
  secret itself exists only in the one creation response.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

_LOCK = threading.RLock()


# --------------------------------------------------------------------------- storage
def _read(path: Path, default: Any) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return default
    except Exception:
        return default


def _read_strict(path: Path) -> Tuple[Any, bool]:
    """(data, readable). A missing file is readable-and-empty; a corrupt one is
    not, so callers that must fail closed can tell the two apart."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh), True
    except FileNotFoundError:
        return None, True
    except Exception:
        return None, False


def _write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, separators=(",", ":"))
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _now() -> int:
    return int(time.time())


def iso(epoch: int) -> str:
    return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if epoch else ""


def _parse_iso(value: Any) -> int:
    text = str(value or "").strip()
    if not text:
        return 0
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp())
    except ValueError:
        return 0


# --------------------------------------------------------------------------- sessions
SESSIONS_FILE = "active-sessions.json"
SESSION_TOUCH_SECONDS = 60
SESSION_MAX_ENTRIES = 2000
_SESSION_TOUCHED: Dict[str, int] = {}


def sessions_path(data_dir: Path) -> Path:
    return Path(data_dir) / "auth" / SESSIONS_FILE


def summarize_user_agent(ua: Any) -> str:
    """A short 'Browser on System' label. The raw header is never stored: it is
    attacker-controlled free text and carries more detail than is needed."""
    text = str(ua or "")[:512]
    if not text:
        return "Unknown device"
    system = "Unknown system"
    for needle, label in (("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iOS"), ("iPad", "iPadOS"),
                          ("Mac OS X", "macOS"), ("Macintosh", "macOS"), ("CrOS", "ChromeOS"), ("Linux", "Linux")):
        if needle in text:
            system = label
            break
    browser = "Unknown browser"
    for needle, label in (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"),
                          ("Safari/", "Safari"), ("curl/", "curl"), ("python", "Python client")):
        if needle in text:
            browser = label
            break
    return f"{browser} on {system}"


def session_public_id(jti: str) -> str:
    """Opaque id shown to the console. The jti itself never leaves the server."""
    return hashlib.sha256(("session-id:" + str(jti)).encode("utf-8")).hexdigest()[:24]


def _prune_sessions(data: Dict[str, Any], now: int) -> Dict[str, Any]:
    live = {k: v for k, v in data.items() if isinstance(v, dict) and int(v.get("x") or 0) > now}
    if len(live) > SESSION_MAX_ENTRIES:
        keep = sorted(live.items(), key=lambda kv: int(kv[1].get("l") or 0), reverse=True)[:SESSION_MAX_ENTRIES]
        live = dict(keep)
    return live


def register_session(data_dir: Path, jti: str, username: str, provider: str, user_agent: str, address: str,
                     created: int, expires: int, last: Optional[int] = None) -> None:
    if not jti:
        return
    now = _now()
    with _LOCK:
        path = sessions_path(data_dir)
        data = _read(path, {})
        if not isinstance(data, dict):
            data = {}
        data = _prune_sessions(data, now)
        data[str(jti)] = {"u": str(username), "p": str(provider), "d": summarize_user_agent(user_agent),
                          "a": str(address or "")[:64], "c": int(created), "i": int(created), "l": int(last or created), "x": int(expires)}
        _write(path, data)


def touch_session(data_dir: Path, jti: str) -> None:
    """Record 'last used', at most once per SESSION_TOUCH_SECONDS per session so
    an active tab does not rewrite the file on every request."""
    if not jti:
        return
    now = _now()
    if now - _SESSION_TOUCHED.get(jti, 0) < SESSION_TOUCH_SECONDS:
        return
    _SESSION_TOUCHED[jti] = now
    if len(_SESSION_TOUCHED) > 5000:
        _SESSION_TOUCHED.clear()
    with _LOCK:
        path = sessions_path(data_dir)
        data = _read(path, {})
        if isinstance(data, dict) and isinstance(data.get(jti), dict):
            data[jti]["l"] = now
            _write(path, data)


def unregister_session(data_dir: Path, jti: str) -> None:
    with _LOCK:
        path = sessions_path(data_dir)
        data = _read(path, {})
        if isinstance(data, dict) and jti in data:
            del data[jti]
            _write(path, data)


def list_sessions(data_dir: Path, username: str, current_jti: str = "", revoked_at: int = 0,
                  is_revoked: Any = None) -> Dict[str, Any]:
    """Live sessions of one user, newest use first. ``readable`` is False when
    the registry file is corrupt, so the console can say so instead of showing
    an empty (apparently safe) list."""
    now = _now()
    raw, readable = _read_strict(sessions_path(data_dir))
    out: List[Dict[str, Any]] = []
    if isinstance(raw, dict):
        for jti, rec in raw.items():
            if not isinstance(rec, dict) or str(rec.get("u")) != str(username):
                continue
            if int(rec.get("x") or 0) <= now:
                continue
            if revoked_at and int(rec.get("i") or rec.get("c") or 0) <= revoked_at:
                continue
            if is_revoked is not None and is_revoked(jti):
                continue
            out.append({"Id": session_public_id(jti), "Username": rec.get("u"), "Provider": rec.get("p"),
                        "Device": rec.get("d") or "Unknown device", "Address": rec.get("a") or "",
                        "CreatedAt": iso(int(rec.get("c") or 0)), "LastUsedAt": iso(int(rec.get("l") or 0)),
                        "ExpiresAt": iso(int(rec.get("x") or 0)), "Current": bool(current_jti) and jti == current_jti})
    out.sort(key=lambda s: s["LastUsedAt"], reverse=True)
    return {"Sessions": out, "Readable": readable}


def find_session_by_public_id(data_dir: Path, public_id: str) -> Tuple[str, Dict[str, Any]]:
    raw = _read(sessions_path(data_dir), {})
    if isinstance(raw, dict):
        for jti, rec in raw.items():
            if isinstance(rec, dict) and hmac.compare_digest(session_public_id(jti), str(public_id)):
                return str(jti), rec
    return "", {}


def reassign_session(data_dir: Path, old_jti: str, new_jti: str, username: str, new_iat: int) -> None:
    """After 'sign out everywhere else' the current session is re-issued under a
    new jti; carry its record over and drop every other record of the user."""
    with _LOCK:
        path = sessions_path(data_dir)
        data = _read(path, {})
        if not isinstance(data, dict):
            data = {}
        keep = data.get(old_jti) if isinstance(data.get(old_jti), dict) else None
        data = {k: v for k, v in data.items() if not (isinstance(v, dict) and str(v.get("u")) == str(username))}
        if keep is not None:
            keep["i"] = int(new_iat)
            data[new_jti] = keep
        _write(path, data)


# --------------------------------------------------------------------------- break-glass
BREAK_GLASS_FILE = "break-glass.json"
BREAK_GLASS_DEFAULT_DAYS = 180
BREAK_GLASS_MIN_DAYS = 30
BREAK_GLASS_MAX_DAYS = 730

BREAK_GLASS_PROCEDURE = [
    "Keep one dedicated local administrator account for emergencies. Do not use it day to day.",
    "Its password and its authenticator backup codes are held offline (a sealed envelope in a safe, or a password manager vault that does not depend on this server). EndpointOps never stores them.",
    "Multi-factor sign-in is NOT bypassed. Signing in as this account needs the password AND an authenticator code or one backup code.",
    "In an emergency (directory or cloud sign-in is down, or every other administrator is locked out): open the console sign-in page, choose a local account, enter the break-glass account's password, then a backup code.",
    "Every sign-in or failed attempt on this account raises a high-severity audit event. Afterwards: review the audit log, reset the account's password, and issue fresh backup codes.",
    "Test it: sign in with it once now and then, and at least before the rotation reminder. A successful sign-in is the only thing that counts as verified.",
]
BREAK_GLASS_COVERS = [
    "Console access when directory (LDAP) or cloud (OIDC) sign-in is unavailable.",
    "Access when the other local administrators are locked out or have lost their authenticator.",
]
BREAK_GLASS_DOES_NOT_COVER = [
    "Loss of the break-glass password AND its backup codes. There is no host-side reset: recovery then means restoring an encrypted backup taken while an administrator account was known.",
    "BitLocker recovery keys. Those use the separate escrow passphrase and the offline tool.",
    "Any bypass of multi-factor sign-in. None exists and none is offered.",
]


def break_glass_path(data_dir: Path) -> Path:
    return Path(data_dir) / "auth" / BREAK_GLASS_FILE


def break_glass_load(data_dir: Path) -> Dict[str, Any]:
    data = _read(break_glass_path(data_dir), {})
    return data if isinstance(data, dict) else {}


def _bg_save(data_dir: Path, state: Dict[str, Any]) -> None:
    with _LOCK:
        _write(break_glass_path(data_dir), state)


def break_glass_designate(data_dir: Path, account: str, reminder_days: int, by: str) -> Dict[str, Any]:
    account = str(account or "").strip()
    state = break_glass_load(data_dir)
    if not account:
        state = {"Account": "", "ClearedAt": iso(_now()), "ClearedBy": by}
        _bg_save(data_dir, state)
        return state
    days = int(reminder_days)
    if days < BREAK_GLASS_MIN_DAYS or days > BREAK_GLASS_MAX_DAYS:
        raise ValueError(f"Reminder must be between {BREAK_GLASS_MIN_DAYS} and {BREAK_GLASS_MAX_DAYS} days.")
    if str(state.get("Account") or "").lower() != account.lower():
        state = {"Account": account, "DesignatedAt": iso(_now()), "DesignatedBy": by,
                 "LastRotatedAt": "", "LastVerifiedAt": "", "LastUsedAt": ""}
    state["ReminderDays"] = days
    _bg_save(data_dir, state)
    return state


def break_glass_is_account(data_dir: Path, username: str) -> bool:
    acct = str(break_glass_load(data_dir).get("Account") or "")
    return bool(acct) and acct.lower() == str(username or "").strip().lower()


def break_glass_note_rotation(data_dir: Path, username: str) -> bool:
    if not break_glass_is_account(data_dir, username):
        return False
    state = break_glass_load(data_dir)
    state["LastRotatedAt"] = iso(_now())
    state["LastVerifiedAt"] = ""  # a new password is unproven until it is used once
    _bg_save(data_dir, state)
    return True


def break_glass_note_use(data_dir: Path, username: str) -> bool:
    if not break_glass_is_account(data_dir, username):
        return False
    state = break_glass_load(data_dir)
    state["LastUsedAt"] = state["LastVerifiedAt"] = iso(_now())
    _bg_save(data_dir, state)
    return True


def break_glass_status(data_dir: Path, user_record: Optional[Dict[str, Any]], now: Optional[int] = None) -> Dict[str, Any]:
    """Everything the console and the troubleshooter need. ``user_record`` is the
    local user record of the designated account or None when it does not exist."""
    now = int(now if now is not None else _now())
    state = break_glass_load(data_dir)
    account = str(state.get("Account") or "")
    days = int(state.get("ReminderDays") or BREAK_GLASS_DEFAULT_DAYS)
    out: Dict[str, Any] = {
        "Configured": bool(account), "Account": account, "ReminderDays": days,
        "DefaultReminderDays": BREAK_GLASS_DEFAULT_DAYS,
        "DesignatedAt": state.get("DesignatedAt") or "", "LastRotatedAt": state.get("LastRotatedAt") or "",
        "LastVerifiedAt": state.get("LastVerifiedAt") or "", "LastUsedAt": state.get("LastUsedAt") or "",
        "Procedure": BREAK_GLASS_PROCEDURE, "Covers": BREAK_GLASS_COVERS, "DoesNotCover": BREAK_GLASS_DOES_NOT_COVER,
        "Problems": [], "Findings": [],
    }
    if not account:
        return out
    problems: List[Dict[str, str]] = out["Problems"]
    if user_record is None:
        problems.append({"Cause": f"The account '{account}' no longer exists.", "Fix": "Create a local administrator with that name, or designate a different account."})
    else:
        roles = {str(r).lower().replace(" ", "").replace("_", "") for r in (user_record.get("Roles") or [])}
        if not ({"admin", "superadmin"} & roles):
            problems.append({"Cause": f"The account '{account}' is not an administrator, so it could not recover the console.", "Fix": "Give it the SuperAdmin role or designate a different account."})
        if not user_record.get("MfaEnrolled"):
            problems.append({"Cause": f"The account '{account}' has not enrolled an authenticator yet, so it has no backup codes.", "Fix": "Sign in once as that account to enrol, then store its backup codes offline."})
    baseline = _parse_iso(state.get("LastRotatedAt")) or _parse_iso(state.get("DesignatedAt"))
    out["BaselineLabel"] = "last rotated" if _parse_iso(state.get("LastRotatedAt")) else "designated"
    out["DaysSinceRotation"] = max(0, (now - baseline) // 86400) if baseline else None
    out["RotationOverdue"] = bool(baseline) and (now - baseline) > days * 86400
    verified = _parse_iso(state.get("LastVerifiedAt"))
    out["DaysSinceVerified"] = max(0, (now - verified) // 86400) if verified else None
    out["VerificationOverdue"] = (not verified and bool(baseline) and (now - baseline) > BREAK_GLASS_MIN_DAYS * 86400) or (bool(verified) and (now - verified) > days * 86400)
    if out["RotationOverdue"]:
        out["Findings"].append({"Cause": f"The break-glass password has not been rotated for more than {days} days.", "Fix": "Reset the account's password in Settings > Sign-in & accounts, store it offline, then sign in once to verify it."})
    if out["VerificationOverdue"]:
        out["Findings"].append({"Cause": "The break-glass sign-in has not been verified recently.", "Fix": "Sign in once as the break-glass account to prove the offline password and codes still work."})
    out["Findings"].extend(problems)
    return out


# --------------------------------------------------------------------------- read-only API tokens
TOKENS_FILE = "api-tokens.json"
TOKEN_PREFIX = "eoat"
TOKEN_DEFAULT_DAYS = 90
TOKEN_MAX_DAYS = 365
TOKEN_MAX_ACTIVE = 50
TOKEN_RATE_PER_MINUTE = 60
TOKEN_ROLE = "viewer"

# The ONLY routes an API token can call, all GET and read-only. Anything not
# listed here is refused whatever the token's scope, and any method other than
# GET is refused outright. Each scope names the exact paths it unlocks.
TOKEN_SCOPES: Dict[str, Dict[str, Any]] = {
    "inventory": {"Label": "Endpoint inventory", "Description": "The fleet status list (endpoints, platforms, check-in times).",
                  "Paths": ("/api/admin/standard/status",)},
    "reports": {"Label": "Management summary report", "Description": "The read-only management summary in JSON.",
                "Paths": ("/api/reports/management-summary.json",)},
}
TOKEN_ALLOWED_METHODS = ("GET",)

_TOKEN_RATE: Dict[str, Deque[float]] = {}
_FAIL_RATE: Dict[str, Deque[float]] = {}
FAIL_LIMIT_PER_MINUTE = 20


def tokens_path(data_dir: Path) -> Path:
    return Path(data_dir) / "auth" / TOKENS_FILE


def _hash_token(token: str) -> str:
    return hashlib.sha256(("eo-api-token:" + token).encode("utf-8")).hexdigest()


def _load_tokens(data_dir: Path) -> Tuple[List[Dict[str, Any]], bool]:
    raw, readable = _read_strict(tokens_path(data_dir))
    if raw is None:
        return [], readable
    if not isinstance(raw, list):
        return [], False
    return [r for r in raw if isinstance(r, dict)], readable


def allowed_paths_for(scopes: List[str]) -> List[str]:
    paths: List[str] = []
    for s in scopes:
        paths.extend(TOKEN_SCOPES.get(s, {}).get("Paths", ()))
    return paths


def public_token(rec: Dict[str, Any], now: Optional[int] = None) -> Dict[str, Any]:
    now = int(now if now is not None else _now())
    revoked = bool(rec.get("RevokedAt"))
    expires = int(rec.get("Expires") or 0)
    state = "revoked" if revoked else "expired" if expires <= now else "active"
    return {"Id": rec.get("Id"), "Name": rec.get("Name"), "Scopes": list(rec.get("Scopes") or []),
            "CreatedBy": rec.get("CreatedBy"), "CreatedAt": iso(int(rec.get("Created") or 0)),
            "ExpiresAt": iso(expires), "State": state, "RevokedAt": iso(int(rec.get("RevokedAt") or 0)),
            "RevokedBy": rec.get("RevokedBy") or "", "LastUsedAt": iso(int(rec.get("LastUsed") or 0)),
            "LastUsedAddress": rec.get("LastAddress") or "", "UseCount": int(rec.get("UseCount") or 0)}


def list_tokens(data_dir: Path) -> Dict[str, Any]:
    recs, readable = _load_tokens(data_dir)
    now = _now()
    recs = sorted(recs, key=lambda r: int(r.get("Created") or 0), reverse=True)
    return {"Tokens": [public_token(r, now) for r in recs], "Readable": readable}


def create_token(data_dir: Path, name: str, scopes: List[str], days: int, created_by: str) -> Tuple[str, Dict[str, Any]]:
    name = str(name or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9 _.@-]{1,64}", name):
        raise ValueError("Give the token a name of 1-64 letters, numbers, spaces or . _ @ -.")
    clean = sorted({str(s) for s in scopes})
    if not clean:
        raise ValueError("Choose at least one scope.")
    for s in clean:
        if s not in TOKEN_SCOPES:
            raise ValueError(f"Unknown scope '{s}'. Allowed: " + ", ".join(sorted(TOKEN_SCOPES)) + ".")
    days = int(days)
    if days < 1 or days > TOKEN_MAX_DAYS:
        raise ValueError(f"Lifetime must be between 1 and {TOKEN_MAX_DAYS} days.")
    with _LOCK:
        recs, readable = _load_tokens(data_dir)
        if not readable:
            raise ValueError("The token store could not be read, so no token can be created safely. Check the server log and the file permissions on auth/api-tokens.json.")
        now = _now()
        active = [r for r in recs if not r.get("RevokedAt") and int(r.get("Expires") or 0) > now]
        if len(active) >= TOKEN_MAX_ACTIVE:
            raise ValueError(f"There are already {TOKEN_MAX_ACTIVE} active tokens. Revoke one you no longer use first.")
        token_id = secrets.token_hex(6)
        secret = secrets.token_urlsafe(32)
        token = f"{TOKEN_PREFIX}_{token_id}_{secret}"
        rec = {"Id": token_id, "Name": name, "Scopes": clean, "Hash": _hash_token(token), "CreatedBy": created_by,
               "Created": now, "Expires": now + days * 86400, "RevokedAt": 0, "RevokedBy": "", "LastUsed": 0,
               "LastAddress": "", "UseCount": 0}
        recs.append(rec)
        _write(tokens_path(data_dir), recs)
    return token, public_token(rec)


def revoke_token(data_dir: Path, token_id: str, by: str) -> Optional[Dict[str, Any]]:
    with _LOCK:
        recs, readable = _load_tokens(data_dir)
        if not readable:
            raise ValueError("The token store could not be read, so the revocation cannot be recorded. Check auth/api-tokens.json.")
        for r in recs:
            if str(r.get("Id")) == str(token_id):
                if not r.get("RevokedAt"):
                    r["RevokedAt"] = _now()
                    r["RevokedBy"] = by
                    _write(tokens_path(data_dir), recs)
                return public_token(r)
    return None


class TokenDenied(Exception):
    """Carries an HTTP status, a reason that is safe to return, and an
    audit-only detail. Denials never say whether a token id exists."""

    def __init__(self, status: int, message: str, detail: str = "", token_id: str = ""):
        super().__init__(message)
        self.status = status
        self.message = message
        self.detail = detail or message
        self.token_id = token_id


def _rate_ok(table: Dict[str, Deque[float]], key: str, limit: int) -> bool:
    now = time.monotonic()
    q = table.setdefault(key, deque())
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    if len(table) > 5000:
        for k in [k for k, v in table.items() if not v or now - v[-1] > 60]:
            table.pop(k, None)
    return True


def parse_bearer(header_value: str) -> str:
    m = re.fullmatch(r"\s*Bearer\s+(\S{1,256})\s*", str(header_value or ""), flags=re.I)
    return m.group(1) if m else ""


_TOKEN_SHAPE = re.compile(rf"^{TOKEN_PREFIX}_([0-9a-f]{{12}})_[A-Za-z0-9_-]{{30,64}}$")


def is_token_shaped(value: str) -> bool:
    return bool(_TOKEN_SHAPE.match(str(value or "")))


def authenticate_token(data_dir: Path, token: str, method: str, path: str, address: str) -> Dict[str, Any]:
    """Validate one request. Returns the token record on success; raises
    TokenDenied otherwise. Order matters and every branch fails closed:
    shape, source throttle, id lookup, constant-time hash compare, revoked,
    expired, method, route allow-list, per-token rate limit."""
    m = _TOKEN_SHAPE.match(str(token or ""))
    failures_ok = _rate_ok_peek(_FAIL_RATE, "ip:" + str(address), FAIL_LIMIT_PER_MINUTE)
    if not failures_ok:
        raise TokenDenied(429, "Too many failed token attempts from this address. Wait a minute and retry.", "failed-attempt throttle")
    if not m:
        _rate_ok(_FAIL_RATE, "ip:" + str(address), 10 ** 9)  # records one failure
        raise TokenDenied(401, "Invalid API token.", "malformed token")
    token_id = m.group(1)
    recs, readable = _load_tokens(data_dir)
    if not readable:
        raise TokenDenied(503, "API tokens are unavailable because the token store cannot be read. An administrator should check the server log.", "token store unreadable", token_id)
    rec = next((r for r in recs if str(r.get("Id")) == token_id), None)
    digest = _hash_token(token)
    stored = str((rec or {}).get("Hash") or "")
    # Compare even when the id is unknown so timing does not reveal ids.
    match = hmac.compare_digest(digest, stored if stored else "0" * 64)
    if rec is None or not stored or not match:
        _rate_ok(_FAIL_RATE, "ip:" + str(address), 10 ** 9)  # records one failure
        raise TokenDenied(401, "Invalid API token.", "unknown id or wrong secret", token_id)
    now = _now()
    if rec.get("RevokedAt"):
        raise TokenDenied(401, "This API token has been revoked.", "revoked token presented", token_id)
    if int(rec.get("Expires") or 0) <= now:
        raise TokenDenied(401, "This API token has expired. Ask an administrator for a new one.", "expired token presented", token_id)
    if str(method).upper() not in TOKEN_ALLOWED_METHODS:
        raise TokenDenied(403, "API tokens are read-only and can only make GET requests.", f"method {method} refused", token_id)
    if path not in allowed_paths_for(list(rec.get("Scopes") or [])):
        raise TokenDenied(403, "This API token is not allowed to read that route.", f"route {path} outside scope", token_id)
    if not _rate_ok(_TOKEN_RATE, token_id, TOKEN_RATE_PER_MINUTE):
        raise TokenDenied(429, f"Rate limit reached ({TOKEN_RATE_PER_MINUTE} requests a minute for one token). Retry shortly.", "rate limited", token_id)
    with _LOCK:
        fresh, ok = _load_tokens(data_dir)
        if ok:
            for r in fresh:
                if str(r.get("Id")) == token_id and not r.get("RevokedAt"):
                    r["LastUsed"] = now
                    r["LastAddress"] = str(address or "")[:64]
                    r["UseCount"] = int(r.get("UseCount") or 0) + 1
                    _write(tokens_path(data_dir), fresh)
                    break
    return rec


def _rate_ok_peek(table: Dict[str, Deque[float]], key: str, limit: int) -> bool:
    now = time.monotonic()
    q = table.get(key)
    if not q:
        return True
    while q and now - q[0] > 60:
        q.popleft()
    return len(q) < limit


def reset_runtime_state() -> None:
    """Test hook: forget in-memory rate limiting and touch throttles."""
    _TOKEN_RATE.clear()
    _FAIL_RATE.clear()
    _SESSION_TOUCHED.clear()
