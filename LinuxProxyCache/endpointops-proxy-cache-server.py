#!/usr/bin/env python3
"""EndpointOps Linux proxy/cache status and traffic-controller helper.

This control-plane service intentionally does not perform TLS interception. Deploy it
next to a standard Linux caching/forwarding service (for example Squid or nginx cache)
and use it for health, status, and best-proxy selection contracts consumed by agents.
"""
from __future__ import annotations

import argparse, base64, hashlib, hmac, http.client, ipaddress, json, os, re, shutil, socket, ssl, stat, subprocess, tempfile, threading, time, urllib.parse, urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VERSION = "12.26.07.0.27"
DEFAULT_CONFIG = "/etc/endpointops-proxy-cache/config.json"
SELECTION_SIGNATURE_ALGORITHM = "rsa-pkcs1v15-sha256"
SELECTION_SIGNATURE_DOMAIN = "endpointops-proxy-select-v1"
# Mirror fetches use only these schemes and ports.
MIRROR_ALLOWED_SCHEMES = ("http", "https")
MIRROR_ALLOWED_PORTS = {"http": 80, "https": 443}
MIRROR_FETCH_TIMEOUT_SECONDS = 60
MIRROR_MAX_OBJECT_BYTES = 8 * 1024 * 1024 * 1024  # 8 GB safety cap per cached object
# MIME types for static offline layouts (Visual Studio, etc.) per Microsoft Learn specification.
LAYOUT_MIME_TYPES: Dict[str, str] = {
    ".cab": "application/vnd.ms-cab-compressed",
    ".exe": "application/vnd.microsoft.portable-executable",
    ".json": "application/json",
    ".msi": "application/x-msi",
    ".msu": "application/x-msi",
    ".nupkg": "application/zip",
    ".opc": "application/zip",
    ".ps1": "text/plain",
    ".vsix": "application/zip",
    ".xml": "text/xml",
    ".zip": "application/zip",
}
# Cache-index mutators run load -> modify -> save under this lock so concurrent fetches cannot overwrite each other's entries.
CACHE_INDEX_LOCK = threading.Lock()
# Cache hits are buffered here (no disk I/O) and merged into the index in one batch by flush_pending_cache_hits(),
# called periodically from _cache_bounds_janitor_loop. load_cache_index() overlays this so readers see current LastServedAt.
# Always accessed under CACHE_INDEX_LOCK.
_PENDING_CACHE_HIT_TIMESTAMPS: Dict[str, str] = {}
# Guards read-modify-write of the on-disk config file (MirrorAllowedDomains edits).
CONFIG_LOCK = threading.Lock()
# Guards the rejected-mirror-domains tracking file.
REJECTED_DOMAINS_LOCK = threading.Lock()


def now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def load_config(path: str) -> Dict[str, Any]:
    p = Path(path)
    if not p.exists():
        return default_config()
    with p.open("r", encoding="utf-8") as f:
        data = json.load(f)
    base = default_config()
    def merge(a, b):
        out = dict(a)
        for k, v in (b or {}).items():
            if isinstance(v, dict) and isinstance(out.get(k), dict):
                out[k] = merge(out[k], v)
            else:
                out[k] = v
        return out
    return merge(base, data)


def default_config() -> Dict[str, Any]:
    return {
        "Name": "EndpointOps-ProxyCache",
        "Site": "Default",
        "BindAddress": "0.0.0.0",
        "Port": 8443,
        "TlsCertFile": "",
        "TlsKeyFile": "",
        "CacheDirectory": "/var/cache/endpointops-proxy-cache",
        "LayoutsDirectory": "",
        # Serves the read-only /layouts/ tree (Visual Studio network layouts).
        # Off by default and, when on, answers WITHOUT the bearer token: the
        # Visual Studio installer fetching a layout cannot send one. That is
        # acceptable only because the content is Microsoft-signed and the
        # installer verifies those signatures itself; this node never fetches
        # or writes anything under /layouts/.
        "ServeLayouts": False,
        "MaxSizeGB": 100,
        "RetentionDays": 30,
        "DirectInternetFallback": True,
        "AllowCrossSiteFallback": True,
        "MaxProxyLoadPercent": 85,
        "ProxyServers": [],
        # Node authentication: every endpoint (including /health) requires this
        # bearer token by default. RequireAuthToken=true with an empty AuthToken
        # fails closed (refuses all requests) rather than silently serving the
        # fleet's proxy topology/cache stats to anyone who can reach the port.
        "RequireAuthToken": True,
        "AuthToken": "",
        # Response signing: makes the endpoint-side RequireSignedProxyMetadata
        # check meaningful. Without a signing key configured here, /api/proxy/select
        # responses go out unsigned and any endpoint enforcing
        # RequireSignedProxyMetadata=true (the default) will reject them.
        "SigningKeyFile": "",
        "SigningKeyId": "",
        "SelectionTtlSeconds": 30,
        # Pull-through package mirror (opt-in): fetches an explicit, agent-requested upstream URL as an ordinary HTTPS client,
        # with no TLS interception and no open relay.
        "MirrorLinuxPackages": True,
        # WinGet installer downloads. Endpoints resolve InstallerUrl/InstallerSha256 themselves and pass both to
        # GET /mirror/winget?url=...&sha256=...; this node verifies the SHA-256 before caching. Still gated by
        # MirrorAllowedDomains (add the WinGet CDN domains in use, e.g. *.azureedge.net).
        "MirrorWinGetDownloads": True,
        # When true, a WinGet mirror request for a domain not yet on MirrorAllowedDomains is auto-added (Enabled) and served
        # instead of being rejected and recorded. Off by default; an admin opts in per node.
        "AutoAcceptWinGetMirrorRequests": False,
        # Homebrew bottle downloads (macOS Standard agent): same hash-gated contract via
        # GET /mirror/homebrew?url=...&sha256=... (add the bottle CDN domains in use, e.g. ghcr.io).
        "MirrorHomebrewDownloads": True,
        # Fail-closed like AuthToken/RequireAuthToken above: empty by default,
        # so a freshly installed node mirrors nothing until the operator lists
        # the vendor domains it's allowed to fetch from.
        "MirrorAllowedDomains": [],
        "CacheIndexFile": "",
        # Cache-management API (list/delete/purge cached files). Off by default and gated by its own token,
        # separate from the AuthToken every endpoint holds.
        "AllowCacheManagement": False,
        "ManagementToken": ""
    }


def disk_usage_percent(path: str) -> int:
    try:
        st = os.statvfs(path)
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        return int(round(((total - free) / total) * 100)) if total else 0
    except Exception:
        return 0


def cache_stats(cfg: Dict[str, Any]) -> Dict[str, Any]:
    cache_dir = Path(str(cfg.get("CacheDirectory") or "/var/cache/endpointops-proxy-cache"))
    size = 0; files = 0
    try:
        for item in cache_dir.rglob("*"):
            try:
                if item.is_file():
                    files += 1; size += item.stat().st_size
            except OSError:
                pass
    except Exception:
        pass
    return {"Directory": str(cache_dir), "Files": files, "Bytes": size, "MaxSizeGB": int(cfg.get("MaxSizeGB") or 100), "RetentionDays": int(cfg.get("RetentionDays") or 30)}


# --- Pull-through package mirror + cache manager ---
# On a cache miss this process fetches the upstream URL as an ordinary outbound HTTPS client, caches the bytes
# under a readable name, and serves them to later requests. It never rewrites content. The destination
# allowlist and DNS-rebind guard are enforced in-process.

def _cache_root(cfg: Dict[str, Any]) -> Path:
    return Path(str(cfg.get("CacheDirectory") or "/var/cache/endpointops-proxy-cache"))


def _cache_index_path(cfg: Dict[str, Any]) -> Path:
    configured = str(cfg.get("CacheIndexFile") or "").strip()
    if configured:
        return Path(configured)
    return _cache_root(cfg) / ".cache-index.json"


def load_cache_index(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Callers must already hold CACHE_INDEX_LOCK (every call site in this
    file does) -- this overlays any not-yet-flushed hit timestamps from
    _PENDING_CACHE_HIT_TIMESTAMPS onto the on-disk data, so every reader
    (list/evict/delete) sees an up-to-date LastServedAt even before the next
    periodic flush, without record_cache_hit() itself touching disk."""
    p = _cache_index_path(cfg)
    try:
        with p.open("r", encoding="utf-8") as f:
            data = json.load(f)
        index = data if isinstance(data, dict) else {}
    except FileNotFoundError:
        index = {}
    except Exception:
        index = {}
    if _PENDING_CACHE_HIT_TIMESTAMPS:
        for rel_path, ts in _PENDING_CACHE_HIT_TIMESTAMPS.items():
            entry = index.get(rel_path)
            if entry is not None:
                entry["LastServedAt"] = ts
    return index


def save_cache_index(cfg: Dict[str, Any], index: Dict[str, Any]) -> None:
    """Atomic write: temp file + os.replace, same idiom as the main EndpointOps
    server's trim_audit_log, so a crash mid-write never corrupts the index."""
    p = _cache_index_path(cfg)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".cache-index-", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(index, f, indent=2, sort_keys=True)
        os.replace(tmp_path, p)
    finally:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass


def save_config(cfg: Dict[str, Any], path: str) -> None:
    """Atomic write of the whole config file: temp file + os.replace, same
    idiom as save_cache_index above. Called with CONFIG_LOCK held by the
    mirror-domains management handlers, since it's a read-modify-write over
    the same in-memory cfg dict every request handler shares."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".config-", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp_path, p)
    finally:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass


def _safe_cache_path(cache_dir: Path, relative: str) -> Path:
    """Resolves `relative` under cache_dir and refuses anything that would
    escape it (.. traversal, absolute paths, symlink escape). Raises
    ValueError rather than returning a possibly-unsafe path."""
    if not relative or relative.startswith("/") or ".." in Path(relative).parts:
        raise ValueError("unsafe cache path")
    base = cache_dir.resolve()
    candidate = (cache_dir / relative).resolve()
    if candidate != base and base not in candidate.parents:
        raise ValueError("unsafe cache path (escapes cache directory)")
    return candidate


def _layouts_root(cfg: Dict[str, Any]) -> Path:
    explicit = str(cfg.get("LayoutsDirectory") or "").strip()
    if explicit:
        return Path(explicit)
    return _cache_root(cfg) / "layouts"


def _safe_layout_path(layouts_root: Path, relative: str) -> Path:
    """Resolves `relative` under layouts_root and refuses anything that would
    escape it (.. traversal, absolute paths, symlink escape). Raises
    ValueError rather than returning a possibly-unsafe path."""
    if not relative or relative.startswith("/") or ".." in Path(relative).parts:
        raise ValueError("unsafe layout path")
    base = layouts_root.resolve()
    candidate = (layouts_root / relative).resolve()
    if candidate != base and base not in candidate.parents:
        raise ValueError("unsafe layout path (escapes layouts directory)")
    return candidate


LAYOUT_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
LAYOUT_MAX_PATH_SEGMENTS = 16
LAYOUT_MAX_PATH_LENGTH = 512
LAYOUT_STREAM_CHUNK = 1024 * 1024


def parse_layout_request_path(url_path: str) -> str:
    """Turns '/layouts/<name>/<file...>' into the relative path under the
    layouts root. Raises ValueError for anything that is not a plain file path
    inside a named layout: traversal, empty or dot segments, hidden files,
    backslashes, NUL bytes, or a first segment that is not a valid layout name.
    The path is decoded exactly once so '%252e%252e' stays a literal name."""
    if not url_path.startswith("/layouts/") or len(url_path) > LAYOUT_MAX_PATH_LENGTH:
        raise ValueError("not a layout path")
    decoded = urllib.parse.unquote(url_path[len("/layouts/"):])
    if "\x00" in decoded or "\\" in decoded:
        raise ValueError("unsafe layout path")
    segments = decoded.split("/")
    if len(segments) < 2 or len(segments) > LAYOUT_MAX_PATH_SEGMENTS:
        raise ValueError("a layout file path is /layouts/<name>/<file>")
    for segment in segments:
        if not segment or segment in (".", "..") or segment.startswith("."):
            raise ValueError("unsafe layout path")
    if not LAYOUT_NAME_RE.fullmatch(segments[0]):
        raise ValueError("invalid layout name")
    return "/".join(segments)


def open_layout_file(layouts_root: Path, relative: str) -> Tuple[int, os.stat_result]:
    """Opens one regular file under layouts_root for reading and returns
    (fd, fstat). The path check and the open are separate steps, so a symlink
    swapped in between would be followed; O_NOFOLLOW refuses a final-component
    link, and the descriptor's own target is re-checked against the root after
    the open (Linux /proc), which is the check that closes the swap race.
    Raises ValueError for an unsafe path and FileNotFoundError for anything that
    is missing or not a regular file."""
    resolved = _safe_layout_path(layouts_root, relative)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(resolved), flags)
    except (IsADirectoryError, NotADirectoryError):
        raise FileNotFoundError(relative)
    except OSError as exc:
        # ELOOP (final component is a symlink) and every other open failure
        # read as "not there"; the caller never learns which.
        raise FileNotFoundError(relative) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FileNotFoundError(relative)
        proc_link = f"/proc/self/fd/{fd}"
        if os.path.islink(proc_link):
            actual = Path(os.readlink(proc_link))
            base = layouts_root.resolve()
            if base not in actual.parents:
                raise ValueError("unsafe layout path (descriptor escapes layouts directory)")
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def parse_single_byte_range(header: str, size: int) -> Optional[Tuple[int, int]]:
    """Parses one 'bytes=a-b' / 'bytes=a-' / 'bytes=-n' range into an
    inclusive (start, end). Returns None for no header, a non-bytes unit or a
    multi-range request (served in full, which RFC 9110 permits). Raises
    ValueError for a range that cannot be satisfied."""
    header = (header or "").strip()
    if not header.lower().startswith("bytes=") or "," in header:
        return None
    spec = header[len("bytes="):].strip()
    first, sep, last = spec.partition("-")
    if not sep:
        return None
    try:
        if first == "":
            suffix = int(last)
            if suffix <= 0:
                raise ValueError("unsatisfiable range")
            return max(0, size - suffix), size - 1
        start = int(first)
        end = int(last) if last != "" else size - 1
    except ValueError:
        raise ValueError("unsatisfiable range")
    if start < 0 or start >= size or end < start:
        raise ValueError("unsatisfiable range")
    return start, min(end, size - 1)


def _is_disallowed_destination_ip(ip_str: str) -> bool:
    """Defence against DNS rebinding: a domain can be allowlisted and still
    resolve to an internal/metadata address. Denies RFC1918/loopback/link-local/metadata
    addresses as a destination."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # can't parse it -> treat as disallowed, fail closed
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def _normalize_mirror_domain_entries(raw: Any) -> List[Dict[str, Any]]:
    """MirrorAllowedDomains accepts plain domain strings (treated as enabled) and
    {"Domain": str, "Enabled": bool} objects, the form used by the mirror-domains
    management API (/api/cache/mirror-domains). Malformed entries are skipped."""
    out: List[Dict[str, Any]] = []
    for entry in raw or []:
        if isinstance(entry, str):
            domain = entry.strip().lower().rstrip(".")
            if domain:
                out.append({"Domain": domain, "Enabled": True})
        elif isinstance(entry, dict):
            domain = str(entry.get("Domain") or "").strip().lower().rstrip(".")
            if domain:
                out.append({"Domain": domain, "Enabled": bool(entry.get("Enabled", True))})
    return out


def _domain_allowed(host: str, allowed_domains: Any) -> bool:
    host = (host or "").strip().lower().rstrip(".")
    for entry in _normalize_mirror_domain_entries(allowed_domains):
        if not entry["Enabled"]:
            continue
        domain = entry["Domain"]
        if host == domain or host.endswith("." + domain):
            return True
    return False


def _rejected_domains_path(cfg: Dict[str, Any]) -> Path:
    return _cache_root(cfg) / ".rejected-mirror-domains.json"


def load_rejected_domains(cfg: Dict[str, Any]) -> Dict[str, Any]:
    p = _rejected_domains_path(cfg)
    try:
        with p.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}
    except Exception:
        return {}


def save_rejected_domains(cfg: Dict[str, Any], data: Dict[str, Any]) -> None:
    """Atomic write, same idiom as save_cache_index."""
    p = _rejected_domains_path(cfg)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".rejected-domains-", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
        os.replace(tmp_path, p)
    finally:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass


def record_rejected_mirror_domain(cfg: Dict[str, Any], host: str) -> None:
    """Tracks a domain an endpoint asked this node to mirror that is not (or not
    currently enabled) on MirrorAllowedDomains, so an admin can see which vendor
    domains are being requested and blocked. Scheme/port/SSRF-guard rejections
    are not recorded, since adding a domain would not fix them."""
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return
    with REJECTED_DOMAINS_LOCK:
        data = load_rejected_domains(cfg)
        entry = data.get(host) or {}
        entry["Count"] = int(entry.get("Count") or 0) + 1
        entry["LastSeen"] = now()
        if "FirstSeen" not in entry:
            entry["FirstSeen"] = entry["LastSeen"]
        data[host] = entry
        save_rejected_domains(cfg, data)


def validate_mirror_destination(cfg: Dict[str, Any], scheme: str, host: str, port: int) -> str:
    """Raises PermissionError with a clear reason if this upstream target
    isn't allowed. Only http/https on their standard ports, only allowlisted AND enabled vendor
    domains (fail-closed -- an empty or all-disabled MirrorAllowedDomains
    means mirror nothing), and no internal/link-local/metadata destination
    even after DNS resolution.

    **Returns the IP address it validated, and the caller must connect to that
    IP rather than re-resolving the hostname**, so a DNS answer that changes
    between the check and the connect cannot bypass the guard.

    Every resolved address is checked, not just the one returned, so a mixed
    answer with one bad address is refused rather than pinned to a good one."""
    if scheme not in MIRROR_ALLOWED_SCHEMES:
        raise PermissionError(f"scheme '{scheme}' is not permitted for mirroring")
    if port != MIRROR_ALLOWED_PORTS.get(scheme):
        raise PermissionError(f"port {port} is not the standard port for {scheme}")
    allowed_domains = cfg.get("MirrorAllowedDomains") or []
    normalized = _normalize_mirror_domain_entries(allowed_domains)
    if not any(e["Enabled"] for e in normalized):
        record_rejected_mirror_domain(cfg, host)
        raise PermissionError("MirrorAllowedDomains has no enabled domains -- no upstream domain is allowlisted for mirroring")
    if not _domain_allowed(host, allowed_domains):
        record_rejected_mirror_domain(cfg, host)
        raise PermissionError(f"'{host}' is not in MirrorAllowedDomains, or is disabled")
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise PermissionError(f"could not resolve '{host}': {e}")
    if not infos:
        raise PermissionError(f"could not resolve '{host}'")
    for info in infos:
        ip_str = info[4][0]
        if _is_disallowed_destination_ip(ip_str):
            raise PermissionError(f"'{host}' resolves to a disallowed internal/link-local/metadata address ({ip_str})")
    return str(infos[0][4][0])


def mirror_cache_key(kind: str, scheme: str, host: str, upstream_path: str) -> str:
    """Builds the on-disk relative cache path for a mirrored object, e.g.
    'linux/apt/https/archive.ubuntu.com/ubuntu/dists/jammy/InRelease'. Kept
    human-readable (this is the whole point -- unlike Squid's opaque aufs
    object store, an admin can look at this path and know what it is)."""
    clean_path = upstream_path.lstrip("/")
    return "/".join(["linux", kind, scheme, host.lower(), clean_path])


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects to a pre-validated IP while still presenting the original
    hostname in the Host header.

    The hostname is what the allowlist and the cache key are keyed on, so it
    has to survive into the request; the IP is what the SSRF guard actually
    approved, so it is what gets dialled.
    """

    def __init__(self, host, pinned_ip: str, **kwargs):
        super().__init__(host, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        if getattr(self, "_tunnel_host", None):
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """As above, with the certificate and SNI still validated against the
    hostname rather than the pinned IP.

    This is the part a naive "just connect to the IP" fix gets wrong: dialling
    the IP but letting TLS verify against it would make every vendor
    certificate fail, and the obvious way out of that is to stop verifying,
    which trades an SSRF hole for a far worse one. `server_hostname` keeps the
    handshake and the certificate check exactly as strict as they were.
    """

    def __init__(self, host, pinned_ip: str, **kwargs):
        super().__init__(host, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        if getattr(self, "_tunnel_host", None):
            self._tunnel()
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


def _pinned_opener(pinned_ip: str) -> urllib.request.OpenerDirector:
    """An opener that dials `pinned_ip` for whatever host the URL names.

    Built per fetch rather than cached: the pinned address is specific to one
    validated request, and a shared opener would be a way for one fetch's
    approved IP to serve another's hostname.

    Redirects are not followed: the default handler would re-open a Location
    with no allowlist or destination check. A redirect surfaces as an HTTPError
    and the fetch fails.
    """

    class _NoRedirects(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    class _Http(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(lambda host, **kw: _PinnedHTTPConnection(host, pinned_ip=pinned_ip, **kw), req)

    class _Https(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(
                lambda host, **kw: _PinnedHTTPSConnection(host, pinned_ip=pinned_ip, context=self._context, **kw), req
            )

    return urllib.request.build_opener(_Http(), _Https(), _NoRedirects())


def _fetch_url_to_cache(cfg: Dict[str, Any], rel_path: str, upstream_url: str, kind_label: str, expected_sha256: Optional[str] = None, *, pinned_ip: str) -> Path:
    """Shared cache-miss fetch: streams `upstream_url` to a temp file under a
    size cap, then atomically moves it into place under `rel_path`. Caller is
    responsible for destination validation (validate_mirror_destination) and
    path safety (_safe_cache_path) BEFORE calling this -- this function only
    fetches and writes.

    `pinned_ip` is keyword-only and required. It is the address
    validate_mirror_destination approved, and this function connects to it
    instead of re-resolving the URL's hostname.

    If `expected_sha256` is given (the WinGet mirror path; apt/dnf pass None
    since their integrity comes from signed repo metadata at the endpoint,
    not a per-file hash at fetch time), the fetched bytes' SHA-256 is checked
    against it BEFORE the file is cached or indexed -- a mismatch deletes the
    temp file and raises ValueError, so a tampered/wrong upstream response is
    never cached for other endpoints to receive, not just rejected by each
    endpoint's own independent check.

    Raises ValueError (unsafe path / size cap / hash mismatch) or
    OSError/urllib errors (fetch failure)."""
    cache_dir = _cache_root(cfg)
    dest = _safe_cache_path(cache_dir, rel_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".mirror-", suffix=".tmp", dir=str(dest.parent))
    total = 0
    hasher = hashlib.sha256() if expected_sha256 else None
    try:
        req = urllib.request.Request(upstream_url, headers={"User-Agent": "EndpointOpsProxyCache/" + VERSION})
        # Through the pinned opener, never the module-level urlopen, which would resolve the hostname again.
        with _pinned_opener(pinned_ip).open(req, timeout=MIRROR_FETCH_TIMEOUT_SECONDS) as resp, os.fdopen(fd, "wb") as out:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MIRROR_MAX_OBJECT_BYTES:
                    raise ValueError(f"upstream object exceeds the {MIRROR_MAX_OBJECT_BYTES} byte mirror cap")
                if hasher:
                    hasher.update(chunk)
                out.write(chunk)
        actual_sha256 = None
        if hasher is not None:
            actual_sha256 = hasher.hexdigest()
            if not hmac.compare_digest(actual_sha256.lower(), str(expected_sha256).lower()):
                raise ValueError(f"fetched object's SHA-256 ({actual_sha256}) does not match the expected hash -- refusing to cache a tampered/wrong upstream response")
        os.replace(tmp_path, dest)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        raise
    with CACHE_INDEX_LOCK:
        index = load_cache_index(cfg)
        index[rel_path] = {
            "SizeBytes": total,
            "SourceUrl": upstream_url,
            "CachedAt": now(),
            "LastServedAt": now(),
            "Kind": kind_label,
            # Only set for the hash-gated winget/homebrew mirrors -- lets a later
            # cache-hit be checked against a caller-supplied expected_sha256
            # without re-reading and re-hashing the whole cached file every time.
            "Sha256": actual_sha256,
        }
        save_cache_index(cfg, index)
    return dest


def cached_object_sha256(cfg: Dict[str, Any], rel_path: str) -> Optional[str]:
    with CACHE_INDEX_LOCK:
        entry = load_cache_index(cfg).get(rel_path)
        return str(entry.get("Sha256")).lower() if entry and entry.get("Sha256") else None


def fetch_and_cache_mirror_object(cfg: Dict[str, Any], kind: str, scheme: str, host: str, port: int, upstream_path: str, query: str) -> Path:
    """Cache-miss path for the apt/dnf path-embedded mirror scheme: validates
    the destination, then fetches via _fetch_url_to_cache (no per-file hash
    check here -- apt/dnf integrity comes from signed repo metadata verified
    at the endpoint, independent of transport). Cache-hit path is handled by
    the caller before this is ever invoked. Raises PermissionError
    (disallowed destination), ValueError (unsafe path), or OSError/urllib
    errors (fetch failure)."""
    pinned_ip = validate_mirror_destination(cfg, scheme, host, port)
    rel_path = mirror_cache_key(kind, scheme, host, upstream_path)
    upstream_url = urllib.parse.urlunparse((scheme, host if port == MIRROR_ALLOWED_PORTS.get(scheme) else f"{host}:{port}", upstream_path, "", query, ""))
    return _fetch_url_to_cache(cfg, rel_path, upstream_url, f"linux-{kind}", pinned_ip=pinned_ip)


def winget_mirror_cache_key(url: str) -> str:
    """Builds the on-disk relative cache path for a mirrored WinGet
    installer. Unlike apt/dnf's path-embedded scheme, WinGet install URLs are
    opaque CDN paths with no directory convention worth preserving, so the
    key is a hash of the full URL (for uniqueness) plus its basename (so an
    admin browsing the cache manager can still tell what it is)."""
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    basename = urllib.parse.urlparse(url).path.rsplit("/", 1)[-1] or "download"
    return "/".join(["winget", digest, basename])


def fetch_and_cache_winget_object(cfg: Dict[str, Any], url: str, expected_sha256: str, config_path: str = "") -> Path:
    """Cache-miss path for the WinGet mirror: validates the destination
    parsed out of `url` itself (no path-embedded scheme here), then fetches
    via _fetch_url_to_cache WITH the caller-supplied expected_sha256 -- this
    is the one integrity check the apt/dnf mirror doesn't need, since a
    WinGet installer's trust anchor is the SHA-256 the endpoint already
    independently resolved via its own `winget show` call, not signed repo
    metadata. Raises PermissionError (disallowed destination), ValueError
    (unsafe path / hash mismatch), or OSError/urllib errors (fetch failure)."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in MIRROR_ALLOWED_SCHEMES or not parsed.hostname:
        raise ValueError("url must be an http:// or https:// URL with a hostname")
    port = parsed.port or MIRROR_ALLOWED_PORTS[parsed.scheme]
    _maybe_auto_accept_winget_domain(cfg, parsed.hostname, config_path)
    pinned_ip = validate_mirror_destination(cfg, parsed.scheme, parsed.hostname, port)
    rel_path = winget_mirror_cache_key(url)
    return _fetch_url_to_cache(cfg, rel_path, url, "winget", expected_sha256=expected_sha256, pinned_ip=pinned_ip)


def _maybe_auto_accept_winget_domain(cfg: Dict[str, Any], host: str, config_path: str) -> None:
    """If AutoAcceptWinGetMirrorRequests is on and `host` isn't already an
    enabled entry on MirrorAllowedDomains, adds it (Enabled) and persists the
    change before validate_mirror_destination runs, so the request that
    triggered the addition succeeds immediately instead of being rejected
    once and only allowed on the next request. Also clears any pending
    rejection record for the host, same as the manual approve-then-dismiss
    flow in the Core (see mirror-rejections/dismiss)."""
    if not cfg.get("AutoAcceptWinGetMirrorRequests"):
        return
    host = (host or "").strip().lower().rstrip(".")
    if not host or _domain_allowed(host, cfg.get("MirrorAllowedDomains")):
        return
    with CONFIG_LOCK:
        if _domain_allowed(host, cfg.get("MirrorAllowedDomains")):
            return
        entries = _normalize_mirror_domain_entries(cfg.get("MirrorAllowedDomains"))
        for e in entries:
            if e["Domain"] == host:
                e["Enabled"] = True
                break
        else:
            entries.append({"Domain": host, "Enabled": True})
        cfg["MirrorAllowedDomains"] = entries
        if config_path:
            save_config(cfg, config_path)
    with REJECTED_DOMAINS_LOCK:
        data = load_rejected_domains(cfg)
        if host in data:
            data.pop(host, None)
            save_rejected_domains(cfg, data)


def homebrew_mirror_cache_key(url: str) -> str:
    """Same rationale as winget_mirror_cache_key: Homebrew bottle CDN URLs
    (ghcr.io/homebrew/core/... or similar) are opaque, so the key is a hash
    of the full URL plus its basename for admin readability."""
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    basename = urllib.parse.urlparse(url).path.rsplit("/", 1)[-1] or "download"
    return "/".join(["homebrew", digest, basename])


def fetch_and_cache_homebrew_object(cfg: Dict[str, Any], url: str, expected_sha256: str) -> Path:
    """Cache-miss path for the Homebrew mirror: same shape as
    fetch_and_cache_winget_object -- the endpoint independently resolved
    expected_sha256 via its own `brew info --json=v2` call (Homebrew's own
    bottle manifest is the trust anchor, not signed repo metadata), so this
    node re-checks that same hash before ever caching the bytes."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in MIRROR_ALLOWED_SCHEMES or not parsed.hostname:
        raise ValueError("url must be an http:// or https:// URL with a hostname")
    port = parsed.port or MIRROR_ALLOWED_PORTS[parsed.scheme]
    pinned_ip = validate_mirror_destination(cfg, parsed.scheme, parsed.hostname, port)
    rel_path = homebrew_mirror_cache_key(url)
    return _fetch_url_to_cache(cfg, rel_path, url, "homebrew", expected_sha256=expected_sha256, pinned_ip=pinned_ip)


def record_cache_hit(cfg: Dict[str, Any], rel_path: str) -> None:
    """Called on every cache hit. O(1), no disk I/O: buffers the timestamp in
    _PENDING_CACHE_HIT_TIMESTAMPS. The check that the path still has an index
    entry (e.g. not concurrently deleted) is deferred to
    flush_pending_cache_hits(), which applies the batch."""
    with CACHE_INDEX_LOCK:
        _PENDING_CACHE_HIT_TIMESTAMPS[rel_path] = now()


def flush_pending_cache_hits(cfg: Dict[str, Any]) -> int:
    """Batched, periodic counterpart to record_cache_hit's in-memory
    buffering -- merges all pending LastServedAt updates into the real
    on-disk index with a single load+save, instead of one full round trip
    per hit. Called from _cache_bounds_janitor_loop. Returns the number of
    entries actually updated (pending timestamps for a path with no real
    index entry are silently dropped, same as the old synchronous check)."""
    with CACHE_INDEX_LOCK:
        if not _PENDING_CACHE_HIT_TIMESTAMPS:
            return 0
        pending = dict(_PENDING_CACHE_HIT_TIMESTAMPS)
        _PENDING_CACHE_HIT_TIMESTAMPS.clear()
        index = load_cache_index(cfg)
        updated = 0
        for rel_path, ts in pending.items():
            entry = index.get(rel_path)
            if entry is not None:
                entry["LastServedAt"] = ts
                updated += 1
        if updated:
            save_cache_index(cfg, index)
        return updated


def list_cache_entries(cfg: Dict[str, Any], older_than_days: Optional[int] = None, name_substr: Optional[str] = None) -> List[Dict[str, Any]]:
    with CACHE_INDEX_LOCK:
        index = load_cache_index(cfg)
    cutoff = None
    if older_than_days is not None:
        cutoff = time.time() - (older_than_days * 86400)
    out: List[Dict[str, Any]] = []
    for rel_path, meta in index.items():
        if name_substr and name_substr.lower() not in rel_path.lower():
            continue
        if cutoff is not None:
            try:
                cached_epoch = datetime.fromisoformat(str(meta.get("CachedAt")).replace("Z", "+00:00")).timestamp()
            except Exception:
                cached_epoch = 0
            if cached_epoch > cutoff:
                continue
        row = dict(meta)
        row["Path"] = rel_path
        out.append(row)
    out.sort(key=lambda r: str(r.get("CachedAt") or ""))
    return out


def _delete_cache_entry_locked(cache_dir: Path, index: Dict[str, Any], rel_path: str) -> Optional[int]:
    """Removes one entry's file + its row from an ALREADY-LOADED index dict.
    Caller must hold CACHE_INDEX_LOCK and is responsible for saving the
    index afterward. Factored out of delete_cache_entry so bulk callers
    (purge_cache_older_than, enforce_cache_bounds) can do one load + one
    save for an entire eviction pass instead of one index round trip per
    deleted entry."""
    meta = index.get(rel_path)
    try:
        dest = _safe_cache_path(cache_dir, rel_path)
    except ValueError:
        return None
    freed = int(meta.get("SizeBytes") or 0) if meta else 0
    existed = dest.exists()
    try:
        dest.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        pass
    if rel_path in index:
        del index[rel_path]
    if not existed and meta is None:
        return None
    return freed


def delete_cache_entry(cfg: Dict[str, Any], rel_path: str) -> Optional[int]:
    """Deletes one cached file + its index entry. Returns freed bytes, or
    None if it was already gone (caller returns 404, not 500, for that)."""
    cache_dir = _cache_root(cfg)
    with CACHE_INDEX_LOCK:
        index = load_cache_index(cfg)
        before = len(index)
        freed = _delete_cache_entry_locked(cache_dir, index, rel_path)
        if len(index) != before:
            save_cache_index(cfg, index)
    return freed


def purge_cache_older_than(cfg: Dict[str, Any], days: int) -> Tuple[int, int]:
    """Age-cutoff bulk delete. Returns (removed_count, freed_bytes).
    One load + one save for the whole batch."""
    cache_dir = _cache_root(cfg)
    target_paths = [entry["Path"] for entry in list_cache_entries(cfg, older_than_days=days)]
    removed = 0
    freed = 0
    if not target_paths:
        return removed, freed
    with CACHE_INDEX_LOCK:
        index = load_cache_index(cfg)
        before = len(index)
        for rel_path in target_paths:
            n = _delete_cache_entry_locked(cache_dir, index, rel_path)
            if n is not None:
                removed += 1
                freed += n
        if len(index) != before:
            save_cache_index(cfg, index)
    return removed, freed


def _config_int(cfg: Dict[str, Any], key: str, default: int) -> int:
    """int(cfg.get(key) or default) silently coerces an explicit 0 into
    `default` (Python treats 0 as falsy) -- wrong for fields like MaxSizeGB=0
    or RetentionDays=0, which are legitimate "enforce this strictly" values,
    not "unset". Only fall back on a genuinely missing/None value."""
    value = cfg.get(key)
    return int(value) if value is not None else default


def enforce_cache_bounds(cfg: Dict[str, Any]) -> None:
    """Applies RetentionDays first (age-based), then -- if still over
    MaxSizeGB -- evicts oldest-LastServedAt-first (LRU) until under budget.
    The LRU eviction pass does one load + one save for the whole batch --
    see _delete_cache_entry_locked."""
    retention_days = _config_int(cfg, "RetentionDays", 30)
    if retention_days > 0:
        purge_cache_older_than(cfg, retention_days)
    max_bytes = _config_int(cfg, "MaxSizeGB", 100) * 1024 * 1024 * 1024
    entries = list_cache_entries(cfg)
    total_bytes = sum(int(e.get("SizeBytes") or 0) for e in entries)
    if total_bytes <= max_bytes:
        return
    entries.sort(key=lambda e: str(e.get("LastServedAt") or e.get("CachedAt") or ""))
    cache_dir = _cache_root(cfg)
    with CACHE_INDEX_LOCK:
        index = load_cache_index(cfg)
        before = len(index)
        for entry in entries:
            if total_bytes <= max_bytes:
                break
            n = _delete_cache_entry_locked(cache_dir, index, entry["Path"])
            if n is not None:
                total_bytes -= n
        if len(index) != before:
            save_cache_index(cfg, index)


def configured_servers(cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    servers = []
    if not cfg.get("ProxyServers"):
        # Self-advertise when no multi-site list is configured.
        servers.append({"Name": cfg.get("Name"), "Url": cfg.get("PublicUrl") or "", "Site": cfg.get("Site"), "Priority": 10, "Enabled": True, "Role": "ProxyCache", "LoadPercent": disk_usage_percent(str(cfg.get("CacheDirectory"))), "HealthStatus": "Healthy", "MaxLoadPercent": int(cfg.get("MaxProxyLoadPercent") or 85)})
    else:
        for p in cfg.get("ProxyServers") or []:
            if isinstance(p, dict):
                item = dict(p)
                item.setdefault("HealthStatus", item.get("LastKnownHealthStatus") or "Healthy")
                item.setdefault("LoadPercent", int(item.get("LoadPercent") or 0))
                item.setdefault("MaxLoadPercent", int(item.get("MaxLoadPercent") or cfg.get("MaxProxyLoadPercent") or 85))
                servers.append(item)
    return servers


def sign_with_private_key(key_path: str, data: bytes) -> Optional[bytes]:
    """Signs with the traffic-controller's own live signing key (unlike the
    offline release-signing keys elsewhere in this project, this key must be
    present on the running host, since /api/proxy/select is signed per-request
    in real time, not offline ahead of a release). Returns None (never raises)
    if signing is unconfigured or fails, so callers can fall back to shipping
    an unsigned response -- the endpoint side is responsible for refusing to
    trust an unsigned response when RequireSignedProxyMetadata is enabled."""
    if not key_path:
        return None
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        with open(key_path, "rb") as f:
            key = serialization.load_pem_private_key(f.read(), password=None)
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    except ImportError:
        pass
    except Exception:
        return None
    if not shutil.which("openssl") or not os.path.isfile(key_path):
        return None
    tmpdir = tempfile.mkdtemp(prefix="endpointops-proxy-sign-")
    try:
        data_path = os.path.join(tmpdir, "payload.bin")
        sig_path = os.path.join(tmpdir, "payload.sig")
        with open(data_path, "wb") as f:
            f.write(data)
        p = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key_path, "-out", sig_path, data_path], capture_output=True, timeout=15)
        if p.returncode != 0:
            return None
        with open(sig_path, "rb") as f:
            return f.read()
    except Exception:
        return None
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def sign_selection(cfg: Dict[str, Any], name: str, url: str, site: str, reason: str, expires_at_epoch: int) -> Optional[Dict[str, Any]]:
    key_path = str(cfg.get("SigningKeyFile") or "").strip()
    if not key_path:
        return None
    # directFallbackAllowed is outside the signed payload: it only echoes the policy the endpoint sent in the query.
    payload = "\n".join([SELECTION_SIGNATURE_DOMAIN, name or "", url or "", site or "", reason or "", str(expires_at_epoch)]).encode("utf-8")
    signature = sign_with_private_key(key_path, payload)
    if not signature:
        return None
    return {
        "algorithm": SELECTION_SIGNATURE_ALGORITHM,
        "keyId": str(cfg.get("SigningKeyId") or ""),
        "value": base64.b64encode(signature).decode("ascii"),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "EndpointOpsProxyCache/" + VERSION

    def _json(self, status: int, body: Dict[str, Any]) -> None:
        data = json.dumps(body, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)

    def _cfg(self) -> Dict[str, Any]:
        return self.server.config  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"{now()} {self.client_address[0]} {fmt % args}")

    def _check_auth(self, cfg: Dict[str, Any]) -> bool:
        """Node authentication for every request. Fails closed: if
        RequireAuthToken is true (the default) but no AuthToken is configured,
        every request is refused rather than silently serving the fleet's
        proxy topology/cache stats to anyone who can reach the port."""
        if not bool(cfg.get("RequireAuthToken", True)):
            return True
        expected = str(cfg.get("AuthToken") or "")
        if not expected:
            return False
        header = self.headers.get("Authorization") or ""
        if not header.startswith("Bearer "):
            return False
        presented = header[len("Bearer "):].strip()
        return hmac.compare_digest(presented, expected)

    def _check_management_auth(self, cfg: Dict[str, Any]) -> bool:
        """Gates the cache-management API (list/delete/purge). Deliberately
        separate from _check_auth/AuthToken: that token is handed to every
        endpoint on the fleet, and a network-reachable delete capability must
        not ride on a credential a single compromised laptop already has.
        Fails closed if AllowCacheManagement is off, regardless of token."""
        if not bool(cfg.get("AllowCacheManagement", False)):
            return False
        expected = str(cfg.get("ManagementToken") or "")
        if not expected:
            return False
        header = self.headers.get("Authorization") or ""
        if not header.startswith("Bearer "):
            return False
        presented = header[len("Bearer "):].strip()
        return hmac.compare_digest(presented, expected)

    def _send_file_streamed(self, path: Path, content_type: str = "application/octet-stream") -> None:
        """Streams a cached file in chunks with a real Content-Length --
        unlike the base64-in-JSON pattern used elsewhere for small
        prerequisite artifacts, package-sized files must not be fully
        buffered in memory or bloated ~33% by base64."""
        size = path.stat().st_size
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        with path.open("rb") as f:
            shutil.copyfileobj(f, self.wfile, length=1024 * 1024)

    def _serve_layout(self, cfg: Dict[str, Any], url_path: str, head_only: bool) -> None:
        """Read-only static serving of /layouts/<name>/<file>. Never fetches,
        never lists a directory, never writes. Integrity is the Visual Studio
        installer's job (it verifies Microsoft's signatures on the manifests
        and catalogs); this node is trusted for none of it."""
        if not bool(cfg.get("ServeLayouts", False)):
            return self._json(403, {"ok": False, "error": "layout serving is disabled on this node"})
        try:
            relative = parse_layout_request_path(url_path)
            fd, st = open_layout_file(_layouts_root(cfg), relative)
        except ValueError as e:
            return self._json(400, {"ok": False, "error": str(e)})
        except FileNotFoundError:
            return self._json(404, {"ok": False, "error": "not found"})
        try:
            size = st.st_size
            try:
                byte_range = parse_single_byte_range(self.headers.get("Range") or "", size)
            except ValueError:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            content_type = LAYOUT_MIME_TYPES.get(Path(relative).suffix.lower(), "application/octet-stream")
            if byte_range is None:
                start, end, status = 0, size - 1, 200
            else:
                (start, end), status = byte_range, 206
            length = max(0, end - start + 1) if size else 0
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Last-Modified", self.date_time_string(st.st_mtime))
            if status == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            self.end_headers()
            if head_only or length == 0:
                return
            with os.fdopen(fd, "rb", closefd=False) as f:
                f.seek(start)
                remaining = length
                while remaining > 0:
                    chunk = f.read(min(LAYOUT_STREAM_CHUNK, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
        except (BrokenPipeError, ConnectionResetError):
            return
        finally:
            os.close(fd)

    def do_HEAD(self) -> None:  # noqa: N802
        cfg = self._cfg(); parsed = urllib.parse.urlparse(self.path)
        if parsed.path.startswith("/layouts/"):
            return self._serve_layout(cfg, parsed.path, head_only=True)
        return self._json(405, {"ok": False, "error": "method not allowed"})

    def _parse_mirror_path(self, path: str) -> Optional[Tuple[str, str, str, int, str]]:
        """Parses '/mirror/<apt|dnf>/<http|https>/<host[:port]>/<rest...>'
        into (kind, scheme, host, port, rest). Returns None if the path
        doesn't match this shape (caller falls through to 404)."""
        parts = path.split("/", 5)
        # path starts with '/', so parts[0] == ''
        if len(parts) < 6 or parts[1] != "mirror":
            return None
        kind, scheme, hostport, rest = parts[2], parts[3], parts[4], parts[5]
        if kind not in ("apt", "dnf") or scheme not in MIRROR_ALLOWED_SCHEMES or not rest:
            return None
        if ":" in hostport:
            host, port_str = hostport.rsplit(":", 1)
            try:
                port = int(port_str)
            except ValueError:
                return None
        else:
            host, port = hostport, MIRROR_ALLOWED_PORTS[scheme]
        if not host:
            return None
        return kind, scheme, host, port, rest

    def do_GET(self) -> None:  # noqa: N802
        cfg = self._cfg(); parsed = urllib.parse.urlparse(self.path)
        if parsed.path.startswith("/layouts/"):
            return self._serve_layout(cfg, parsed.path, head_only=False)
        mirror_match = self._parse_mirror_path(parsed.path)
        if mirror_match is not None:
            if not self._check_auth(cfg):
                return self._json(401, {"ok": False, "error": "unauthorized"})
            if not bool(cfg.get("MirrorLinuxPackages", True)):
                return self._json(403, {"ok": False, "error": "Linux package mirroring is disabled on this node"})
            kind, scheme, host, port, rest = mirror_match
            cache_dir = _cache_root(cfg)
            rel_path = mirror_cache_key(kind, scheme, host, rest)
            try:
                dest = _safe_cache_path(cache_dir, rel_path)
            except ValueError:
                return self._json(400, {"ok": False, "error": "unsafe cache path"})
            try:
                if dest.is_file():
                    record_cache_hit(cfg, rel_path)
                else:
                    dest = fetch_and_cache_mirror_object(cfg, kind, scheme, host, port, rest, parsed.query)
                    enforce_cache_bounds(cfg)
                return self._send_file_streamed(dest)
            except PermissionError as e:
                return self._json(403, {"ok": False, "error": str(e)})
            except ValueError as e:
                return self._json(400, {"ok": False, "error": str(e)})
            except Exception as e:
                return self._json(502, {"ok": False, "error": f"mirror fetch failed: {e}"})
        if parsed.path == "/mirror/winget":
            # Flat query-param scheme: the caller supplies url and sha256, and the hash is verified before caching.
            if not self._check_auth(cfg):
                return self._json(401, {"ok": False, "error": "unauthorized"})
            if not bool(cfg.get("MirrorWinGetDownloads", True)):
                return self._json(403, {"ok": False, "error": "WinGet download mirroring is disabled on this node"})
            qs = urllib.parse.parse_qs(parsed.query)
            url = (qs.get("url") or [""])[0]
            sha256 = (qs.get("sha256") or [""])[0].strip().lower()
            if not url or not sha256:
                return self._json(400, {"ok": False, "error": "both url and sha256 query parameters are required"})
            if not re.fullmatch(r"[0-9a-f]{64}", sha256):
                return self._json(400, {"ok": False, "error": "sha256 must be a 64-character hex string"})
            try:
                rel_path = winget_mirror_cache_key(url)
                dest = _safe_cache_path(_cache_root(cfg), rel_path)
                # A cache hit is checked against the stored hash only; a mismatch with the caller's sha256 invalidates the entry and re-fetches.
                if dest.is_file() and cached_object_sha256(cfg, rel_path) == sha256:
                    record_cache_hit(cfg, rel_path)
                else:
                    dest = fetch_and_cache_winget_object(cfg, url, sha256, config_path=self.server.config_path)  # type: ignore[attr-defined]
                    enforce_cache_bounds(cfg)
                return self._send_file_streamed(dest)
            except PermissionError as e:
                return self._json(403, {"ok": False, "error": str(e)})
            except ValueError as e:
                # Includes the pre-cache hash-mismatch case: a wrong upstream response is never written to the cache.
                return self._json(409, {"ok": False, "error": str(e)})
            except Exception as e:
                return self._json(502, {"ok": False, "error": f"mirror fetch failed: {e}"})
        if parsed.path == "/mirror/homebrew":
            # Same flat query-param, hash-gated shape as /mirror/winget; the caller has already resolved url/sha256.
            if not self._check_auth(cfg):
                return self._json(401, {"ok": False, "error": "unauthorized"})
            if not bool(cfg.get("MirrorHomebrewDownloads", True)):
                return self._json(403, {"ok": False, "error": "Homebrew download mirroring is disabled on this node"})
            qs = urllib.parse.parse_qs(parsed.query)
            url = (qs.get("url") or [""])[0]
            sha256 = (qs.get("sha256") or [""])[0].strip().lower()
            if not url or not sha256:
                return self._json(400, {"ok": False, "error": "both url and sha256 query parameters are required"})
            if not re.fullmatch(r"[0-9a-f]{64}", sha256):
                return self._json(400, {"ok": False, "error": "sha256 must be a 64-character hex string"})
            try:
                rel_path = homebrew_mirror_cache_key(url)
                dest = _safe_cache_path(_cache_root(cfg), rel_path)
                if dest.is_file() and cached_object_sha256(cfg, rel_path) == sha256:
                    record_cache_hit(cfg, rel_path)
                else:
                    dest = fetch_and_cache_homebrew_object(cfg, url, sha256)
                    enforce_cache_bounds(cfg)
                return self._send_file_streamed(dest)
            except PermissionError as e:
                return self._json(403, {"ok": False, "error": str(e)})
            except ValueError as e:
                # Includes the pre-cache hash-mismatch case: a wrong upstream response is never written to the cache.
                return self._json(409, {"ok": False, "error": str(e)})
            except Exception as e:
                return self._json(502, {"ok": False, "error": f"mirror fetch failed: {e}"})
        if parsed.path == "/api/cache/list":
            # Gated only by _check_management_auth: a per-node ManagementToken, distinct from the fleet-shared AuthToken.
            if not self._check_management_auth(cfg):
                return self._json(403, {"ok": False, "error": "cache management is disabled or unauthorized on this node"})
            qs = urllib.parse.parse_qs(parsed.query)
            older_than_raw = (qs.get("olderThanDays") or [None])[0]
            try:
                older_than = int(older_than_raw) if older_than_raw not in (None, "") else None
            except ValueError:
                return self._json(400, {"ok": False, "error": "olderThanDays must be a whole number of days"})
            if older_than is not None and older_than < 0:
                return self._json(400, {"ok": False, "error": "olderThanDays must not be negative"})
            name_substr = (qs.get("name") or [None])[0]
            return self._json(200, {"ok": True, "Files": list_cache_entries(cfg, older_than_days=older_than, name_substr=name_substr), "Cache": cache_stats(cfg), "Time": now()})
        if parsed.path == "/api/cache/mirror-domains":
            # Same auth tier as /api/cache/list (management token).
            if not self._check_management_auth(cfg):
                return self._json(403, {"ok": False, "error": "cache management is disabled or unauthorized on this node"})
            return self._json(200, {"ok": True, "Domains": _normalize_mirror_domain_entries(cfg.get("MirrorAllowedDomains")), "AutoAcceptWinGetMirrorRequests": bool(cfg.get("AutoAcceptWinGetMirrorRequests", False))})
        if parsed.path == "/api/cache/mirror-rejections":
            # Same auth tier as /api/cache/list. Lists domains endpoints asked to mirror that were rejected.
            if not self._check_management_auth(cfg):
                return self._json(403, {"ok": False, "error": "cache management is disabled or unauthorized on this node"})
            data = load_rejected_domains(cfg)
            rows = [{"Domain": domain, "Count": int(v.get("Count") or 0), "FirstSeen": v.get("FirstSeen") or "", "LastSeen": v.get("LastSeen") or ""} for domain, v in data.items()]
            rows.sort(key=lambda r: r["LastSeen"], reverse=True)
            return self._json(200, {"ok": True, "Rejections": rows})
        if not self._check_auth(cfg):
            return self._json(401, {"ok": False, "error": "unauthorized"})
        if parsed.path == "/health":
            load = disk_usage_percent(str(cfg.get("CacheDirectory")))
            return self._json(200, {"ok": True, "status": "Healthy", "version": VERSION, "role": "ProxyCache", "name": cfg.get("Name"), "site": cfg.get("Site"), "loadPercent": load, "time": now(), "tlsInterception": False})
        if parsed.path == "/api/proxy/status":
            return self._json(200, {"ok": True, "Version": VERSION, "LoadBalancerUrl": cfg.get("PublicUrl") or "", "DirectInternetFallback": bool(cfg.get("DirectInternetFallback", True)), "ProxyServers": configured_servers(cfg), "Cache": cache_stats(cfg), "TlsInterception": False, "Notes": "This endpoint reports proxy/cache control-plane status only. Vendor package/signature/TLS validation remains with endpoint package managers."})
        if parsed.path == "/api/proxy/cache-stats":
            return self._json(200, {"ok": True, "Cache": cache_stats(cfg), "Time": now()})
        if parsed.path == "/api/proxy/load":
            return self._json(200, {"ok": True, "LoadPercent": disk_usage_percent(str(cfg.get("CacheDirectory"))), "Time": now()})
        if parsed.path == "/api/proxy/select":
            qs = urllib.parse.parse_qs(parsed.query)
            site = str((qs.get("site") or [""])[0] or "").strip()
            allow_cross = str((qs.get("allowCrossSiteFallback") or [str(cfg.get("AllowCrossSiteFallback", True))])[0]).lower() in ("1","true","yes")
            direct = str((qs.get("directFallbackAllowed") or [str(cfg.get("DirectInternetFallback", True))])[0]).lower() in ("1","true","yes")
            max_load = int(cfg.get("MaxProxyLoadPercent") or 85)
            ttl = int(cfg.get("SelectionTtlSeconds") or 30)
            expires_at_epoch = int(time.time()) + ttl
            expires_at_iso = datetime.fromtimestamp(expires_at_epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")
            scored = []
            for p in configured_servers(cfg):
                if str(p.get("Enabled", True)).lower() in ("0","false","no"): continue
                p_site = str(p.get("Site") or "")
                same = bool(site and p_site and p_site.lower() == site.lower())
                if site and p_site and not same and not allow_cross: continue
                if str(p.get("HealthStatus") or "Healthy").lower() in ("unhealthy","down","failed"): continue
                load = int(p.get("LoadPercent") or 0); limit = int(p.get("MaxLoadPercent") or max_load)
                if load > limit: continue
                scored.append(((0 if same else 1), int(p.get("Priority") or 100), load, p))
            if scored:
                scored.sort(key=lambda x: x[:3]); p = scored[0][3]
                reason = "SameSiteHealthyLowestLoad" if scored[0][0] == 0 else "CrossSiteHealthyFallback"
                name, url, sel_site = str(p.get("Name") or ""), str(p.get("Url") or ""), str(p.get("Site") or "")
                signature = sign_selection(cfg, name, url, sel_site, reason, expires_at_epoch)
                return self._json(200, {"selectedProxy": {"name": name, "url": url, "site": sel_site}, "reason": reason, "directFallbackAllowed": direct, "expiresAt": expires_at_iso, "expiresAtEpoch": expires_at_epoch, "signature": signature})
            reason = "NoHealthyProxyDirectFallback" if direct else "NoHealthyProxyFailSafe"
            signature = sign_selection(cfg, "", "", "", reason, expires_at_epoch)
            return self._json(200, {"selectedProxy": None, "reason": reason, "directFallbackAllowed": direct, "expiresAt": expires_at_iso, "expiresAtEpoch": expires_at_epoch, "signature": signature})
        return self._json(404, {"ok": False, "error": "not found"})

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}

    def do_POST(self) -> None:  # noqa: N802
        cfg = self._cfg(); parsed = urllib.parse.urlparse(self.path)
        if not self._check_management_auth(cfg):
            return self._json(403, {"ok": False, "error": "cache management is disabled or unauthorized on this node"})
        body = self._read_json_body()
        if parsed.path == "/api/cache/delete":
            rel_path = str(body.get("Path") or "").strip()
            if not rel_path:
                return self._json(400, {"ok": False, "error": "Path is required"})
            freed = delete_cache_entry(cfg, rel_path)
            if freed is None:
                return self._json(404, {"ok": False, "error": f"'{rel_path}' is not cached"})
            return self._json(200, {"ok": True, "Deleted": rel_path, "FreedBytes": freed})
        if parsed.path == "/api/cache/purge":
            try:
                days = int(body.get("OlderThanDays"))
            except (TypeError, ValueError):
                return self._json(400, {"ok": False, "error": "OlderThanDays (integer) is required"})
            if days < 0:
                return self._json(400, {"ok": False, "error": "OlderThanDays must be >= 0"})
            removed, freed = purge_cache_older_than(cfg, days)
            return self._json(200, {"ok": True, "RemovedCount": removed, "FreedBytes": freed, "Time": now()})
        if parsed.path == "/api/cache/mirror-domains":
            # Upsert: adds a new domain, or flips Enabled on an existing one; persisted to config.json immediately.
            domain = str(body.get("Domain") or "").strip().lower().rstrip(".")
            if domain.startswith("*."):
                # Strip a leading '*.': the suffix match already covers subdomains of the bare domain.
                domain = domain[2:]
            if not domain or not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+", domain):
                return self._json(400, {"ok": False, "error": f"'{body.get('Domain')}' is not a valid domain name"})
            enabled = bool(body.get("Enabled", True))
            with CONFIG_LOCK:
                entries = _normalize_mirror_domain_entries(cfg.get("MirrorAllowedDomains"))
                for e in entries:
                    if e["Domain"] == domain:
                        e["Enabled"] = enabled
                        break
                else:
                    entries.append({"Domain": domain, "Enabled": enabled})
                cfg["MirrorAllowedDomains"] = entries
                save_config(cfg, self.server.config_path)  # type: ignore[attr-defined]
            return self._json(200, {"ok": True, "Domains": entries})
        if parsed.path == "/api/cache/mirror-domains/delete":
            domain = str(body.get("Domain") or "").strip().lower().rstrip(".")
            if not domain:
                return self._json(400, {"ok": False, "error": "Domain is required"})
            with CONFIG_LOCK:
                entries = [e for e in _normalize_mirror_domain_entries(cfg.get("MirrorAllowedDomains")) if e["Domain"] != domain]
                cfg["MirrorAllowedDomains"] = entries
                save_config(cfg, self.server.config_path)  # type: ignore[attr-defined]
            return self._json(200, {"ok": True, "Domains": entries})
        if parsed.path == "/api/cache/mirror-domains/auto-accept-winget":
            # Toggles AutoAcceptWinGetMirrorRequests.
            enabled = bool(body.get("Enabled", False))
            with CONFIG_LOCK:
                cfg["AutoAcceptWinGetMirrorRequests"] = enabled
                save_config(cfg, self.server.config_path)  # type: ignore[attr-defined]
            return self._json(200, {"ok": True, "AutoAcceptWinGetMirrorRequests": enabled})
        if parsed.path == "/api/cache/mirror-rejections/dismiss":
            # Acknowledges (removes) a tracked rejection; it reappears if the domain is requested again.
            domain = str(body.get("Domain") or "").strip().lower().rstrip(".")
            if not domain:
                return self._json(400, {"ok": False, "error": "Domain is required"})
            with REJECTED_DOMAINS_LOCK:
                data = load_rejected_domains(cfg)
                data.pop(domain, None)
                save_rejected_domains(cfg, data)
            return self._json(200, {"ok": True})
        return self._json(404, {"ok": False, "error": "not found"})


def _cache_bounds_janitor_loop(cfg: Dict[str, Any], interval_seconds: int = 1800, hit_flush_interval_seconds: int = 60) -> None:
    """Background thread: periodically enforces RetentionDays/MaxSizeGB even
    if no new fetch happens to trigger it inline, and periodically flushes
    record_cache_hit's pending in-memory hit timestamps to disk.
    Flushing runs on a much shorter cadence than bounds enforcement -- it's
    a single cheap batched load+save -- to bound both the in-memory pending
    dict's size and how many hit timestamps a crash could lose. Daemon
    thread -- never blocks shutdown."""
    elapsed_since_bounds_check = 0
    while True:
        time.sleep(hit_flush_interval_seconds)
        elapsed_since_bounds_check += hit_flush_interval_seconds
        try:
            flush_pending_cache_hits(cfg)
        except Exception as e:
            print(f"{now()} WARNING: pending cache-hit flush failed: {e}")
        if elapsed_since_bounds_check >= interval_seconds:
            elapsed_since_bounds_check = 0
            try:
                enforce_cache_bounds(cfg)
            except Exception as e:
                print(f"{now()} WARNING: cache bounds enforcement failed: {e}")


def main() -> int:
    ap = argparse.ArgumentParser(description="EndpointOps proxy/cache status and traffic-controller role")
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    args = ap.parse_args()
    cfg = load_config(args.config)
    Path(str(cfg.get("CacheDirectory"))).mkdir(parents=True, exist_ok=True)
    httpd = ThreadingHTTPServer((str(cfg.get("BindAddress") or "0.0.0.0"), int(cfg.get("Port") or 8443)), Handler)
    httpd.config = cfg  # type: ignore[attr-defined]
    httpd.config_path = args.config  # type: ignore[attr-defined]
    cert, key = str(cfg.get("TlsCertFile") or ""), str(cfg.get("TlsKeyFile") or "")
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key); httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    if bool(cfg.get("RequireAuthToken", True)) and not str(cfg.get("AuthToken") or ""):
        print(f"{now()} WARNING: RequireAuthToken=true but no AuthToken is configured -- every request will be refused with 401 until AuthToken is set.")
    elif not bool(cfg.get("RequireAuthToken", True)):
        print(f"{now()} WARNING: RequireAuthToken=false -- this control plane is answering requests from anyone who can reach it, unauthenticated. Not recommended for production.")
    if not str(cfg.get("SigningKeyFile") or ""):
        print(f"{now()} WARNING: SigningKeyFile is not configured -- /api/proxy/select responses will be unsigned, and any endpoint enforcing RequireSignedProxyMetadata=true (the default) will reject them.")
    if bool(cfg.get("MirrorLinuxPackages", True)) and not (cfg.get("MirrorAllowedDomains") or []):
        print(f"{now()} NOTE: MirrorLinuxPackages is on but MirrorAllowedDomains is empty -- the pull-through mirror will refuse every upstream fetch until you list the vendor domains it's allowed to reach.")
    if bool(cfg.get("ServeLayouts", False)):
        print(f"{now()} NOTE: ServeLayouts=true -- /layouts/ answers read-only requests without the bearer token (the Visual Studio installer cannot send one). Serve only Microsoft-signed layouts from {_layouts_root(cfg)}.")
    if bool(cfg.get("AllowCacheManagement", False)) and not str(cfg.get("ManagementToken") or ""):
        print(f"{now()} WARNING: AllowCacheManagement=true but no ManagementToken is configured -- the cache-management API will refuse every request until ManagementToken is set.")
    threading.Thread(target=_cache_bounds_janitor_loop, args=(cfg,), daemon=True).start()
    print(f"{now()} EndpointOps proxy/cache role listening on {cfg.get('BindAddress')}:{cfg.get('Port')} tls={'yes' if cert and key else 'no'}")
    httpd.serve_forever(); return 0


if __name__ == "__main__":
    raise SystemExit(main())
