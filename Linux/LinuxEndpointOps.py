#!/usr/bin/env python3
"""
Linux EndpointOps - beta

Unattended Linux server updater/compliance agent for the EndpointOps Platform.
Supports Debian/Ubuntu (apt), RHEL-family (dnf/yum), and SUSE-family (zypper) backends.

This script is intentionally transparent and conservative:
- no hidden network listeners
- no user prompt
- no shell=True for configured commands unless explicitly using CommandScript mode
- stdout/stderr are redirected to per-command log files
"""
import argparse
import base64
import csv
import datetime as _dt
import errno
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
import platform
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

VERSION = "26.12.17"
# Mirrors the privileged helper's PACKAGE_NAME_RE. Package names come from the server-pushed compliance
# catalog and go straight into argv, so a leading '-' is rejected: apt/dnf/zypper would read it as a flag.
PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$")
# Systemd unit names may carry ':', '@' and '\' (template and escaped instance units), so they cannot be
# checked against PACKAGE_NAME_RE. Both patterns reject a leading '-', which systemctl/dpkg-query/rpm
# would read as an option.
SERVICE_UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:+\\-]*$")
UPDATE_PROXY_SELECTION_SIGNATURE_DOMAIN = "endpointops-proxy-select-v1"
DEFAULT_CONFIG_PATH = "/etc/endpointops/linux-endpointops.json"
# Startup failed before a logger existed, so no log and no summary.json were written. Distinct from 99,
# a fatal error that was logged.
EXIT_STARTUP_FAILED = 98
DEFAULT_STATE_DIR = "/var/lib/endpointops"
DEFAULT_LOG_DIR = "/var/lib/endpointops/logs"


def now_local():
    return _dt.datetime.now().astimezone()


def iso_now():
    return now_local().isoformat()


def safe_name(value):
    keep = []
    for ch in str(value):
        keep.append(ch if ch.isalnum() or ch in ("-", "_", ".") else "_")
    return "".join(keep).strip("._") or "command"


def validate_runtime_dir(p):
    """Reject a runtime directory another local user could have substituted.

    acquire_lock()/validate_lock_path() have always refused a symlinked or
    foreign-owned lock file, but the rest of the runtime tree -- StateDir and
    LogDir, which hold summary.json, the per-run logs and the managed-*.json
    state -- was created and written through whatever the path happened to
    point at. Group/other *write* is what allows a symlink to be planted, so
    that is what is refused here; the lock file keeps its stricter no-group/
    other-anything rule, and a readable-by-monitoring LogDir still works.
    """
    st = os.lstat(str(p))
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeError(f"Refusing to use symlinked runtime directory: {p}")
    if not stat.S_ISDIR(st.st_mode):
        raise RuntimeError(f"Refusing to use non-directory runtime path: {p}")
    if st.st_uid != 0 and os.geteuid() == 0:
        raise RuntimeError(f"Refusing root-run runtime directory not owned by root: {p} uid={st.st_uid}")
    if (st.st_mode & 0o022) != 0:
        raise RuntimeError(f"Refusing group/other-writable runtime directory: {p} mode={oct(st.st_mode & 0o777)}")


def secure_mkdir(path, mode=0o700):
    """Create a root-owned/private runtime directory and enforce mode."""
    p = Path(path)
    # mkdir(parents=True) applies `mode` only to the final component; every
    # parent it creates lands at the process umask (0o755 for a root daemon)
    # and stays there. Each missing level is therefore created and locked down
    # individually, outermost first.
    missing = []
    probe = p
    while probe != probe.parent and not probe.exists():
        missing.append(probe)
        probe = probe.parent
    for level in reversed(missing):
        level.mkdir(exist_ok=True)
        try:
            os.chmod(str(level), mode)
        except PermissionError:
            pass
    p.mkdir(parents=True, exist_ok=True)
    validate_runtime_dir(p)
    try:
        os.chmod(str(p), mode)
    except PermissionError:
        # Non-root check-only executions may not be able to fix permissions.
        pass
    return p


def open_private(path, binary=False, append=False):
    """Open a file under the runtime tree for writing, without following a link.

    Every write site other than the lock file used a plain open(), which
    follows a symlink and truncates its target, then chmod'd afterwards --
    leaving the file at the process umask in between. O_NOFOLLOW plus a 0o600
    creation mode closes both. secure_chmod_file() is still called at the
    sites that had it, to self-heal a file created by an earlier version.
    """
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    try:
        if binary:
            return os.fdopen(fd, "ab" if append else "wb")
        return os.fdopen(fd, "a" if append else "w", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise


def read_private_text(path, encoding="utf-8"):
    """Read a file this agent owns under the runtime tree, refusing a symlink."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags)
    with os.fdopen(fd, "r", encoding=encoding) as f:
        return f.read()


def secure_chmod_file(path, mode=0o600):
    try:
        os.chmod(str(path), mode)
    except FileNotFoundError:
        pass
    except PermissionError:
        pass


def normalize_mapping(row):
    """Trim and normalize external CSV/JSON mapping data."""
    out = {}
    if not isinstance(row, dict):
        return out
    for k, v in row.items():
        if k is None:
            continue
        key = str(k).strip()
        if not key:
            continue
        if v is None:
            value = ""
        elif isinstance(v, str):
            value = v.strip()
        else:
            value = v
        out[key] = value
    return out




def state_file_path(cfg, name):
    base = secure_mkdir(expand_path(cfg.get("StateDir", DEFAULT_STATE_DIR)), 0o700)
    return base / name

def read_json_list(path):
    try:
        p = Path(path)
        if not p.exists():
            return []
        data = json.loads(read_private_text(p))
        if isinstance(data, list):
            return [str(x).strip() for x in data if str(x).strip()]
    except Exception:
        pass
    return []

def write_json_list(path, values):
    p = Path(path)
    secure_mkdir(p.parent, 0o700)
    clean=[]; seen=set()
    for v in values or []:
        x=str(v).strip()
        if x and x not in seen:
            seen.add(x); clean.append(x)
    tmp = p.with_name(p.name + ".tmp")
    with open_private(tmp) as f:
        f.write(json.dumps(clean, indent=2, sort_keys=True))
    os.chmod(str(tmp), 0o600)
    os.replace(str(tmp), str(p))
    secure_chmod_file(p, 0o600)

def command_stdout_lines(logger, args, log_name):
    r = run_cmd(logger, args, log_name)
    try:
        return Path(r["StdOut"]).read_text(encoding="utf-8", errors="ignore").splitlines(), r
    except Exception:
        return [], r

def validate_required_software_row(item, source, row_number):
    """Fail fast on ambiguous active compliance rows."""
    if not truthy(item.get("Enabled"), True):
        return
    validation_type = str(item.get("ValidationType") or item.get("DetectionType") or "Package").strip().lower()
    detection_value = str(item.get("DetectionValue") or "").strip()
    # WinGetId/Package rows may also use WinGetPackageId/PackageName, but every
    # non-package validation row must have an explicit DetectionValue.
    has_package_identifier = bool(str(item.get("WinGetPackageId") or item.get("PackageName") or item.get("Package") or "").strip())
    if not detection_value and validation_type not in ("package", "packageinstalled", "wingetid"):
        raise ValueError(f"{source} row {row_number}: DetectionValue is blank for active required software row.")
    if not detection_value and validation_type in ("package", "packageinstalled", "wingetid") and not has_package_identifier:
        raise ValueError(f"{source} row {row_number}: DetectionValue or package identifier is blank for active required software row.")


class AgentLogger:
    def __init__(self, log_root, run_id=None):
        self.run_id = run_id or now_local().strftime("%Y%m%d-%H%M%S-%f")
        self.log_root = secure_mkdir(log_root, 0o700)
        self.run_dir = secure_mkdir(self.log_root / self.run_id, 0o700)
        self.main_log = self.run_dir / "linux-endpointops.log"
        self._log_write_failed = False
        self.summary = {
            "Version": VERSION,
            "RunId": self.run_id,
            "StartedAt": iso_now(),
            "EndedAt": None,
            "Hostname": platform.node(),
            "OS": {},
            "PackageBackend": None,
            "UpdateMode": None,
            "Results": [],
            "ComplianceSummary": {},
            "RebootRequired": None,
            "ExitCode": 0,
            "UpdateProxyCache": {
                "Enabled": False,
                "Mode": "Direct",
                "SelectionMode": "Direct",
                "SelectedProxyName": "",
                "SelectedProxyUrl": "",
                "SelectionReason": "FeatureDisabled",
                "DirectFallbackAllowed": True,
                "DirectFallbackUsed": False,
                "FallbackReason": "",
                "ProxyHealthStatus": "NotChecked",
                "LastProxyError": "",
                "CacheHitMiss": "NotReported"
            },
        }

    def log(self, level, msg):
        line = f"{now_local().strftime('%Y-%m-%d %H:%M:%S')} [{level.upper()}] {msg}"
        print(line)
        try:
            with open_private(self.main_log, append=True) as f:
                f.write(line + "\n")
        except OSError as e:
            # A refused log write -- a symlink planted at the path, or a full
            # or read-only filesystem -- must not take the run down. The line
            # has already reached stdout, which is the journal for the systemd
            # unit that invokes this, so the record survives. Reported once.
            if not self._log_write_failed:
                self._log_write_failed = True
                sys.stderr.write(f"[ERROR] Cannot write the run log at {self.main_log} ({e}); continuing with console output only.\n")
            return
        secure_chmod_file(self.main_log, 0o600)

    def info(self, msg): self.log("INFO", msg)
    def warn(self, msg): self.log("WARN", msg)
    def error(self, msg): self.log("ERROR", msg)
    def success(self, msg): self.log("SUCCESS", msg)

    def result(self, category, name, status, details=None):
        entry = {
            "Category": category,
            "Name": name,
            "Status": status,
            "Details": details or {},
            "At": iso_now(),
        }
        self.summary["Results"].append(entry)
        self.log("INFO" if status in ("PASS", "SKIP", "INFO") else "WARN", f"{category}: [{status}] {name} - {details or {}}")

    def command_paths(self, log_name):
        stem = safe_name(log_name)
        return self.run_dir / f"{stem}.stdout.log", self.run_dir / f"{stem}.stderr.log"

    def finalize(self, exit_code=0, write_json=True):
        self.summary["EndedAt"] = iso_now()
        self.summary["ExitCode"] = int(exit_code)
        if write_json:
            summary_path = self.run_dir / "summary.json"
            try:
                with open_private(summary_path) as f:
                    json.dump(self.summary, f, indent=2)
                secure_chmod_file(summary_path, 0o600)
            except OSError as e:
                # finalize() runs from main()'s finally block, so raising here
                # would replace the run's real exit code with a traceback.
                sys.stderr.write(f"[ERROR] Cannot write {summary_path} ({e}); the run's exit code still reports its outcome.\n")
        self.info(f"Run complete. ExitCode={exit_code}. RunLogFolder={self.run_dir}")


def expand_path(value):
    if value is None:
        return None
    return os.path.expanduser(os.path.expandvars(str(value)))


def load_config(path):
    p = Path(expand_path(path))
    if not p.exists():
        raise FileNotFoundError(f"Config not found: {p}")
    # This config can hold a secret AuthToken; its permissions are tightened to 0600 on every run.
    secure_chmod_file(p, 0o600)
    with p.open("r", encoding="utf-8") as f:
        cfg = json.load(f)
    return cfg, p


def merge_defaults(cfg):
    defaults = {
        "Version": VERSION,
        "Enabled": True,
        "StateDir": DEFAULT_STATE_DIR,
        "LogDir": DEFAULT_LOG_DIR,
        "CentralLogDir": "",
        "WriteSummaryJson": True,
        "LockFile": "/var/lib/endpointops/run.lock",
        "PackageUpdates": {
            "Enabled": True,
            "Mode": "CheckOnly",
            "RefreshMetadata": True,
            "CommandTimeoutSeconds": 3600,
            "TargetPackages": [],
            "ExcludedPackages": [],
            "AllowKernelUpdates": False,
            "KernelPackages": [
                "linux-image-generic", "linux-generic", "linux-headers-generic",
                "linux-modules", "linux-modules-extra", "linux-azure", "linux-aws", "linux-gcp", "linux-oem",
                "kernel", "kernel-core", "kernel-modules", "kernel-modules-extra", "kernel-devel", "kernel-headers",
                "kernel-default", "kernel-default-base", "kernel-default-devel", "kernel-firmware"
            ],
            "AllowOSReleaseUpgrade": False,
            "OSReleaseUpgradeCommand": [],
            "AutoReboot": False,
            "RebootCommand": ["/sbin/shutdown", "-r", "+1", "Endpoint updates require reboot"],
            "ExtraArgs": []
        },
        "UpdateProxyCache": {'Enabled': False, 'Mode': 'Direct', 'DirectInternetFallback': True, 'RequireProxyWhenEnabled': False, 'ProxySelectionMode': 'Static', 'PreferredProxyUrl': '', 'ProxyServers': [{'Name': 'SiteA-Proxy01', 'Url': 'https://proxy01.sitea.example.com:8443', 'Site': 'SiteA', 'Priority': 10, 'Enabled': False, 'Role': 'ProxyCache', 'HealthCheckUrl': 'https://proxy01.sitea.example.com:8443/health', 'MaxLoadPercent': 85, 'LastKnownHealthStatus': 'Unknown', 'LastHealthCheckTime': '', 'Reachable': False, 'LoadPercent': 0, 'CacheHitMiss': 'NotReported'}], 'LoadBalancer': {'Enabled': False, 'Url': '', 'PreferSameSite': True, 'AllowCrossSiteFallback': True, 'HealthCheckPath': '/health', 'ProxyStatusPath': '/api/proxy/status', 'SelectionPath': '/api/proxy/select', 'SelectionStrategy': 'SiteThenLoadThenLatency', 'MaxProxyLoadPercent': 85, 'FailoverAfterSeconds': 15, 'RerouteWhenNearestProxyOverloaded': True}, 'Cache': {'Enabled': True, 'MaxSizeGB': 100, 'RetentionDays': 30, 'CacheWinGetDownloadsWherePossible': True, 'CacheLinuxPackagesWherePossible': True, 'CacheAgentPackages': True, 'CacheMetadata': True}, 'Security': {'ValidateTlsCertificates': True, 'AllowInsecureProxyTls': False, 'PinnedCertificateThumbprints': [], 'RequireSignedProxyMetadata': True, 'AuthToken': '', 'TrustedProxyMetadataSigningCertificates': [], 'TrustedProxyMetadataSigningKeyIds': []}, 'Telemetry': {'ReportProxyUsed': True, 'ReportFallbackUsed': True, 'ReportCacheHitMiss': True}, 'Notes': 'Optional. Disabled by default. Does not perform TLS interception or weaken vendor package/signature validation. HTTPS vendor flows may still require direct internet access or CONNECT forwarding without inspection.'},
        "Compliance": {
            "Enabled": True,
            "CheckSecureBoot": True,
            "SecureBootRequired": False,
            "CheckDiskEncryption": True,
            "DiskEncryptionRequired": False,
            "RequiredSoftwareFile": "LinuxRequiredSoftware.csv",
            "RequiredSoftware": [],
            "InstallRoot": "/opt/endpointops/support",
            "InstallMissingSoftware": False,
            "FailRunOnComplianceInstallFailure": False,
            "RecheckAfterRemediation": True
        },
        "IntegrityCheck": {
            "Enabled": True,
            "RequireInstalledArtifactSignature": False,
            "TrustedUpdateSigningKeyIds": [],
            "TrustedUpdateSigningCertificates": [],
            "TrustedUpdateSigningCertificateFiles": []
        },
        "AgentUpdate": {
            "Enabled": False,
            "SourceDir": "",
            "MaxManifestAgeDays": 0
        },
        "HardwareInventory": {
            "Enabled": False,
            "IncludeIdentifiers": True,
            "IncludeMemoryModules": True,
            "IncludeDisks": True,
            "CollectEveryNRuns": 24,
            "MaxItems": 64
        },
        "EppInventory": {
            "Enabled": True
        },
        "ComplianceProducts": {
            "Enabled": False,
            "Products": []
        }
    }
    def deep(a,b):
        out=dict(a)
        for k,v in b.items():
            if isinstance(v,dict) and isinstance(out.get(k),dict):
                out[k]=deep(out[k],v)
            else:
                out[k]=v
        return out
    return deep(defaults, cfg or {})


def update_proxy_bool(value, default=False):
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "y", "enabled")


# Ranges Python's ip.is_reserved does not cover (IETF protocol assignments, documentation and
# benchmarking). None are legitimate destinations, so they are rejected explicitly.
_PROXY_EXTRA_DISALLOWED_IPV4_NETS = [
    ipaddress.ip_network("192.0.0.0/24"),    # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),    # TEST-NET-1 (documentation-only, never real)
    ipaddress.ip_network("198.18.0.0/15"),   # benchmarking
    ipaddress.ip_network("198.51.100.0/24"), # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
]


def _is_disallowed_proxy_destination_ip(ip_str):
    """A compromised (not merely rogue) trusted route-selection signer could
    otherwise point the fleet at a never-legitimate destination -- cloud
    metadata (link-local), loopback (pivot to a service on the endpoint's own
    box), multicast, or an IANA-reserved/documentation range
    (SECURITY-REVIEW-2026-08-16.md item 11). Deliberately narrower than
    endpointops-proxy-cache-server.py's own _is_disallowed_destination_ip
    (which also rejects is_private): a site cache node's whole purpose is
    usually to sit on the local private LAN, so rejecting RFC1918 here would
    break the feature's primary real-world deployment shape, not just an
    attacker's redirect."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # can't parse it -> treat as disallowed, fail closed
    # Unwrapped before the generic property checks: every IPv4-mapped address is in ::/8, so is_reserved is True
    # for all of them, and is_loopback is False for ::ffff:127.0.0.1.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        # An IPv4-mapped IPv6 address never matches the IPv4Address range check below, so unwrap and
        # recurse; the full check then applies to the embedded IPv4 address.
        return _is_disallowed_proxy_destination_ip(str(ip.ipv4_mapped))
    # 6to4 (2002::/16) and Teredo (2001::/32) carry an IPv4 address inside an IPv6 one, and a tunnel relay can deliver
    # the connection to that embedded address, which the checks below never see. Nothing legitimate runs a cache node on
    # either range, so they are refused outright rather than unwrapped.
    if isinstance(ip, ipaddress.IPv6Address) and (ip in ipaddress.ip_network("2002::/16") or ip in ipaddress.ip_network("2001::/32")):
        return True
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    if isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in _PROXY_EXTRA_DISALLOWED_IPV4_NETS):
        return True
    return False


_SAFE_PROXY_URL = re.compile(r"^https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+\Z")


def update_proxy_url_allowed_resolved(url, allow_insecure=False):
    """Same validation as update_proxy_url_allowed(), but also returns the
    specific resolved IP that was actually checked.

    SECURITY-REVIEW-2026-08-17.md finding (confirmed by direct test): a
    caller that validates a URL here and then makes a real connection to it
    via a plain urlopen(req) lets the HTTP client resolve the hostname AGAIN,
    completely independently -- an attacker controlling DNS for the hostname
    (a short/zero-TTL record) can answer THIS check with a benign IP and the
    later, separate resolution with a disallowed one, bypassing the check
    entirely. Callers that go on to make a real connection must connect to
    the IP this function returns directly (see _ip_pinned_proxy_opener()),
    not let the HTTP client re-resolve the hostname."""
    if not url:
        return False, "blank URL", None
    if not _SAFE_PROXY_URL.match(str(url)):
        # The URL ends up verbatim in a proxy setting and in package-manager config, one entry per line. urlparse() drops
        # embedded newlines, so the checks below would pass a value that still carries a second line.
        return False, "URL contains whitespace or control characters", None
    try:
        parsed = urllib.parse.urlparse(str(url))
    except Exception as exc:
        return False, str(exc), None
    if not parsed.scheme or not parsed.netloc:
        return False, "not an absolute URL", None
    if parsed.scheme != "https" and not (allow_insecure and parsed.scheme == "http"):
        return False, "URL must be HTTPS unless lab insecure TLS is allowed", None
    hostname = parsed.hostname
    if not hostname:
        return False, "URL has no resolvable host", None
    try:
        addrinfo = socket.getaddrinfo(hostname, None)
    except Exception as exc:
        return False, f"could not resolve host: {exc}", None  # fail closed: can't verify -> reject
    if not addrinfo:
        return False, "host resolved to no addresses", None
    for entry in addrinfo:
        ip_str = entry[4][0]
        if _is_disallowed_proxy_destination_ip(ip_str):
            return False, f"resolved address is not allowed: {ip_str}", None
    return True, "OK", addrinfo[0][4][0]


def update_proxy_url_allowed(url, allow_insecure=False):
    ok, why, _resolved_ip = update_proxy_url_allowed_resolved(url, allow_insecure)
    return ok, why


class _NoRedirectProxyHandler(urllib.request.HTTPRedirectHandler):
    """Disables redirect-following entirely on a pinned-opener request.

    The opener built by _ip_pinned_proxy_opener() pins only the matching scheme; a redirect to the other
    scheme would be followed by an unpinned handler that re-resolves the hostname. These internal requests
    never need a redirect, so none is followed."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _normalize_tls_pin(pin):
    return re.sub(r"[^0-9a-f]", "", str(pin or "").lower())


def _registered_proxy_pin(cfg, url):
    """The certificate pin the server registered for the node at `url`'s origin, or ''. Taken from the registered node,
    never from a load-balancer response (S134-R412)."""
    try:
        want = _proxy_origin(url)
        for node in ((cfg.get("UpdateProxyCache") or {}).get("ProxyServers") or []):
            if isinstance(node, dict) and str(node.get("Url") or "").strip() and _proxy_origin(node.get("Url")) == want:
                return _normalize_tls_pin(node.get("TlsPinSha256"))
    except Exception:
        pass
    return ""


def _ip_pinned_proxy_opener(hostname, resolved_ip, use_tls, pin_sha256=""):
    """Builds a urllib opener that connects directly to resolved_ip instead
    of letting the HTTP client independently re-resolve `hostname` at
    connect time -- see update_proxy_url_allowed_resolved()'s docstring for
    why. On the HTTPS path, server_hostname is still set to the original
    hostname so SNI and certificate-name validation behave exactly as they
    would for a normal (non-pinned) connection; full CA validation still
    applies (this is not certificate pinning, only destination-IP pinning).
    The Host header, set automatically by urllib from the Request's own URL,
    is unaffected either way. Never follows a redirect -- see
    _NoRedirectProxyHandler."""
    pin = _normalize_tls_pin(pin_sha256)
    if use_tls:
        class _Conn(http.client.HTTPSConnection):
            def connect(self):
                sock = socket.create_connection((resolved_ip, self.port), self.timeout)
                if not pin:
                    self.sock = ssl.create_default_context().wrap_socket(sock, server_hostname=hostname)
                    return
                # A registered node pins its exact certificate (same rule as the Windows agent): the pin replaces CA
                # validation, so a node with a private certificate works and any other certificate is refused.
                self.sock = ssl._create_unverified_context().wrap_socket(sock, server_hostname=hostname)
                der = self.sock.getpeercert(binary_form=True)
                if not der or hashlib.sha256(der).hexdigest() != pin:
                    try:
                        self.sock.close()
                    except Exception:
                        pass
                    raise ssl.SSLError("EndpointOps: proxy certificate does not match its registered pin; refusing the connection")
        class _H(urllib.request.HTTPSHandler):
            def https_open(self, r): return self.do_open(_Conn, r)
    else:
        class _Conn(http.client.HTTPConnection):
            def connect(self):
                self.sock = socket.create_connection((resolved_ip, self.port), self.timeout)
        class _H(urllib.request.HTTPHandler):
            def http_open(self, r): return self.do_open(_Conn, r)
    return urllib.request.build_opener(_H, _NoRedirectProxyHandler)


def update_proxy_join_url(base, path):
    if not path:
        return str(base).rstrip("/")
    return str(base).rstrip("/") + "/" + str(path).lstrip("/")


def update_proxy_endpoint_site(cfg):
    for key in ("Site", "EndpointSite", "Location", "Datacenter"):
        value = str(cfg.get(key) or "").strip()
        if value:
            return value
    return str(os.environ.get("ENDPOINTOPS_SITE") or os.environ.get("ENDPOINT_SITE") or "").strip()


def update_proxy_test_health(proxy, cfg, logger):
    u = cfg.get("UpdateProxyCache", {}) or {}
    sec = u.get("Security", {}) or {}
    allow_insecure = update_proxy_bool(sec.get("AllowInsecureProxyTls"), False)
    lb = u.get("LoadBalancer", {}) or {}
    failover = int(lb.get("FailoverAfterSeconds") or 15)
    url = proxy.get("HealthCheckUrl") or update_proxy_join_url(proxy.get("Url", ""), lb.get("HealthCheckPath") or "/health")
    ok, why, resolved_ip = update_proxy_url_allowed_resolved(url, allow_insecure)
    if not ok:
        return {"Healthy": False, "Reason": why, "LoadPercent": proxy.get("LoadPercent")}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "EndpointOps-LinuxAgent/" + VERSION})
        parsed_url = urllib.parse.urlparse(url)
        opener = _ip_pinned_proxy_opener(parsed_url.hostname, resolved_ip, parsed_url.scheme == "https", proxy.get("TlsPinSha256"))
        with opener.open(req, timeout=max(1, min(failover, 60))) as resp:
            body = resp.read(1024 * 256)
            status = getattr(resp, "status", 200)
        data = {}
        try:
            data = json.loads(body.decode("utf-8", "replace"))
        except Exception:
            data = {}
        healthy = 200 <= int(status) < 300 and data.get("ok", True) is not False and str(data.get("status", "Healthy")).lower() not in ("unhealthy", "down", "failed")
        load = data.get("loadPercent", data.get("LoadPercent", proxy.get("LoadPercent")))
        return {"Healthy": healthy, "Reason": "HTTP " + str(status), "LoadPercent": load, "Raw": data}
    except Exception as exc:
        logger.warn(f"Proxy/cache health check failed for {proxy.get('Name') or proxy.get('Url')}: {exc}")
        return {"Healthy": False, "Reason": str(exc), "LoadPercent": proxy.get("LoadPercent")}


def select_static_update_proxy(cfg, logger):
    u = cfg.get("UpdateProxyCache", {}) or {}
    endpoint_site = update_proxy_endpoint_site(cfg)
    lb = u.get("LoadBalancer", {}) or {}
    allow_cross = update_proxy_bool(lb.get("AllowCrossSiteFallback"), True)
    max_global = int(lb.get("MaxProxyLoadPercent") or 85)
    proxies = [p for p in (u.get("ProxyServers") or []) if isinstance(p, dict) and update_proxy_bool(p.get("Enabled"), True)]
    if u.get("PreferredProxyUrl"):
        proxies.insert(0, {"Name": "PreferredProxyUrl", "Url": u.get("PreferredProxyUrl"), "Site": endpoint_site, "Priority": -1, "Enabled": True, "Role": "ProxyCache", "MaxLoadPercent": max_global})
    def score(p):
        site = str(p.get("Site") or "").strip()
        same = bool(endpoint_site and site and site.lower() == endpoint_site.lower())
        cross_penalty = 0 if same or not endpoint_site else 10000
        return (cross_penalty, int(p.get("Priority") or 100), str(p.get("Name") or p.get("Url") or ""))
    for proxy in sorted(proxies, key=score):
        site = str(proxy.get("Site") or "").strip()
        same = bool(endpoint_site and site and site.lower() == endpoint_site.lower())
        if endpoint_site and site and not same and not allow_cross:
            logger.info(f"Skipping proxy/cache {proxy.get('Name')} because cross-site fallback is disabled. EndpointSite={endpoint_site} ProxySite={site}")
            continue
        health = update_proxy_test_health(proxy, cfg, logger)
        threshold = int(proxy.get("MaxLoadPercent") or max_global)
        load = health.get("LoadPercent")
        try:
            overloaded = load is not None and float(load) > threshold
        except Exception:
            overloaded = False
        if health.get("Healthy") and not overloaded:
            reason = "SameSiteHealthyLowestLoad" if same else "CrossSiteHealthyFallback"
            return {"RouteType": "Proxy", "Proxy": proxy, "Reason": reason, "Health": health, "SameSite": same, "CrossSiteFallback": bool(endpoint_site and site and not same)}
        logger.warn(f"Skipping proxy/cache {proxy.get('Name') or proxy.get('Url')}: healthy={health.get('Healthy')} load={load} threshold={threshold} reason={health.get('Reason')}")
    return None


def verify_signature_with_certificate(cert_text, data, signature):
    """Same dual-path (cryptography lib, openssl subprocess fallback) approach
    already used server-side in Server/endpointops-privileged-helper.py --
    duplicated here rather than imported, since this script and the server
    are independent deployables that may not even run on the same host."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        cert_bytes = cert_text.encode("utf-8")
        try:
            cert = x509.load_pem_x509_certificate(cert_bytes)
        except ValueError:
            cert = x509.load_der_x509_certificate(base64.b64decode("".join(cert_text.split())))
        cert.public_key().verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        return True
    except ImportError:
        pass
    except Exception:
        return False
    if not shutil.which("openssl"):
        return False
    tmpdir = tempfile.mkdtemp(prefix="endpointops-proxy-verify-")
    try:
        cert_path = os.path.join(tmpdir, "cert.pem")
        data_path = os.path.join(tmpdir, "payload.bin")
        sig_path = os.path.join(tmpdir, "payload.sig")
        pub_path = os.path.join(tmpdir, "pubkey.pem")
        with open(cert_path, "w", encoding="utf-8") as f:
            f.write(cert_text)
        with open(data_path, "wb") as f:
            f.write(data)
        with open(sig_path, "wb") as f:
            f.write(signature)
        p = subprocess.run(["openssl", "x509", "-pubkey", "-noout", "-in", cert_path], text=True, capture_output=True, timeout=15)
        if p.returncode != 0:
            return False
        with open(pub_path, "w", encoding="utf-8") as f:
            f.write(p.stdout)
        p = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pub_path, "-signature", sig_path, data_path], text=True, capture_output=True, timeout=15)
        return p.returncode == 0
    except Exception:
        return False
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def verify_proxy_selection_signature(response, trusted_certs, trusted_key_ids):
    if not isinstance(response, dict):
        return False
    signature_info = response.get("signature")
    if not isinstance(signature_info, dict):
        return False
    try:
        expires_at_epoch = int(response.get("expiresAtEpoch"))
    except Exception:
        return False
    if expires_at_epoch <= int(time.time()):
        return False
    if not trusted_certs:
        return False
    key_id = str(signature_info.get("keyId") or "")
    if trusted_key_ids and key_id not in trusted_key_ids:
        return False
    try:
        signature = base64.b64decode(str(signature_info.get("value") or ""), validate=True)
    except Exception:
        return False
    selected = response.get("selectedProxy") or {}
    name = str((selected or {}).get("name") or "")
    url = str((selected or {}).get("url") or "")
    site = str((selected or {}).get("site") or "")
    reason = str(response.get("reason") or "")
    payload = "\n".join([UPDATE_PROXY_SELECTION_SIGNATURE_DOMAIN, name, url, site, reason, str(expires_at_epoch)]).encode("utf-8")
    return any(verify_signature_with_certificate(cert_text, payload, signature) for cert_text in trusted_certs)


def _proxy_response_has_case_alias(data):
    """True when a load-balancer response carries a key that differs only by case from one the signature covers.
    The signature is checked over `selectedProxy` and `reason`; reading `SelectedProxy` or `Reason` instead would take
    unsigned data from a signed response (S134-R405)."""
    signed = {"selectedproxy", "reason", "signature", "expiresatepoch"}
    exact = {"selectedProxy", "reason", "signature", "expiresAtEpoch"}
    for source in (data, data.get("selectedProxy") if isinstance(data, dict) else None):
        if not isinstance(source, dict):
            continue
        for key in source:
            if source is data and str(key).lower() in signed and key not in exact:
                return True
            if source is not data and str(key).lower() in ("name", "url", "site") and key not in ("name", "url", "site"):
                return True
    return False


def _proxy_origin(url):
    parts = urllib.parse.urlsplit(str(url or "").strip())
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    return (parts.scheme.lower(), (parts.hostname or "").lower(), port)


def _proxy_origin_registered(cfg, url):
    """The selected destination must be one of the nodes the server registered (S134-R404). The signature proves who
    chose the URL, not that it is one of this site's nodes. When no nodes are registered there is nothing to compare."""
    nodes = [p for p in ((cfg.get("UpdateProxyCache") or {}).get("ProxyServers") or []) if isinstance(p, dict) and str(p.get("Url") or "").strip()]
    if not nodes:
        return True
    try:
        want = _proxy_origin(url)
        return any(_proxy_origin(p.get("Url")) == want for p in nodes)
    except Exception:
        return False


def select_load_balancer_update_proxy(cfg, logger):
    u = cfg.get("UpdateProxyCache", {}) or {}
    lb = u.get("LoadBalancer", {}) or {}
    sec = u.get("Security", {}) or {}
    base = str(lb.get("Url") or "").strip()
    allow_insecure = update_proxy_bool(sec.get("AllowInsecureProxyTls"), False)
    ok, why, resolved_ip = update_proxy_url_allowed_resolved(base, allow_insecure)
    if not ok:
        logger.warn(f"Load-balancer URL is not usable: {why}")
        return None
    endpoint_site = update_proxy_endpoint_site(cfg)
    selection_url = update_proxy_join_url(base, lb.get("SelectionPath") or "/api/proxy/select")
    params = {"site": endpoint_site, "allowCrossSiteFallback": str(update_proxy_bool(lb.get("AllowCrossSiteFallback"), True)).lower(), "directFallbackAllowed": str(update_proxy_bool(u.get("DirectInternetFallback"), True)).lower()}
    url = selection_url + ("&" if "?" in selection_url else "?") + urllib.parse.urlencode(params)
    try:
        headers = {"User-Agent": "EndpointOps-LinuxAgent/" + VERSION, "Accept": "application/json"}
        auth_token = str(sec.get("AuthToken") or "")
        if auth_token:
            headers["Authorization"] = "Bearer " + auth_token
        req = urllib.request.Request(url, headers=headers)
        # url shares base's host:port (it's base + a path + query string), so
        # the IP already validated+resolved for base is the correct pin here too.
        parsed_base = urllib.parse.urlparse(base)
        opener = _ip_pinned_proxy_opener(parsed_base.hostname, resolved_ip, parsed_base.scheme == "https")
        with opener.open(req, timeout=max(1, min(int(lb.get("FailoverAfterSeconds") or 15), 60))) as resp:
            data = json.loads(resp.read(1024 * 1024).decode("utf-8", "replace"))
        require_signed = update_proxy_bool(sec.get("RequireSignedProxyMetadata"), True)
        if require_signed:
            trusted_certs = [str(c) for c in (sec.get("TrustedProxyMetadataSigningCertificates") or []) if str(c).strip()]
            trusted_key_ids = [str(k) for k in (sec.get("TrustedProxyMetadataSigningKeyIds") or []) if str(k).strip()]
            if not verify_proxy_selection_signature(data, trusted_certs, trusted_key_ids):
                logger.warn("Load-balancer response failed signature verification (missing, invalid, expired, or from an untrusted key) while RequireSignedProxyMetadata=true. Treating as no valid selection.")
                return None
        else:
            logger.warn("UpdateProxyCache.Security.RequireSignedProxyMetadata=false -- trusting the load-balancer response without verifying its signature. Not recommended for production.")
        if _proxy_response_has_case_alias(data):
            logger.warn("Load-balancer response carries keys that differ only by case from signed ones; refusing it.")
            return None
        selected = data.get("selectedProxy")
        if isinstance(selected, dict) and selected.get("url"):
            selected_url = str(selected.get("url") or selected.get("Url") or "")
            # The signature authenticates the signer, not where selectedProxy.url points; check the
            # selected destination's IP the same way as the load balancer's own fixed URL.
            url_ok, url_why = update_proxy_url_allowed(selected_url, allow_insecure)
            if not url_ok:
                logger.warn(f"Load-balancer selected a destination that fails the IP-safety check ({url_why}); treating as no valid selection. Url={selected_url}")
                return None
            if not _proxy_origin_registered(cfg, selected_url):
                logger.warn(f"Load-balancer selected a destination that is not one of the registered proxy nodes; treating as no valid selection. Url={selected_url}")
                return None
            proxy = {"Name": selected.get("name") or selected.get("Name") or "LoadBalancerSelection", "Url": selected_url, "TlsPinSha256": _registered_proxy_pin(cfg, selected_url), "Site": selected.get("site") or selected.get("Site") or endpoint_site, "Enabled": True, "Role": "ProxyCache", "MaxLoadPercent": lb.get("MaxProxyLoadPercent", 85)}
            return {"RouteType": "Proxy", "Proxy": proxy, "Reason": data.get("reason") or data.get("Reason") or "LoadBalancerSelected", "Health": {"Healthy": True, "Reason": "traffic-controller response"}, "SameSite": bool(endpoint_site and str(proxy.get("Site") or "").lower() == endpoint_site.lower()), "CrossSiteFallback": bool(endpoint_site and str(proxy.get("Site") or "") and str(proxy.get("Site")).lower() != endpoint_site.lower()), "LoadBalancerResponse": data}
        logger.warn("Load-balancer did not return selectedProxy.url; endpoint will evaluate static/fallback policy.")
    except Exception as exc:
        logger.warn(f"Load-balancer selection failed: {exc}")
    return None


def select_update_proxy_route(cfg, logger):
    u = cfg.get("UpdateProxyCache", {}) or {}
    telemetry = {
        "Enabled": update_proxy_bool(u.get("Enabled"), False),
        "Mode": str(u.get("Mode") or "Direct"),
        "SelectionMode": str(u.get("ProxySelectionMode") or "Direct"),
        "SelectedProxyName": "",
        "SelectedProxyUrl": "",
        "SelectedProxySite": "",
        "SelectionReason": "FeatureDisabled",
        "DirectFallbackAllowed": update_proxy_bool(u.get("DirectInternetFallback"), True),
        "DirectFallbackUsed": False,
        "FallbackReason": "",
        "ProxyHealthStatus": "NotChecked",
        "LastProxyError": "",
        "CacheHitMiss": "NotReported",
        "SameSiteMatch": False,
        "CrossSiteFallback": False,
        "AppliedEnvironmentProxy": False,
    }
    if not telemetry["Enabled"] or telemetry["Mode"] == "Direct":
        logger.info("Update Proxy / Cache disabled or direct mode. Existing direct update behavior remains active.")
        return {"RouteType": "Direct", "Telemetry": telemetry}
    require_proxy = update_proxy_bool(u.get("RequireProxyWhenEnabled"), False) or telemetry["Mode"] == "ProxyRequiredNoDirectFallback"
    if require_proxy:
        telemetry["DirectFallbackAllowed"] = False
    logger.info(f"Update Proxy / Cache enabled. Mode={telemetry['Mode']} DirectFallbackAllowed={telemetry['DirectFallbackAllowed']} RequireProxy={require_proxy}")
    route = None
    lb = u.get("LoadBalancer", {}) or {}
    if telemetry["Mode"] == "LoadBalancer" or update_proxy_bool(lb.get("Enabled"), False) or telemetry["SelectionMode"] == "LoadBalancer":
        route = select_load_balancer_update_proxy(cfg, logger)
    if route is None and telemetry["Mode"] != "LoadBalancer":
        route = select_static_update_proxy(cfg, logger)
    if route and route.get("RouteType") == "Proxy":
        proxy = route.get("Proxy") or {}
        telemetry.update({
            "SelectionMode": "LoadBalancer" if route.get("LoadBalancerResponse") else "Static",
            "SelectedProxyName": str(proxy.get("Name") or ""),
            "SelectedProxyUrl": str(proxy.get("Url") or ""),
            "SelectedProxySite": str(proxy.get("Site") or ""),
            "SelectionReason": str(route.get("Reason") or "ProxySelected"),
            "ProxyHealthStatus": "Healthy" if (route.get("Health") or {}).get("Healthy", True) else "Unhealthy",
            "SameSiteMatch": bool(route.get("SameSite")),
            "CrossSiteFallback": bool(route.get("CrossSiteFallback")),
        })
        logger.info(f"Selected update proxy/cache: {telemetry['SelectedProxyName']} {telemetry['SelectedProxyUrl']} reason={telemetry['SelectionReason']} sameSite={telemetry['SameSiteMatch']} crossSiteFallback={telemetry['CrossSiteFallback']}")
        route["Telemetry"] = telemetry
        ok_ip, _why_ip, resolved_ip = update_proxy_url_allowed_resolved(str(proxy.get("Url") or ""))
        if ok_ip:
            route["ConnectUrl"] = update_proxy_pinned_url(str(proxy.get("Url") or ""), resolved_ip)
        return route
    if telemetry["DirectFallbackAllowed"]:
        telemetry.update({"SelectionReason": "ProxyUnavailableDirectFallback", "DirectFallbackUsed": True, "FallbackReason": "No healthy proxy/cache route available"})
        logger.warn("No usable update proxy/cache route found. Direct internet fallback is enabled and will be used.")
        return {"RouteType": "Direct", "Telemetry": telemetry}
    telemetry.update({"SelectionReason": "ProxyRequiredNoRoute", "FallbackReason": "Direct fallback disabled and no healthy proxy/cache route available", "LastProxyError": "No healthy proxy/cache route"})
    logger.error("No usable update proxy/cache route found and direct fallback is disabled. Failing safely.")
    return {"RouteType": "Blocked", "Telemetry": telemetry}


def update_proxy_pinned_url(url, resolved_ip):
    """For a plain-http proxy, the URL with its host replaced by the address that passed the IP-safety check, so the
    package manager (apt, dnf), which would resolve a name on its own, connects to exactly that address and a DNS
    answer that changes afterwards cannot move it (S134-R407). An https proxy keeps its name, because the certificate is
    checked against it; those routes rely on revalidating right before use. Anything unexpected returns the URL as given."""
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "http" or not resolved_ip or not parsed.hostname:
            return url
        host = f"[{resolved_ip}]" if ":" in str(resolved_ip) else str(resolved_ip)
        netloc = host + (f":{parsed.port}" if parsed.port else "")
        if parsed.username:
            netloc = parsed.username + (f":{parsed.password}" if parsed.password else "") + "@" + netloc
        return urllib.parse.urlunparse(parsed._replace(netloc=netloc))
    except Exception:
        return url


def revalidate_update_proxy_route(route, logger):
    """Re-checks the selected proxy's IP-safety before the update run
    actually begins using it.

    HTTP_PROXY and the apt/dnf source rewrite hand a hostname to a child process that resolves it on its own,
    so it cannot be pinned to a literal IP. Compliance scanning can run between select_update_proxy_route()'s
    check and run_updates(); re-checking immediately before run_updates() narrows the DNS-rebinding window,
    though it cannot eliminate it."""
    proxy_url = (route.get("Proxy") or {}).get("Url")
    if not proxy_url:
        return True
    ok, why = update_proxy_url_allowed(proxy_url)
    if not ok:
        logger.error(f"Update proxy/cache destination failed re-validation immediately before use ({why}) -- refusing to proceed with a possibly-rebound destination.")
        return False
    return True


def apply_update_proxy_environment(route, logger):
    proxy_url = route.get("ConnectUrl") or (route.get("Proxy") or {}).get("Url")
    old = {k: os.environ.get(k) for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")}
    if proxy_url:
        for k in old:
            os.environ[k] = proxy_url
        route["Telemetry"]["AppliedEnvironmentProxy"] = True
        logger.info(f"Applied process-scoped update proxy environment for package-manager child processes: {proxy_url}")
    return old


def restore_update_proxy_environment(old, logger=None):
    if old is None:
        return
    for k, v in old.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    if logger:
        logger.info("Restored original proxy environment after update run.")


# --- Linux package pull-through mirror (apt sources.list rewrite) ----------
#
# The node's pull-through mirror only answers /mirror/apt/<scheme>/<host>/<path>, so apt's source URIs
# are rewritten to embed the mirror path rather than going through HTTP_PROXY. Repo metadata is still
# verified by apt as usual; only the transport and host change.
#
# Only classic one-line `deb`/`deb-src` sources.list(.d) entries are rewritten. DEB822 .sources files
# and dnf/RPM baseurls are not; if only those are found, a warning is logged.
APT_MIRROR_MANAGED_FILE = "/etc/apt/sources.list.d/99-endpointops-cache-mirror.list"
APT_MIRROR_MARKER_TAG = "# EndpointOps-cache-mirror-original:"
APT_MIRROR_HEADER = (
    "# Managed by EndpointOps -- pull-through Linux package mirror.\n"
    "# Do not hand-edit; regenerated every run and removed automatically when\n"
    "# Cache.CacheLinuxPackagesWherePossible is disabled or no proxy/cache node is selected.\n"
)


def _apt_source_files():
    files = []
    main = "/etc/apt/sources.list"
    if os.path.isfile(main):
        files.append(main)
    d = "/etc/apt/sources.list.d"
    if os.path.isdir(d):
        for name in sorted(os.listdir(d)):
            full = os.path.join(d, name)
            if name.endswith(".list") and full != APT_MIRROR_MANAGED_FILE:
                files.append(full)
    return files


def _rewrite_apt_line(line, node_base_url):
    """Rewrites a one-line `deb [options] URI suite components...` entry to
    point at the node's path-embedded mirror scheme
    (<node>/mirror/apt/<scheme>/<host>/<path>). Returns the rewritten line, or
    None if this isn't a plain http(s) deb/deb-src entry (cdrom:, file:, or
    an already-mirrored line pointing at node_base_url are left alone)."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    m = re.match(r'^(deb|deb-src)(\s+\[[^\]]*\])?\s+(\S+)\s+(.*)$', stripped)
    if not m:
        return None
    kind, opts, uri, rest = m.group(1), m.group(2) or "", m.group(3), m.group(4)
    if uri.startswith(node_base_url.rstrip("/")):
        return None  # already points at the mirror -- avoid double-rewriting
    parsed = urllib.parse.urlparse(uri)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname + (f":{parsed.port}" if parsed.port else "")
    path = parsed.path or "/"
    mirror_uri = node_base_url.rstrip("/") + f"/mirror/apt/{parsed.scheme}/{host}{path}"
    return f"{kind}{opts} {mirror_uri} {rest}"


def _self_heal_stale_apt_mirror_rewrite(logger):
    """Crash-safety net: if a PREVIOUS run was killed (SIGKILL, power loss)
    between commenting out originals and restoring them in its `finally`
    block, sources.list(.d) would otherwise stay silently broken (every
    fetch failing) until someone noticed. Unlike apply_update_proxy_environment's
    env vars (which vanish for free when a process dies), file edits persist
    across a crash, so this derives the restore directly from the
    marker-tagged content on disk -- no in-memory state needed -- and runs at
    the START of every configure_apt_dnf_mirror call, independent of whether
    the previous run's own restore ever got to execute."""
    healed_any = False
    for path in _apt_source_files():
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except OSError:
            continue
        if not any(l.startswith(APT_MIRROR_MARKER_TAG) for l in lines):
            continue
        restored = []
        for line in lines:
            if line.startswith(APT_MIRROR_MARKER_TAG):
                original = line[len(APT_MIRROR_MARKER_TAG):]
                if original.startswith(" "):
                    original = original[1:]
                restored.append(original)
            else:
                restored.append(line)
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(restored)
            healed_any = True
        except OSError as e:
            if logger:
                logger.warn(f"Could not self-heal stale cache-mirror rewrite in {path}: {e}")
    if os.path.isfile(APT_MIRROR_MANAGED_FILE):
        try:
            os.remove(APT_MIRROR_MANAGED_FILE)
            healed_any = True
        except OSError:
            pass
    if healed_any and logger:
        logger.warn("Found and reverted a stale apt cache-mirror rewrite left behind by a previous run that did not exit cleanly (crash/kill). Original sources.list entries have been restored.")


def configure_apt_dnf_mirror(cfg, route, logger):
    """Rewrites apt sources to pull packages through the selected proxy/cache
    node's pull-through mirror instead of the vendor directly. Gated by
    Cache.CacheLinuxPackagesWherePossible (default True) and only applies
    when a proxy/cache node was actually selected this run. Idempotent and
    fully reversible via restore_apt_dnf_mirror; see _self_heal_stale_apt_mirror_rewrite
    for the crash-recovery path. See module-level comment above for scope."""
    _self_heal_stale_apt_mirror_rewrite(logger)
    state = {"Applied": False, "CommentedFiles": {}, "ManagedFileWritten": False}
    cache_cfg = (cfg.get("UpdateProxyCache", {}) or {}).get("Cache", {}) or {}
    if not update_proxy_bool(cache_cfg.get("CacheLinuxPackagesWherePossible"), True):
        return state
    if route.get("RouteType") != "Proxy":
        return state
    node_url = str(route.get("ConnectUrl") or (route.get("Proxy") or {}).get("Url") or "").strip()
    if not node_url:
        return state
    if not os.path.isdir("/etc/apt"):
        return state  # not a dpkg/apt system

    rewritten_count = 0
    any_deb822 = False
    for path in _apt_source_files():
        try:
            with open(path, "r", encoding="utf-8") as f:
                original_lines = f.readlines()
        except OSError as e:
            logger.warn(f"Could not read {path} for cache-mirror rewrite: {e}")
            continue
        if any(l.strip().startswith("Types:") for l in original_lines):
            any_deb822 = True
            continue
        new_lines = []
        changed = False
        for line in original_lines:
            rewritten = _rewrite_apt_line(line, node_url)
            if rewritten is None:
                new_lines.append(line)
                continue
            rewritten_count += 1
            newline = "\n" if line.endswith("\n") else ""
            new_lines.append(f"{APT_MIRROR_MARKER_TAG} {line.rstrip(chr(10))}{newline}")
            changed = True
        if changed:
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.writelines(new_lines)
                state["CommentedFiles"][path] = True
            except OSError as e:
                logger.warn(f"Could not update {path} for cache-mirror rewrite: {e}")
    if any_deb822:
        logger.warn("One or more apt sources use the DEB822 .sources format; the pull-through Linux package mirror does not yet rewrite those (only classic one-line deb/deb-src entries). They will continue to fetch directly from the vendor.")
    if rewritten_count:
        try:
            lines_out = [APT_MIRROR_HEADER]
            for path in state["CommentedFiles"]:
                with open(path, "r", encoding="utf-8") as f:
                    for line in f:
                        if line.startswith(APT_MIRROR_MARKER_TAG):
                            original = line[len(APT_MIRROR_MARKER_TAG):].lstrip(" ")
                            rewritten = _rewrite_apt_line(original, node_url)
                            if rewritten:
                                lines_out.append(rewritten if rewritten.endswith("\n") else rewritten + "\n")
            with open(APT_MIRROR_MANAGED_FILE, "w", encoding="utf-8") as f:
                f.writelines(lines_out)
            state["ManagedFileWritten"] = True
            state["Applied"] = True
            logger.info(f"Rewrote {rewritten_count} apt source(s) to pull through cache node at {node_url}.")
        except OSError as e:
            logger.warn(f"Could not write {APT_MIRROR_MANAGED_FILE}: {e}")
    return state


def restore_apt_dnf_mirror(state, logger=None):
    """Reverses configure_apt_dnf_mirror for a clean run (no crash): restores
    every commented-out original file and removes the managed mirror file.
    Always called in the run's finally block, same as
    restore_update_proxy_environment, so a rewrite never outlives a single
    run's proxy selection -- each run re-derives it fresh. If the process
    dies before this runs, _self_heal_stale_apt_mirror_rewrite recovers on
    the NEXT run instead (this function is not the only safety net)."""
    if not state or not state.get("Applied"):
        return
    for path in (state.get("CommentedFiles") or {}):
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.readlines()
            restored = []
            for line in lines:
                if line.startswith(APT_MIRROR_MARKER_TAG):
                    original = line[len(APT_MIRROR_MARKER_TAG):]
                    if original.startswith(" "):
                        original = original[1:]
                    restored.append(original)
                else:
                    restored.append(line)
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(restored)
        except OSError as e:
            if logger:
                logger.warn(f"Could not restore {path} after cache-mirror rewrite: {e}")
    if state.get("ManagedFileWritten"):
        try:
            os.remove(APT_MIRROR_MANAGED_FILE)
        except OSError:
            pass
    if logger:
        logger.info("Restored original apt sources after cache-mirror run.")


def read_os_release():
    data={}
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line=line.strip()
                    if not line or line.startswith("#") or "=" not in line: continue
                    k,v=line.split("=",1)
                    data[k]=v.strip().strip('"')
            break
    return data


def command_exists(cmd):
    return shutil.which(cmd) is not None


def bounded_int(value, default, minimum, maximum):
    try:
        if value is None or str(value).strip() == "":
            number = default
        else:
            number = int(value)
    except Exception:
        number = default
    return max(minimum, min(maximum, number))


DEFAULT_COMMAND_TIMEOUT_SECONDS = 3600


def run_cmd(logger, args, log_name, env=None, cwd=None, timeout=None):
    if isinstance(args, str):
        raise ValueError("run_cmd expects a list of arguments, not a string")
    if timeout is None:
        timeout = DEFAULT_COMMAND_TIMEOUT_SECONDS
    stdout_path, stderr_path = logger.command_paths(log_name)
    logger.info("RUN: " + " ".join(shlex.quote(str(a)) for a in args) + f" (timeout={timeout}s)")
    with open_private(stdout_path, binary=True) as out, open_private(stderr_path, binary=True) as err:
        try:
            cp = subprocess.run([str(a) for a in args], stdout=out, stderr=err, env=env, cwd=cwd, timeout=timeout)
            code = int(cp.returncode)
        except FileNotFoundError as e:
            err.write(str(e).encode("utf-8", "replace"))
            code = 127
        except subprocess.TimeoutExpired as e:
            err.write(str(e).encode("utf-8", "replace"))
            code = 124
    secure_chmod_file(stdout_path, 0o600)
    secure_chmod_file(stderr_path, 0o600)
    logger.info(f"Command exit code {code}. stdout={stdout_path.name} stderr={stderr_path.name}")
    return {"ExitCode": code, "StdOut": str(stdout_path), "StdErr": str(stderr_path)}


def parse_apt_upgradable(lines):
    """Parse `apt list --upgradable` output. Each line has the form
    'pkgname/suite version arch [upgradable from: oldversion]', which
    conveniently carries both the current and candidate version already --
    no separate installed-version query needed, unlike dnf/yum."""
    out = []
    for line in lines:
        line = line.strip()
        m = re.match(r"^([^/\s]+)/\S+\s+(\S+)\s+\S+\s+\[upgradable from:\s*([^\]]+)\]", line)
        if m:
            out.append({"Id": m.group(1), "Name": m.group(1), "FromVersion": m.group(3).strip(), "ToVersion": m.group(2).strip()})
    return out


def parse_dnf_check_update(lines):
    """Parse `dnf`/`yum check-update` output: lines of 'name.arch  version  repo'.
    Only the candidate version is available here -- installed_version() must
    be queried separately (before the update runs) for FromVersion."""
    out = []
    for line in lines:
        parts = line.split()
        if len(parts) < 2 or "." not in parts[0]:
            continue
        name_arch, version = parts[0], parts[1]
        name = name_arch.rsplit(".", 1)[0]
        out.append({"Id": name_arch, "Name": name, "ToVersion": version})
    return out


def parse_zypper_list_updates(lines):
    """Parse `zypper list-updates` table output ('S | Repository | Name |
    Current Version | Available Version | Arch'), which carries both
    versions already, like apt."""
    out = []
    for line in lines:
        if "|" not in line:
            continue
        cols = [c.strip() for c in line.split("|")]
        if len(cols) < 6:
            continue
        name, current, available = cols[2], cols[3], cols[4]
        if not name or name.lower() == "name":
            continue
        out.append({"Id": name, "Name": name, "FromVersion": current, "ToVersion": available})
    return out


def rpm_installed_names(backend):
    """Ask rpm for the full installed-name list once per backend instance.

    Both rpm-based backends queried it in detect_installed_kernel_packages()
    and then again, once per package, in is_installed(). One query serves
    both. Names come back without an arch qualifier, matching `rpm -q`.
    """
    if not hasattr(backend, "_rpm_name_cache"):
        lines, _ = command_stdout_lines(backend.logger, ["rpm", "-qa", "--qf", "%{NAME}\n"], "rpm-installed-package-names")
        backend._rpm_name_cache = {x.strip() for x in lines if x.strip()}
    return set(backend._rpm_name_cache)


class PackageBackend:
    def __init__(self, name, logger, cfg):
        self.name=name
        self.logger=logger
        self.cfg=cfg
        pu = cfg.get("PackageUpdates", {})
        self.extra=list(pu.get("ExtraArgs",[]) or [])
        self.excluded=list(pu.get("ExcludedPackages",[]) or [])
        self.allow_kernel=bool(pu.get("AllowKernelUpdates", False))
        self.kernel_packages=list(pu.get("KernelPackages",[]) or [])
        self._installed_lookup_cache=None
        self._installed_lookup_unavailable=False

    def refresh(self): return {"ExitCode": 0}

    def query_installed_names(self):
        """One batched query for everything this backend has installed."""
        return set()

    def query_package_installed(self, package):
        """Per-package fallback, used only when the batched query is unusable."""
        return False

    def installed_lookup(self):
        """Installed-name set for is_installed(), queried once per run.

        Returns None when the batched listing is unavailable or came back
        empty, which keeps is_installed() on its per-package subprocess. An
        empty set is never treated as "nothing is installed": that reads every
        RequiredSoftware row as missing, and with InstallMissingSoftware on it
        would reinstall the entire catalog because the package tool hiccuped
        once.
        """
        if self._installed_lookup_unavailable:
            return None
        if self._installed_lookup_cache is None:
            names = self.query_installed_names()
            if not names:
                self._installed_lookup_unavailable = True
                self.logger.warn(f"Batched installed-package query returned nothing for backend {self.name}; falling back to one query per package.")
                return None
            lookup = set()
            for n in names:
                lookup.add(n)
                # dpkg reports a foreign-arch package as 'libc6:i386', while a
                # compliance-catalog row names it without the qualifier.
                lookup.add(n.split(":", 1)[0])
            self._installed_lookup_cache = lookup
        return self._installed_lookup_cache

    def is_installed(self, package):
        """Resolve against the batched listing, which is the same dpkg/rpm
        database the per-package query reads -- membership semantics are
        unchanged, only the process count is."""
        lookup = self.installed_lookup()
        if lookup is None:
            return self.query_package_installed(package)
        return str(package) in lookup
    def available_updates(self): return {"ExitCode": 0}
    def update_all(self): return {"ExitCode": 1}
    def update_packages(self, packages): return {"ExitCode": 1}
    def security_only(self): return {"ExitCode": 1}
    def install_package(self, package): return {"ExitCode": 1}
    def apply_exclusions(self): return {"ExitCode": 0}

    def installed_version(self, package): return ""
    def capture_pending_updates(self):
        """Snapshot the packages this backend currently considers upgradable,
        with their current (From) and candidate (To) versions where the
        listing command reports both directly. Called before a mutating
        update so diff_updated_packages() can report what actually changed,
        rather than trusting the candidate list (an update can partially
        fail)."""
        return []
    def diff_updated_packages(self, pending):
        """Re-check each package captured by capture_pending_updates() against
        its actual post-update installed version. Only returns packages that
        actually changed, using the real final version as ToVersion -- this
        is the same before/after-diff philosophy EndpointOps.ps1 uses for
        WinGet on Windows, not a rebroadcast of the pre-update candidate list."""
        return []

    def detect_installed_kernel_packages(self):
        return []

    def blocked_packages(self):
        blocked = list(self.excluded)
        if not self.allow_kernel:
            blocked += list(self.kernel_packages)
            try:
                blocked += list(self.detect_installed_kernel_packages())
            except Exception as e:
                self.logger.warn(f"Could not detect installed kernel packages for backend {self.name}: {e}")
        # Preserve order and remove blanks/duplicates.
        seen=set(); out=[]
        for p in blocked:
            v=str(p).strip()
            if not v or v in seen: continue
            seen.add(v); out.append(v)
        if blocked and not self.allow_kernel:
            self.logger.info("Kernel updates are disabled; blocking configured/detected kernel packages where the backend supports it.")
        return out

    def filter_allowed_packages(self, packages):
        blocked=set(self.blocked_packages())
        allowed=[]; skipped=[]
        for p in packages or []:
            v=str(p).strip()
            if not v: continue
            if v in blocked:
                skipped.append(v)
            else:
                allowed.append(v)
        if skipped:
            self.logger.warn(f"Skipping blocked package(s) due to ExcludedPackages/AllowKernelUpdates policy: {', '.join(skipped)}")
        return allowed


class AptBackend(PackageBackend):
    def __init__(self, logger, cfg):
        super().__init__("apt", logger, cfg)
        self._installed_package_cache = None

    def installed_package_names(self):
        if self._installed_package_cache is None:
            lines, _ = command_stdout_lines(self.logger, ["dpkg-query", "-W", "-f=${binary:Package}\n"], "apt-installed-package-names")
            self._installed_package_cache = {x.strip() for x in lines if x.strip()}
        return set(self._installed_package_cache)

    def detect_installed_kernel_packages(self):
        patterns = ("linux-image", "linux-headers", "linux-modules", "linux-generic", "linux-virtual", "linux-azure", "linux-aws", "linux-gcp", "linux-oem", "linux-hwe")
        return [x for x in sorted(self.installed_package_names()) if x.startswith(patterns)]

    def refresh(self): return run_cmd(self.logger, ["apt-get", "update"], "apt-refresh")
    def query_installed_names(self): return self.installed_package_names()
    def query_package_installed(self, package): return run_cmd(self.logger, ["dpkg-query", "-W", "-f=${Status}", "--", package], f"apt-check-{package}")["ExitCode"] == 0
    def available_updates(self):
        if command_exists("apt"):
            return run_cmd(self.logger, ["apt", "list", "--upgradable"], "apt-list-upgradable")
        return {"ExitCode": 0}
    def installed_version(self, package):
        lines, r = command_stdout_lines(self.logger, ["dpkg-query", "-W", "-f=${Version}", package], f"apt-version-{package}")
        return lines[0].strip() if lines and r.get("ExitCode") == 0 else ""
    def capture_pending_updates(self):
        if not command_exists("apt"):
            return []
        lines, _ = command_stdout_lines(self.logger, ["apt", "list", "--upgradable"], "apt-list-upgradable-before")
        return parse_apt_upgradable(lines)
    def diff_updated_packages(self, pending):
        events = []
        for item in pending:
            actual = self.installed_version(item["Id"])
            if actual and actual != item.get("FromVersion"):
                events.append({"Id": item["Id"], "Name": item["Name"], "FromVersion": item.get("FromVersion", ""), "ToVersion": actual, "Result": "updated"})
        return events
    def apply_exclusions(self):
        blocked=self.blocked_packages()
        env=os.environ.copy(); env["DEBIAN_FRONTEND"]="noninteractive"
        state_path = state_file_path(self.cfg, "managed-apt-holds.json")
        previous = set(read_json_list(state_path))
        installed = self.installed_package_names()
        holdable=[]; skipped=[]
        for pkg in blocked:
            if pkg in installed:
                holdable.append(pkg)
            else:
                skipped.append(pkg)
        if skipped:
            self.logger.info("APT hold skipped for non-installed or unknown package name(s): " + ", ".join(skipped))
        current = set(holdable)
        failures=0
        for stale in sorted(previous - current):
            r=run_cmd(self.logger, ["apt-mark", "unhold", stale], f"apt-unhold-stale-{stale}", env=env)
            if r.get("ExitCode") != 0:
                failures += 1
                self.logger.warn(f"Failed to remove stale EndpointOps apt hold for {stale}; exit code {r.get('ExitCode')}.")
        for pkg in holdable:
            r=run_cmd(self.logger, ["apt-mark", "hold", pkg], f"apt-hold-{pkg}", env=env)
            if r.get("ExitCode") != 0:
                failures += 1
                self.logger.warn(f"Failed to apply apt hold for installed package {pkg}; exit code {r.get('ExitCode')}.")
        if failures == 0:
            write_json_list(state_path, holdable)
        return {"ExitCode": 0 if failures == 0 else 1, "Failures": failures, "ManagedHolds": holdable, "SkippedNotInstalled": skipped}
    def update_all(self):
        env=os.environ.copy(); env["DEBIAN_FRONTEND"]="noninteractive"
        hold=self.apply_exclusions()
        if hold.get("ExitCode") != 0:
            return hold
        args=["apt-get", "upgrade", "-y"] + self.extra
        return run_cmd(self.logger, args, "apt-upgrade-all", env=env)
    def update_packages(self, packages):
        hold=self.apply_exclusions()
        if hold.get("ExitCode") != 0:
            return hold
        packages=self.filter_allowed_packages(packages)
        if not packages: return {"ExitCode": 0}
        env=os.environ.copy(); env["DEBIAN_FRONTEND"]="noninteractive"
        return run_cmd(self.logger, ["apt-get", "install", "--only-upgrade", "-y"] + list(packages) + self.extra, "apt-upgrade-targeted", env=env)
    def security_only(self):
        hold=self.apply_exclusions()
        if hold.get("ExitCode") != 0:
            return hold
        if command_exists("unattended-upgrade"):
            return run_cmd(self.logger, ["unattended-upgrade", "-v"], "apt-security-only")
        self.logger.warn("SecurityOnly for apt requires unattended-upgrade. Logging unsupported on this endpoint.")
        return {"ExitCode": 0, "Unsupported": True}
    def install_package(self, package):
        env=os.environ.copy(); env["DEBIAN_FRONTEND"]="noninteractive"
        return run_cmd(self.logger, ["apt-get", "install", "-y", package], f"apt-install-{package}", env=env)


class DnfYumBackend(PackageBackend):
    def __init__(self, exe, logger, cfg):
        self.exe=exe
        super().__init__(exe, logger, cfg)
    def detect_installed_kernel_packages(self):
        prefixes=("kernel", "kernel-core", "kernel-modules", "kernel-modules-extra", "kernel-devel", "kernel-headers", "kernel-default", "kernel-firmware")
        return sorted(x for x in rpm_installed_names(self) if x.startswith(prefixes))
    def _exclude_args(self):
        return sum((["--exclude", p] for p in self.blocked_packages()), [])
    def refresh(self): return run_cmd(self.logger, [self.exe, "makecache"] + self.extra, f"{self.exe}-makecache")
    def query_installed_names(self): return rpm_installed_names(self)
    def query_package_installed(self, package): return run_cmd(self.logger, ["rpm", "-q", "--", package], f"rpm-check-{package}")["ExitCode"] == 0
    def available_updates(self):
        result = run_cmd(self.logger, [self.exe, "check-update"] + self._exclude_args(), f"{self.exe}-check-update")
        if result.get("ExitCode") == 100:
            result["OriginalExitCode"] = 100
            result["ExitCode"] = 0
            result["UpdatesAvailable"] = True
            self.logger.info(f"{self.exe} check-update returned 100, which means updates are available, not command failure.")
        return result
    def installed_version(self, package):
        lines, r = command_stdout_lines(self.logger, ["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", package], f"rpm-version-{package}")
        return lines[0].strip() if lines and r.get("ExitCode") == 0 else ""
    def capture_pending_updates(self):
        lines, _ = command_stdout_lines(self.logger, [self.exe, "check-update"] + self._exclude_args(), f"{self.exe}-check-update-before")
        out = parse_dnf_check_update(lines)
        for item in out:
            item["FromVersion"] = self.installed_version(item["Name"])
        return out
    def diff_updated_packages(self, pending):
        events = []
        for item in pending:
            actual = self.installed_version(item["Name"])
            if actual and actual != item.get("FromVersion"):
                events.append({"Id": item["Id"], "Name": item["Name"], "FromVersion": item.get("FromVersion", ""), "ToVersion": actual, "Result": "updated"})
        return events
    def update_all(self): return run_cmd(self.logger, [self.exe, "upgrade", "-y"] + self._exclude_args() + self.extra, f"{self.exe}-upgrade-all")
    def update_packages(self, packages):
        packages=self.filter_allowed_packages(packages)
        if not packages: return {"ExitCode": 0}
        return run_cmd(self.logger, [self.exe, "upgrade", "-y"] + list(packages) + self._exclude_args() + self.extra, f"{self.exe}-upgrade-targeted")
    def security_only(self): return run_cmd(self.logger, [self.exe, "upgrade", "--security", "-y"] + self._exclude_args() + self.extra, f"{self.exe}-security-only")
    def install_package(self, package): return run_cmd(self.logger, [self.exe, "install", "-y", package] + self.extra, f"{self.exe}-install-{package}")


class ZypperBackend(PackageBackend):
    def __init__(self, logger, cfg): super().__init__("zypper", logger, cfg)
    def detect_installed_kernel_packages(self):
        prefixes=("kernel", "kernel-default", "kernel-default-base", "kernel-default-devel", "kernel-devel", "kernel-firmware", "kernel-source", "kernel-syms")
        return sorted(x for x in rpm_installed_names(self) if x.startswith(prefixes))
    def refresh(self): return run_cmd(self.logger, ["zypper", "--non-interactive", "refresh"], "zypper-refresh")
    def query_installed_names(self): return rpm_installed_names(self)
    def query_package_installed(self, package): return run_cmd(self.logger, ["rpm", "-q", "--", package], f"rpm-check-{package}")["ExitCode"] == 0
    def available_updates(self): return run_cmd(self.logger, ["zypper", "--non-interactive", "list-updates"], "zypper-list-updates")
    def installed_version(self, package):
        lines, r = command_stdout_lines(self.logger, ["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", package], f"rpm-version-{package}")
        return lines[0].strip() if lines and r.get("ExitCode") == 0 else ""
    def capture_pending_updates(self):
        lines, _ = command_stdout_lines(self.logger, ["zypper", "--non-interactive", "list-updates"], "zypper-list-updates-before")
        out = parse_zypper_list_updates(lines)
        return out
    def diff_updated_packages(self, pending):
        events = []
        for item in pending:
            actual = self.installed_version(item["Id"])
            if actual and actual != item.get("FromVersion"):
                events.append({"Id": item["Id"], "Name": item["Name"], "FromVersion": item.get("FromVersion", ""), "ToVersion": actual, "Result": "updated"})
        return events
    def apply_exclusions(self):
        blocked=self.blocked_packages()
        state_path = state_file_path(self.cfg, "managed-zypper-locks.json")
        previous = set(read_json_list(state_path))
        current = set(blocked)
        failures=0
        for stale in sorted(previous - current):
            r=run_cmd(self.logger, ["zypper", "--non-interactive", "removelock", stale], f"zypper-unlock-stale-{stale}")
            if r.get("ExitCode") != 0:
                failures += 1
                self.logger.warn(f"Failed to remove stale EndpointOps zypper lock for {stale}; exit code {r.get('ExitCode')}.")
        for pkg in blocked:
            r=run_cmd(self.logger, ["zypper", "--non-interactive", "addlock", pkg], f"zypper-lock-{pkg}")
            if r.get("ExitCode") != 0:
                failures += 1
                self.logger.warn(f"Failed to apply zypper package lock for {pkg}; exit code {r.get('ExitCode')}.")
        if failures == 0:
            write_json_list(state_path, blocked)
        return {"ExitCode": 0 if failures == 0 else 1, "Failures": failures, "ManagedLocks": blocked}
    def update_all(self):
        locks=self.apply_exclusions()
        if locks.get("ExitCode") != 0:
            return locks
        return run_cmd(self.logger, ["zypper", "--non-interactive", "update"] + self.extra, "zypper-update-all")
    def update_packages(self, packages):
        locks=self.apply_exclusions()
        if locks.get("ExitCode") != 0:
            return locks
        packages=self.filter_allowed_packages(packages)
        if not packages: return {"ExitCode": 0}
        return run_cmd(self.logger, ["zypper", "--non-interactive", "update"] + list(packages) + self.extra, "zypper-update-targeted")
    def security_only(self):
        locks=self.apply_exclusions()
        if locks.get("ExitCode") != 0:
            return locks
        return run_cmd(self.logger, ["zypper", "--non-interactive", "patch", "--category", "security"], "zypper-security-only")
    def install_package(self, package): return run_cmd(self.logger, ["zypper", "--non-interactive", "install", package], f"zypper-install-{package}")


def select_backend(osrel, logger, cfg):
    idv=(osrel.get("ID") or "").lower()
    like=(osrel.get("ID_LIKE") or "").lower()
    combo=f"{idv} {like}"
    if any(x in combo for x in ["debian", "ubuntu"]):
        if command_exists("apt-get"): return AptBackend(logger, cfg)
    if any(x in combo for x in ["rhel", "fedora", "centos", "rocky", "almalinux", "ol", "oracle"]):
        if command_exists("dnf"): return DnfYumBackend("dnf", logger, cfg)
        if command_exists("yum"): return DnfYumBackend("yum", logger, cfg)
    if any(x in combo for x in ["suse", "sles", "opensuse"]):
        if command_exists("zypper"): return ZypperBackend(logger, cfg)
    # fallback by available command
    if command_exists("apt-get"): return AptBackend(logger, cfg)
    if command_exists("dnf"): return DnfYumBackend("dnf", logger, cfg)
    if command_exists("yum"): return DnfYumBackend("yum", logger, cfg)
    if command_exists("zypper"): return ZypperBackend(logger, cfg)
    return None


def check_secure_boot(logger):
    if command_exists("mokutil"):
        r=run_cmd(logger, ["mokutil", "--sb-state"], "secureboot-mokutil")
        text=""
        try: text=Path(r["StdOut"]).read_text(encoding="utf-8", errors="ignore")
        except Exception: pass
        enabled="enabled" in text.lower()
        disabled="disabled" in text.lower()
        return {"Supported": True, "Enabled": enabled, "Raw": text.strip(), "Unknown": not (enabled or disabled)}
    efivars=Path("/sys/firmware/efi/efivars")
    if efivars.exists():
        matches=list(efivars.glob("SecureBoot-*"))
        if matches:
            try:
                b=matches[0].read_bytes()
                # EFI variable begins with attributes; byte 4 is SecureBoot value on Linux efivarfs.
                val=b[4] if len(b)>4 else None
                return {"Supported": True, "Enabled": val == 1, "Raw": f"efivarfs byte={val}", "Unknown": val not in (0,1)}
            except Exception as e:
                return {"Supported": True, "Enabled": False, "Raw": str(e), "Unknown": True}
    return {"Supported": False, "Enabled": False, "Raw": "UEFI Secure Boot state unavailable", "Unknown": True}


def find_root_encryption(logger):
    # Prefer JSON lsblk so we can inspect tree structure.
    if not command_exists("lsblk"):
        return {"Supported": False, "Encrypted": False, "Details": "lsblk not found"}
    r=run_cmd(logger, ["lsblk", "-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT,MOUNTPOINTS"], "disk-encryption-lsblk")
    try:
        data=json.loads(Path(r["StdOut"]).read_text(encoding="utf-8", errors="ignore"))
    except Exception as e:
        return {"Supported": True, "Encrypted": False, "Details": f"Unable to parse lsblk JSON: {e}"}
    found_root=False
    root_has_crypt=False
    luks_any=False
    def visit(node, ancestors):
        nonlocal found_root, root_has_crypt, luks_any
        fstype=str(node.get("fstype") or "")
        typ=str(node.get("type") or "")
        if fstype.lower() == "crypto_luks" or typ.lower() == "crypt":
            luks_any=True
        mps=node.get("mountpoints") or []
        mp=node.get("mountpoint")
        if isinstance(mps, str): mps=[mps]
        if mp and mp not in mps: mps.append(mp)
        if "/" in [x for x in mps if x]:
            found_root=True
            root_has_crypt = typ.lower()=="crypt" or any(str(a.get("type") or "").lower()=="crypt" or str(a.get("fstype") or "").lower()=="crypto_luks" for a in ancestors)
        for child in node.get("children") or []:
            visit(child, ancestors+[node])
    for dev in data.get("blockdevices", []):
        visit(dev, [])
    return {"Supported": True, "Encrypted": bool(root_has_crypt or luks_any), "RootDetected": found_root, "RootEncrypted": root_has_crypt, "LuksDetected": luks_any}


def load_required_software(cfg, config_path):
    comp = cfg.get("Compliance", {})
    items = []

    for idx, raw_item in enumerate(comp.get("RequiredSoftware", []) or [], start=1):
        if isinstance(raw_item, dict):
            item = normalize_mapping(raw_item)
            validate_required_software_row(item, "Compliance.RequiredSoftware", idx)
            items.append(item)

    csv_name = comp.get("RequiredSoftwareFile")
    if csv_name:
        p = Path(expand_path(csv_name))
        if not p.is_absolute():
            p = config_path.parent / p
        if p.exists():
            with p.open("r", encoding="utf-8-sig", newline="") as f:
                reader = csv.DictReader(f)
                for idx, row in enumerate(reader, start=2):
                    item = {k.strip(): (v.strip() if isinstance(v, str) else ("" if v is None else v)) for k, v in row.items() if k is not None}
                    validate_required_software_row(item, str(p), idx)
                    items.append(item)
    return items


def truthy(v, default=False):
    if v is None or v == "": return default
    if isinstance(v, bool): return v
    return str(v).strip().lower() in ("1","true","yes","y","enabled")


def split_args(value):
    if value is None: return []
    if isinstance(value, list): return [str(x) for x in value]
    s=str(value).strip()
    if not s: return []
    return shlex.split(s)


def expected_codes(value, logger=None):
    """Parse ExpectedExitCodes from a catalog row.

    The comma-string branch has always filtered non-numeric entries; the list
    branch did not, and one bad entry raised out of remediate_item() through
    run_compliance() to main()'s handler, abandoning every remaining
    compliance item and the whole update phase. Both branches now skip what
    they cannot parse, so a malformed row costs that row and nothing else. A
    row whose codes are all unparseable ends up with an empty set and so can
    never be judged successful, which is the same outcome the string branch
    already produced and the safe direction: a visible item failure rather
    than a silent pass on a code nobody specified.
    """
    if value is None or value == "": return {0}
    entries = value if isinstance(value, list) else str(value).split(',')
    codes=set(); rejected=[]
    for x in entries:
        s=str(x).strip()
        if s.lstrip('-').isdigit():
            codes.add(int(s))
        elif s:
            rejected.append(s)
    if rejected and logger:
        logger.warn("Ignoring non-numeric ExpectedExitCodes entr(ies): " + ", ".join(repr(r) for r in rejected))
    return codes


def reject_detection_value(dtype, val, name, pattern, kind, logger):
    """Validate a catalog-sourced detection value before it becomes argv.

    Returns a detail dict when the value must not be used, else None. The
    probe is only validated here, at the single point untrusted catalog data
    enters: the backend methods themselves are left unguarded on purpose,
    because the names they receive internally come from the package tool's own
    output and can be architecture-qualified (apt reports 'libc6:i386'), which
    PACKAGE_NAME_RE rejects -- guarding there would discard good input rather
    than bad.
    """
    if pattern.match(str(val or "")):
        return None
    logger.warn(f"Refusing to probe {kind} with an unexpected name for {name}: {val!r}")
    return {"DetectionType": dtype, "Value": val, "Rejected": f"{kind} name failed validation"}


def detect_required_item(item, backend, logger):
    name=item.get("Name") or item.get("AppName") or item.get("Package") or "Unnamed"
    dtype=(item.get("DetectionType") or item.get("ValidationType") or "Package").strip()
    val=item.get("DetectionValue") or item.get("PackageName") or item.get("Package") or item.get("WinGetPackageId") or item.get("Name") or ""
    if dtype.lower() in ("package", "packageinstalled", "wingetid"):
        rejected=reject_detection_value(dtype, val, name, PACKAGE_NAME_RE, "package", logger)
        if rejected: return False, rejected
        present = backend.is_installed(val) if backend else False
        return present, {"DetectionType": dtype, "Value": val}
    if dtype.lower() == "filepath":
        p=Path(expand_path(val))
        return p.exists(), {"DetectionType": dtype, "Value": str(p)}
    if dtype.lower() == "serviceactive":
        rejected=reject_detection_value(dtype, val, name, SERVICE_UNIT_NAME_RE, "service", logger)
        if rejected: return False, rejected
        r=run_cmd(logger, ["systemctl", "is-active", "--quiet", "--", val], f"service-check-{val}") if command_exists("systemctl") else {"ExitCode": 127}
        return r["ExitCode"] == 0, {"DetectionType": dtype, "Value": val, "ExitCode": r["ExitCode"]}
    if dtype.lower() == "serviceenabled":
        rejected=reject_detection_value(dtype, val, name, SERVICE_UNIT_NAME_RE, "service", logger)
        if rejected: return False, rejected
        r=run_cmd(logger, ["systemctl", "is-enabled", "--quiet", "--", val], f"service-enabled-{val}") if command_exists("systemctl") else {"ExitCode": 127}
        return r["ExitCode"] == 0, {"DetectionType": dtype, "Value": val, "ExitCode": r["ExitCode"]}
    if dtype.lower() == "command":
        cmd=split_args(val)
        if not cmd: return False, {"DetectionType": dtype, "Value": val, "ExitCode": 127}
        r=run_cmd(logger, cmd, f"command-check-{name}")
        return r["ExitCode"] == 0, {"DetectionType": dtype, "Value": val, "ExitCode": r["ExitCode"]}
    return False, {"DetectionType": dtype, "Value": val, "Unsupported": True}


def remediate_item(item, cfg, backend, logger):
    comp=cfg.get("Compliance", {})
    name=item.get("Name") or item.get("AppName") or "Unnamed"
    itype=(item.get("InstallerType") or "PackageManager").strip().lower()
    args=split_args(item.get("Arguments") or item.get("InstallerArguments"))
    exp=expected_codes(item.get("ExpectedExitCodes"), logger)
    install_root=Path(expand_path(comp.get("InstallRoot") or "/opt/endpointops/support"))
    if itype == "packagemanager":
        pkg=item.get("InstallerPackage") or item.get("PackageName") or item.get("Package") or item.get("DetectionValue") or item.get("Name")
        if pkg and not PACKAGE_NAME_RE.match(str(pkg)):
            logger.warn(f"Refusing to install package with an unexpected name for {name}: {pkg!r}")
            return {"ExitCode": 126, "Error": "package name failed validation"}
        r=backend.install_package(pkg) if backend else {"ExitCode": 127}
    elif itype in ("executable", "shellscript", "commandscript", "powershell", "powershellscript"):
        path=item.get("NetworkPath") or item.get("InstallerPath") or item.get("ScriptPath") or item.get("InstallerRelativePath")
        if not path:
            logger.warn(f"No installer/script path configured for {name}")
            return {"ExitCode": 127}
        p=Path(expand_path(path))
        if not p.is_absolute(): p=install_root / p
        if itype == "powershell" or itype == "powershellscript":
            exe=shutil.which("pwsh") or shutil.which("powershell")
            if not exe:
                logger.warn("PowerShell/pwsh not found on this Linux endpoint.")
                return {"ExitCode": 127}
            r=run_cmd(logger, [exe, "-NoProfile", "-File", str(p)] + args, f"remediate-{name}")
        elif itype == "shellscript" or itype == "commandscript":
            r=run_cmd(logger, ["/bin/bash", str(p)] + args, f"remediate-{name}")
        else:
            r=run_cmd(logger, [str(p)] + args, f"remediate-{name}")
    else:
        logger.warn(f"Unsupported InstallerType for {name}: {itype}")
        r={"ExitCode": 127}
    r["Expected"] = sorted(exp)
    r["Success"] = r.get("ExitCode") in exp
    return r


def run_compliance(cfg, config_path, backend, logger):
    comp=cfg.get("Compliance", {})
    summary={
        "OverallCompliant": True,
        "SecureBoot": None,
        "DiskEncryption": None,
        "RequiredSoftwareCount": 0,
        "MissingSoftwareCount": 0,
        "MissingAppsRemediatedCount": 0,
        "NonCompliantResultCount": 0,
        "LastEvaluatedAt": iso_now(),
    }
    if not comp.get("Enabled", True):
        logger.info("Compliance phase disabled.")
        logger.summary["ComplianceSummary"] = summary
        return True
    logger.info("Starting Linux baseline compliance inspections...")
    if comp.get("CheckSecureBoot", True):
        sb=check_secure_boot(logger)
        required=bool(comp.get("SecureBootRequired", False))
        compliant = (not required) or bool(sb.get("Enabled"))
        summary["SecureBoot"] = sb
        if not compliant:
            summary["OverallCompliant"] = False; summary["NonCompliantResultCount"] += 1
        logger.result("Compliance", "Secure Boot", "PASS" if compliant else "FAIL", {"Required": required, **sb})
    if comp.get("CheckDiskEncryption", True):
        enc=find_root_encryption(logger)
        required=bool(comp.get("DiskEncryptionRequired", False))
        compliant=(not required) or bool(enc.get("Encrypted"))
        summary["DiskEncryption"] = enc
        if not compliant:
            summary["OverallCompliant"] = False; summary["NonCompliantResultCount"] += 1
        logger.result("Compliance", "Disk Encryption", "PASS" if compliant else "FAIL", {"Required": required, **enc})
    items=load_required_software(cfg, config_path)
    summary["RequiredSoftwareCount"] = len([i for i in items if truthy(i.get("Enabled"), True)])
    for item in items:
        if not truthy(item.get("Enabled"), True):
            continue
        name=item.get("Name") or item.get("AppName") or item.get("Package") or "Unnamed"
        present, details=detect_required_item(item, backend, logger)
        if present:
            logger.result("Compliance", f"Required software: {name}", "PASS", {**details, "Present": True})
            continue
        summary["MissingSoftwareCount"] += 1
        logger.result("Compliance", f"Required software: {name}", "FAIL", {**details, "Present": False})
        if comp.get("InstallMissingSoftware", False):
            rem=remediate_item(item, cfg, backend, logger)
            if rem.get("Success"):
                summary["MissingAppsRemediatedCount"] += 1
                logger.success(f"Compliance remediation succeeded for {name}; exit code {rem.get('ExitCode')}")
                if truthy(item.get("RecheckAfterInstall"), comp.get("RecheckAfterRemediation", True)):
                    present2, details2=detect_required_item(item, backend, logger)
                    if present2:
                        logger.result("Compliance", f"Required software recheck: {name}", "PASS", {**details2, "Present": True})
                        continue
            logger.result("Compliance", f"Required software remediation: {name}", "FAIL", rem)
        summary["OverallCompliant"] = False
        summary["NonCompliantResultCount"] += 1
    logger.summary["ComplianceSummary"] = summary
    logger.info("Endpoint Compliance State Evaluation: " + ("COMPLIANT" if summary["OverallCompliant"] else "NON-COMPLIANT"))
    return bool(summary["OverallCompliant"])


def reboot_required(logger, backend_name):
    if Path("/var/run/reboot-required").exists():
        return True, "/var/run/reboot-required exists"
    if command_exists("needs-restarting"):
        r=run_cmd(logger, ["needs-restarting", "-r"], "reboot-required-needs-restarting")
        return r["ExitCode"] != 0, f"needs-restarting exit code {r['ExitCode']}"
    if command_exists("zypper"):
        r=run_cmd(logger, ["zypper", "ps", "-s"], "reboot-required-zypper-ps")
        txt=""
        try: txt=Path(r["StdOut"]).read_text(encoding="utf-8", errors="ignore")
        except Exception: pass
        return ("reboot" in txt.lower()), "zypper ps -s inspected"
    return None, "No supported reboot-required detector found"


def run_and_record_package_update(backend, logger, action):
    """Snapshot pending updates, run `action` (the actual mutating update
    call), then diff actual before/after installed versions and record the
    result into logger.summary['PackageUpdate'] -- the Linux equivalent of
    EndpointOps.ps1's WingetUpdate.UpdatedApps, feeding the same
    update_events datastore path server-side once ingested."""
    started_at = iso_now()
    pending = backend.capture_pending_updates()
    result = action()
    events = backend.diff_updated_packages(pending) if pending else []
    logger.summary["PackageUpdate"] = {
        "Attempted": True,
        "PendingBeforeCount": len(pending),
        "UpdatedCount": len(events),
        "UpdatedApps": events,
        "StartedAt": started_at,
        "EndedAt": iso_now(),
    }
    return result


def run_updates(cfg, backend, logger):
    upd=cfg.get("PackageUpdates", {})
    if not upd.get("Enabled", True):
        logger.info("Package update phase disabled.")
        return 0
    if not backend:
        logger.error("No supported package backend found.")
        return 2
    mode=str(upd.get("Mode", "CheckOnly"))
    logger.summary["UpdateMode"] = mode
    logger.info(f"Starting Linux update mode: {mode}")
    if upd.get("RefreshMetadata", True) and mode not in ("Disabled", "ComplianceOnly"):
        backend.refresh()
    if mode == "Disabled" or mode == "ComplianceOnly":
        return 0
    if mode == "CheckOnly":
        backend.available_updates()
        return 0
    if mode == "UpdateAll":
        return run_and_record_package_update(backend, logger, backend.update_all).get("ExitCode", 1)
    if mode == "TargetedPackages":
        pkgs = upd.get("TargetPackages", []) or []
        return run_and_record_package_update(backend, logger, lambda: backend.update_packages(pkgs)).get("ExitCode", 1)
    if mode == "SecurityOnly":
        return run_and_record_package_update(backend, logger, backend.security_only).get("ExitCode", 1)
    if mode == "KernelOnly":
        if not upd.get("AllowKernelUpdates", False):
            logger.warn("KernelOnly requested but AllowKernelUpdates is false. Skipping.")
            return 0
        pkgs=upd.get("KernelPackages", []) or []
        if not pkgs:
            logger.warn("KernelOnly requested but KernelPackages is empty.")
            return 0
        return run_and_record_package_update(backend, logger, lambda: backend.update_packages(pkgs)).get("ExitCode", 1)
    if mode == "OSReleaseUpgrade":
        if not upd.get("AllowOSReleaseUpgrade", False):
            logger.error("OSReleaseUpgrade requested but AllowOSReleaseUpgrade is false. Aborting release upgrade.")
            return 3
        cmd=upd.get("OSReleaseUpgradeCommand", []) or []
        if not cmd:
            logger.error("OSReleaseUpgrade requested but OSReleaseUpgradeCommand is empty.")
            return 3
        return run_cmd(logger, cmd, "os-release-upgrade").get("ExitCode", 1)
    logger.error(f"Unsupported update mode: {mode}")
    return 2



# --- Installed-artifact integrity, trust pinning and signed self-update ------
# Linux has no OS-level signature on a script, so the only integrity anchor
# available is a detached RSA manifest beside the file (the same
# rsa-pkcs1v15-sha256 / json-sort-keys-no-whitespace-v1 scheme the Standard
# agent verifies, ArtifactType differing).
#
# Trust is pinned twice: the manifest's KeyId must be on the endpoint's own
# pinned list AND the signature must verify against a pinned certificate. A
# manifest that merely verifies against some certificate is not enough.
UPDATE_SIGNATURE_ALGORITHM = "rsa-pkcs1v15-sha256"
UPDATE_SIGNATURE_CANONICALIZATION = "json-sort-keys-no-whitespace-v1"
ENTERPRISE_ARTIFACT_TYPE = "enterprise-agent"
AGENT_FILE_NAME = "LinuxEndpointOps.py"
EXIT_INTEGRITY_FAILED = 30
MAX_UPDATE_ARTIFACT_BYTES = 8 * 1024 * 1024


def list_value(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def canonical_json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def version_parts(value):
    parts = [int(tok) for tok in re.findall(r"\d+", str(value))[:8]]
    return parts or [0]


def version_newer(latest, current):
    a, b = version_parts(latest), version_parts(current)
    width = max(len(a), len(b))
    a += [0] * (width - len(a))
    b += [0] * (width - len(b))
    return a > b


def integrity_settings(cfg):
    src = cfg.get("IntegrityCheck")
    if not isinstance(src, dict):
        src = {}
    def clean(name):
        return [str(x).strip() for x in list_value(src.get(name)) if str(x).strip()]
    return {
        "Enabled": truthy(src.get("Enabled"), True),
        "RequireInstalledArtifactSignature": truthy(src.get("RequireInstalledArtifactSignature"), False),
        "TrustedUpdateSigningKeyIds": clean("TrustedUpdateSigningKeyIds"),
        "TrustedUpdateSigningCertificates": clean("TrustedUpdateSigningCertificates"),
        "TrustedUpdateSigningCertificateFiles": clean("TrustedUpdateSigningCertificateFiles"),
    }


def trusted_signing_certificates(settings):
    certs = list(settings.get("TrustedUpdateSigningCertificates") or [])
    for path in settings.get("TrustedUpdateSigningCertificateFiles") or []:
        try:
            text = Path(expand_path(path)).read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if text:
            certs.append(text)
    return certs


def verify_signed_manifest(manifest, signature_b64, settings):
    """Return the pinned KeyId, or raise RuntimeError saying which check failed."""
    if not isinstance(manifest, dict):
        raise RuntimeError("manifest is not a JSON object")
    if str(manifest.get("SignatureAlgorithm") or "") != UPDATE_SIGNATURE_ALGORITHM:
        raise RuntimeError("unsupported manifest signature algorithm")
    if str(manifest.get("Canonicalization") or "") != UPDATE_SIGNATURE_CANONICALIZATION:
        raise RuntimeError("unsupported manifest canonicalization")
    key_id = str(manifest.get("KeyId") or "").strip()
    pinned = settings.get("TrustedUpdateSigningKeyIds") or []
    if not key_id or key_id not in pinned:
        raise RuntimeError(f"signing key is not pinned on this endpoint: {key_id or 'missing'}")
    try:
        signature = base64.b64decode(str(signature_b64 or "").strip(), validate=True)
    except Exception as exc:
        raise RuntimeError("manifest signature is not valid base64") from exc
    if not signature:
        raise RuntimeError("manifest signature is empty")
    certs = trusted_signing_certificates(settings)
    if not certs:
        raise RuntimeError("no trusted signing certificate is pinned on this endpoint")
    data = canonical_json_bytes(manifest)
    if not any(verify_signature_with_certificate(cert, data, signature) for cert in certs):
        raise RuntimeError("manifest signature verification failed")
    return key_id


def verify_installed_artifact(cfg, target=None):
    """Check the running script against the manifest and signature installed
    beside it. Returns {"Status", "Strict", "Message", "KeyId"} where Status is
    Verified, Failed, NotDeployed or Disabled; it never raises.

    A missing manifest is NotDeployed normally (nothing was ever shipped for
    this endpoint) but Failed when RequireInstalledArtifactSignature is set:
    otherwise deleting the manifest would switch the strict check off."""
    settings = integrity_settings(cfg)
    strict = settings["RequireInstalledArtifactSignature"]
    result = {"Status": "Disabled", "Strict": strict, "Message": "IntegrityCheck.Enabled is false.", "KeyId": ""}
    if not settings["Enabled"] and not strict:
        return result
    script = Path(target) if target else Path(__file__).resolve()
    manifest_path = Path(str(script) + ".manifest.json")
    signature_path = Path(str(script) + ".manifest.sig")
    if not manifest_path.is_file() or not signature_path.is_file():
        if strict:
            result.update({"Status": "Failed", "Message": "RequireInstalledArtifactSignature is set but the installed-artifact manifest or signature is missing."})
        else:
            result.update({"Status": "NotDeployed", "Message": "No installed-artifact manifest and signature found beside the agent; the self-check is not active on this endpoint."})
        return result
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        signature_b64 = signature_path.read_text(encoding="ascii").strip()
        actual = hashlib.sha256(script.read_bytes()).hexdigest()
        expected = {"ArtifactType": ENTERPRISE_ARTIFACT_TYPE, "Platform": "linux", "FileName": script.name, "Sha256": actual}
        if not isinstance(manifest, dict):
            raise RuntimeError("manifest is not a JSON object")
        for key, want in expected.items():
            if str(manifest.get(key) or "") != str(want):
                raise RuntimeError(f"installed-artifact manifest {key} mismatch")
        key_id = verify_signed_manifest(manifest, signature_b64, settings)
        result.update({"Status": "Verified", "Message": f"Installed agent matches its manifest, signed by pinned key {key_id}.", "KeyId": key_id})
    except Exception as exc:
        result.update({"Status": "Failed", "Message": f"{exc}"})
    return result


def agent_update_settings(cfg):
    src = cfg.get("AgentUpdate")
    if not isinstance(src, dict):
        src = {}
    return {
        "Enabled": truthy(src.get("Enabled"), False),
        "SourceDir": str(src.get("SourceDir") or "").strip(),
        "MaxManifestAgeDays": bounded_int(src.get("MaxManifestAgeDays"), 0, 0, 3650),
    }


def read_update_artifact(path):
    """Read a regular file without following a symlink at the final component,
    bounded in size. The bytes returned are the bytes that get verified and
    then installed; the file is never re-read."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"update artifact is not a regular file: {path}")
        if st.st_size > MAX_UPDATE_ARTIFACT_BYTES:
            raise RuntimeError(f"update artifact is larger than {MAX_UPDATE_ARTIFACT_BYTES} bytes: {path}")
        with os.fdopen(fd, "rb") as handle:
            fd = None
            return handle.read(MAX_UPDATE_ARTIFACT_BYTES + 1)
    finally:
        if fd is not None:
            os.close(fd)


def is_immutable(path):
    if not shutil.which("lsattr"):
        return False
    try:
        cp = subprocess.run(["lsattr", "-d", str(path)], capture_output=True, text=True, timeout=10)
    except Exception:
        return False
    if cp.returncode != 0:
        return False
    flags = (cp.stdout.split() or [""])[0]
    return "i" in flags


def set_immutable(path, on):
    try:
        cp = subprocess.run(["chattr", "+i" if on else "-i", str(path)], capture_output=True, timeout=10)
        return cp.returncode == 0
    except Exception:
        return False


def atomic_write_bytes(path, data, mode):
    path = Path(path)
    fd, tmp = tempfile.mkstemp(prefix=".endpointops-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, str(path))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def run_agent_self_update(cfg, logger, target=None):
    """Apply a newer agent from AgentUpdate.SourceDir when its manifest passes
    the same pinned-key signature gate as the installed-artifact check, advances
    the version, and the bytes are a valid, self-consistent Python script.
    Returns a result dict and never raises; a failed update leaves the running
    agent in place and restores whatever it had started to replace."""
    result = {"Attempted": False, "Updated": False, "Message": "AgentUpdate.Enabled is false."}
    settings = agent_update_settings(cfg)
    if not settings["Enabled"]:
        return result
    result["Attempted"] = True
    script = Path(target) if target else Path(__file__).resolve()
    manifest_path = Path(str(script) + ".manifest.json")
    signature_path = Path(str(script) + ".manifest.sig")
    originals = {}
    immutable = {}
    try:
        source_dir = Path(expand_path(settings["SourceDir"])) if settings["SourceDir"] else None
        if source_dir is None or not source_dir.is_absolute():
            raise RuntimeError("AgentUpdate.SourceDir must be an absolute path")
        new_script = read_update_artifact(source_dir / AGENT_FILE_NAME)
        new_manifest_bytes = read_update_artifact(source_dir / (AGENT_FILE_NAME + ".manifest.json"))
        new_signature_bytes = read_update_artifact(source_dir / (AGENT_FILE_NAME + ".manifest.sig"))
        manifest = json.loads(new_manifest_bytes.decode("utf-8"))
        signature_b64 = new_signature_bytes.decode("ascii").strip()
        if not isinstance(manifest, dict):
            raise RuntimeError("update manifest is not a JSON object")
        actual = hashlib.sha256(new_script).hexdigest()
        expected = {"ArtifactType": ENTERPRISE_ARTIFACT_TYPE, "Platform": "linux", "FileName": AGENT_FILE_NAME, "Sha256": actual}
        for key, want in expected.items():
            if str(manifest.get(key) or "") != str(want):
                raise RuntimeError(f"update manifest {key} mismatch")
        key_id = verify_signed_manifest(manifest, signature_b64, integrity_settings(cfg))
        offered = str(manifest.get("Version") or "").strip()
        result["OfferedVersion"] = offered
        if not offered:
            raise RuntimeError("update manifest carries no Version")
        if not version_newer(offered, VERSION):
            older = version_newer(VERSION, offered)
            result["Message"] = (f"Offered version {offered} is older than installed {VERSION}; rollback refused." if older
                                 else f"Agent is current ({VERSION}).")
            result["Refused"] = bool(older)
            return result
        floor = str(manifest.get("MinimumAcceptedPreviousVersion") or "").strip()
        if floor and version_newer(floor, VERSION):
            raise RuntimeError(f"installed version {VERSION} is below the signed update floor {floor}")
        max_age = settings["MaxManifestAgeDays"]
        if max_age > 0:
            created_raw = str(manifest.get("CreatedAt") or "").strip()
            try:
                created = _dt.datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
                if created.tzinfo is None:
                    created = created.replace(tzinfo=_dt.timezone.utc)
            except Exception:
                raise RuntimeError("update manifest CreatedAt is missing or unparsable; cannot verify freshness")
            age_days = (_dt.datetime.now(_dt.timezone.utc) - created).total_seconds() / 86400.0
            if age_days > max_age:
                raise RuntimeError(f"update manifest is too old ({age_days:.1f} days; MaxManifestAgeDays={max_age})")
        text = new_script.decode("utf-8")
        compile(text, AGENT_FILE_NAME, "exec")
        label = re.search(r"^VERSION\s*=\s*[\"']([^\"']+)[\"']", text, re.M)
        if not label or label.group(1) != offered:
            raise RuntimeError("update script's VERSION does not match its signed manifest")
        for path in (script, manifest_path, signature_path):
            originals[path] = path.read_bytes() if path.exists() else None
            immutable[path] = path.exists() and is_immutable(path)
            if immutable[path] and not set_immutable(path, False):
                raise RuntimeError(f"could not clear the immutable flag on {path}")
        try:
            backup = script.with_name(script.name + ".bak")
            if originals[script] is not None:
                atomic_write_bytes(backup, originals[script], 0o755)
            atomic_write_bytes(script, new_script, 0o755)
            atomic_write_bytes(manifest_path, new_manifest_bytes, 0o644)
            atomic_write_bytes(signature_path, new_signature_bytes, 0o644)
        except BaseException:
            for path, data in originals.items():
                try:
                    if data is None:
                        if path.exists():
                            path.unlink()
                    else:
                        atomic_write_bytes(path, data, 0o755 if path == script else 0o644)
                except OSError as restore_exc:
                    logger.error(f"Self-update failed and {path} could not be restored: {restore_exc}. Manual intervention required.")
            raise
        finally:
            for path, was_immutable in immutable.items():
                if was_immutable and path.exists() and not set_immutable(path, True):
                    logger.warn(f"Could not reapply the immutable flag to {path}.")
        result.update({"Updated": True, "Sha256": actual, "KeyId": key_id,
                       "Message": f"Updated agent from {VERSION} to {offered}, signed by pinned key {key_id}. The new version runs at the next scheduled run."})
    except Exception as exc:
        result["Message"] = f"{type(exc).__name__}: {exc}"
        logger.warn(f"Agent self-update not applied: {result['Message']}")
    return result


# --- Endpoint facts: machine identity, hardware, EPP and compliance products --
# Read-only collection reported in summary.json. Every section is guarded on
# its own: a partial block is useful, an exception that costs the run its
# compliance and update phases is not.
MACHINE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MACHINE_ID_PATHS = ("/etc/machine-id", "/var/lib/dbus/machine-id")
HARDWARE_PLACEHOLDER_VALUES = {
    "standard", "default string", "default", "none", "n/a", "na", "null",
    "unknown", "invalid", "not specified", "not available", "no asset tag",
    "no asset information", "to be filled by o.e.m.", "to be filled by oem",
    "filled by oem", "o.e.m.", "oem", "system product name",
    "system manufacturer", "system serial number", "system version",
    "chassis manufacture", "chassis serial number", "chassis version",
    "base board version", "asset tag", "0123456789", "123456789", "x.x.x",
    "empty",
}
HARDWARE_CHASSIS_TYPE_NAMES = {
    1: "Other", 2: "Unknown", 3: "Desktop", 4: "Low Profile Desktop",
    5: "Pizza Box", 6: "Mini Tower", 7: "Tower", 8: "Portable", 9: "Laptop",
    10: "Notebook", 11: "Hand Held", 12: "Docking Station", 13: "All in One",
    14: "Sub Notebook", 15: "Space-saving", 16: "Lunch Box",
    17: "Main System Chassis", 18: "Expansion Chassis", 19: "Sub Chassis",
    20: "Bus Expansion Chassis", 21: "Peripheral Chassis",
    22: "Storage Chassis", 23: "Rack Mount Chassis", 24: "Sealed-case PC",
    30: "Tablet", 31: "Convertible", 32: "Detachable", 35: "Mini PC",
    36: "Stick PC",
}
# Fields that change between runs without the hardware changing; excluded
# from the change fingerprint so an unchanged machine is not re-reported.
HARDWARE_VOLATILE_FIELDS = {"CollectedAt", "BatteryChargeRemainingPercent", "VisibleMemoryBytes"}
DMI_PATH = Path("/sys/class/dmi/id")
EPP_CANDIDATES = [
    ("falcon-sensor", ["falcon-sensor"]),
    ("Sophos Linux Agent", ["sophos-spl", "sav-protect"]),
    ("Microsoft Defender for Endpoint", ["mdatp"]),
    ("SentinelOne Agent", ["sentinelagent"]),
    ("Cortex XDR Agent", ["cortex-agent"]),
]


def probe_command(args, timeout=10):
    """stdout of a read-only probe, or '' when it fails or is absent."""
    try:
        cp = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=timeout)
    except Exception:
        return ""
    return (cp.stdout or "").strip() if cp.returncode == 0 else ""


def safe_inventory_text(value, limit=256):
    text = re.sub(r"[\x00-\x1F]", " ", str(value or "")).strip()
    text = re.sub(r"[\"';|&<>`]", "", text)
    text = re.sub(r"\s{2,}", " ", text)
    return text[:limit].strip()


def safe_hardware_text(value, limit=128, identifier=False):
    """Bound one DMI/sysfs string and drop placeholder text. `identifier`
    also rejects values that carry no information as an identifier (all zeroes
    or one repeated character), which is how unprogrammed serials present."""
    text = safe_inventory_text(value, limit)
    if not text or text.lower() in HARDWARE_PLACEHOLDER_VALUES:
        return ""
    if identifier:
        compact = re.sub(r"[\s\-{}]", "", text)
        if not compact or re.fullmatch(r"0+", compact):
            return ""
        if len(compact) > 1 and len(set(compact)) == 1:
            return ""
    return text


def package_version(names):
    safe = [n for n in (str(x).strip() for x in names) if SERVICE_UNIT_NAME_RE.match(n)]
    if shutil.which("dpkg-query"):
        for name in safe:
            out = probe_command(["dpkg-query", "-W", "-f=${Version}", "--", name])
            if out:
                return out
    if shutil.which("rpm"):
        for name in safe:
            out = probe_command(["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", "--", name])
            if out and "not installed" not in out.lower():
                return out
    return ""


def service_state(names):
    """systemd's is-active word for the first named unit it knows, or ''.
    is-active exits non-zero for inactive/failed units but still prints the
    state, so the exit status is deliberately ignored; 'unknown' means no such
    unit and is reported as ''."""
    if not shutil.which("systemctl"):
        return ""
    for name in (n for n in (str(x).strip() for x in names) if SERVICE_UNIT_NAME_RE.match(n)):
        try:
            # is-active prints 'inactive' for a unit that does not exist, so
            # existence comes from LoadState.
            load = subprocess.run(["systemctl", "show", "--property=LoadState", "--value", "--", name],
                                  capture_output=True, text=True, timeout=10)
            if (load.stdout or "").strip() == "not-found":
                continue
            cp = subprocess.run(["systemctl", "is-active", "--", name], capture_output=True, text=True, timeout=10)
        except Exception:
            continue
        state = (cp.stdout or "").strip()
        if state and state != "unknown":
            return state
    return ""


def read_machine_guid():
    """The systemd machine-id, lower-cased, or '' when absent or malformed. A
    value that is not 32 hex characters is rejected rather than reported as an
    identity."""
    for candidate in MACHINE_ID_PATHS:
        try:
            value = Path(candidate).read_text(encoding="ascii").strip().lower()
        except (OSError, UnicodeDecodeError):
            continue
        if MACHINE_ID_RE.match(value) and value != "0" * 32:
            return value
    return ""


def hardware_inventory_settings(cfg):
    src = cfg.get("HardwareInventory")
    if not isinstance(src, dict):
        src = {}
    return {
        "Enabled": truthy(src.get("Enabled"), False),
        "IncludeIdentifiers": truthy(src.get("IncludeIdentifiers"), True),
        "IncludeMemoryModules": truthy(src.get("IncludeMemoryModules"), True),
        "IncludeDisks": truthy(src.get("IncludeDisks"), True),
        "CollectEveryNRuns": bounded_int(src.get("CollectEveryNRuns"), 24, 1, 1000),
        "MaxItems": bounded_int(src.get("MaxItems"), 64, 1, 512),
    }


def read_dmi(name):
    try:
        return (DMI_PATH / name).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def read_hardware_cpu():
    out = {}
    try:
        model, physical_ids, core_counts, logical = "", set(), set(), 0
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if ":" not in line:
                continue
            key, _, value = line.partition(":")
            key, value = key.strip(), value.strip()
            if key == "model name":
                logical += 1
                if not model:
                    model = value
            elif key == "physical id":
                physical_ids.add(value)
            elif key == "cpu cores":
                core_counts.add(value)
        if model:
            out["ProcessorName"] = safe_hardware_text(model, 192)
        if logical:
            out["LogicalProcessors"] = logical
        if core_counts:
            try:
                out["ProcessorCores"] = int(sorted(core_counts)[0]) * max(1, len(physical_ids))
            except ValueError:
                pass
    except OSError:
        pass
    return out


def read_hardware_memory(settings):
    out = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                out["VisibleMemoryBytes"] = int(line.split()[1]) * 1024
                break
    except (OSError, ValueError, IndexError):
        pass
    if not settings.get("IncludeMemoryModules") or not shutil.which("dmidecode"):
        return out
    raw = probe_command(["dmidecode", "--type", "memory"], timeout=30)
    if not raw:
        return out
    rows, installed, current = [], 0, {}
    max_items = int(settings.get("MaxItems") or 64)
    multipliers = {"KB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3, "TB": 1024 ** 4}

    def flush(entry):
        nonlocal installed
        if not entry or not entry.get("_size_bytes"):
            return
        installed += entry["_size_bytes"]
        if len(rows) >= max_items:
            return
        row = {"CapacityBytes": entry["_size_bytes"]}
        for key in ("Slot", "Manufacturer", "PartNumber"):
            if entry.get(key):
                row[key] = entry[key]
        if entry.get("SpeedMhz"):
            row["SpeedMhz"] = entry["SpeedMhz"]
        rows.append(row)

    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("Memory Device"):
            flush(current)
            current = {}
            continue
        if ":" not in stripped:
            continue
        key, _, value = stripped.partition(":")
        key, value = key.strip(), value.strip()
        if key == "Size":
            parts = value.split()
            if len(parts) == 2 and parts[0].isdigit() and multipliers.get(parts[1].upper()):
                current["_size_bytes"] = int(parts[0]) * multipliers[parts[1].upper()]
        elif key == "Locator":
            current["Slot"] = safe_hardware_text(value, 64)
        elif key == "Manufacturer":
            current["Manufacturer"] = safe_hardware_text(value, 128)
        elif key == "Part Number":
            current["PartNumber"] = safe_hardware_text(value, 128)
        elif key in ("Speed", "Configured Memory Speed"):
            parts = value.split()
            if parts and parts[0].isdigit() and not current.get("SpeedMhz"):
                current["SpeedMhz"] = int(parts[0])
    flush(current)
    if rows:
        out["MemoryModules"] = rows
        out["MemoryModuleCount"] = len(rows)
    if installed:
        out["InstalledMemoryBytes"] = installed
    return out


def read_hardware_disks(settings):
    out = {}
    if not settings.get("IncludeDisks") or not shutil.which("lsblk"):
        return out
    include_identifiers = bool(settings.get("IncludeIdentifiers"))
    max_items = int(settings.get("MaxItems") or 64)
    raw = probe_command(["lsblk", "-J", "-d", "-b", "-o", "NAME,MODEL,SIZE,ROTA,TYPE,SERIAL,TRAN"])
    if not raw:
        return out
    try:
        devices = json.loads(raw).get("blockdevices") or []
    except (ValueError, AttributeError):
        return out
    disks, physical = [], []
    for device in devices:
        if not isinstance(device, dict) or device.get("type") != "disk":
            continue
        row = {"Model": safe_hardware_text(device.get("model"), 128)}
        transport = safe_hardware_text(device.get("tran"), 32)
        if transport:
            row["InterfaceType"] = transport.upper()
        try:
            if device.get("size") is not None:
                row["SizeBytes"] = int(device.get("size"))
        except (TypeError, ValueError):
            pass
        if include_identifiers:
            serial = safe_hardware_text(device.get("serial"), 128, identifier=True)
            if serial:
                row["SerialNumber"] = serial
        disks.append(row)
        rota = device.get("rota")
        media = "SSD" if rota in (0, False, "0") else "HDD" if rota in (1, True, "1") else ""
        entry = {"FriendlyName": safe_hardware_text(device.get("name") or device.get("model"), 128)}
        if media:
            entry["MediaType"] = media
        physical.append(entry)
    if disks:
        out["Disks"] = disks[:max_items]
        out["DiskCount"] = len(disks)
    if physical:
        out["PhysicalDisks"] = physical[:max_items]
    return out


def read_hardware_tpm():
    """TPM presence is reported absent only when the sysfs class exists and
    holds no device; an unreadable class leaves TpmPresent out, because "no TPM
    fitted" and "could not read the TPM" decide different things."""
    out = {}
    tpm_class = Path("/sys/class/tpm")
    try:
        if not tpm_class.is_dir():
            return out
        devices = sorted(p for p in tpm_class.iterdir() if p.name.startswith("tpm"))
    except OSError:
        return out
    if not devices:
        out["TpmPresent"] = False
        return out
    out["TpmPresent"] = True
    device = devices[0]
    try:
        major = (device / "tpm_version_major").read_text(encoding="utf-8").strip()
        if major == "2":
            out["TpmSpecVersion"] = "2.0"
        elif major == "1":
            out["TpmSpecVersion"] = "1.2"
    except OSError:
        if (device / "pcrs").exists():
            out["TpmSpecVersion"] = "1.2"
    try:
        description = (device / "description").read_text(encoding="utf-8").strip()
        if description:
            out["TpmManufacturer"] = safe_hardware_text(description, 64)
    except OSError:
        pass
    return out


def read_hardware_battery():
    power_supply = Path("/sys/class/power_supply")
    try:
        if not power_supply.is_dir():
            return {}
        batteries = sorted(p for p in power_supply.iterdir() if p.name.upper().startswith("BAT"))
    except OSError:
        return {}
    if not batteries:
        return {"BatteryPresent": False}
    out = {"BatteryPresent": True}
    try:
        capacity = (batteries[0] / "capacity").read_text(encoding="utf-8").strip()
        if capacity:
            out["BatteryChargeRemainingPercent"] = int(capacity)
    except (OSError, ValueError):
        pass
    return out


def collect_hardware_inventory(settings):
    if not settings or not settings.get("Enabled"):
        return None
    inv = {
        "Manufacturer": safe_hardware_text(read_dmi("sys_vendor")),
        "Model": safe_hardware_text(read_dmi("product_name")),
        "SystemFamily": safe_hardware_text(read_dmi("product_family")),
        "SystemSku": safe_hardware_text(read_dmi("product_sku")),
        "BiosVendor": safe_hardware_text(read_dmi("bios_vendor")),
        "BiosVersion": safe_hardware_text(read_dmi("bios_version")),
    }
    bios_date = safe_hardware_text(read_dmi("bios_date"), 32)
    if bios_date:
        try:
            month, day, year = bios_date.split("/")
            inv["BiosReleaseDate"] = "%04d-%02d-%02d" % (int(year), int(month), int(day))
        except ValueError:
            inv["BiosReleaseDate"] = bios_date
    chassis = safe_hardware_text(read_dmi("chassis_type"), 16)
    if chassis:
        try:
            inv["ChassisType"] = HARDWARE_CHASSIS_TYPE_NAMES.get(int(chassis), "Type %d" % int(chassis))
        except ValueError:
            pass
    if settings.get("IncludeIdentifiers"):
        inv["SerialNumber"] = (safe_hardware_text(read_dmi("product_serial"), 128, identifier=True)
                               or safe_hardware_text(read_dmi("chassis_serial"), 128, identifier=True))
        inv["AssetTag"] = safe_hardware_text(read_dmi("chassis_asset_tag"), 128, identifier=True)
        inv["SmbiosUuid"] = safe_hardware_text(read_dmi("product_uuid"), 64, identifier=True)
    inv["FirmwareBootMode"] = "UEFI" if Path("/sys/firmware/efi").exists() else "BIOS"
    for section in (read_hardware_cpu(), read_hardware_memory(settings), read_hardware_disks(settings),
                    read_hardware_tpm(), read_hardware_battery()):
        inv.update(section)
    inv["CollectedAt"] = iso_now()
    return {k: v for k, v in inv.items() if v not in ("", None)}


def hardware_inventory_fingerprint(inventory):
    if not inventory:
        return ""
    stable = {k: v for k, v in inventory.items() if k not in HARDWARE_VOLATILE_FIELDS}
    return hashlib.sha256(json.dumps(stable, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def add_hardware_inventory(cfg, logger):
    """Collect every run, report only when the hardware changed or
    CollectEveryNRuns runs have passed, so a fact that changes once a year is
    not copied into every retained summary. A state file that cannot be read
    or written means reporting every run, which is the safe direction."""
    settings = hardware_inventory_settings(cfg)
    inventory = collect_hardware_inventory(settings)
    if not inventory:
        return
    fingerprint = hardware_inventory_fingerprint(inventory)
    state_path = state_file_path(cfg, "hardware-inventory-state.json")
    previous, since_send = "", 0
    try:
        if state_path.exists():
            state = json.loads(read_private_text(state_path))
            previous = str(state.get("Fingerprint") or "")
            since_send = int(state.get("RunsSinceReport") or 0)
    except Exception as exc:
        logger.warn(f"Hardware inventory state {state_path} is unreadable ({exc}); reporting this run.")
        previous, since_send = "", 0
    changed = fingerprint != previous or not fingerprint
    if changed or since_send >= settings["CollectEveryNRuns"]:
        logger.summary["HardwareInventory"] = inventory
        logger.summary["HardwareInventoryChanged"] = changed
        logger.summary["HardwareInventoryCollectedAt"] = inventory.get("CollectedAt") or iso_now()
        since_send = 0
    else:
        since_send += 1
    try:
        tmp = state_path.with_name(state_path.name + ".tmp")
        with open_private(tmp) as handle:
            json.dump({"Fingerprint": fingerprint, "RunsSinceReport": since_send, "LastEvaluatedAt": iso_now()}, handle)
        os.replace(str(tmp), str(state_path))
        secure_chmod_file(state_path, 0o600)
    except Exception as exc:
        logger.warn(f"Could not persist {state_path} ({exc}); hardware inventory will be reported again next run.")


def collect_epp_inventory():
    name, version, pattern = "", "", ""
    for label, packages in EPP_CANDIDATES:
        found = package_version(packages)
        if found:
            name, version = label, found
            break
    if shutil.which("mdatp"):
        name = name or "Microsoft Defender for Endpoint"
        version = version or probe_command(["mdatp", "health", "--field", "app_version"])
        pattern = probe_command(["mdatp", "health", "--field", "definitions_version"])
    return {"EPPInstalled": bool(name), "EPPName": name, "EPPVersion": version, "EPPPatternVersion": pattern}


def collect_compliance_products(cfg):
    src = cfg.get("ComplianceProducts")
    if not isinstance(src, dict) or not truthy(src.get("Enabled"), False):
        return []
    rows = []
    for product in list_value(src.get("Products")):
        if not isinstance(product, dict) or product.get("Enabled") is False:
            continue
        name = str(product.get("Name") or "").strip()
        if not name:
            continue
        packages = [str(x) for x in list_value(product.get("LinuxPackageNames")) if str(x).strip()]
        services = [str(x) for x in list_value(product.get("LinuxServiceNames")) if str(x).strip()]
        version = package_version(packages) if packages else ""
        status = service_state(services) if services else ""
        rows.append({"Name": safe_inventory_text(name), "Installed": bool(version or status), "Version": version,
                     "Status": status, "MatchedDisplayName": ""})
    return rows


def software_inventory_settings(cfg):
    src = cfg.get("SoftwareInventory")
    if not isinstance(src, dict):
        src = {}
    try:
        max_items = int(src.get("MaxItems", 2000))
    except (TypeError, ValueError):
        max_items = 2000
    return {
        "Enabled": truthy(src.get("Enabled"), False),
        "MaxItems": max(1, min(10000, max_items)),
        "IncludePublisher": truthy(src.get("IncludePublisher"), True),
    }


def collect_installed_software(settings):
    """Sanitized name/version(/publisher) rows from dpkg or rpm. Uninstall
    scripts and install paths are not collected."""
    if not settings or not settings.get("Enabled"):
        return []
    if shutil.which("dpkg-query"):
        out = probe_command(["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${Maintainer}\n"], timeout=60)
    elif shutil.which("rpm"):
        out = probe_command(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"], timeout=60)
    else:
        return []
    rows = []
    for line in out.splitlines():
        parts = line.split("\t")
        if not parts or not parts[0]:
            continue
        row = {"Name": safe_inventory_text(parts[0]), "Version": safe_inventory_text(parts[1] if len(parts) > 1 else "", 128)}
        if settings.get("IncludePublisher", True):
            row["Publisher"] = safe_inventory_text(parts[2] if len(parts) > 2 else "")
        rows.append(row)
        if len(rows) >= settings["MaxItems"]:
            break
    return rows


def service_check_settings(cfg):
    src = cfg.get("ServiceChecks")
    if not isinstance(src, dict):
        src = {}
    return {
        "Enabled": truthy(src.get("Enabled"), False),
        "FailWhenMissing": truthy(src.get("FailWhenMissing"), True),
        "FailWhenNotRunning": truthy(src.get("FailWhenNotRunning"), True),
        "Checks": [c for c in list_value(src.get("Checks")) if isinstance(c, dict)],
    }


def collect_service_checks(settings):
    """One row per enabled check that names a Linux unit (LinuxServiceName or
    SystemdUnit). The generic ServiceName/Name fields are not a Linux unit, so
    a Windows-only check is skipped rather than evaluated and failed here."""
    if not settings or not settings.get("Enabled"):
        return [], {"Enabled": False, "Checked": 0, "Passed": 0, "Failed": 0, "OverallCompliant": True, "CollectedAt": iso_now()}
    rows = []
    for check in settings.get("Checks") or []:
        if check.get("Enabled") is False:
            continue
        unit = ""
        for key in ("LinuxServiceName", "SystemdUnit"):
            unit = str(check.get(key) or "").strip()
            if unit:
                break
        if not unit:
            continue
        name = safe_inventory_text(check.get("Name") or unit)
        expected = str(check.get("ExpectedStatus") or "Running").strip() or "Running"
        key = expected.lower()
        state = service_state([unit])
        exists = bool(state)
        running = state == "active"
        status = "PASS"
        if key in ("any", "report", "reportonly", "ignore"):
            status = "PASS"
        elif not exists and settings["FailWhenMissing"]:
            status = "MISSING"
        elif key in ("present", "installed", "exists"):
            status = "PASS"
        elif exists and not running and settings["FailWhenNotRunning"]:
            status = "FAIL"
        rows.append({"Check": name, "Category": "Service", "ServiceName": unit, "PlatformServiceName": unit,
                     "ExpectedStatus": expected, "ActualStatus": state or "not-found", "Running": running,
                     "Status": status, "Details": f"systemd service={unit} expected={expected} state={state or 'not-found'}",
                     "Time": iso_now()})
    failed = sum(1 for r in rows if r["Status"] in ("FAIL", "MISSING"))
    return rows, {"Enabled": True, "Checked": len(rows), "Passed": len(rows) - failed, "Failed": failed,
                  "OverallCompliant": failed == 0, "CollectedAt": iso_now()}


def collect_endpoint_facts(cfg, logger):
    summary = logger.summary
    try:
        machine = read_machine_guid()
        if machine:
            summary["MachineGuid"] = machine
        else:
            logger.warn("No valid systemd machine-id was found; this endpoint reports no MachineGuid.")
    except Exception as exc:
        logger.warn(f"Machine identity could not be read: {exc}")
    try:
        add_hardware_inventory(cfg, logger)
    except Exception as exc:
        logger.warn(f"Hardware inventory failed and was skipped: {exc}")
    try:
        epp = cfg.get("EppInventory")
        if not isinstance(epp, dict) or truthy(epp.get("Enabled"), True):
            summary.update(collect_epp_inventory())
    except Exception as exc:
        logger.warn(f"EPP inventory failed and was skipped: {exc}")
    try:
        products = collect_compliance_products(cfg)
        if products:
            summary["ComplianceProducts"] = products
    except Exception as exc:
        logger.warn(f"Compliance product detection failed and was skipped: {exc}")
    try:
        sw_settings = software_inventory_settings(cfg)
        if sw_settings["Enabled"]:
            items = collect_installed_software(sw_settings)
            summary["InstalledSoftware"] = items
            summary["InstalledSoftwareCount"] = len(items)
            summary["SoftwareInventoryCollectedAt"] = iso_now()
    except Exception as exc:
        logger.warn(f"Software inventory failed and was skipped: {exc}")
    try:
        svc_settings = service_check_settings(cfg)
        if svc_settings["Enabled"]:
            rows, svc_summary = collect_service_checks(svc_settings)
            summary["ServiceChecks"] = rows
            summary["ServiceCheckSummary"] = svc_summary
            summary["ServiceChecksCollectedAt"] = svc_summary["CollectedAt"]
    except Exception as exc:
        logger.warn(f"Service checks failed and were skipped: {exc}")


def validate_lock_path(p):
    """Reject unsafe lock path targets before flock()."""
    if not p.is_absolute():
        raise ValueError(f"LockFile must be absolute: {p}")
    secure_mkdir(p.parent, 0o700)
    if p.exists():
        st = os.lstat(str(p))
        if stat.S_ISLNK(st.st_mode):
            raise RuntimeError(f"Refusing to use symlink lock file: {p}")
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Refusing to use non-regular lock file: {p}")
        if st.st_uid != 0 and os.geteuid() == 0:
            raise RuntimeError(f"Refusing root-run lock file not owned by root: {p} uid={st.st_uid}")
        if (st.st_mode & 0o077) != 0:
            raise RuntimeError(f"Refusing lock file with group/other permissions: {p} mode={oct(st.st_mode & 0o777)}")

def acquire_lock(path):
    """Acquire a non-blocking kernel advisory lock for the updater run.

    The lock file is intentionally left in place after release. With flock(),
    deleting the lock path can create an inode replacement race where one process
    holds a lock on an unlinked file while another creates and locks a new path.
    """
    p = Path(expand_path(path))
    validate_lock_path(p)
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = None
    try:
        fd = os.open(str(p), flags, 0o600)
        os.chmod(str(p), 0o600)
        validate_lock_path(p)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, OSError) as e:
            if getattr(e, "errno", None) in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK, None):
                raise FileExistsError(f"Another endpointops run holds lock: {p}") from e
            raise
        payload = json.dumps({"pid": os.getpid(), "hostname": platform.node(), "acquired_at": iso_now()}, sort_keys=True) + "\n"
        os.ftruncate(fd, 0)
        os.write(fd, payload.encode("utf-8"))
        os.fsync(fd)
        return fd, p
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def main():
    ap=argparse.ArgumentParser(description="Linux EndpointOps")
    ap.add_argument("--config", default=DEFAULT_CONFIG_PATH)
    ap.add_argument("--check-only", action="store_true", help="Override config and run CheckOnly mode")
    ap.add_argument("--no-refresh", action="store_true", help="Do not refresh package metadata; useful for hardened CheckOnly systemd unit")
    ap.add_argument("--no-lock", action="store_true")
    args=ap.parse_args()

    # Everything needed before there is a logger to report with -- reading the
    # config and standing up StateDir/LogDir -- is guarded here rather than
    # left to raise. The run's whole alerting path (summary.json plus the run
    # log) lives under LogDir, so a failure to create it cannot be reported
    # through that path; stderr reaches the journal for the systemd unit that
    # invokes this, and EXIT_STARTUP_FAILED says the run produced no logs at
    # all, as distinct from the 99 a logged fatal error returns.
    try:
        cfg_raw, config_path = load_config(args.config)
        cfg=merge_defaults(cfg_raw)
        if args.check_only:
            cfg.setdefault("PackageUpdates", {})["Mode"] = "CheckOnly"
        if args.no_refresh:
            cfg.setdefault("PackageUpdates", {})["RefreshMetadata"] = False
        global DEFAULT_COMMAND_TIMEOUT_SECONDS
        DEFAULT_COMMAND_TIMEOUT_SECONDS = bounded_int(cfg.get("PackageUpdates", {}).get("CommandTimeoutSeconds"), 3600, 60, 86400)
        state_dir=secure_mkdir(expand_path(cfg.get("StateDir", DEFAULT_STATE_DIR)), 0o700)
        log_dir=expand_path(cfg.get("LogDir", DEFAULT_LOG_DIR))
        logger=AgentLogger(log_dir)
    except Exception as e:
        sys.stderr.write(
            f"[ERROR] Linux EndpointOps startup failed before logging was available: {type(e).__name__}: {e}\n"
            f"[ERROR] Check the config at {args.config!r} and the StateDir/LogDir paths it names. "
            f"No run log or summary.json was written for this run.\n")
        return EXIT_STARTUP_FAILED
    lock_fd=None; lock_path=None
    exit_code=0
    old_proxy_env=None
    apt_mirror_state=None
    try:
        if not truthy(cfg.get("Enabled", True), True):
            logger.info("Linux EndpointOps is disabled by top-level Enabled=false. No compliance or update actions will run.")
            logger.summary["DisabledByPolicy"] = True
            exit_code = 0
            return 0
        if os.geteuid() != 0:
            logger.warn("This updater is not running as root. Some checks/remediation/update actions may fail.")
        integrity = verify_installed_artifact(cfg)
        logger.summary["IntegrityCheck"] = integrity
        if integrity["Status"] == "Failed":
            logger.error(f"CRITICAL: installed agent script failed its startup integrity self-check ({integrity['Message']}). The file on disk may have been tampered with.")
            if integrity["Strict"]:
                logger.error("RequireInstalledArtifactSignature is set; refusing to run.")
                exit_code = EXIT_INTEGRITY_FAILED
                return EXIT_INTEGRITY_FAILED
        else:
            logger.info(f"Installed-artifact integrity: {integrity['Status']}. {integrity['Message']}")
        if not args.no_lock:
            try:
                lock_fd, lock_path=acquire_lock(cfg.get("LockFile", "/var/lib/endpointops/run.lock"))
            except FileExistsError:
                logger.error("Another endpointops run appears to be active. Exiting.")
                exit_code = 10
                return 10
        agent_update = {"Attempted": False} if args.check_only else run_agent_self_update(cfg, logger)
        if agent_update.get("Attempted"):
            logger.summary["AgentUpdate"] = agent_update
            logger.info(f"Agent self-update: {agent_update['Message']}")
        collect_endpoint_facts(cfg, logger)

        route = select_update_proxy_route(cfg, logger)
        logger.summary["UpdateProxyCache"] = route.get("Telemetry", logger.summary.get("UpdateProxyCache", {}))
        if route.get("RouteType") == "Blocked":
            exit_code = 5
            return 5
        if route.get("RouteType") == "Proxy":
            old_proxy_env = apply_update_proxy_environment(route, logger)
            apt_mirror_state = configure_apt_dnf_mirror(cfg, route, logger)
        osrel=read_os_release()
        logger.summary["OS"] = osrel
        logger.info(f"Detected OS: {osrel.get('PRETTY_NAME') or osrel.get('ID') or 'unknown'}")
        backend=select_backend(osrel, logger, cfg)
        logger.summary["PackageBackend"] = backend.name if backend else None
        logger.info(f"Selected package backend: {backend.name if backend else 'unsupported'}")
        # Compliance can install packages through the proxy as well, so the destination is checked again before it
        # starts and not only before the update phase.
        if route.get("RouteType") == "Proxy" and not revalidate_update_proxy_route(route, logger):
            exit_code=5
            return 5
        compliant=run_compliance(cfg, config_path, backend, logger)
        update_phase_ran=False
        update_phase_skip_reason=""
        if not compliant and cfg.get("Compliance",{}).get("FailRunOnComplianceInstallFailure", False):
            exit_code=20
            update_phase_skip_reason="compliance remediation failed and FailRunOnComplianceInstallFailure is set"
        elif route.get("RouteType") == "Proxy" and not revalidate_update_proxy_route(route, logger):
            exit_code=5
            update_phase_skip_reason="the update proxy route failed revalidation"
        else:
            exit_code=run_updates(cfg, backend, logger)
            update_phase_ran=True
        reboot, reason=reboot_required(logger, backend.name if backend else "unknown")
        logger.summary["RebootRequired"] = {"Required": reboot, "Reason": reason}
        logger.info(f"Reboot required: {reboot} ({reason})")
        if reboot and cfg.get("PackageUpdates",{}).get("AutoReboot", False):
            # Both branches above abandon the update phase, so nothing this run did can have created the
            # pending reboot; an existing /var/run/reboot-required is left over from earlier work. Rebooting
            # on it would take the host down while leaving the condition that stopped the run in place, so
            # the reboot waits for a run that reaches run_updates(). Reporting the state stays unconditional.
            if not update_phase_ran:
                logger.warn(f"A reboot is pending but AutoReboot is skipped: {update_phase_skip_reason}. It will be taken on a run that completes the update phase.")
                logger.summary["RebootRequired"]["AutoRebootSkipped"] = update_phase_skip_reason
            else:
                cmd=cfg.get("PackageUpdates",{}).get("RebootCommand") or ["/sbin/shutdown", "-r", "+1", "Endpoint updates require reboot"]
                run_cmd(logger, cmd, "auto-reboot")
        # Central log copy happens in finally after summary.json is finalized.
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        exit_code=99
    finally:
        try:
            restore_update_proxy_environment(old_proxy_env, logger)
        except Exception as e:
            logger.warn(f"Failed to restore proxy environment: {e}")
        try:
            restore_apt_dnf_mirror(apt_mirror_state, logger)
        except Exception as e:
            logger.warn(f"Failed to restore apt sources after cache-mirror run: {e}")
        try:
            logger.finalize(exit_code, cfg.get("WriteSummaryJson", True))
        finally:
            central=cfg.get("CentralLogDir")
            if central:
                try:
                    dest=Path(expand_path(central)) / platform.node() / logger.run_id
                    dest.mkdir(parents=True, exist_ok=True)
                    os.chmod(str(dest), 0o700)
                    for f in logger.run_dir.iterdir():
                        if f.is_file():
                            shutil.copy2(f, dest / f.name)
                            secure_chmod_file(dest / f.name, 0o600)
                    logger.info(f"Copied finalized run logs to central log folder: {dest}")
                except Exception as e:
                    logger.warn(f"Failed to copy finalized logs to central log folder: {e}")
            if lock_fd is not None:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except Exception:
                    pass
                try:
                    os.close(lock_fd)
                except Exception:
                    pass
            if lock_path is not None:
                logger.info(f"Released lock; lock file intentionally retained to avoid unlink/recreate race: {lock_path}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
