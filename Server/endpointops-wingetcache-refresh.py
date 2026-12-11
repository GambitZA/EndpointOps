#!/usr/bin/env python3
"""Periodic auto-fetch job for cached WinGet prerequisite artifacts.

Runs unattended on a timer (endpointops-wingetcache-refresh.timer/.service).
It is the ONLY place in this codebase that reaches out to the internet on
its own schedule -- everywhere else, artifacts arrive via an admin upload or
an agent pull. Because of that, this script does the least
possible with what it fetches:

1. Download the latest Microsoft.DesktopAppInstaller msixbundle, VCLibs, and
   UI.Xaml packages from Microsoft's official winget-cli release assets.
2. Stage them under WinGetCache.*Path and record the new candidate version
   in WinGetCache.Version.

That's it -- this script does NOT verify Microsoft's Authenticode signature
and does NOT sign anything with this platform's own trust key.
osslsigncode on Linux cannot reliably validate these MSIX/APPX signatures
(it trips on an unhandled critical certificate extension in Microsoft's
chain and doesn't apply Authenticode's timestamp-based grace period for the
short-lived leaf certificate), so a false pass there would be worse
than no automated check at all.

Instead, verification AND signing both happen in the vendor's signing step,
which must run on Windows: it uses PowerShell's native
Get-AuthenticodeSignature to confirm the file is validly Microsoft-signed
before producing this platform's own .manifest.json/.manifest.sig. Nothing
staged by this script is servable to agents until that step has run --
WinGetCache.RequireSignedArtifacts (default true) enforces that.

This script never raises the server's own trust level on its own; it only
downloads candidates for a human to verify and sign.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

WINGET_CLI_RELEASES_API = "https://api.github.com/repos/microsoft/winget-cli/releases/latest"
DEFAULT_CONFIG_PATH = Path("/etc/endpointops/EndpointOps.config.json")
DEFAULT_LOG_PATH = Path("/var/log/endpointops-app/wingetcache-refresh.log")

VCLIBS_URL = "https://aka.ms/Microsoft.VCLibs.x64.14.00.Desktop.appx"
UIXAML_URL = "https://github.com/microsoft/microsoft-ui-xaml/releases/download/v2.8.6/Microsoft.UI.Xaml.2.8.x64.appx"
# The Win32 VC++ Redistributable that winget.exe links against at runtime; the
# permalink always resolves to Microsoft's current release build.
VCREDIST_URL = "https://aka.ms/vs/17/release/vc_redist.x64.exe"


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def log(path: Path, message: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(f"{now_iso()} {message}\n")
    print(message)


def load_config(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Config not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def save_config(path: Path, config: Dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(config, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def http_get_json(url: str) -> Dict[str, Any]:
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "endpointops-wingetcache-refresh"})
    with urllib.request.urlopen(request, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def download_file(url: str, destination: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "endpointops-wingetcache-refresh"})
    with urllib.request.urlopen(request, timeout=120) as resp, destination.open("wb") as fh:
        shutil.copyfileobj(resp, fh)


def find_msix_bundle_asset(release: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    for asset in release.get("assets") or []:
        name = str(asset.get("name") or "")
        if name.endswith(".msixbundle") and "DesktopAppInstaller" in name:
            return asset
    return None


def refresh_component(name: str, url: str, destination: Path, log_path: Path) -> bool:
    with tempfile.TemporaryDirectory(prefix="wingetcache-refresh-") as tmpdir:
        staged = Path(tmpdir) / destination.name
        try:
            download_file(url, staged)
        except Exception as exc:
            log(log_path, f"FAILED to download {name} from {url}: {exc}")
            return False
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        shutil.move(str(staged), str(destination))
        log(log_path, f"Staged {name} at {destination}. NOT yet verified or signed -- run Sign-WinGetCacheArtifact.py on Windows before this can be served to agents.")
        return True


def main(argv) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH), help="Path to EndpointOps.config.json")
    parser.add_argument("--log", default=str(DEFAULT_LOG_PATH), help="Path to this job's own log file")
    args = parser.parse_args(argv)

    config_path = Path(args.config).expanduser()
    log_path = Path(args.log).expanduser()

    config = load_config(config_path)
    wgcache = config.setdefault("WinGetCache", {})
    if not bool(wgcache.get("Enabled", False)):
        log(log_path, "WinGetCache.Enabled=false. Refresh skipped.")
        return 0

    bundle_path_str = str(wgcache.get("MsixBundlePath") or "")
    vclibs_path_str = str(wgcache.get("VCLibsPath") or "")
    uixaml_path_str = str(wgcache.get("UiXamlPath") or "")
    vcredist_path_str = str(wgcache.get("VCRedistPath") or "")
    if not bundle_path_str or not vclibs_path_str or not uixaml_path_str or not vcredist_path_str:
        log(log_path, "WinGetCache component paths are not fully configured. Refresh skipped.")
        return 1
    bundle_path = Path(bundle_path_str)
    vclibs_path = Path(vclibs_path_str)
    uixaml_path = Path(uixaml_path_str)
    vcredist_path = Path(vcredist_path_str)

    try:
        release = http_get_json(WINGET_CLI_RELEASES_API)
    except Exception as exc:
        log(log_path, f"FAILED to query winget-cli releases API: {exc}")
        return 1

    asset = find_msix_bundle_asset(release)
    if not asset:
        log(log_path, "No DesktopAppInstaller msixbundle asset found in the latest winget-cli release. Refresh skipped.")
        return 1

    latest_version = str(release.get("tag_name") or "").lstrip("v") or "unknown"
    bundle_ok = refresh_component("MsixBundle", str(asset.get("browser_download_url")), bundle_path, log_path)
    vclibs_ok = refresh_component("VCLibs", VCLIBS_URL, vclibs_path, log_path)
    uixaml_ok = refresh_component("UiXaml", UIXAML_URL, uixaml_path, log_path)
    vcredist_ok = refresh_component("VCRedist", VCREDIST_URL, vcredist_path, log_path)

    if not bundle_ok:
        log(log_path, "MsixBundle refresh failed; WinGetCache.Version was not advanced.")
        return 1

    if vclibs_ok and uixaml_ok and vcredist_ok:
        wgcache["Version"] = latest_version
        save_config(config_path, config)
        log(log_path, f"Refresh complete. Staged candidate version {latest_version}. Run Sign-WinGetCacheArtifact.py for each staged component before enabling agent delivery.")
    else:
        log(log_path, "Bundle staged, but one or more dependency packages failed to download; WinGetCache.Version was not advanced.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
