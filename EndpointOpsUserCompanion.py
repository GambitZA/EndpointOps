#!/usr/bin/env python3
"""EndpointOps cross-platform user companion."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import subprocess
import sys
import tempfile
import uuid
import webbrowser
from datetime import datetime, timezone
from pathlib import Path

VERSION = "12.26.07.0.7"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def log_dir() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Logs" / "EndpointOps"
    return Path(os.environ.get("XDG_STATE_HOME") or (Path.home() / ".local" / "state")) / "EndpointOps"


def log(message: str) -> None:
    try:
        log_dir().mkdir(parents=True, exist_ok=True)
        with (log_dir() / "EndpointOpsUserCompanion.log").open("a", encoding="utf-8") as fh:
            fh.write(f"{utc_now()} {message}\n")
    except Exception:
        pass


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def nested(obj: dict, name: str) -> dict:
    value = obj.get(name)
    return value if isinstance(value, dict) else {}


def default_queue_path() -> Path:
    if sys.platform == "darwin":
        return Path("/Library/Application Support/EndpointOpsStandard/UserPromptRequests")
    return Path("/var/lib/endpointops-standard/UserPromptRequests")


def prompt_script(config: dict, config_path: Path) -> Path:
    prompt_cfg = nested(config, "UserPrompt")
    configured = str(prompt_cfg.get("ScriptPath") or "").strip()
    if configured:
        return Path(configured)
    return config_path.parent / "EndpointOpsUserPrompt.py"


def open_prompt(config: dict, config_path: Path) -> None:
    script = prompt_script(config, config_path)
    log(f"open prompt requested script={script}")
    subprocess.Popen([sys.executable, str(script), "--config", str(config_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def write_manual_update_request(config: dict) -> Path:
    prompt_cfg = nested(config, "UserPrompt")
    queue = Path(str(prompt_cfg.get("RequestQueuePath") or default_queue_path()))
    queue.mkdir(parents=True, exist_ok=True)
    request = {
        "SchemaVersion": "1.0",
        "RequestId": str(uuid.uuid4()),
        "CreatedAt": utc_now(),
        "Source": "EndpointOpsUserCompanion",
        "CompanionVersion": VERSION,
        "ComputerName": platform.node(),
        "UserName": getpass.getuser(),
        "Platform": "macOS" if sys.platform == "darwin" else "Linux",
        "Choice": "Update",
        "DeferredUntil": "",
    }
    fd, tmp = tempfile.mkstemp(prefix="endpointops-manual-", suffix=".json", dir=str(queue))
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(request, fh, indent=2)
        fh.write("\n")
    target = queue / f"{request['CreatedAt'].replace(':', '').replace('-', '')}-{request['RequestId']}.json"
    os.replace(tmp, target)
    try:
        os.chmod(target, 0o644)
    except Exception:
        pass
    log(f"manual update request recorded queue={target}")
    return target


def build_window(config: dict, config_path: Path) -> int:
    import tkinter as tk

    tray = nested(config, "TrayCompanion")
    root = tk.Tk()
    root.title("EndpointOps")
    root.geometry("360x220")
    root.resizable(False, False)
    tk.Label(root, text="EndpointOps", font=("TkDefaultFont", 14, "bold")).pack(pady=(18, 4))
    tk.Label(root, text="Endpoint update companion", fg="#4b5563").pack(pady=(0, 14))
    frame = tk.Frame(root)
    frame.pack(fill="x", padx=22)
    if bool(tray.get("AllowUserPrompt", True)):
        tk.Button(frame, text="Open update prompt", command=lambda: open_prompt(config, config_path)).pack(fill="x", pady=4)
    if bool(tray.get("AllowManualUpdate", False)):
        tk.Button(frame, text="Run updates now", command=lambda: write_manual_update_request(config)).pack(fill="x", pady=4)
    dashboard = str(tray.get("DashboardUrl") or "").strip()
    if bool(tray.get("AllowOpenDashboard", True)) and dashboard:
        tk.Button(frame, text="Open dashboard", command=lambda: webbrowser.open(dashboard)).pack(fill="x", pady=4)
    tk.Button(frame, text="Quit", command=root.destroy).pack(fill="x", pady=(12, 4))
    log(f"companion window shown version={VERSION}")
    root.mainloop()
    log("companion window closed")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--open-prompt", action="store_true")
    args = parser.parse_args()
    config_path = Path(args.config)
    config = read_json(config_path)
    log(f"starting version={VERSION}")
    if args.open_prompt:
        open_prompt(config, config_path)
        return 0
    try:
        return build_window(config, config_path)
    except Exception as exc:
        log(f"companion UI failed: {exc}")
        if bool(nested(config, "TrayCompanion").get("AllowUserPrompt", True)):
            open_prompt(config, config_path)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
