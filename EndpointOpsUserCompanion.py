#!/usr/bin/env python3
"""EndpointOps cross-platform user companion."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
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
