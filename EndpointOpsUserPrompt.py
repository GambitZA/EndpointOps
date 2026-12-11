#!/usr/bin/env python3
"""EndpointOps cross-platform user update prompt."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

VERSION = "12.26.07.0.7"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def local_state_dir() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Logs" / "EndpointOps"
    return Path(os.environ.get("XDG_STATE_HOME") or (Path.home() / ".local" / "state")) / "EndpointOps"


def log(message: str) -> None:
    try:
        local_state_dir().mkdir(parents=True, exist_ok=True)
        with (local_state_dir() / "EndpointOpsUserPrompt.log").open("a", encoding="utf-8") as fh:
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


def safe_text(value: object, fallback: str = "") -> str:
    text = str(value or fallback).replace("\x00", "").strip()
    return text or fallback


def prompt_message(config: dict) -> str:
    prompt_cfg = nested(config, "UserPrompt")
    return safe_text(
        prompt_cfg.get("Message"),
        "EndpointOps is ready to run approved endpoint updates. Choose when updates should start.",
    )


def postpone_minutes(config: dict) -> int:
    prompt_cfg = nested(config, "UserPrompt")
    try:
        value = int(prompt_cfg.get("PostponeMinutes") or 240)
    except Exception:
        value = 240
    return max(5, min(value, 10080))


def parse_deferred(value: str) -> str:
    text = safe_text(value)
    if not text:
        return ""
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(text, fmt)
            return dt.astimezone().isoformat()
        except Exception:
            pass
    return ""


def ask_datetime(config: dict) -> str:
    default_value = (datetime.now() + timedelta(minutes=postpone_minutes(config))).strftime("%Y-%m-%d %H:%M")
    title = "EndpointOps Updates"
    if sys.platform == "darwin" and shutil.which("osascript"):
        script = (
            f'display dialog "Enter a local date and time." default answer "{default_value}" '
            f'with title "{title}" buttons {{"Cancel", "OK"}} default button "OK"'
        )
        proc = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=120)
        if proc.returncode == 0 and "text returned:" in proc.stdout:
            return parse_deferred(proc.stdout.split("text returned:", 1)[1].strip())
    if shutil.which("zenity") and os.environ.get("DISPLAY"):
        proc = subprocess.run(
            ["zenity", "--entry", "--title", title, "--text", "Enter local date and time.", "--entry-text", default_value],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if proc.returncode == 0:
            return parse_deferred(proc.stdout.strip())
    try:
        import tkinter.simpledialog as simpledialog
        import tkinter as tk

        root = tk.Tk()
        root.withdraw()
        value = simpledialog.askstring(title, "Enter local date and time.", initialvalue=default_value)
        root.destroy()
        return parse_deferred(value or "")
    except Exception as exc:
        log(f"datetime picker unavailable: {exc}")
    return ""


def choose_macos(config: dict) -> str:
    script = (
        f'display dialog "{prompt_message(config)}" with title "EndpointOps Updates" '
        'buttons {"Postpone", "Pick Date and Time", "Update"} default button "Update" cancel button "Postpone"'
    )
    proc = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=300)
    output = proc.stdout.strip()
    if "button returned:" in output:
        return output.split("button returned:", 1)[1].strip()
    return "Postpone" if proc.returncode else ""


def choose_linux(config: dict) -> str:
    if shutil.which("zenity") and os.environ.get("DISPLAY"):
        proc = subprocess.run(
            [
                "zenity",
                "--list",
                "--title",
                "EndpointOps Updates",
                "--text",
                prompt_message(config),
                "--column",
                "Action",
                "Update",
                "Postpone",
                "Pick Date and Time",
            ],
            capture_output=True,
            text=True,
            timeout=300,
        )
        return proc.stdout.strip() if proc.returncode == 0 else "Postpone"
    if shutil.which("kdialog") and os.environ.get("DISPLAY"):
        proc = subprocess.run(
            [
                "kdialog",
                "--title",
                "EndpointOps Updates",
                "--radiolist",
                prompt_message(config),
                "Update",
                "Update",
                "on",
                "Postpone",
                "Postpone",
                "off",
                "Pick Date and Time",
                "Pick Date and Time",
                "off",
            ],
            capture_output=True,
            text=True,
            timeout=300,
        )
        return proc.stdout.strip() if proc.returncode == 0 else "Postpone"
    return choose_tk(config)


def choose_tk(config: dict) -> str:
    import tkinter as tk

    choice = {"value": "Postpone"}
    root = tk.Tk()
    root.title("EndpointOps Updates")
    root.geometry("420x180")
    root.resizable(False, False)
    label = tk.Label(root, text=prompt_message(config), wraplength=380, justify="left")
    label.pack(padx=18, pady=(18, 12), anchor="w")
    buttons = tk.Frame(root)
    buttons.pack(padx=18, pady=10, fill="x")
    for text in ("Update", "Postpone", "Pick Date and Time"):
        tk.Button(buttons, text=text, command=lambda value=text: (choice.update(value=value), root.destroy())).pack(
            side="left", expand=True, fill="x", padx=4
        )
    root.mainloop()
    return choice["value"]


def normalize_choice(raw: str) -> tuple[str, str]:
    value = safe_text(raw).lower()
    if value.startswith("update"):
        return "Update", ""
    if value.startswith("pick"):
        return "PickDateTime", ""
    return "Postpone", ""


def write_request(config: dict, choice: str, deferred_until: str = "") -> Path:
    prompt_cfg = nested(config, "UserPrompt")
    queue = Path(safe_text(prompt_cfg.get("RequestQueuePath"), str(default_queue_path())))
    queue.mkdir(parents=True, exist_ok=True)
    if choice == "Postpone" and not deferred_until:
        deferred_until = (datetime.now(timezone.utc) + timedelta(minutes=postpone_minutes(config))).isoformat().replace("+00:00", "Z")
    request = {
        # Must match the version-shaped pattern EndpointOps.ps1 validates against
        # (e.g. "12.26.07.0.7").
        "SchemaVersion": VERSION,
        "RequestId": str(uuid.uuid4()),
        "CreatedAt": utc_now(),
        "Source": "EndpointOpsUserPrompt",
        "PromptVersion": VERSION,
        "ComputerName": platform.node(),
        "UserName": getpass.getuser(),
        "Platform": "macOS" if sys.platform == "darwin" else "Linux",
        "Choice": choice,
        "DeferredUntil": deferred_until,
    }
    fd, tmp = tempfile.mkstemp(prefix="endpointops-prompt-", suffix=".json", dir=str(queue))
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(request, fh, indent=2)
        fh.write("\n")
    target = queue / f"{request['CreatedAt'].replace(':', '').replace('-', '')}-{request['RequestId']}.json"
    os.replace(tmp, target)
    try:
        os.chmod(target, 0o644)
    except Exception:
        pass
    log(f"recorded prompt choice={choice} queue={target}")
    return target


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="")
    parser.add_argument("--choice", default="")
    parser.add_argument("--smoke-test", action="store_true")
    args = parser.parse_args()
    config = read_json(Path(args.config)) if args.config else {}
    log(f"starting version={VERSION}")
    raw_choice = args.choice or ("Postpone" if args.smoke_test else "")
    if not raw_choice:
        try:
            raw_choice = choose_macos(config) if sys.platform == "darwin" else choose_linux(config)
        except Exception as exc:
            log(f"prompt display failed: {exc}")
            return 2
    choice, deferred = normalize_choice(raw_choice)
    if choice == "PickDateTime":
        deferred = ask_datetime(config) or (
            datetime.now(timezone.utc) + timedelta(minutes=postpone_minutes(config))
        ).isoformat().replace("+00:00", "Z")
    write_request(config, choice, deferred)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
