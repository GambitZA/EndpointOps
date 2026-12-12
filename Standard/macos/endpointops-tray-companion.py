#!/usr/bin/env python3
"""EndpointOps Tray Companion for macOS (native rumps/PyObjC menu-bar app).

Runs unprivileged in the user's session. It does not install updates
directly: "Check in now" asks launchd (via osascript's "with administrator
privileges", which shows the native macOS authentication prompt) to kick
the already-installed, already-privileged
com.endpointops.standard.agent LaunchDaemon -- the same root-owned job
that already runs on its normal schedule. This script never gains
privilege itself.

Status is read from
/Library/Application Support/EndpointOpsStandard/tray-status.json, a
small world-readable file the Standard agent writes after every check-in.

Deliberately built on rumps/PyObjC (native AppKit) rather than tkinter:
the tkinter-based cross-platform companion this replaces reliably crashed
(Tcl_Panic -> SIGABRT) when launched from a LaunchAgent on this platform.
"""
from __future__ import annotations

import fcntl
import json
import os
import stat
import subprocess
import sys
import tempfile
import webbrowser
from pathlib import Path

import rumps

USER_PROMPT_SCRIPT = Path(__file__).resolve().parent / 'EndpointOpsUserPrompt.py'
AGENT_CONFIG_PATH = Path('/Library/Preferences/com.endpointops.standard.agent.json')

VERSION = '26.12.12'
STATUS_PATH = Path('/Library/Application Support/EndpointOpsStandard/tray-status.json')
LAUNCH_DAEMON_LABEL = 'com.endpointops.standard.agent'
# Everything this companion writes lives in a directory only this user owns, never a fixed name in the shared temp directory.
def _private_runtime_dir() -> Path:
    candidates = []
    xdg = os.environ.get('XDG_RUNTIME_DIR')
    if xdg:
        candidates.append(Path(xdg))
    try:
        candidates.append(Path.home() / 'Library' / 'Caches')
    except Exception:
        pass
    # Last resort: a per-uid subdirectory of the shared temp dir.
    candidates.append(Path(tempfile.gettempdir()) / f'endpointops-{os.getuid()}')
    for base in candidates:
        try:
            target = base / 'endpointops-tray'
            target.mkdir(parents=True, exist_ok=True)
            info = os.lstat(str(target))
            # mkdir(exist_ok=True) succeeds on a symlink to a directory, so refuse
            # a symlink, and refuse a directory owned by anyone but us.
            if stat.S_ISLNK(info.st_mode) or info.st_uid != os.getuid():
                continue
            os.chmod(target, 0o700)
            return target
        except Exception:
            continue
    raise RuntimeError('No writable private runtime directory is available for the tray companion.')


def _open_private_file(path: Path):
    """Open for writing without following a symlink and without inheriting a
    permissive mode. The containing directory is already private; O_NOFOLLOW is
    belt and braces for the case where it somehow is not."""
    flags = os.O_CREAT | os.O_TRUNC | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0)
    return os.fdopen(os.open(str(path), flags, 0o600), 'w', encoding='utf-8')

LOCK_PATH = _private_runtime_dir() / 'endpointops-tray-companion.lock'

TITLE_BY_STATE = {
    'Failed': 'EndpointOps ⚠',
    'Success': 'EndpointOps ✓',
    'Default': 'EndpointOps',
}


def acquire_single_instance_lock():
    handle = _open_private_file(LOCK_PATH)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print('Another EndpointOps Tray Companion instance is already running for this user.')
        sys.exit(0)
    return handle  # keep a reference so the lock is held for the process lifetime


# Returns None when the status could not be read at all (missing, unreadable or unparseable), which differs from a status that reports nothing.
def read_status():
    try:
        parsed = json.loads(STATUS_PATH.read_text(encoding='utf-8'))
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


# One place that decides an Allow* flag. A status that could not be read denies everything.
def tray_flag_allowed(tray_cfg, status_ok, *names, default=False):
    if not status_ok:
        return False
    for name in names:
        if name in tray_cfg:
            return bool(tray_cfg.get(name))
    return bool(default)


def status_text(status: dict) -> str:
    result = str(status.get('LastResult') or '')
    if result == 'Success':
        return 'Last check-in completed successfully'
    if result == 'Failed':
        return 'Last check-in failed'
    return 'No recent status'


def open_recent_log():
    try:
        proc = subprocess.run(
            ['log', 'show', '--predicate', f'subsystem == "{LAUNCH_DAEMON_LABEL}" OR process == "python3"',
             '--last', '2h', '--style', 'compact'],
            capture_output=True, text=True, timeout=20,
        )
        text = proc.stdout or proc.stderr or 'No log output was available.'
    except Exception as exc:
        text = f'Could not read the unified log: {exc}'
    tmp = _private_runtime_dir() / 'endpointops-standard-agent-log.txt'
    with _open_private_file(tmp) as handle:
        handle.write(text)
    try:
        subprocess.Popen(['open', str(tmp)])
    except Exception:
        pass


def request_admin_checkin() -> tuple[bool, str]:
    script = f'do shell script "launchctl kickstart -k system/{LAUNCH_DAEMON_LABEL}" with administrator privileges'
    try:
        proc = subprocess.run(['osascript', '-e', script], capture_output=True, text=True, timeout=60)
        if proc.returncode == 0:
            return True, 'Check-in requested.'
        return False, proc.stderr.strip() or 'The administrator prompt was cancelled.'
    except Exception as exc:
        return False, str(exc)


class EndpointOpsTrayApp(rumps.App):
    def __init__(self):
        super().__init__(TITLE_BY_STATE['Default'], quit_button=None)
        self.menu = [
            rumps.MenuItem('EndpointOps', callback=None),
            None,
            rumps.MenuItem('Status: loading...', callback=None),
            rumps.MenuItem('Last check-in: --', callback=None),
            rumps.MenuItem('Agent build: --', callback=None),
            None,
        ]
        self._checkin_item = None
        self._prompt_item = None
        self._log_item = None
        self._dashboard_item = None
        self._about_item = None
        self._unavailable_item = None
        self.refresh(None)
        refresh_seconds = 60
        try:
            status = read_status() or {}
            tray_cfg = status.get('TrayCompanion') or {}
            refresh_seconds = max(15, int(tray_cfg.get('RefreshSeconds') or 60))
        except Exception:
            pass
        self.timer = rumps.Timer(self.refresh, refresh_seconds)
        self.timer.start()

    def refresh(self, _sender):
        status = read_status()
        status_ok = status is not None
        status = status or {}
        tray_cfg = status.get('TrayCompanion') or {}
        result = str(status.get('LastResult') or '')
        self.title = TITLE_BY_STATE.get(result, TITLE_BY_STATE['Default'])

        self.menu['Status: loading...'].title = f'Status: {status_text(status)}'
        self.menu['Last check-in: --'].title = f"Last check-in: {status.get('LastCheckInAt') or 'Not recorded'}"
        self.menu['Agent build: --'].title = f"Agent build: {status.get('AgentVersion') or 'Unknown'}"

        # An unreadable status denies all four actions.
        if self._checkin_item is None and tray_flag_allowed(tray_cfg, status_ok, 'AllowManualUpdate', 'AllowStandardUsersToRequestUpdate', default=True):
            self._checkin_item = rumps.MenuItem('Check in now', callback=lambda sender: self._on_check_in_now(tray_cfg))
            self.menu.add(self._checkin_item)
        if self._prompt_item is None and tray_flag_allowed(tray_cfg, status_ok, 'AllowUserPrompt', default=True):
            self._prompt_item = rumps.MenuItem('Open update prompt', callback=lambda sender: self._on_open_update_prompt())
            self.menu.add(self._prompt_item)
        if self._log_item is None and tray_flag_allowed(tray_cfg, status_ok, 'AllowOpenLogs', default=True):
            self._log_item = rumps.MenuItem('Open recent log', callback=lambda sender: open_recent_log())
            self.menu.add(self._log_item)
        dashboard_url = str(tray_cfg.get('DashboardUrl') or '')
        if self._dashboard_item is None and tray_flag_allowed(tray_cfg, status_ok, 'AllowOpenDashboard', default=False) and dashboard_url:
            self._dashboard_item = rumps.MenuItem('Open dashboard', callback=lambda sender: webbrowser.open(dashboard_url))
            self.menu.add(self._dashboard_item)
        # Say why the actions are absent rather than showing an empty menu.
        if self._unavailable_item is None and not status_ok:
            self._unavailable_item = rumps.MenuItem('Actions unavailable: agent status could not be read', callback=None)
            self.menu.add(self._unavailable_item)

        if self._about_item is None:
            self.menu.add(None)
            self._about_item = rumps.MenuItem(f'About EndpointOps Tray Companion v{VERSION}', callback=self._on_about)
            self.menu.add(self._about_item)
            self.menu.add(rumps.MenuItem('Exit', callback=lambda sender: rumps.quit_application()))

    def _on_check_in_now(self, tray_cfg: dict):
        if bool(tray_cfg.get('RequireConfirmation', True)):
            response = rumps.alert(
                title='EndpointOps',
                message='Check in with the EndpointOps server now? This will run the Standard agent immediately and may prompt for an administrator password.',
                ok='Check in', cancel='Cancel',
            )
            if response != 1:
                return
        ok, message = request_admin_checkin()
        rumps.notification('EndpointOps', 'Check-in', message if ok else f'Check-in failed: {message}')

    def _on_open_update_prompt(self):
        if not USER_PROMPT_SCRIPT.exists():
            rumps.alert(title='EndpointOps', message=f'Update prompt script not found: {USER_PROMPT_SCRIPT}', ok='OK')
            return
        try:
            subprocess.Popen([sys.executable, str(USER_PROMPT_SCRIPT), '--config', str(AGENT_CONFIG_PATH)])
        except Exception as exc:
            rumps.alert(title='EndpointOps', message=f'Could not open the update prompt: {exc}', ok='OK')

    def _on_about(self, _sender):
        status = read_status() or {}
        agent_version = status.get('AgentVersion') or 'not yet reported'
        rumps.alert(
            title=f'About EndpointOps Tray Companion v{VERSION}',
            message=f'Local Standard agent build: {agent_version}\nRuns in the user session and does not perform privileged updates directly.',
            ok='OK',
        )


def main() -> int:
    lock_handle = acquire_single_instance_lock()  # noqa: F841 (kept alive for process lifetime)
    EndpointOpsTrayApp().run()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
