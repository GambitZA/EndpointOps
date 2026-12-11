#!/usr/bin/env python3
"""EndpointOps Tray Companion for Linux (native GTK + AppIndicator3).

Runs unprivileged in the user's desktop session. It does not install updates
directly: "Check in now" asks systemd (via pkexec, which shows a native
authentication prompt) to start the already-installed, already-privileged
endpointops-standard-agent.service -- the same root-owned unit that already
runs on its normal timer. This script never gains privilege itself.

Status is read from /var/lib/endpointops-standard/tray-status.json, a small
world-readable file the Standard agent writes after every check-in.
"""
from __future__ import annotations

import fcntl
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import webbrowser
from datetime import datetime
from pathlib import Path

USER_PROMPT_SCRIPT = Path(__file__).resolve().parent / 'EndpointOpsUserPrompt.py'
AGENT_CONFIG_PATH = Path('/etc/endpointops-standard/agent-config.json')

import gi
gi.require_version('Gtk', '3.0')
try:
    gi.require_version('AyatanaAppIndicator3', '0.1')
    from gi.repository import AyatanaAppIndicator3 as AppIndicator3
except (ValueError, ImportError):
    gi.require_version('AppIndicator3', '0.1')
    from gi.repository import AppIndicator3
from gi.repository import GLib, Gtk

VERSION = '26.12.11'
STATUS_PATH = Path('/var/lib/endpointops-standard/tray-status.json')
SERVICE_UNIT = 'endpointops-standard-agent.service'
# Everything this companion writes lives in a directory only this user owns. Prefers XDG_RUNTIME_DIR (per-user, 0700), then ~/.cache.
def _private_runtime_dir() -> Path:
    candidates = []
    xdg = os.environ.get('XDG_RUNTIME_DIR')
    if xdg:
        candidates.append(Path(xdg))
    try:
        candidates.append(Path.home() / '.cache')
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

ICON_BY_STATE = {
    'Running': 'view-refresh',
    'Attention': 'dialog-warning',
    'Error': 'dialog-error',
    'Success': 'emblem-ok',
    'Default': 'network-idle',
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


# The agent records RebootRequired each check-in and nothing clears it until the
# next one, so after the user restarts the file still says "pending". The flag
# therefore only counts when the file was written after the machine last booted.
# Anything missing, malformed or not exactly True/known resolves to False: an
# unknown state must never put a warning in front of the user.
def boot_epoch():
    try:
        with open('/proc/uptime', encoding='ascii') as handle:
            return time.time() - float(handle.read().split()[0])
    except Exception:
        return None


def parse_utc_epoch(value):
    try:
        text = str(value or '').strip()
        if text.endswith('Z'):
            text = text[:-1] + '+00:00'
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            return None
        return parsed.timestamp()
    except Exception:
        return None


def reboot_pending_now(status, booted_at=None):
    try:
        if not isinstance(status, dict) or status.get('RebootRequired') is not True:
            return False
        written = parse_utc_epoch(status.get('GeneratedAt'))
        booted = boot_epoch() if booted_at is None else booted_at
        if written is None or booted is None:
            return False
        return written > booted
    except Exception:
        return False


# One notice when the pending state is first seen, then a reminder only after
# this long; the state ending resets it. The tray only ever tells the user and
# never restarts anything.
REBOOT_REMINDER_SECONDS = 4 * 3600
REBOOT_NOTICE_TITLE = 'EndpointOps: restart needed'
REBOOT_NOTICE_BODY = 'This computer needs to restart to finish installing updates. Please save your work and restart when it suits you.'


def reboot_notice_due(enabled, pending, last_shown, now, reminder_seconds=REBOOT_REMINDER_SECONDS):
    if not enabled or not pending:
        return False
    if last_shown is None:
        return True
    return (now - last_shown) >= reminder_seconds


def send_desktop_notice(title, body):
    # Best effort and non-modal: libnotify's notify-send is not on every desktop,
    # and a missing or failing notifier must never raise into the tray.
    try:
        exe = shutil.which('notify-send')
        if exe:
            subprocess.Popen([exe, '--app-name=EndpointOps', '--urgency=normal',
                              '--icon=dialog-warning', title, body],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
    except Exception:
        pass
    return False


def status_text(status: dict) -> str:
    result = str(status.get('LastResult') or '')
    if result == 'Success':
        return 'Last check-in completed successfully'
    if result == 'Failed':
        return 'Last check-in failed'
    return 'No recent status'


def icon_state_for(status: dict) -> str:
    result = str(status.get('LastResult') or '')
    if result == 'Failed':
        return 'Error'
    if result == 'Success':
        return 'Success'
    return 'Default'


def open_recent_log():
    try:
        proc = subprocess.run(
            ['journalctl', '-u', SERVICE_UNIT, '-n', '300', '--no-pager'],
            capture_output=True, text=True, timeout=15,
        )
        text = proc.stdout or proc.stderr or 'No log output was available.'
    except Exception as exc:
        text = f'Could not read the journal for {SERVICE_UNIT}: {exc}'
    tmp = _private_runtime_dir() / 'endpointops-standard-agent-log.txt'
    with _open_private_file(tmp) as handle:
        handle.write(text)
    try:
        subprocess.Popen(['xdg-open', str(tmp)])
    except Exception:
        pass


class TrayApp:
    def __init__(self):
        self.indicator = AppIndicator3.Indicator.new(
            'endpointops-tray-companion', ICON_BY_STATE['Default'],
            AppIndicator3.IndicatorCategory.APPLICATION_STATUS,
        )
        self.indicator.set_status(AppIndicator3.IndicatorStatus.ACTIVE)
        self.menu = Gtk.Menu()
        self.indicator.set_menu(self.menu)
        self._reboot_last_shown = None
        self.refresh_menu()
        refresh_seconds = 60
        try:
            status = read_status() or {}
            tray_cfg = status.get('TrayCompanion') or {}
            refresh_seconds = max(15, int(tray_cfg.get('RefreshSeconds') or 60))
        except Exception:
            pass
        GLib.timeout_add_seconds(refresh_seconds, self._on_timer)

    def _on_timer(self):
        self.refresh_menu()
        return True

    def refresh_menu(self):
        for child in self.menu.get_children():
            self.menu.remove(child)
        status = read_status()
        status_ok = status is not None
        status = status or {}
        tray_cfg = status.get('TrayCompanion') or {}

        reboot_pending = reboot_pending_now(status)
        icon_state = icon_state_for(status)
        if reboot_pending and icon_state in ('Default', 'Success'):
            icon_state = 'Attention'
        self.indicator.set_icon_full(ICON_BY_STATE.get(icon_state, ICON_BY_STATE['Default']), 'EndpointOps')
        self._maybe_notify_reboot(status_ok, tray_cfg, reboot_pending)

        self._add_disabled_item('EndpointOps')
        self.menu.append(Gtk.SeparatorMenuItem())
        self._add_disabled_item(f'Status: {status_text(status)}')
        if reboot_pending:
            self._add_disabled_item('Restart needed to finish installing updates')
        last_checkin = status.get('LastCheckInAt') or 'Not recorded'
        self._add_disabled_item(f'Last check-in: {last_checkin}')
        agent_version = status.get('AgentVersion') or 'Unknown'
        self._add_disabled_item(f'Agent build: {agent_version}')
        self.menu.append(Gtk.SeparatorMenuItem())

        # An unreadable status denies all four actions.
        if tray_flag_allowed(tray_cfg, status_ok, 'AllowManualUpdate', 'AllowStandardUsersToRequestUpdate', default=True):
            item = Gtk.MenuItem(label='Check in now')
            item.connect('activate', self._on_check_in_now, tray_cfg)
            self.menu.append(item)

        if tray_flag_allowed(tray_cfg, status_ok, 'AllowUserPrompt', default=True):
            item = Gtk.MenuItem(label='Open update prompt')
            item.connect('activate', lambda *_: self._on_open_update_prompt())
            self.menu.append(item)

        if tray_flag_allowed(tray_cfg, status_ok, 'AllowOpenLogs', default=True):
            item = Gtk.MenuItem(label='Open recent log')
            item.connect('activate', lambda *_: open_recent_log())
            self.menu.append(item)

        dashboard_url = str(tray_cfg.get('DashboardUrl') or '')
        if tray_flag_allowed(tray_cfg, status_ok, 'AllowOpenDashboard', default=False) and dashboard_url:
            item = Gtk.MenuItem(label='Open dashboard')
            item.connect('activate', lambda *_: webbrowser.open(dashboard_url))
            self.menu.append(item)

        # Say why the actions are absent rather than showing an empty menu.
        if not status_ok:
            unavailable = Gtk.MenuItem(label='Actions unavailable: agent status could not be read')
            unavailable.set_sensitive(False)
            self.menu.append(unavailable)

        self.menu.append(Gtk.SeparatorMenuItem())
        about_item = Gtk.MenuItem(label=f'About EndpointOps Tray Companion v{VERSION}')
        about_item.connect('activate', self._on_about, status)
        self.menu.append(about_item)
        quit_item = Gtk.MenuItem(label='Exit')
        quit_item.connect('activate', lambda *_: Gtk.main_quit())
        self.menu.append(quit_item)
        self.menu.show_all()

    def _maybe_notify_reboot(self, status_ok, tray_cfg, pending):
        if not pending:
            self._reboot_last_shown = None
            return
        enabled = bool(status_ok and tray_cfg.get('ShowRebootWarning', True))
        now = time.monotonic()
        if reboot_notice_due(enabled, pending, self._reboot_last_shown, now):
            send_desktop_notice(REBOOT_NOTICE_TITLE, REBOOT_NOTICE_BODY)
            self._reboot_last_shown = now

    def _add_disabled_item(self, text: str):
        item = Gtk.MenuItem(label=text)
        item.set_sensitive(False)
        self.menu.append(item)

    def _on_check_in_now(self, _widget, tray_cfg: dict):
        if bool(tray_cfg.get('RequireConfirmation', True)):
            dialog = Gtk.MessageDialog(
                transient_for=None, flags=0, message_type=Gtk.MessageType.QUESTION,
                buttons=Gtk.ButtonsType.OK_CANCEL,
                text='Check in with the EndpointOps server now? This will run the Standard agent immediately (may require an administrator password).',
            )
            response = dialog.run()
            dialog.destroy()
            if response != Gtk.ResponseType.OK:
                return
        try:
            subprocess.Popen(['pkexec', 'systemctl', 'start', SERVICE_UNIT])
            self._show_message('EndpointOps', 'Check-in requested. You may be prompted for an administrator password.')
        except Exception as exc:
            self._show_message('EndpointOps', f'Could not start the check-in: {exc}', error=True)

    def _on_open_update_prompt(self):
        if not USER_PROMPT_SCRIPT.exists():
            self._show_message('EndpointOps', f'Update prompt script not found: {USER_PROMPT_SCRIPT}', error=True)
            return
        try:
            subprocess.Popen([sys.executable, str(USER_PROMPT_SCRIPT), '--config', str(AGENT_CONFIG_PATH)])
        except Exception as exc:
            self._show_message('EndpointOps', f'Could not open the update prompt: {exc}', error=True)

    def _on_about(self, _widget, status: dict):
        agent_version = status.get('AgentVersion') or 'not yet reported'
        body = (
            f'EndpointOps Tray Companion v{VERSION}\n'
            f'Local Standard agent build: {agent_version}\n'
            'Runs in the user session and does not perform privileged updates directly.'
        )
        self._show_message('About EndpointOps', body)

    def _show_message(self, title: str, body: str, error: bool = False):
        dialog = Gtk.MessageDialog(
            transient_for=None, flags=0,
            message_type=Gtk.MessageType.ERROR if error else Gtk.MessageType.INFO,
            buttons=Gtk.ButtonsType.OK, text=title,
        )
        dialog.format_secondary_text(body)
        dialog.run()
        dialog.destroy()


def main() -> int:
    lock_handle = acquire_single_instance_lock()  # noqa: F841 (kept alive for process lifetime)
    TrayApp()
    Gtk.main()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
