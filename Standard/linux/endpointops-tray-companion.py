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
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from datetime import datetime, timezone
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import quote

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
from gi.repository import Gdk, GLib, Gtk

VERSION = '26.12.22'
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

CARD_WRAP_WIDTH = 56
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


# ---- Status card model: identical in the Linux and macOS companions; the Windows tray mirrors the same wording. ----
CHECK_IN_CONFIRMATION = (
    'Check in with the EndpointOps server now? '
    'This asks the EndpointOps agent on this computer to run immediately.'
)
SERVICE_DESK_FALLBACK_SUBJECT = 'Endpoint update assistance request'
_MAILTO_ADDRESS = re.compile(r"^[A-Za-z0-9._+'!~-]+@[A-Za-z0-9.-]+$")


def format_when(value):
    # Local, human-readable time for an ISO timestamp; anything unreadable is "Not recorded" rather than a raw string.
    try:
        text = str(value or '').strip()
        if not text:
            return 'Not recorded'
        if text.endswith('Z'):
            text = text[:-1] + '+00:00'
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone().strftime('%d %b %Y, %H:%M')
    except Exception:
        return 'Not recorded'


def service_desk_available(tray_cfg, status_ok):
    # The option exists only when the service desk is enabled and an address is configured.
    if not status_ok or not isinstance(tray_cfg, dict):
        return False
    if not bool(tray_cfg.get('ContactServiceDeskEnabled', False)):
        return False
    return bool(str(tray_cfg.get('ServiceDeskEmail') or '').strip())


def _card_state(status, status_ok, reboot_pending, desk_available=False):
    # One plain-language card. The status is "Success" or a description of the cause and what happens next,
    # never a raw status value.
    status = status if isinstance(status, dict) else {}
    last_check_in = format_when(status.get('LastCheckInAt'))
    help_step = 'contact the service desk' if desk_available else 'tell your IT team'
    result = str(status.get('LastResult') or '')
    if not status_ok:
        return {
            'state': 'off', 'headline': 'Cannot read this computer\'s status',
            'detail': 'EndpointOps has not reported its status on this computer yet.',
            'next': f'EndpointOps shows its status here after the first check-in. If this continues, {help_step}.',
            'last_check_in': last_check_in, 'update_waiting': False,
        }
    if reboot_pending:
        return {
            'state': 'att', 'headline': 'Restart needed',
            'detail': 'Updates are installed but need a restart to finish.',
            'next': 'Save your work and restart when it suits you. EndpointOps never restarts this computer without a warning.',
            'last_check_in': last_check_in, 'update_waiting': True,
        }
    if result == 'Failed':
        return {
            'state': 'bad', 'headline': 'Last check-in did not finish',
            'detail': 'Last result: ' + (str(status.get('FailureCause') or '').strip() or 'The last run stopped before it finished.'),
            'next': (str(status.get('FailureNext') or '').strip()
                     or 'EndpointOps will try again at the next scheduled check-in. If it keeps failing, {help}.').replace('{help}', help_step),
            'last_check_in': last_check_in, 'update_waiting': False,
        }
    if result == 'Success':
        return {
            'state': 'ok', 'headline': 'Your computer is up to date',
            'detail': 'Last result: Success',
            'next': 'Nothing to do. EndpointOps checks in again automatically.',
            'last_check_in': last_check_in, 'update_waiting': False,
        }
    return {
        'state': 'off', 'headline': 'No recent status',
        'detail': 'This computer has not completed a check-in yet.',
        'next': f'Use Check in now. If it does not help, {help_step}.',
        'last_check_in': last_check_in, 'update_waiting': False,
    }


def conformance_line(summary):
    # One plain line on whether this computer meets the organisation's requirements, from the agent's own summary.
    if not isinstance(summary, dict) or not isinstance(summary.get('OverallCompliant'), bool):
        return 'Conformance: not checked yet'
    if summary['OverallCompliant']:
        return 'Conformance: this computer meets your organisation\'s requirements'
    parts = []
    try:
        missing = int(summary.get('MissingSoftwareCount') or 0)
        failing = int(summary.get('NonCompliantResultCount') or 0)
    except (TypeError, ValueError):
        missing = failing = 0
    if missing > 0:
        parts.append(f'{missing} required program{"s" if missing != 1 else ""} missing')
    if failing > 0:
        parts.append(f'{failing} check{"s" if failing != 1 else ""} not passing')
    return 'Conformance: needs attention' + (' (' + ', '.join(parts) + ')' if parts else '')


def build_card(status, status_ok, reboot_pending, desk_available=False):
    card = _card_state(status, status_ok, reboot_pending, desk_available)
    card['conformance'] = conformance_line(status.get('ComplianceSummary') if status_ok and isinstance(status, dict) else None)
    return card


def brand_accent(tray_cfg, default):
    # The admin's accent colour for the card's buttons; anything that is not #rrggbb falls back to the default.
    value = str((tray_cfg or {}).get('BrandAccentColor') or '').strip()
    return value if re.fullmatch(r'#[0-9A-Fa-f]{6}', value) else default


def brand_name(tray_cfg):
    return str((tray_cfg or {}).get('BrandName') or '').strip()[:80]


def card_actions(tray_cfg, status_ok, card):
    # At most three buttons, in this order.
    actions = []
    if tray_flag_allowed(tray_cfg, status_ok, 'AllowStandardUsersToRequestUpdate', default=True):
        actions.append('check_in')
    if card.get('update_waiting') and tray_flag_allowed(tray_cfg, status_ok, 'AllowUserPrompt', default=True):
        actions.append('update_prompt')
    if service_desk_available(tray_cfg, status_ok):
        actions.append('service_desk')
    return actions


def check_in_outcome(ok, detail, desk_available):
    # What happened and, on failure, what to do next.
    if ok:
        return ('Check-in started',
                'EndpointOps is checking in now. This card updates when it finishes, usually within a minute.')
    help_step = 'contact the service desk' if desk_available else 'tell your IT team'
    reason = str(detail or '').strip()
    reason = f' ({reason})' if reason else ''
    return ('Could not check in',
            f'The check-in could not be started{reason}. Try again in a few minutes. If it keeps failing, {help_step}.')


def service_desk_mailto(tray_cfg, computer, card):
    # A pre-filled mailto naming this computer and its current status; None when no usable address is configured.
    try:
        raw = str(tray_cfg.get('ServiceDeskEmail') or '').strip()
        if not raw:
            return None
        address = parseaddr(raw)[1]
        if not address or not _MAILTO_ADDRESS.match(address):
            return None
        subject = str(tray_cfg.get('ServiceDeskSubject') or SERVICE_DESK_FALLBACK_SUBJECT)
        body = str(tray_cfg.get('ServiceDeskBody') or '').replace('%COMPUTERNAME%', computer)
        if not body.strip():
            body = f'Hello Service Desk,\n\nI need assistance with my computer {computer}.'
        body += f'\n\nComputer: {computer}\nCurrent status: {card.get("headline", "")}. {card.get("detail", "")}\n\nThank you.'
        return f'mailto:{address}?subject={quote(subject, safe="")}&body={quote(body, safe="")}'
    except Exception:
        return None


def icon_state_for(status: dict) -> str:
    result = str(status.get('LastResult') or '')
    if result == 'Failed':
        return 'Error'
    if result == 'Success':
        return 'Success'
    return 'Default'


def open_service_desk_email(uri):
    try:
        subprocess.Popen(['xdg-open', uri], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception:
        return False


CARD_PALETTES = {
    'dark': {'surface': '#202024', 'raised': '#26262b', 'line': '#34343a', 'text': '#ececef', 'muted': '#a6a6ad', 'accent': '#2563eb',
             'ok': '#13bf89', 'run': '#2563eb', 'att': '#e0a030', 'bad': '#f47a7a', 'off': '#8c8c93'},
    'light': {'surface': '#f7f7f9', 'raised': '#e6e6ea', 'line': '#c9c9d0', 'text': '#18181b', 'muted': '#55555c', 'accent': '#1d4ed8',
              'ok': '#0a7d5a', 'run': '#1d4ed8', 'att': '#8a5a00', 'bad': '#b42323', 'off': '#66666d'},
}
CARD_GLYPHS = {'ok': '\u2713', 'run': '\u21bb', 'att': '!', 'bad': '\u00d7', 'off': '\u2013'}


def desktop_is_dark():
    try:
        settings = Gtk.Settings.get_default()
        if settings.get_property('gtk-application-prefer-dark-theme'):
            return True
        return 'dark' in str(settings.get_property('gtk-theme-name') or '').lower()
    except Exception:
        return False


def card_css(card, tray_cfg):
    colours = dict(CARD_PALETTES['dark' if desktop_is_dark() else 'light'])
    colours['accent'] = brand_accent(tray_cfg, colours['accent'])
    badge = colours.get(card.get('state'), colours['off'])
    return (
        f"window.eocard {{ background: {colours['surface']}; border: 1px solid {colours['line']}; border-radius: 12px; }}"
        f".eocard label {{ color: {colours['text']}; }}"
        f".eocard .muted {{ color: {colours['muted']}; font-size: 90%; }}"
        f".eocard .head {{ font-weight: bold; font-size: 120%; }}"
        f".eocard .brand {{ color: {colours['muted']}; font-size: 90%; }}"
        f".eocard .badge {{ background: {badge}; color: #ffffff; border-radius: 20px; min-width: 40px; min-height: 40px; font-weight: bold; font-size: 150%; }}"
        f".eocard .next {{ background: {colours['raised']}; border-radius: 8px; padding: 9px 11px; }}"
        f".eocard .caption {{ color: {colours['muted']}; font-size: 80%; font-weight: bold; }}"
        f".eocard button {{ background: {colours['raised']}; color: {colours['text']}; border: 1px solid {colours['line']}; border-radius: 8px; min-height: 36px; font-weight: bold; }}"
        f".eocard button.primary {{ background: {colours['accent']}; color: #ffffff; border-color: {colours['accent']}; }}"
        f".eocard button:focus {{ outline: 2px solid {colours['accent']}; outline-offset: 2px; }}"
        f".eocard .result {{ font-size: 95%; }}"
    ).encode('utf-8')


class StatusCardWindow(Gtk.Window):
    """The left-click status card: one status, what happens next, last check-in and at most three buttons."""

    def __init__(self, app, card, actions, tray_cfg):
        super().__init__(type=Gtk.WindowType.TOPLEVEL)
        self.app = app
        self.set_decorated(False)
        self.set_resizable(False)
        self.set_keep_above(True)
        self.set_skip_taskbar_hint(True)
        self.set_skip_pager_hint(True)
        self.set_title('EndpointOps status')
        self.set_default_size(340, -1)
        self.get_style_context().add_class('eocard')
        provider = Gtk.CssProvider()
        provider.load_from_data(card_css(card, tray_cfg))
        Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        for setter in (box.set_margin_top, box.set_margin_bottom, box.set_margin_start, box.set_margin_end):
            setter(16)
        name = brand_name(tray_cfg)
        if name:
            org = Gtk.Label(label=f'{name} \u00b7 managed by EndpointOps', xalign=0)
            org.get_style_context().add_class('brand')
            box.pack_start(org, False, False, 0)
        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        badge = Gtk.Label(label=CARD_GLYPHS.get(card['state'], '\u2013'))
        badge.get_style_context().add_class('badge')
        badge.set_valign(Gtk.Align.START)
        head.pack_start(badge, False, False, 0)
        texts = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        title = self._label(card['headline'], 'head')
        texts.pack_start(title, False, False, 0)
        texts.pack_start(self._label(card['detail'], 'muted'), False, False, 0)
        head.pack_start(texts, True, True, 0)
        box.pack_start(head, False, False, 0)
        box.pack_start(self._label(card['conformance'], 'muted'), False, False, 0)
        nxt = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        nxt.get_style_context().add_class('next')
        nxt.pack_start(self._label('WHAT HAPPENS NEXT', 'caption'), False, False, 0)
        nxt.pack_start(self._label(card['next'], None), False, False, 0)
        box.pack_start(nxt, False, False, 0)
        box.pack_start(self._label(f"Last check-in: {card['last_check_in']}", 'muted'), False, False, 0)
        self.result = self._label('', 'result')
        self.result.set_no_show_all(True)
        box.pack_start(self.result, False, False, 0)
        self.buttons = {}
        primary = 'update_prompt' if 'update_prompt' in actions else 'check_in'
        labels = {'check_in': 'Check in now', 'update_prompt': 'Open update prompt', 'service_desk': 'Contact service desk'}
        for action in actions:
            button = Gtk.Button(label=labels[action])
            if action == primary:
                button.get_style_context().add_class('primary')
            button.connect('clicked', self._on_button, action)
            self.buttons[action] = button
            box.pack_start(button, False, False, 0)
        self.add(box)
        self.connect('focus-out-event', self._on_focus_out)
        self.connect('key-press-event', lambda _w, event: self.close_card() if event.keyval == Gdk.KEY_Escape else False)

    @staticmethod
    def _label(text, css_class):
        label = Gtk.Label(label=text, xalign=0)
        label.set_line_wrap(True)
        label.set_max_width_chars(44)
        if css_class:
            label.get_style_context().add_class(css_class)
        return label

    def _on_button(self, _button, action):
        self.app.card_action(action, self)

    def _on_focus_out(self, *_args):
        if not self.app.card_busy:
            self.close_card()
        return False

    def show_result(self, text, ok):
        self.result.set_text(text)
        self.result.set_no_show_all(False)
        self.result.show()

    def close_card(self):
        self.destroy()
        return True

    def place_near_pointer(self):
        self.show_all()
        try:
            display = Gdk.Display.get_default()
            _screen, x, y = display.get_default_seat().get_pointer().get_position()
            monitor = display.get_monitor_at_point(x, y).get_workarea()
            width, height = self.get_size()
            target_x = min(max(monitor.x + 12, x - width // 2), monitor.x + monitor.width - width - 12)
            target_y = monitor.y + monitor.height - height - 12 if y > monitor.y + monitor.height // 2 else monitor.y + 12
            self.move(target_x, target_y)
        except Exception:
            pass
        self.present()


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
        self._checking_in = False
        self._card = {}
        self._card_actions = []
        self._tray_cfg = {}
        self._card_window = None
        self.card_busy = False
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

        desk = service_desk_available(tray_cfg, status_ok)
        self._card = build_card(status, status_ok, reboot_pending, desk)
        self._card_actions = card_actions(tray_cfg, status_ok, self._card)
        self._tray_cfg = tray_cfg

        # The app-indicator protocol reports no click on the icon itself; a click always opens the menu. The menu's
        # first entry therefore opens the status card, and the rest is the short menu: Get help, About, Exit.
        card_item = Gtk.MenuItem(label='Show status card')
        card_item.connect('activate', lambda *_: self.open_card())
        self.menu.append(card_item)
        try:
            self.indicator.set_secondary_activate_target(card_item)
        except Exception:
            pass
        self.menu.append(Gtk.SeparatorMenuItem())
        if desk:
            help_item = Gtk.MenuItem(label='Get help')
            help_item.connect('activate', lambda *_: self._on_contact_service_desk())
            self.menu.append(help_item)
        about_item = Gtk.MenuItem(label='About')
        about_item.connect('activate', self._on_about, status)
        self.menu.append(about_item)
        quit_item = Gtk.MenuItem(label='Exit')
        quit_item.connect('activate', lambda *_: Gtk.main_quit())
        self.menu.append(quit_item)
        self.menu.show_all()

    def open_card(self):
        if self._card_window is not None:
            try:
                self._card_window.destroy()
            except Exception:
                pass
        self.refresh_menu()
        self._card_window = StatusCardWindow(self, self._card, self._card_actions, self._tray_cfg)
        self._card_window.connect('destroy', lambda *_: setattr(self, '_card_window', None))
        self._card_window.place_near_pointer()

    def card_action(self, action, window):
        if action == 'check_in':
            self._on_check_in_now(window)
        elif action == 'update_prompt':
            self._on_open_update_prompt()
            window.close_card()
        else:
            self._on_contact_service_desk()
            window.close_card()

    def _maybe_notify_reboot(self, status_ok, tray_cfg, pending):
        if not pending:
            self._reboot_last_shown = None
            return
        enabled = bool(status_ok and tray_cfg.get('ShowRebootWarning', True))
        now = time.monotonic()
        if reboot_notice_due(enabled, pending, self._reboot_last_shown, now):
            send_desktop_notice(REBOOT_NOTICE_TITLE, REBOOT_NOTICE_BODY)
            self._reboot_last_shown = now

    def _on_check_in_now(self, window=None):
        if self._checking_in:
            return
        self.card_busy = True
        if bool(self._tray_cfg.get('RequireConfirmation', True)):
            dialog = Gtk.MessageDialog(
                transient_for=window, flags=0, message_type=Gtk.MessageType.QUESTION,
                buttons=Gtk.ButtonsType.OK_CANCEL, text='Check in now',
            )
            dialog.format_secondary_text(CHECK_IN_CONFIRMATION)
            response = dialog.run()
            dialog.destroy()
            if response != Gtk.ResponseType.OK:
                self.card_busy = False
                return
        self._checking_in = True
        button = window.buttons.get('check_in') if window is not None else None
        if button is not None:
            button.set_sensitive(False)
            button.set_label('Checking in...')
        threading.Thread(target=self._run_check_in, args=(window,), daemon=True).start()

    def _run_check_in(self, window):
        # pkexec blocks on the authentication prompt, so it runs off the main loop. --no-block returns once the
        # unit is queued; the agent's own run updates the status file when it finishes.
        ok, detail = False, ''
        try:
            proc = subprocess.run(['pkexec', 'systemctl', 'start', '--no-block', SERVICE_UNIT],
                                  capture_output=True, text=True, timeout=300)
            ok = proc.returncode == 0
            if not ok:
                detail = 'the administrator prompt was cancelled or refused' if proc.returncode in (126, 127) else (proc.stderr or '').strip()[:160]
        except Exception as exc:
            detail = str(exc)[:160]
        GLib.idle_add(self._finish_check_in, window, ok, detail)

    def _finish_check_in(self, window, ok, detail):
        self._checking_in = False
        self.card_busy = False
        title, body = check_in_outcome(ok, detail, service_desk_available(self._tray_cfg, True))
        alive = window is not None and window.get_window() is not None
        if alive:
            window.show_result(f'{title}. {body}', ok)
            button = window.buttons.get('check_in')
            if button is not None:
                button.set_sensitive(True)
                button.set_label('Check in now')
        else:
            self._show_message(title, body, error=not ok)
        self.refresh_menu()
        return False

    def _on_contact_service_desk(self):
        uri = service_desk_mailto(self._tray_cfg, socket.gethostname(), self._card)
        if not uri or not open_service_desk_email(uri):
            self._show_message('EndpointOps', 'No email program could be opened. Contact your service desk directly and mention this computer\'s name: ' + socket.gethostname() + '.', error=True)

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
