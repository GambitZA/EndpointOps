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
import re
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
from datetime import datetime, timezone
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import quote

import rumps

USER_PROMPT_SCRIPT = Path(__file__).resolve().parent / 'EndpointOpsUserPrompt.py'
AGENT_CONFIG_PATH = Path('/Library/Preferences/com.endpointops.standard.agent.json')

VERSION = '26.12.22'
CARD_WRAP_WIDTH = 56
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
    'Attention': 'EndpointOps !',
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


# The agent records RebootRequired when it has a genuine signal for it, and nothing clears the flag until the next
# check-in, so it only counts when the status file was written after the machine last booted. Anything missing,
# malformed or not exactly True resolves to False: an unknown state must never put a warning in front of the user.
def boot_epoch():
    try:
        out = subprocess.run(['sysctl', '-n', 'kern.boottime'], capture_output=True, text=True, timeout=5).stdout
        match = re.search(r'sec\s*=\s*(\d+)', out)
        return float(match.group(1)) if match else None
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


# One notice when the pending state is first seen, then a reminder only after this long; the state ending resets it.
# The tray only ever tells the user and never restarts anything.
REBOOT_REMINDER_SECONDS = 4 * 3600
REBOOT_NOTICE_TITLE = 'EndpointOps: restart needed'
REBOOT_NOTICE_BODY = 'This computer needs to restart to finish installing updates. Please save your work and restart when it suits you.'


def reboot_notice_due(enabled, pending, last_shown, now, reminder_seconds=REBOOT_REMINDER_SECONDS):
    if not enabled or not pending:
        return False
    if last_shown is None:
        return True
    return (now - last_shown) >= reminder_seconds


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


def open_service_desk_email(uri):
    try:
        subprocess.Popen(['open', uri], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception:
        return False


def request_admin_checkin() -> tuple[bool, str]:
    script = f'do shell script "launchctl kickstart -k system/{LAUNCH_DAEMON_LABEL}" with administrator privileges'
    try:
        proc = subprocess.run(['osascript', '-e', script], capture_output=True, text=True, timeout=60)
        if proc.returncode == 0:
            return True, ''
        return False, 'the administrator prompt was cancelled or refused' if proc.returncode == 1 and not proc.stderr.strip() else proc.stderr.strip()[:160]
    except Exception as exc:
        return False, str(exc)[:160]


CARD_WIDTH = 330
CARD_GLYPHS = {'ok': '\u2713', 'run': '\u21bb', 'att': '!', 'bad': '\u00d7', 'off': '\u2013'}
CARD_BADGE_COLOURS = {'ok': (0.075, 0.75, 0.537), 'run': (0.145, 0.388, 0.922), 'att': (0.878, 0.627, 0.188),
                      'bad': (0.957, 0.478, 0.478), 'off': (0.55, 0.55, 0.58)}


def hex_to_rgb(value, default):
    try:
        text = str(value or '').lstrip('#')
        if re.fullmatch(r'[0-9A-Fa-f]{6}', text):
            return tuple(int(text[i:i + 2], 16) / 255.0 for i in (0, 2, 4))
    except Exception:
        pass
    return default


try:
    import objc
    from AppKit import (NSApp, NSButton, NSColor, NSFont, NSMakeRect, NSPopover, NSStackView, NSTextField, NSView,
                        NSViewController)
    from Foundation import NSObject

    class StatusClickHandler(NSObject):
        # Receives the status-item click and the card's button presses, and hands them to the app.
        def initWithApp_(self, app):
            self = objc.super(StatusClickHandler, self).init()
            if self is None:
                return None
            self.app = app
            return self

        @objc.IBAction
        def statusClicked_(self, sender):
            self.app.on_status_click()

        @objc.IBAction
        def cardAction_(self, sender):
            self.app.on_card_action(int(sender.tag()))

    POPOVER_AVAILABLE = True
except Exception:
    POPOVER_AVAILABLE = False


class EndpointOpsTrayApp(rumps.App):
    def __init__(self):
        super().__init__(TITLE_BY_STATE['Default'], quit_button=None)
        self._signature = None
        self._reboot_last_shown = None
        self._card = {}
        self._card_actions = []
        self._tray_cfg = {}
        self._popover = None
        self._popover_ok = False
        self._handler = None
        self._ns_menu = None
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
        self._setup_timer = rumps.Timer(self._setup_popover, 1)
        self._setup_timer.start()

    def _setup_popover(self, timer):
        # The status item exists only once the run loop has started. A left click opens the card in a popover and a
        # right click opens the short menu; if the toolkit refuses any of this, the single menu keeps working.
        timer.stop()
        if not POPOVER_AVAILABLE:
            return
        try:
            item = self._nsapp.nsstatusitem
            self._ns_menu = item.menu()
            self._handler = StatusClickHandler.alloc().initWithApp_(self)
            item.setMenu_(None)
            button = item.button()
            button.setTarget_(self._handler)
            button.setAction_('statusClicked:')
            button.sendActionOn_((1 << 2) | (1 << 4))
            self._popover = NSPopover.alloc().init()
            self._popover.setBehavior_(1)
            self._popover_ok = True
            self._signature = None
            self.refresh(None)
        except Exception:
            self._popover_ok = False

    def on_status_click(self):
        try:
            event = NSApp.currentEvent()
            right = int(event.type()) == 4 or bool(int(event.modifierFlags()) & (1 << 18))
            item = self._nsapp.nsstatusitem
            if right:
                if self._popover.isShown():
                    self._popover.close()
                item.setMenu_(self._ns_menu)
                item.button().performClick_(None)
                item.setMenu_(None)
                return
            if self._popover.isShown():
                self._popover.close()
                return
            self.refresh(None)
            self._popover.setContentViewController_(self._build_card_controller())
            self._popover.showRelativeToRect_ofView_preferredEdge_(item.button().bounds(), item.button(), 1)
        except Exception:
            self._popover_ok = False
            self._signature = None
            self.refresh(None)

    def _build_card_controller(self):
        card, actions, tray_cfg = self._card, self._card_actions, self._tray_cfg
        stack = NSStackView.alloc().initWithFrame_(NSMakeRect(0, 0, CARD_WIDTH, 10))
        stack.setOrientation_(1)
        stack.setSpacing_(10)
        stack.setEdgeInsets_((16, 16, 16, 16))
        stack.setAlignment_(1)

        def label(text, size=13, bold=False, muted=False):
            field = NSTextField.wrappingLabelWithString_(text)
            field.setFont_(NSFont.boldSystemFontOfSize_(size) if bold else NSFont.systemFontOfSize_(size))
            if muted:
                field.setTextColor_(NSColor.secondaryLabelColor())
            field.setPreferredMaxLayoutWidth_(CARD_WIDTH - 32)
            return field

        name = brand_name(tray_cfg)
        if name:
            stack.addArrangedSubview_(label(f'{name} \u00b7 managed by EndpointOps', 11, muted=True))
        red, green, blue = CARD_BADGE_COLOURS.get(card['state'], CARD_BADGE_COLOURS['off'])
        badge = label(f"{CARD_GLYPHS.get(card['state'], chr(0x2013))}  {card['headline']}", 17, bold=True)
        badge.setTextColor_(NSColor.colorWithSRGBRed_green_blue_alpha_(red, green, blue, 1.0))
        stack.addArrangedSubview_(badge)
        stack.addArrangedSubview_(label(card['detail'], 12, muted=True))
        stack.addArrangedSubview_(label(card['conformance'], 12, muted=True))
        stack.addArrangedSubview_(label('WHAT HAPPENS NEXT', 10, bold=True, muted=True))
        stack.addArrangedSubview_(label(card['next'], 13))
        stack.addArrangedSubview_(label(f"Last check-in: {card['last_check_in']}", 11, muted=True))
        names = {'check_in': 'Check in now', 'update_prompt': 'Open update prompt', 'service_desk': 'Contact service desk'}
        primary = 'update_prompt' if 'update_prompt' in actions else 'check_in'
        for index, action in enumerate(actions):
            button = NSButton.alloc().initWithFrame_(NSMakeRect(0, 0, CARD_WIDTH - 32, 30))
            button.setTitle_(names[action])
            button.setBezelStyle_(1)
            button.setTag_(index)
            button.setTarget_(self._handler)
            button.setAction_('cardAction:')
            if action == primary:
                button.setKeyEquivalent_('\r')
                red, green, blue = hex_to_rgb(tray_cfg.get('BrandAccentColor'), (0.145, 0.388, 0.922))
                button.setBezelColor_(NSColor.colorWithSRGBRed_green_blue_alpha_(red, green, blue, 1.0))
            stack.addArrangedSubview_(button)
        stack.setFrameSize_(stack.fittingSize())
        controller = NSViewController.alloc().init()
        controller.setView_(stack)
        return controller

    def on_card_action(self, index):
        try:
            action = self._card_actions[index]
        except IndexError:
            return
        self._popover.close()
        if action == 'check_in':
            self._on_check_in_now()
        elif action == 'update_prompt':
            self._on_open_update_prompt()
        else:
            self._on_contact_service_desk()

    def refresh(self, _sender):
        status = read_status()
        status_ok = status is not None
        status = status or {}
        tray_cfg = status.get('TrayCompanion') or {}
        reboot_pending = reboot_pending_now(status)
        desk = service_desk_available(tray_cfg, status_ok)
        card = build_card(status, status_ok, reboot_pending, desk)
        actions = card_actions(tray_cfg, status_ok, card)
        self._card = card
        self._card_actions = actions
        self._tray_cfg = tray_cfg
        result = str(status.get('LastResult') or '')
        self.title = TITLE_BY_STATE['Attention'] if reboot_pending else TITLE_BY_STATE.get(result, TITLE_BY_STATE['Default'])
        self._maybe_notify_reboot(status_ok, tray_cfg, reboot_pending)

        # A menu is rebuilt only when what it shows changes, so an open menu is not disturbed by the timer.
        signature = json.dumps([card, actions, desk, status.get('AgentVersion') or '', self._popover_ok], sort_keys=True)
        if signature == self._signature:
            return
        self._signature = signature
        self.menu.clear()
        if not self._popover_ok:
            # Without a popover the card is drawn at the top of the single menu, followed by the actions.
            self.menu.add(rumps.MenuItem(card['headline'], callback=None))
            for line in textwrap.wrap(card['detail'], CARD_WRAP_WIDTH):
                self.menu.add(rumps.MenuItem(line, callback=None))
            self.menu.add(rumps.MenuItem(card['conformance'], callback=None))
            self.menu.add(None)
            self.menu.add(rumps.MenuItem('What happens next', callback=None))
            for line in textwrap.wrap(card['next'], CARD_WRAP_WIDTH):
                self.menu.add(rumps.MenuItem(line, callback=None))
            self.menu.add(None)
            self.menu.add(rumps.MenuItem(f"Last check-in: {card['last_check_in']}", callback=None))
            self.menu.add(None)
            for action in actions:
                if action == 'check_in':
                    self.menu.add(rumps.MenuItem('Check in now', callback=lambda sender: self._on_check_in_now()))
                elif action == 'update_prompt':
                    self.menu.add(rumps.MenuItem('Open update prompt', callback=lambda sender: self._on_open_update_prompt()))
                else:
                    self.menu.add(rumps.MenuItem('Contact service desk', callback=lambda sender: self._on_contact_service_desk()))
            self.menu.add(None)
        if desk:
            self.menu.add(rumps.MenuItem('Get help', callback=lambda sender: self._on_contact_service_desk()))
        self.menu.add(rumps.MenuItem('About', callback=self._on_about))
        self.menu.add(rumps.MenuItem('Exit', callback=lambda sender: rumps.quit_application()))
        if self._popover_ok:
            try:
                self._ns_menu = self._nsapp.nsstatusitem.menu() or self._ns_menu
            except Exception:
                pass

    def _maybe_notify_reboot(self, status_ok, tray_cfg, pending):
        if not pending:
            self._reboot_last_shown = None
            return
        enabled = bool(status_ok and tray_cfg.get('ShowRebootWarning', True))
        now = time.monotonic()
        if reboot_notice_due(enabled, pending, self._reboot_last_shown, now):
            try:
                rumps.notification(REBOOT_NOTICE_TITLE, '', REBOOT_NOTICE_BODY)
            except Exception:
                pass
            self._reboot_last_shown = now

    def _on_check_in_now(self):
        if bool(self._tray_cfg.get('RequireConfirmation', True)):
            response = rumps.alert(title='Check in now', message=CHECK_IN_CONFIRMATION, ok='Check in', cancel='Cancel')
            if response != 1:
                return
        ok, detail = request_admin_checkin()
        title, body = check_in_outcome(ok, detail, service_desk_available(self._tray_cfg, True))
        rumps.alert(title=title, message=body, ok='OK')
        self.refresh(None)

    def _on_contact_service_desk(self):
        computer = socket.gethostname()
        uri = service_desk_mailto(self._tray_cfg, computer, self._card)
        if not uri or not open_service_desk_email(uri):
            rumps.alert(title='EndpointOps',
                        message=f"No email program could be opened. Contact your service desk directly and mention this computer's name: {computer}.",
                        ok='OK')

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
