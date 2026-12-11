#!/usr/bin/env python3
"""Resolve EndpointOps WebServer.BindAddress for DHCP/LAN mode before service start.

Runs as root (ExecStartPre=+ in endpointops-webapp.service), but the config
directory and the config itself are writable by the web-app service account.
So nothing here opens, writes, chmods or chowns a path by a name that account
could have pointed elsewhere: reads refuse a symlink, new files are created
with O_EXCL|O_NOFOLLOW under random names and given their owner and mode
through the descriptor, and they reach their final names only by rename(),
which replaces a symlink rather than following it.
"""
import errno
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CONFIG_PATH = Path(sys.argv[1] if len(sys.argv) > 1 else '/etc/endpointops/EndpointOps.config.json')

O_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
O_CLOEXEC = getattr(os, 'O_CLOEXEC', 0)
O_DIRECTORY = getattr(os, 'O_DIRECTORY', 0)
O_NONBLOCK = getattr(os, 'O_NONBLOCK', 0)


def service_gid():
    """gid of the endpointops group, or None where it does not exist (a dev box)."""
    try:
        import grp
        return grp.getgrnam('endpointops').gr_gid
    except (ImportError, KeyError):
        return None


def running_as_root():
    geteuid = getattr(os, 'geteuid', None)
    return geteuid is not None and geteuid() == 0


def write_new_file(name, data, mode, gid, dir_fd=None):
    """Create `name` (relative to dir_fd when given), write `data`, and set its
    group and mode through the descriptor.

    O_CREAT|O_EXCL|O_NOFOLLOW: the name must not exist at all, so a file or
    symlink planted there in advance makes this fail instead of being followed.
    The file is created owner-only and widened to `mode` only once it belongs
    to the right group, so it is never briefly readable by the wrong account.
    """
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        if gid is not None and running_as_root():
            os.fchown(fd, 0, gid)
        os.fchmod(fd, mode)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    os.close(fd)


class UnsafeTlsPath(Exception):
    """A configured certificate path this root hook will not write to."""


def confined_parent_fd(path_text):
    """(directory fd, file name) for a managed TLS file.

    The path comes from the config, so it is only accepted under the config
    directory -- every installer puts the managed certificate in its secrets/
    subdirectory -- and each directory on the way is opened with O_NOFOLLOW
    relative to the previous one, so a component swapped for a symlink cannot
    redirect the write outside that tree. normpath() collapses '..' before the
    containment check, so '..' cannot climb out either.
    """
    base = Path(os.path.abspath(str(CONFIG_PATH.parent)))
    path = Path(os.path.normpath(str(path_text)))
    if not path.is_absolute():
        raise UnsafeTlsPath(f'{path_text} is not an absolute path')
    try:
        parts = path.relative_to(base).parts
    except ValueError:
        raise UnsafeTlsPath(f'{path_text} is outside {base}') from None
    if not parts:
        raise UnsafeTlsPath(f'{path_text} names the config directory itself')
    fd = os.open(str(base), os.O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    walked = base
    try:
        for part in parts[:-1]:
            walked = walked / part
            try:
                next_fd = os.open(part, os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, dir_fd=fd)
            except OSError as exc:
                raise UnsafeTlsPath(f'{walked} is not a real directory ({exc.strerror})') from None
            os.close(fd)
            fd = next_fd
    except BaseException:
        os.close(fd)
        raise
    return fd, parts[-1]


def valid_lan_ipv4(value):
    value = (value or '').strip().split('/')[0]
    if not value:
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if ip.version != 4:
        return None
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return None
    return str(ip)


def candidate_ipv4s():
    candidates = []
    commands = [
        ['ip', '-4', '-o', 'addr', 'show', 'scope', 'global'],
        ['hostname', '-I'],
    ]
    for cmd in commands:
        try:
            result = subprocess.run(cmd, check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except FileNotFoundError:
            continue
        for token in result.stdout.replace('\r', ' ').replace('\n', ' ').split():
            ip = valid_lan_ipv4(token)
            if ip and ip not in candidates:
                candidates.append(ip)
    return candidates


def current_lan_ipv4(timeout_seconds=60):
    deadline = time.time() + max(1, timeout_seconds)
    while time.time() < deadline:
        candidates = candidate_ipv4s()
        if candidates:
            return candidates[0]
        time.sleep(2)
    raise SystemExit('Could not resolve a non-loopback DHCP/LAN IPv4 address before web app startup.')


def safe_cert_hostname(value):
    """A hostname safe to interpolate into openssl's -subj and -addext values.

    The host name went straight into f'/CN={host_name}' and into the comma-joined
    subjectAltName. On the DHCP/LAN deployments this hook targets, the name comes
    from DNS/DHCP rather than from the operator, and a name containing '/' or
    ',' would have added extra Subject RDNs or extra SAN entries to the
    certificate this script generates. Restricted to the characters a hostname is
    actually allowed to contain, with a fallback rather than a failure: this runs
    as an ExecStartPre hook, so refusing to start the service over a malformed
    host name would be worse than using the generic name."""
    text = str(value or '').strip().strip('.')
    if text and len(text) <= 253 and re.fullmatch(r'[A-Za-z0-9.-]+', text) and not text.startswith('-'):
        return text
    return 'endpointops'

def ensure_tls_certificate(bind_address, cert_file, key_file):
    """Regenerate the managed self-signed certificate for a new bind address.

    Both paths come from the config. openssl therefore never writes to them:
    it writes into a fresh root-private temp directory, and the results are
    published under the config directory only (confined_parent_fd), through
    write_new_file and a rename relative to the directory descriptor. A path
    that fails those checks is skipped with a message and the existing
    certificate is kept, so a bad path cannot stop the web app starting. The
    containing directory's own owner and mode are the installer's to set and
    are no longer changed here.
    """
    opened = []
    try:
        for label, value in (('WebServer.TlsKeyFile', key_file), ('WebServer.TlsCertFile', cert_file)):
            try:
                opened.append(confined_parent_fd(value))
            except UnsafeTlsPath as exc:
                print(f'EndpointOps: not regenerating the self-signed TLS certificate: {label} {exc}. '
                      f'This start-up hook runs as root and writes certificates only under {CONFIG_PATH.parent}, '
                      f'without following symbolic links. Point WebServer.TlsCertFile and WebServer.TlsKeyFile at '
                      f'files under {CONFIG_PATH.parent / "secrets"} (the installer default), or set '
                      f'WebServer.TlsManagedSelfSigned=false and manage the certificate yourself. The existing '
                      f'certificate is left as it is.', file=sys.stderr)
                return
        (key_dir_fd, key_name), (cert_dir_fd, cert_name) = opened

        host_name = safe_cert_hostname(socket.getfqdn() or socket.gethostname())
        sans = ['DNS:localhost', f'DNS:{host_name}', 'IP:127.0.0.1']
        ip = valid_lan_ipv4(bind_address)
        if ip:
            sans.append(f'IP:{ip}')
        workdir = tempfile.mkdtemp(prefix='endpointops-tls-')
        try:
            work_key = os.path.join(workdir, 'key.pem')
            work_cert = os.path.join(workdir, 'cert.pem')
            subprocess.run([
                'openssl', 'req', '-x509', '-nodes', '-newkey', 'rsa:3072', '-sha256', '-days', '825',
                '-subj', f'/CN={host_name}',
                '-addext', 'subjectAltName = ' + ','.join(sans),
                '-keyout', work_key, '-out', work_cert
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            key_bytes = Path(work_key).read_bytes()
            cert_bytes = Path(work_cert).read_bytes()
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

        gid = service_gid()
        staged = []
        try:
            # Both temp files are complete before either final name changes, so
            # a failure part-way leaves the old key and certificate as a pair.
            for dir_fd, name, data, mode in ((key_dir_fd, key_name, key_bytes, 0o640),
                                             (cert_dir_fd, cert_name, cert_bytes, 0o644)):
                tmp_name = f'.{name}.{secrets.token_hex(8)}.tmp'
                write_new_file(tmp_name, data, mode, gid, dir_fd=dir_fd)
                staged.append((dir_fd, tmp_name, name))
            for dir_fd, tmp_name, name in staged:
                os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        finally:
            for dir_fd, tmp_name, _name in staged:
                try:
                    os.unlink(tmp_name, dir_fd=dir_fd)
                except OSError:
                    pass
    finally:
        for dir_fd, _name in opened:
            os.close(dir_fd)


def read_config_text():
    """The config's text, read without following a symlink at its name.

    A symlink there is refused (non-zero exit, so the web app does not start)
    rather than read: root would otherwise read whatever file it points at and
    could write that content back out as the web-readable config. O_NONBLOCK
    keeps a FIFO planted at the name from hanging start-up; anything that is
    not a regular file is refused the same way.
    """
    try:
        fd = os.open(str(CONFIG_PATH), os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    except FileNotFoundError:
        raise SystemExit(f'Config file not found: {CONFIG_PATH}') from None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            raise SystemExit(
                f'EndpointOps: refusing to resolve the bind address: {CONFIG_PATH} is a symbolic link. This '
                f'start-up hook runs as root and does not read or rewrite the config through a link. Replace the '
                f'link with the real file (it must be a regular file owned by root, group endpointops, mode 0660), '
                f'then start endpointops-webapp.service again.') from None
        raise
    with os.fdopen(fd, 'rb') as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise SystemExit(
                f'EndpointOps: refusing to resolve the bind address: {CONFIG_PATH} is not a regular file. Replace '
                f'it with the real config file, then start endpointops-webapp.service again.')
        return handle.read().decode('utf-8')


def refuse_planted_legacy_tmp():
    """Exit non-zero if `<config>.tmp` exists as anything but a regular file.

    Earlier versions wrote the new config to that fixed name and followed
    whatever was there. This version never uses it, so a symlink or other
    special file at that name was put there by something else, most likely by
    the account this hook must not take instructions from. Treated as
    tampering: stop before writing rather than carry on past it. A leftover
    regular file from an interrupted older run is harmless and left alone.
    """
    legacy_tmp = CONFIG_PATH.with_suffix(CONFIG_PATH.suffix + '.tmp')
    try:
        st = os.lstat(legacy_tmp)
    except FileNotFoundError:
        return
    if stat.S_ISREG(st.st_mode):
        return
    kind = 'a symbolic link' if stat.S_ISLNK(st.st_mode) else 'not a regular file'
    raise SystemExit(
        f'EndpointOps: refusing to rewrite {CONFIG_PATH}: {legacy_tmp} exists and is {kind}. This start-up hook '
        f'runs as root and never creates that name, so something else placed it there. Inspect it, remove it '
        f'(rm {legacy_tmp}), then start endpointops-webapp.service again.')


def main():
    try:
        cfg = json.loads(read_config_text())
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        # A malformed/unreadable config must not crash-loop this ExecStartPre
        # hook with a raw traceback. Skip bind-IP resolution and let the web app
        # surface the single, clear fail-closed message via load_config().
        print(f'EndpointOps: could not parse {CONFIG_PATH} to resolve the bind address ({exc}); leaving bind configuration unchanged.', file=sys.stderr)
        return
    if not isinstance(cfg, dict):
        print(f'EndpointOps: {CONFIG_PATH} is not a JSON object; leaving bind configuration unchanged.', file=sys.stderr)
        return
    web = cfg.setdefault('WebServer', {})
    mode = str(web.get('BindAddressMode') or '').strip().lower()
    bind = str(web.get('BindAddress') or '').strip().lower()
    if mode not in {'auto-lan', 'dhcp-lan'} and bind not in {'auto', 'auto-lan', 'lan', 'dhcp-lan'}:
        return
    ip = current_lan_ipv4(int(os.environ.get('EU_BIND_IP_TIMEOUT_SECONDS', '60')))
    old_bind = str(web.get('BindAddress') or '')
    web['BindAddressMode'] = 'auto-lan'
    web['BindAddress'] = ip
    changed = old_bind != ip
    # Written to a temp file and renamed: this runs on every service start over the live config, and os.replace is atomic so the file is never half-written.
    # The temp name is random and created with O_EXCL|O_NOFOLLOW (write_new_file); the directory is group-writable by the web-app account, so a fixed name could be pre-planted as a symlink.
    refuse_planted_legacy_tmp()
    tmp = CONFIG_PATH.with_name(f'.{CONFIG_PATH.name}.{secrets.token_hex(8)}.tmp')
    write_new_file(str(tmp), (json.dumps(cfg, indent=2) + '\n').encode('utf-8'), 0o660, service_gid())
    try:
        os.replace(tmp, CONFIG_PATH)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    if changed and web.get('TlsManagedSelfSigned', False) and web.get('TlsCertFile') and web.get('TlsKeyFile'):
        ensure_tls_certificate(ip, str(web['TlsCertFile']), str(web['TlsKeyFile']))
    print(f'EndpointOps bind address resolved to {ip}')


if __name__ == '__main__':
    main()
