#!/usr/bin/env python3
"""Set EndpointOps deployment mode and normalize mutually exclusive settings.

This is a root/admin recovery utility for cases where an upgrade or manual
configuration edit leaves the web app in the wrong mode. Enterprise and Standard
features are mutually exclusive.
"""
import argparse
import json
import os
import pathlib
import pwd
import grp
import subprocess
import sys
from datetime import datetime, timezone

DEFAULT_CONFIG = pathlib.Path('/etc/endpointops/EndpointOps.config.json')
DEFAULT_DATA_DIR = pathlib.Path('/var/lib/endpointops-app')
SERVICE_USER = 'endpointops'
SERVICE_GROUP = 'endpointops'


def normalize(cfg, mode):
    mode = 'Standard' if str(mode).strip().lower().startswith('standard') else 'Enterprise'
    web = cfg.setdefault('WebServer', {})
    data_dir = pathlib.Path(str(web.get('DataDir') or DEFAULT_DATA_DIR))

    def is_local_bind(value):
        text = str(value or '').strip().lower()
        return text in {'', 'localhost', '127.0.0.1', '::1'} or text.startswith('127.')

    if mode == 'Standard' and is_local_bind(web.get('BindAddress')):
        web['BindAddressMode'] = 'auto-lan'
        web['BindAddress'] = 'auto-lan'
        web['RequireLocalhostByDefault'] = False

    deploy = cfg.setdefault('Deployment', {})
    deploy['Mode'] = mode
    deploy['AllowedModes'] = ['Enterprise', 'Standard']
    deploy['EnableStandardFeatures'] = mode == 'Standard'
    deploy.setdefault('DefaultEndpointGroup', 'Default Standard')

    agent = cfg.setdefault('AgentApi', {})
    agent['Enabled'] = mode == 'Standard'
    agent.setdefault('BasePath', '/api/agent')
    agent.setdefault('RequireHttps', True)
    agent.setdefault('CheckInIntervalMinutes', 60)
    agent.setdefault('EnrollmentTokenHours', 24)
    agent.setdefault('DefaultMaxUses', 1)
    agent.setdefault('TokensFile', str(data_dir / 'standard' / 'enrollment-tokens.json'))
    agent.setdefault('EndpointsFile', str(data_dir / 'standard' / 'endpoints.json'))
    agent.setdefault('JobsFile', str(data_dir / 'standard' / 'jobs.json'))
    agent.setdefault('ReportsDir', str(data_dir / 'endpoint-status' / 'standard'))
    agent.setdefault('MaxReportBytes', 16777216)

    repo = cfg.setdefault('Repository', {})
    repo['Enabled'] = mode == 'Standard'
    repo.setdefault('Path', str(data_dir / 'repository'))
    repo['AllowPackageDownload'] = mode == 'Standard'
    repo.setdefault('WindowsPath', str(data_dir / 'repository' / 'windows'))
    repo.setdefault('LinuxPath', str(data_dir / 'repository' / 'linux'))
    repo.setdefault('ManifestPath', str(data_dir / 'repository' / 'repository-manifest.json'))

    wg = cfg.setdefault('StandardDeployment', {})
    wg['Enabled'] = mode == 'Standard'
    wg.setdefault('PreferredMode', 'PullAgent')
    wg.setdefault('AllowPushWizard', False)
    wg.setdefault('StorePushCredentials', False)
    wg.setdefault('EnrollmentPackageOutputDir', str(data_dir / 'enrollment-packages'))
    wg.setdefault('WindowsAgentInstallRoot', r'C:\ProgramData\EndpointOpsStandard')
    wg.setdefault('LinuxAgentInstallRoot', '/opt/endpointops-standard-agent')

    deps = cfg.setdefault('Dependencies', {})
    if mode == 'Standard':
        cfg.setdefault('Ldap', {})['Enabled'] = False
        cfg.setdefault('Sso', {})['Enabled'] = False
        deps['InstallLdapTools'] = False
        for d in [
            data_dir / 'standard',
            data_dir / 'endpoint-status' / 'standard',
            data_dir / 'repository',
            data_dir / 'repository' / 'windows',
            data_dir / 'repository' / 'linux',
            data_dir / 'enrollment-packages',
        ]:
            d.mkdir(parents=True, exist_ok=True)
    else:
        agent['Enabled'] = False
        repo['Enabled'] = False
        repo['AllowPackageDownload'] = False
        wg['Enabled'] = False
        deploy['EnableStandardFeatures'] = False
        # Reverse what the Standard branch sets: only the auto-lan sentinel this tool introduces is reset; an admin's own non-local BindAddress is left untouched.
        if web.get('BindAddressMode') == 'auto-lan' or web.get('BindAddress') == 'auto-lan':
            web['BindAddressMode'] = 'localhost'
            web['BindAddress'] = 'localhost'
            web['RequireLocalhostByDefault'] = True

    cfg.setdefault('ModeHistory', []).append({
        'Mode': mode,
        'UpdatedAt': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        'Tool': 'endpointops-set-deployment-mode',
    })
    return cfg, data_dir


def write_config_private(config_path, text):
    """Replaces the config as root without following anything the web account could have planted. The config lives in
    a directory the service account can write to, so a name root opens by path can be swapped for a link to a root-owned
    file. The temp file is created exclusively and without following links, its owner and mode are set on the open file
    (not by name), and it is renamed over the config, which replaces a link rather than writing through it."""
    tmp = config_path.with_suffix(config_path.suffix + '.tmp')
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(tmp, flags, 0o660)
    try:
        try:
            os.fchown(fd, 0, grp.getgrnam(SERVICE_GROUP).gr_gid)
        except KeyError:
            pass
        os.fchmod(fd, 0o660)
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            fd = -1
            handle.write(text)
    finally:
        if fd != -1:
            os.close(fd)
    os.replace(tmp, config_path)


def chown_tree_if_possible(paths):
    try:
        uid = pwd.getpwnam(SERVICE_USER).pw_uid
        gid = grp.getgrnam(SERVICE_GROUP).gr_gid
    except KeyError:
        return
    for path in paths:
        p = pathlib.Path(path)
        if not p.exists():
            continue
        for root, dirs, files in os.walk(p):
            try:
                os.chown(root, uid, gid)
                os.chmod(root, 0o750)
            except PermissionError:
                pass
            for name in dirs:
                item = os.path.join(root, name)
                try:
                    os.chown(item, uid, gid)
                    os.chmod(item, 0o750)
                except PermissionError:
                    pass
            for name in files:
                item = os.path.join(root, name)
                try:
                    os.chown(item, uid, gid)
                    os.chmod(item, 0o640)
                except PermissionError:
                    pass


def main():
    ap = argparse.ArgumentParser(description='Set EndpointOps deployment mode.')
    ap.add_argument('--mode', choices=['Enterprise', 'Standard', 'enterprise', 'standard'], required=True)
    ap.add_argument('--config', default=str(DEFAULT_CONFIG))
    ap.add_argument('--no-restart', action='store_true')
    args = ap.parse_args()

    if os.geteuid() != 0:
        raise SystemExit('Run as root.')

    config_path = pathlib.Path(args.config)
    if not config_path.exists():
        raise SystemExit(f'Config file not found: {config_path}')

    # Guarded, matching endpointops-resolve-bind-ip.py: a malformed config must not crash this tool with a raw traceback.
    try:
        cfg = json.loads(config_path.read_text(encoding='utf-8'))
    except json.JSONDecodeError as exc:
        raise SystemExit(f'Config file is not valid JSON: {config_path} ({exc}). Fix the file or restore a backup, then re-run.')
    except OSError as exc:
        raise SystemExit(f'Cannot read config file {config_path}: {exc}')
    if not isinstance(cfg, dict):
        raise SystemExit(f'Config file is not a JSON object: {config_path}')
    cfg, data_dir = normalize(cfg, args.mode)

    write_config_private(config_path, json.dumps(cfg, indent=2) + '\n')

    chown_tree_if_possible([
        data_dir / 'standard',
        data_dir / 'endpoint-status' / 'standard',
        data_dir / 'repository',
        data_dir / 'enrollment-packages',
    ])

    mode = cfg.get('Deployment', {}).get('Mode')
    print(f'EndpointOps deployment mode set to {mode}.')

    if not args.no_restart:
        subprocess.run(['systemctl', 'restart', 'endpointops-webapp.service'], check=False)
        print('Restarted endpointops-webapp.service.')


if __name__ == '__main__':
    main()
