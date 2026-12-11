# EndpointOps Proxmox LXC install guide

Current build: **v26.10.1**. For the current step-by-step walkthrough (what the creation script actually prompts for, in order), see `SETUP-GUIDE.md`'s "Stand up the server" section -- this document's version history below predates several since-added prompts (deployment mode, initial admin account, SSH enablement) and should be read as background, not a literal transcript of today's prompts.

## v8.26.06.0.1 release-blocking maintenance build

This maintenance build packages the corrected EndpointOps Platform release as `v8.26.06.0.1`. It keeps the bundled EndpointOps Standard Agent package at `v8.26.06.0.1` because the Windows, Linux, and macOS Standard Agent payloads did not change in this maintenance pass. The non-Standard Linux EndpointOps metadata and Linux config template now correctly report `v8.26.06.0.1` instead of the old v5 baseline.

Release-blocking fixes included in this build:

- Added ZIP entry/path validation to both bootstrap patch scripts before extraction, matching the safety checks already present in the main Linux toolkit updater.
- Standardized the standalone Standard package filename to `EndpointOpsStandardAgents_v8.26.06.0.3.zip`.
- Added Wazuh failed-forwarding spool retention controls: `SpoolMaxEvents`, `SpoolMaxBytes`, and `SpoolMaxAgeDays`.
- Added production TLS guidance for the Core, Dashboard, Agent API, and Wazuh forwarding.

## v8.26.06.0.1 major-version rebase and schema compatibility

This release renumbers the current production-hardening build to `v8.26.06.0.1`. The Linux privileged update broker no longer hard-codes v3/v4/v5/v6 schema prefixes; it now accepts the standard EndpointOps schema pattern used by v7 and future major versions. This prevents the GUI/web update path from breaking during major-version transitions.

Component versions for this release:

| Component | Version | Notes |
|---|---:|---|
| Server / Core / Dashboard | 8.26.06.0.2 | Signed agent update enforcement and hardened defaults. |
| Bundled Standard agent package | 8.26.06.0.5 | Windows/Linux/macOS agents verify signed self-update manifests before replacement. |
| Windows Standard agent | 8.26.06.0.5 | Signed self-update manifest enforcement. |
| Linux Standard agent | 8.26.06.0.5 | Signed self-update manifest enforcement. |
| macOS Standard agent | 8.26.06.0.5 | Signed self-update manifest enforcement. |


Run the LXC helper from the Proxmox host as root:

```bash
cd EndpointOpsPlatform_v8.26.06.01
bash Server/proxmox-create-endpointops-lxc.sh
```

The helper creates a Debian LXC, installs the Linux web app, prompts for deployment mode, creates the local GUI admin account, and prints the Core URL.

Default URLs:

```text
Core: https://<lxc-ip>:4431/
```

For Standard mode, keep the default `auto-lan` bind mode unless you intentionally use a reverse proxy.

Useful Proxmox commands:

```bash
pct status <CTID>
pct enter <CTID>
pct exec <CTID> -- systemctl status endpointops-webapp.service --no-pager
pct exec <CTID> -- ss -ltnp | grep -E ':4431\b'
```

Before major updates:

```bash
pct shutdown <CTID>
vzdump <CTID> --compress zstd --mode stop
pct start <CTID>
```


## Updating an existing LXC with a same-version package

Copy the refreshed toolkit ZIP into the container or to a path reachable from the container, then run inside the LXC:

```bash
sudo endpointops-toolkit-update --zip /path/to/EndpointOpsPlatform_v8.26.06.01.zip
```

The update process backs up the current application root and preserves configuration, endpoint data, logs, and deployment mode.

## Audit and log preservation during toolkit updates

From v8.26.06.0.1 onward, toolkit updates must preserve server logs and audit history. The updater creates a timestamped backup of `/var/log/endpointops-app` before applying the new build, then repairs ownership and permissions without deleting or truncating existing log files.

The dedicated operator audit stream is stored at `/var/log/endpointops-app/endpointops-audit.log`. The audit view also reads legacy audit-like entries from `/var/log/endpointops-app/endpointops-webapp.log` so older history remains visible after upgrade. Update status records the log backup path in `/var/lib/endpointops-app/toolkit-update-last.json` as `LogBackupPath`.



## v8.26.06.0.1 note - Runtime context build display

Runtime context now separates the server/toolkit build from platform-specific Standard agent builds. The card shows Server build, Windows agent build, Linux agent build, and macOS agent build. Agent versions are not incremented unless that platform's agent code changes.

## v8.26.06.0.1 note - Governance, Wazuh forwarding, and tray prompt action

This build adds Core-managed Wazuh-compatible API log forwarding, structured JSONL audit events, an expanded RBAC role model, dashboard health-intelligence API foundations, and an **Open update prompt** action in the Windows tray companion. Wazuh tokens should be stored in `LogForwarding.Wazuh.ApiTokenFile`; do not paste API secrets into browser-managed config. Failed forwarding attempts are spooled to `LogForwarding.Wazuh.SpoolFile`.

Agent version handling: the Windows Standard agent is updated to `8.26.06.0.1` because it now preserves tray manual-update/user-prompt policy; Linux and macOS Standard Agent builds are `8.26.06.0.1` for the v8 major baseline.
