# EndpointOps Platform updates

Current build: **v26.10.1**. Use a freshly rebuilt and signed toolkit package matching this version; an older ZIP won't contain any fixes made since it was built. See `SETUP-GUIDE.md`'s "Upgrading an existing installation" section for the current recommended path (Core: System & Access &gt; System Maintenance &gt; Toolkit update).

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
| Bundled Standard agent package | 8.26.07.0.1 | Bundles Windows agent `8.26.07.0.1` plus Linux/macOS agents `8.26.06.0.5`. |
| Windows Standard agent | 8.26.07.0.1 | Signed self-update enforcement plus current tray/reporting fixes. |
| Linux Standard agent | 8.26.06.0.5 | Signed self-update manifest enforcement. |
| macOS Standard agent | 8.26.06.0.5 | Signed self-update manifest enforcement. |


The toolkit can be updated in place without recreating the LXC/server.

## GUI update path

Use:

```text
Core > System > Toolkit update
```

Flow:

1. Admin uploads `EndpointOpsPlatform_v*.zip`.
2. Admin optionally supplies SHA256.
3. Web app queues the request.
4. Root-owned broker validates the request.
5. Updater backs up the current app root.
6. Updater applies the package, preserves config/data/logs, rewrites systemd units, and restarts services.
7. UI reports success or failure.

Expected final success message:

```text
Update was successful. Please refresh your browser.
```

## CLI update path

Inside the LXC/server as root:

```bash
endpointops-toolkit-update --zip /root/EndpointOpsPlatform_vNEW.zip --sha256 <sha256>
```

The CLI path is the recommended fallback if web policy blocks GUI updates or if the currently installed web update path is broken.

## Policy flags

GUI updates require:

```json
"ToolkitUpdate": { "AllowWebUpdate": true },
"SystemUpdate": { "AllowWebUpdate": true }
```

Dependency maintenance uses:

```json
"Dependencies": { "AllowWebUpdate": true }
```

## What is preserved

- `/etc/endpointops`
- `/var/lib/endpointops-app`
- `/var/log/endpointops-app`
- deployment mode;
- web binding and TLS settings;
- custom install paths where configured;
- Standard endpoint inventory and agent secrets;
- local user accounts and roles.

## Version split

Updating the Core/server package does not necessarily imply endpoint agent behavior changed. This package bundles Standard Agent `8.26.07.0.1`, with the Windows payload at `8.26.07.0.1` and the Linux/macOS payloads at `8.26.06.0.5`.


## Same-version refreshes

A refreshed package may keep the same version number when only documentation or packaging metadata changed. The updater supports this. To reapply the same version to an existing server, run:

```bash
sudo endpointops-toolkit-update --zip /path/to/EndpointOpsPlatform_v8.26.06.01.zip
```

This creates a backup, reapplies the application root, preserves `/etc/endpointops`, `/var/lib/endpointops-app`, and `/var/log/endpointops-app`, repairs runtime log/status ownership, and restarts the service unless `--no-restart` is used.


## Update logging and status files

From v8.26.06.0.1 onward, toolkit updates repair log/status ownership for the unprivileged `endpointops` service account before restart. Current updater paths also create and repair the Standard runtime directories used for endpoint status, reports, repository content, enrollment packages, upload staging, and maintenance queues. Toolkit update activity is written to persistent files:

- `/var/log/endpointops-app/toolkit-update.log` - CLI updater and web-broker toolkit update activity.
- `/var/log/endpointops-app/system-maintenance.log` - root-owned broker queue processing activity, including rejected request reasons.
- `/var/lib/endpointops-app/toolkit-update-last.json` - last direct CLI/bootstrap toolkit update status.
- `/var/lib/endpointops-app/system-update-last.json` - last web-queued maintenance/update broker report.

Useful checks:

```bash
sudo tail -n 100 /var/log/endpointops-app/toolkit-update.log
sudo tail -n 100 /var/log/endpointops-app/system-maintenance.log
sudo cat /var/lib/endpointops-app/toolkit-update-last.json
sudo cat /var/lib/endpointops-app/system-update-last.json
```

## v6 GUI update bootstrap note

If a v6.26.06.0.1 or v6.26.06.0.2 server queued a Core update but the build did not change, the installed privileged helper likely rejected the queued request because it accepted only v3/v4/v5 request schema prefixes. If a v6.26.06.0.3 server updated but the web service will not start, the likely cause is root-owned log files under `/var/log/endpointops-app`. Patch once from the shell with:

```bash
sudo ./Apply-EndpointOpsPlatformPatch_v8.26.06.01.sh --zip /path/to/EndpointOpsPlatform_v8.26.06.01.zip
```

After this patch, web-queued toolkit updates are accepted by the root-owned helper.

## Audit and log preservation during toolkit updates

From v8.26.06.0.1 onward, toolkit updates must preserve server logs and audit history. The updater creates a timestamped backup of `/var/log/endpointops-app` before applying the new build, then repairs ownership and permissions without deleting or truncating existing log files.

The dedicated operator audit stream is stored at `/var/log/endpointops-app/endpointops-audit.log`. The audit view also reads legacy audit-like entries from `/var/log/endpointops-app/endpointops-webapp.log` so older history remains visible after upgrade. Update status records the log backup path in `/var/lib/endpointops-app/toolkit-update-last.json` as `LogBackupPath`.

## v8.26.06.0.1 navigation and tray companion notes

- The Core Workspaces menu is now grouped by operational intent: **Operate**, **Deployment**, **Endpoint Policy**, **User Experience**, **Data & Files**, and **Documentation**.
- The Windows tray companion preview is configured in **User Experience > Tray Companion**.
- The tray companion runs in the logged-in user session without elevation. It must not be used to run package managers or privileged update scripts directly.
- Manual **Run updates now** requests are written to the existing request queue as `Source=EndpointOpsTray` and `Choice=UpdateNow`.
- The elevated request processor validates those requests as untrusted input before creating a controlled one-shot updater task.
- Endpoint status for the companion is written by the updater to `LocalRoot\State\current-status.json`.
- Production deployments should use signed scripts and avoid execution-policy bypass. Treat the PowerShell tray as a proof-of-concept before a signed native companion.



## v8.26.06.0.1 note - Runtime context build display

Runtime context now separates the server/toolkit build from platform-specific Standard agent builds. The card shows Server build, Windows agent build, Linux agent build, and macOS agent build. Agent versions are not incremented unless that platform's agent code changes.

## v8.26.06.0.1 note - Governance, Wazuh forwarding, and tray prompt action

This build adds Core-managed Wazuh-compatible API log forwarding, structured JSONL audit events, an expanded RBAC role model, dashboard health-intelligence API foundations, and an **Open update prompt** action in the Windows tray companion. Wazuh tokens should be stored in `LogForwarding.Wazuh.ApiTokenFile`; do not paste API secrets into browser-managed config. Failed forwarding attempts are spooled to `LogForwarding.Wazuh.SpoolFile`.

Agent version handling: the Windows Standard agent is updated to `8.26.06.0.3` for the Standard self-update/tray hardening hotfix; Linux and macOS Standard Agent builds remain `8.26.06.0.1` for the v8 major baseline.

