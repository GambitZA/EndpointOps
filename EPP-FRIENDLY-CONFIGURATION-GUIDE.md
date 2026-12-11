# EPP-friendly configuration guide

This guide is for the people who run your endpoint protection (EPP/EDR) product. It lists what EndpointOps does on an endpoint and on the server, so you can allow the right things narrowly instead of excluding PowerShell wholesale.

Production self-update requires signed agent update manifests. Keep your EPP and vendor trust checks on, and do not disable certificate or package signature validation to make something work. If a trust check is in your way, treat that as something to investigate.

To see which build you are running, open Help and select **About EndpointOps**. It shows the server build and the bundled Windows, Linux and macOS agent builds separately, because an agent version only changes when that platform's agent code changes. After patching, check both: the server and the agent package are separate and can show different versions. Release history is in the Changelog, also in Help.

## Contents

- Processes, services and file operations worth reviewing
- Principles
- Expected Standard agent behavior
- Agent auto-update review points
- Linux maintenance broker
- Recommended EPP allow-list scope
- Service checks for security tooling
- Standard deployment production hardening
- Toolkit update logging
- Audit and log preservation during toolkit updates
- Tray companion and EPP tuning
- Production TLS and EPP review guidance
- Update Proxy / Cache guidance

## Processes, services and file operations worth reviewing

These create a new process, service or file-write pattern that an EPP policy is likely to notice.

- **Native Linux and macOS tray companions.** `endpointops-tray-companion.py` runs under GTK3/AppIndicator3 on Linux (XDG autostart) and under rumps/PyObjC on macOS (LaunchAgent). If your EPP profile allow-lists a tray process by name or path, match it to the native companion's install path.
- **`endpointops-queue-signer` is its own system service and account.** Privileged-queue request signing runs as a separate process under a separate service account from the web application. If your EPP policy scopes behavior by process or account, account for it. It signs already-validated requests against a root-owned allow-list and runs no privileged operation itself.
- **Optional WinGet prerequisite repair invokes DISM.** With `Winget.WinGetPrereq.Enabled` on, the Windows agent installs missing WinGet prerequisites (VCLibs, UI.Xaml, DesktopAppInstaller) through DISM. It does this at install time and at each check-in while they are still missing. If your EPP flags DISM package installs from non-interactive processes, you will see this pattern only while the setting is on and only until WinGet is present.
- **Backup and restore write encrypted ZIP archives.** The backup (Settings > Backup & restore) writes a passphrase-encrypted ZIP of the config, `DataDir` and `/etc/endpointops/secrets` on the Linux server. This is a server-side file operation and adds nothing on endpoints. It matters if the Linux server itself runs an EPP/EDR agent with archive-creation heuristics.
- **BitLocker recovery-key sealing (Windows, optional).** With `BitLockerEscrow.Enabled` on, the Windows agent reads each volume's recovery password through the BitLocker WMI provider, encrypts it to an escrow public key on the endpoint, and uploads only ciphertext. The agent holds no private key, and the plaintext never leaves the process that sealed it. If your EPP alerts on `Win32_EncryptableVolume` access, you will see this at check-in on encrypted endpoints only.
- **`Firmware.Update` uses the vendor's own tool (Windows, optional).** This Conform capability does not flash firmware itself. It checks preconditions, suspends BitLocker on every encrypted volume, and runs the OEM utility: Dell `dcu-cli`, HP, or Lenovo Thin Installer. To an EPP this looks like a non-interactive process launching a vendor firmware tool with a version argument. Allow-list it by vendor binary path rather than suppressing it generally. It is at the high risk tier and refuses to run unless every precondition holds. See `HOW-TO-GUIDES.md`.

## Principles

- Prefer signed scripts where possible.
- Keep scripts and ZIP packages hash-verifiable.
- Avoid blanket exclusions.
- Use the root-owned broker for privileged Linux maintenance instead of giving the web app sudo rights.
- Run high-impact actions during maintenance windows.

## Expected Standard agent behavior

On Windows, the Standard agent may:

- create a scheduled task;
- make HTTPS check-ins to the Core host;
- collect local inventory;
- inspect SecurityCenter2 / Defender for EPP and signature data;
- inspect installed programs for Wazuh, Tenable Agent and Commvault;
- check BitLocker and Secure Boot;
- download a newer agent script from the server when agent auto-update is enabled.

On Linux, the Standard agent may:

- create a systemd timer and service;
- inspect packages and services for EPP, Wazuh, Tenable and Commvault indicators;
- make HTTPS check-ins and upload reports;
- download a newer agent script when the server advertises one.

## Agent auto-update review points

Agent updates are pull-based. The server does not need inbound administrative access to endpoints.

The controls to review are:

```json
"AgentUpdate": {
  "Enabled": true,
  "AllowAgentSelfUpdate": true,
  "AllowServerDirectedUpdate": true,
  "AgentPackageVersion": "<YY.MM.iteration>"
}
```

`AgentPackageVersion` holds the version of the bundled agent package. **About EndpointOps** in Help shows the real value.

Your EPP reviewers can confirm that:

- the source URL is your trusted Core server;
- the transport is HTTPS;
- the agent identifies itself with AgentId/AgentSecret;
- updates happen at the scheduled check-in;
- update scripts are stored in the expected install roots.

## Linux maintenance broker

The Linux web app runs as `endpointops`. Privileged tasks are queued and run by root-owned systemd units.

The relevant units are:

```bash
endpointops-webapp.service
endpointops-dependency-update.path
endpointops-dependency-update.service
```

Review their logs with:

```bash
journalctl -u endpointops-webapp.service -n 200 --no-pager
journalctl -u endpointops-dependency-update.service -n 200 --no-pager
```

## Recommended EPP allow-list scope

Allow-list tightly:

- the expected LXC/server DNS name or IP;
- the Core HTTPS port;
- the agent install root, if your EPP blocks local scheduled script execution;
- the signed script publisher, if scripts are signed.

Avoid broad exclusions for `powershell.exe`, package managers or the entire ProgramData tree.

## Service checks for security tooling

Service checks confirm that EPP/EDR, vulnerability, backup or monitoring agents are present and running. Configure them under **Compliance**, in **Checks and settings > Service checks and products**.

For security products, use a small number of required services and the exact platform service identifier. Start with `ExpectedStatus=Present` during pilot testing. Move to `Running` for services that should never be stopped.

Collect broad service inventories only when you have a clear operational need. A short, explicit list is easier to explain to EPP/EDR teams and keeps compliance reporting quiet.

## Standard deployment production hardening

The generated Standard deployment commands support lab and self-signed LXC pilots. For production, use a trusted TLS certificate and do not rely on self-signed certificate bypass flags. On Windows, use signed PowerShell scripts and an enterprise-approved execution policy instead of `-ExecutionPolicy Bypass` wherever your deployment tooling allows it.

For production:

- Use a trusted certificate for the Core/Agent API endpoint.
- Leave **Allow self-signed HTTPS certificate** off when you generate enrollment commands (Deploy agents > Install on a computer).
- Sign the Windows agent installer and agent scripts before broad deployment.
- Keep `PowerShell.ExecutionPolicyBypass=false` in the main toolkit configuration.
- Treat enrollment tokens and agent secrets as credentials.

## Toolkit update logging

On Linux server and LXC installs, a toolkit update repairs runtime log and status ownership before it restarts the web service. Update status is written to:

- `/var/log/endpointops-app/toolkit-update.log`
- `/var/log/endpointops-app/system-maintenance.log`
- `/var/lib/endpointops-app/toolkit-update-last.json`
- `/var/lib/endpointops-app/system-update-last.json`

## Audit and log preservation during toolkit updates

A toolkit update keeps server logs and audit history. The updater takes a timestamped backup of `/var/log/endpointops-app` before it applies the new build. It then repairs ownership and permissions without deleting or truncating any existing log file.

The operator audit stream is stored at `/var/log/endpointops-app/endpointops-audit.log`. **Audit Logs** also reads older audit-like entries from `/var/log/endpointops-app/endpointops-webapp.log`, so history from before an upgrade stays visible. The update status file `/var/lib/endpointops-app/toolkit-update-last.json` records the log backup path as `LogBackupPath`.

## Tray companion and EPP tuning

The Windows tray companion is on by default. To change it, open **Settings** and select **Tray companion**.

- It runs in the signed-in user's session without elevation, from the Standard install root. It writes user-session logs under `%LOCALAPPDATA%\EndpointOps`. It cannot run a package manager or a privileged update script directly.
- A manual **Run updates now** request is written into the existing request queue as `Source=EndpointOpsTray` and `Choice=UpdateNow`. The elevated request processor validates the request as untrusted input, then creates a controlled one-shot updater task. An unelevated process can ask for an update, and only the elevated validator can act on it.
- The updater writes endpoint status for the companion to `LocalRoot\State\current-status.json`.
- It allows one instance per signed-in user, so the scheduled task, the HKLM `Run` fallback and the common Startup shortcut cannot leave duplicate tray processes running.
- Allow-list the signed production script or app path rather than adding a broad PowerShell exclusion. For production, use signed scripts and avoid execution-policy bypass.

### Windows tray companion task registration diagnostics

On a Standard endpoint with `TrayCompanion.Enabled=true`, these items appear after the Windows Standard agent checks in:

- `C:\ProgramData\EndpointOpsStandard\EndpointOpsTray.ps1`
- `C:\ProgramData\EndpointOpsStandard\tray-config.json`
- Task Scheduler task `\EndpointOps\EndpointOpsTray`
- Common Startup shortcut `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\EndpointOpsTray.lnk`
- HKLM Run key value `HKLM\Software\Microsoft\Windows\CurrentVersion\Run\EndpointOpsTray`
- Diagnostic file `C:\ProgramData\EndpointOpsStandard\State\tray-deployment-last.json`
- Local agent log `C:\ProgramData\EndpointOpsStandard\Logs\EndpointOpsStandardAgent.log`

If the tray script and config exist but the task is missing, check `tray-deployment-last.json` and the agent log first. For tray task creation, the Standard agent treats the old placeholder path `\YourOrg\` as `\EndpointOps\`.

## Production TLS and EPP review guidance

Put Wazuh API tokens in `LogForwarding.Wazuh.ApiTokenFile`. Do not paste an API secret into a setting in the browser.

For production, keep the Core, Agent API and Wazuh forwarding paths on trusted TLS. You have these options:

- Use a certificate from your internal PKI or a trusted public CA, and terminate TLS at a hardened reverse proxy.
- On a public domain, use the built-in Let's Encrypt option (`WebServer.TlsMode="letsencrypt"`). It issues and renews a browser-trusted certificate over ACME HTTP-01 with no third-party tooling.
- On a LAN with no public DNS, use `WebServer.TlsMode="selfsigned"`. Agents then pin the certificate's SHA-256, which arrives in the enrollment package, instead of skipping validation.

Certificate settings are under **Settings > Certificates**. Do not use self-signed certificate bypass flags for production enrollment commands. Keep `LogForwarding.Wazuh.VerifyTls=true` unless you are in a temporary lab. Restrict access to management ports with firewall rules, and do not expose the server directly to untrusted networks.

Log forwarding is under **Settings > Log forwarding**. Failed Wazuh sends are written to `LogForwarding.Wazuh.SpoolFile`. Set `SpoolMaxEvents`, `SpoolMaxBytes` and `SpoolMaxAgeDays` so an outage or a bad token cannot grow the spool without limit on the EndpointOps Server. Treat the spool as operational security telemetry, and include it in your backup, disk-space and log-retention reviews.

## Update Proxy / Cache guidance

The optional Update Proxy / Cache is off by default. Endpoints update directly when `UpdateProxyCache.Enabled=false`, or when the section is missing from an older configuration file. You manage it under **Settings > Cache & proxy nodes**.

### What it does

- Lets endpoints prefer one or more Linux proxy/cache servers for update traffic, where the vendor's update flow supports it.
- Supports static proxy lists and selection by a load balancer or traffic controller.
- Allows direct vendor internet fallback when your policy permits it.
- Reports route telemetry where available: selected proxy, selection mode, fallback use, proxy health and cache hit or miss.
- Provides a separate Linux proxy/cache role under `LinuxProxyCache/` with the endpoints `/health`, `/api/proxy/status`, `/api/proxy/load`, `/api/proxy/cache-stats` and `/api/proxy/select`.

### What it does not do

- It does **not** perform TLS interception, HTTPS inspection, certificate substitution or man-in-the-middle proxying.
- It does **not** disable vendor certificate validation, package signature checks, repository metadata validation, WinGet trust, Windows Update trust or package-manager verification.
- It does **not** cache every vendor update flow. Some sources are CDN-backed, tokenized, range-request heavy or pinned to vendor TLS behavior. Use direct access or non-inspecting CONNECT forwarding for those.

### Which updates cache well

- **Agent packages and internal EndpointOps artifacts:** cache well when hosted on your proxy/cache or repository server.
- **Linux package managers:** often cacheable through native repository mirrors or a package-aware cache. apt, dnf, yum and zypper must keep validating repository metadata and signatures. Pilot kernel and release-upgrade flows conservatively.
- **WinGet:** manifests and installer URLs are cacheable only where the vendor CDN allows it. WinGet source trust and installer signature validation must stay intact.
- **Windows Update / Microsoft Update:** normally uses Microsoft Delivery Optimization, WSUS, Microsoft Connected Cache or direct Microsoft endpoints. EndpointOps does not replace those and cannot safely intercept Microsoft HTTPS traffic.
- **macOS updates:** Apple update flows are tightly controlled and may need direct Apple access or Apple-supported caching. EndpointOps records telemetry and selection for macOS only as groundwork for future agent support.

### Fallback behavior

- `DirectInternetFallback=true` lets endpoints continue direct vendor access after a proxy failure or unsupported cache behavior.
- `RequireProxyWhenEnabled=true` or `Mode=ProxyRequiredNoDirectFallback` blocks direct fallback. If no healthy route is available, the endpoint stops safely and writes clear logs.
- If both the load balancer and static proxies are disabled, endpoints use direct mode when fallback is allowed. Otherwise validation reports the policy as unsafe.

### Static proxy and multi-site selection

Each proxy server has `Name`, `Url`, `Site`, `Priority`, `Enabled`, `HealthCheckUrl` and `MaxLoadPercent`. Names must be unique. Use HTTPS URLs in production. Endpoints choose a route in this order:

1. A healthy same-site proxy under the load threshold.
2. A healthy same-site proxy with the best priority and load score.
3. A healthy cross-site proxy, when cross-site fallback is allowed.
4. Direct internet fallback, when allowed.
5. Stop safely when no route is allowed.

A traffic controller answers with this format:

```json
{
  "selectedProxy": {
    "name": "SiteA-Proxy01",
    "url": "https://proxy01.sitea.example.com:8443",
    "site": "SiteA"
  },
  "reason": "SameSiteHealthyLowestLoad",
  "directFallbackAllowed": true,
  "expiresAt": "2026-06-29T12:30:00Z"
}
```

### Linux proxy/cache deployment sizing

Start with a separate Linux server for each major site. Do not install it on the primary EndpointOps server. Suggested starting points:

| Endpoint count | vCPU | RAM | Cache disk | Notes |
|---:|---:|---:|---:|---|
| Up to 250 | 2 | 4 GB | 100 GB | Small pilot/site cache |
| 250-1000 | 4 | 8 GB | 250-500 GB | Typical site cache |
| 1000+ | 8+ | 16+ GB | 1 TB+ SSD-backed | Consider multiple proxies and a traffic controller |

Use `LinuxProxyCache/install-endpointops-proxy-cache.sh` to install the EndpointOps control-plane endpoints. Run a standard Linux caching or forwarding service beside it only where vendor terms allow, and without TLS interception. Set cache retention, maximum size and service logs according to local policy.

### Firewall guidance

- Endpoints to proxy/cache: allow TCP 8443 by default, or the HTTPS port you configured.
- Proxy/cache to vendor update sources: allow the vendor outbound HTTPS and repository traffic you need.
- Proxy/cache to the EndpointOps server: allow only if you use reporting or artifact synchronization.
- Admin access: restrict SSH and management endpoints to admin networks.
- Do not expose proxy/cache control-plane endpoints to the internet.

### EPP and security exclusions

Use narrow, path-based EPP exclusions only for cache directories and log folders, after you have checked the service account, ACLs and process identity. Do not exclude vendor package-manager executables globally. Keep scanning downloaded installers unless your EPP vendor explicitly requires a narrow cache-folder exclusion, and keep package signature validation on.

### Validation and troubleshooting

- After you edit proxy/cache policy, check the configuration with **Settings > Configuration files > Validate**, or run `Validate-EndpointOpsConfig.ps1`.
- In **Settings > Cache & proxy nodes**, confirm direct fallback, proxy URLs, load-balancer URL, load thresholds and warning text.
- In endpoint logs, look for: proxy/cache enabled or disabled, selected proxy, selection reason, same-site or cross-site decision, health-check result, fallback used or blocked, and final update result.
- During lab testing, query the proxy/cache role with `curl -k https://proxy.example.com:8443/health` and `curl -k https://proxy.example.com:8443/api/proxy/status`. In production, use valid certificates and drop `-k`.
- Once endpoints report telemetry, confirm that the endpoint inventory's proxy columns show the selected proxy and fallback status.

### Turn it off

Set `UpdateProxyCache.Enabled=false`, save the config, then redeploy or sync configuration. Endpoints return to direct updates. Keep direct fallback on during the changeover unless your maintenance window can tolerate stop-safely no-route errors.
