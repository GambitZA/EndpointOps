# Best-practice configuration guide

This guide lists the settings to keep in production and what to do about each one. Each entry says what to set, why it helps and what you will notice. The **Best practice** button in each Settings dialog (**Compare to best practice**) lists the values that differ from these recommendations. The recommendations are a starting point. Your site may have a good reason to differ.

Three settings are not optional in production:

1. Keep authentication enabled.
2. Keep signed privileged-helper queue requests enabled.
3. Require signed Standard agent update manifests before you allow agent self-update.

Nothing here depends on a build number. **Help > About** shows the version you are running, and the Changelog lists what changed in each release.

## Contents

- [Defaults worth knowing](#defaults-worth-knowing)
- [Backups](#backups)
- [Accounts and sign-in](#accounts-and-sign-in)
- [Access model](#access-model)
- [Signing and update trust](#signing-and-update-trust)
- [Endpoint agents](#endpoint-agents)
- [Deployment mode](#deployment-mode)
- [Tags](#tags)
- [Service checks](#service-checks)
- [Compliance products](#compliance-products)
- [Software rules and the package picker](#software-rules-and-the-package-picker)
- [Endpoint inventory](#endpoint-inventory)
- [Updates and maintenance](#updates-and-maintenance)
- [Update Options](#update-options)
- [Delivery Optimization](#delivery-optimization)
- [Logs and audit history](#logs-and-audit-history)
- [Finding things in the console](#finding-things-in-the-console)
- [Tray companion](#tray-companion)
- [Wazuh log forwarding](#wazuh-log-forwarding)
- [Update Proxy / Cache](#update-proxy--cache)

## Defaults worth knowing

- **The Tray companion is on.** `TrayCompanion.Enabled` ships as `true`.
- **A destructive restore can be approved with step-up MFA alone.** Turn on `Security.RequireStepUpForDestructive`. You do not need an out-of-band root-approval file. See `SETUP-GUIDE.md` and `HOW-TO-GUIDES.md`.
- **Compliance product detection is off.** `ComplianceProducts.Enabled` and each shipped Wazuh, Tenable and Commvault example row are `false`, like the example service-check row. A new install detects nothing until you turn on the products you run. See [Compliance products](#compliance-products).
- **Service checks apply only to the platform they name.** Linux and macOS agents evaluate a row only if it has a field for that platform (`LinuxServiceName` or `SystemdUnit` for Linux; `MacOsServiceName`, `MacOSServiceName`, `MacServiceName` or `LaunchDaemonLabel` for macOS). Other rows are skipped on that platform.
- **Adding a cache node turns the feature on.** **Add a cache node** sets `UpdateProxyCache.Enabled=true` and moves `Mode` from `Direct` to `ProxyPreferredWithDirectFallback`. If you already changed `Mode`, your value stays.
- **`ProxyServers` ships empty.** Add real nodes with **Add a cache node** in **Settings > Endpoints & agents > Cache & proxy nodes**.
- **Standard mode runs the scheduled task as `SYSTEM`.** `ScheduledTask.RunAsAccount` defaults to `SYSTEM` when the deployment mode is Standard and you have not edited the field. Your own value is never overwritten.
- **You can provision a cache node over SSH.** In **Cache & proxy nodes**, **Create & provision node over SSH** sets up the host end to end. The alternative is to download a package and run the install script yourself. The credentials are used once and are not stored.
- **Linux package and WinGet mirrors are opt-in.** They fetch nothing until you list the vendor domains they may reach in `MirrorAllowedDomains`. See `LinuxProxyCache/README-Update-Proxy-Cache.md` and `LinuxProxyCache/PROXY-CACHE-HARDENING.md` for the destination allowlist and DNS-rebind controls.

## Backups

An unattended daily backup uses the same encrypted archive format as a manual download. It is off by default in two places, so you enable both on purpose.

1. **Turn it on.** Run the installer with `ENABLE_SCHEDULED_BACKUP=1` to enable the `endpointops-scheduled-backup.timer` systemd timer. Then set `Backup.ScheduledBackupEnabled` to `true`.
2. **Provide the passphrase file.** As root, write a passphrase of at least 12 characters to `Backup.ScheduledBackupPassphraseFile` (default `/etc/endpointops/secrets/scheduled-backup-passphrase`). Set it to `chmod 0640`, group-readable by the `endpointops` service account. Keep a copy of the passphrase somewhere safe and separate. A scheduled backup cannot be restored without it.
3. **Keep the default retention.** `Backup.ScheduledBackupRetentionCount` is `7`. Change it only for disk pressure or compliance policy. Archives go to `Backup.ScheduledBackupDir` (default `/var/lib/endpointops-app/scheduled-backups`).
4. **Copy the archives off the host.** Backups on the same disk as the data cover operator error and bad upgrades, not disk loss. Sync `ScheduledBackupDir` to separate storage with a mechanism you trust.
5. **Restore trust material separately.** `/etc/endpointops-privileged` holds the queue-signing key, toolkit trust pins and root approvals. No backup includes it, scheduled or manual. Re-provision it when you restore to a new host.

To check that a backup restores, use **Restore rehearsal** at the top of **Settings > Server > Backup & restore**. It decrypts and validates the newest scheduled backup, reads it in a scratch folder and reports "Readable: N endpoints, N users" or the step that failed. It then deletes the scratch copy.

## Accounts and sign-in

### Multi-factor authentication

Every local account requires TOTP MFA on top of its password. You cannot turn it off per account. LDAP and SSO/OIDC accounts use the multi-factor settings of your identity provider.

- Use LDAP or SSO for day-to-day administration. Keep local accounts for break-glass access.
- To record a dedicated emergency administrator, use **Settings > Security & sign-in > Break-glass account**. Sign-in with it raises a High audit event.
- After an admin resets an account's password or MFA, that account's existing sessions end immediately. If you suspect a local account is compromised, use **Reset MFA** without hesitation.

### Minimum password length

Set `LocalAccounts.MinimumPasswordLength` to your password policy's minimum. Then create a local account or change a password to confirm it applies. The server enforces it on both paths.

- The value is limited to 8-128 characters. A value outside that range, or one that is not a number, falls back to the default of `12`.
- If you set this a long time ago and never tested it, test it now. In earlier versions the Core accepted the field but the server always used 12.

### Session hygiene

- **Logout ends the session on the server.** A copied session cookie stops working when the user logs out.
- **Revoke sessions after a suspected compromise.** In **Settings > Security & sign-in > Sign-in & accounts**, use **Revoke sessions for a user…**. It works for local, LDAP and SSO accounts. For a fleet-wide incident, use **Revoke ALL sessions…** (shown in Advanced view). It signs everyone out, including you, and changes the session-signing key.
- **See where you are signed in** in **Active sessions**. Sign out a device you do not recognise, or every other session at once.
- **Set `Authentication.IdleTimeoutMinutes`** (default `60`) to match your inactivity policy. It ends an idle session separately from the absolute `Authentication.SessionHours` limit, so a login left open at an unattended desk does not stay valid for the full session window.

### Roles

Two role limits protect sensitive actions:

- Changing the full server configuration, including `Authentication.Enabled`, needs Super Admin or admin. Patch Admin cannot do it.
- Standard enrollment tokens and enrollment packages need Deployer or Standard Admin. Operator cannot create them.

Keep Patch Admin to patch policy and Operator to dashboard and report access. Give the role that owns a sensitive action to the person who does it.

## Access model

- Keep the Core on a trusted management LAN, VPN or trusted reverse proxy.
- Use HTTPS and replace self-signed certificates for production. On a public domain, set `WebServer.TlsMode="letsencrypt"` for an automatically issued and renewed certificate that browsers trust, with no shell steps. See `Server/README-Server.md`, "TLS certificate modes". On a LAN with no public DNS, `TlsMode="selfsigned"` gives agents a pinned certificate instead of skipping validation.
- Prefer LDAP or SSO/OIDC for day-to-day administration. Keep local accounts for break-glass use, so MFA and account lifecycle stay with your identity provider.
- Use named accounts for accountability. Do not share one.
- Assign the lowest practical role. There are eight: Super Admin, System Admin, Security Auditor, Standard Admin, Deployer, Patch Admin, Operator and Viewer. An account can hold more than one, so combine the narrow roles instead of reaching for a broad one.
- Reserve Super Admin for user management, endpoint deletion, maintenance policy and system updates.
- Security Auditor cannot reveal a BitLocker recovery key. A role that can read every recovery key in the fleet is not an audit role.

## Signing and update trust

Toolkit update packages and Standard agent self-updates need a manifest signed offline. The signing private key must never be on the server.

- **Queue signing.** Privileged-queue requests are signed by a separate `endpointops-queue-signer` service under its own `endpointops-signer` account. After any manual server change, confirm the web application still cannot read the signing key.
- **File checks.** `RequiredFilesSync.RequireSha256` defaults to `true`. Leave it on.
- **Compliance CSVs.** For Enterprise mode, `RequireSignedComplianceCsv` puts `ComplianceSoftware.csv`, `UninstallList.csv` and `Exclusions.csv` under the same certificate signing as `config.json` and `RequiredFiles.json`. Turn it on if the network share that holds them is not tightly access-controlled.

### Toolkit updates refuse a downgrade

The server reads the installed `Version` from `EndpointOps.manifest.json` in the application folder and refuses a release that is older, whether it arrives as a ZIP, as the latest release or as a specific version you name.

- Forward updates and re-applying the same version work as usual.
- A fresh install with no manifest is not checked.
- To roll back on purpose, set `AllowToolkitVersionRollback: true` in the root-only `toolkit-update-trust.json`, apply the older release, then set it back to `false` straight away. While it is on, each downgrade is recorded as a warning in the toolkit update log, and nothing else alerts you if it stays on.

### Root-approval files authorize one operation

An approval file for a privileged queued operation, such as dependency or OS maintenance, authorizes one operation. The first successful check marks it not-approved and records a timestamp and the `RequestId` that used it. Create one approval file per operation.

### Updates by signed git tag

`endpointops-toolkit-update --git-ref <ref>` deploys the live server. It accepts only a GPG-signed annotated git tag, verified against a pinned key before anything is applied.

1. In `/etc/endpointops-privileged/toolkit-update-trust.json` (the file the ZIP signing scheme also uses), set `TrustedGitTagSigningFingerprints` to the release signer's 40-character GPG fingerprint and `TrustedGitTagSigningPublicKeys` to the armored public key. Leave `RequireSignedGitTag` at its default `true`.
2. Cut the release with `git tag -s v<version> -m "..."`, push it and deploy that tag with `--git-ref v<version>`. A branch name such as `main` is not a tag object and fails verification.
3. If `RequireSignedGitTag` is on and no fingerprint or key is pinned, git-ref deploys refuse to run. This is intended. Pin the key instead of turning the check off.
4. The release-signing GPG private key stays on the release engineer's machine and never reaches the server. Only the public key and fingerprint are pinned on the server.

### Offline code-signing certificate for Windows agents

The Windows Standard agent's scheduled task runs with `AllSigned`. `EndpointOpsStandardAgent.ps1`, its installer and the local-updater script are Authenticode-signed with a dedicated, offline-kept code-signing certificate (2048-bit RSA/SHA256, 5-year validity) using `Sign-EndpointOpsScripts.ps1`.

- **Point to the public certificate.** Set `WindowsCodeSigningCertificatePath` (in all four config templates) to the public `.cer` file on the server. The default is `Standard/windows/EndpointOpsCodeSigning.cer`. Only the public certificate goes on the server. The private key stays on the offline signing machine and is never committed or shared.
- **Enrollment packages carry it.** New enrollment packages include the certificate. The installer imports it into `Cert:\LocalMachine\TrustedPublisher` and `Cert:\LocalMachine\Root`. A self-signed certificate needs Root trust as well as TrustedPublisher.
- **Replace it before it expires.** The certificate lasts 5 years. Generate a replacement, re-sign and redeploy before then. Under `AllSigned`, an expired certificate has the same effect as no certificate: agents refuse to run the script.
- **Pilot first.** On a Windows lab machine, confirm that `AllSigned` runs the signed script, that a hand-edited file makes the scheduled task fail and that a full self-update cycle re-signs and still works.

## Endpoint agents

### Recommended defaults

```json
"AgentApi": {
  "RequireHttps": true,
  "CheckInIntervalMinutes": 60
},
"AgentUpdate": {
  "Enabled": true,
  "AllowAgentSelfUpdate": true,
  "AllowServerDirectedUpdate": true
}
```

Keep check-in intervals between 30 and 60 minutes unless you have a clear operational need.

### Endpoint identity

- Keep `AgentId` and `AgentSecret` during upgrades.
- Do not force a re-enroll unless you mean to replace the endpoint's identity.
- Remove stale endpoints in the console. Do not edit `endpoints.json` by hand.

### Retired endpoints

Retiring a Standard endpoint (the **Remove** action, or a direct API call) blocks that identity from re-enrolling or checking in until an administrator reactivates it. Its old credentials are voided permanently.

To bring a retired device back, open **Endpoint Inventory**, switch to **Retired** and select **Reactivate**. You can also call `POST /api/admin/standard/endpoint/reactivate`. The device, or a fresh install, then re-enrolls with a valid token. Active endpoints are not affected.

### Enrollment tokens

- **Set `maxUses` for bulk deployment.** `AgentApi.DefaultMaxUses` is `1`. If one token enrolls many machines, enter **Maximum uses** in **Deploy agents**, or send `maxUses` in the API body.
- **Pin tokens to known hosts.** The optional hostname and MachineGuid fields under **Advanced token details** in **Deploy agents** limit a token to the machines you expect. A leaked token then enrolls only one of them.
- **Enrollment failures are rate-limited.** `/api/agent/enroll` rejects repeated failed attempts from one source IP (`EnrollThrottleEnabled`, default `true`) with "Too many enrollment attempts." Only failed attempts count. If a legitimate deployment sees this, look for automation retrying a wrong or expired token.

### agent-config.json is locked down

`agent-config.json` holds the plaintext `AgentSecret` used for every check-in. The agent restricts it to `SYSTEM` and `Administrators` each time it writes the file, on new installs and on enrolled machines. No action is needed.

### Moving agents to a new server address

Set `AgentApi.ServerUrl` and enrolled agents switch to the new address at their next check-in, so you do not reinstall each endpoint. Leave it blank (the default) and agents keep the URL they enrolled with.

- The old URL must still work. An agent has to reach the current server to learn the new address. Use this for planned moves: a DNS or domain rename, a reverse-proxy path change, or a load-balancer cutover where the old address still routes. If the old URL is already dead, edit `agent-config.json` by hand or reinstall.
- Agents refuse to change from `https://` to `http://` and log a warning.
- Each accepted change is logged on the agent with the old and new URL. Check the agent logs after a move to confirm the fleet has switched.

### Tamper resistance

All three Standard agents resist local changes to the installed script.

- **Windows:** the scheduled task runs with `-ExecutionPolicy AllSigned`. Editing the installed `.ps1` breaks its signature and PowerShell refuses to run it.
- **Linux and macOS:** the installed script is marked immutable (`chattr +i` or `chflags uchg`). Even root cannot overwrite it without clearing the flag. Self-update clears the flag, writes the new version and sets it again.
- **All platforms:** at start-up the agent compares the running script's hash with an installed manifest and signature. Set `AgentUpdate.RequireInstalledArtifactSignature=true` to make a mismatch stop the agent from checking in. With `false` it logs a warning only. Keep `false` until the manifest and signature files have reached your fleet. New installs and any agent that has self-updated once have them. Older untouched installs do not.

**What this does not stop.** A fully privileged (SYSTEM or root) attacker who is patient and skilled can still delete the Windows scheduled task, or clear the immutable flag on Linux and macOS, edit the script and set the flag again. Nothing signals that unless auditd, EDR or file-integrity monitoring watches for it. The design does not cover re-signing with a stolen key, because the signing key never reaches a server or endpoint. What you get: casual and automated tampering is stopped, and skilled tampering becomes a distinct, auditable action instead of a silent edit.

### Signed Tray companion and User Prompt scripts

`EndpointOpsTray.ps1` and `EndpointOpsUserPrompt.ps1` are Authenticode-signed and launch under `-ExecutionPolicy AllSigned`.

- With the shipped config templates you do nothing. `TrayCompanion.UseExecutionPolicyBypass` is `false`. Enrolled endpoints download both scripts again at every check-in, so they pick up signed versions on their own.
- Leave `UseExecutionPolicyBypass` at `false`. Set it to `true` only as a documented lab or debugging exception. It turns off both the `AllSigned` launch enforcement and the pre-launch signature check.
- If a script fails to install, look in the agent log for "is not validly Authenticode-signed". It means the server's copy is not signed. Sign it with `Sign-EndpointOpsScripts.ps1`. It is not a download problem.

### Linux application updates

The Linux Standard agent can apply apt, dnf, yum and zypper updates during check-in. It is off (`LinuxAppUpdates.Enabled=false`) and, once enabled, runs as a dry run (`DryRun=true`). With `Enabled=true` and `DryRun=true`, the agent only counts pending updates. It installs nothing until you set `DryRun=false`.

1. Enable it on one sandbox endpoint with `DryRun=true`.
2. Confirm the reported pending count matches reality.
3. Set `DryRun=false` on that endpoint. Consider a wider rollout only after that.

Other points:

- The Linux Standard agent already runs as root, so this feature adds no new privilege.
- Put packages you never want updated automatically in `LinuxAppUpdates.Exclusions`, for example kernel packages and pinned infrastructure tooling. Standard mode has no CSV-share exclusion like Enterprise mode's `Exclusions.csv`. The exclusions are a policy list sent to the agent.
- `Deployment.FleetRolloutPaused` stops this feature fleet-wide, as it does agent self-update and queued jobs.

### macOS application updates

The macOS Standard agent can apply Homebrew updates during check-in. It is off (`MacOSAppUpdates.Enabled=false`) and runs as a dry run once enabled.

- Only Homebrew is covered. Apple system updates (`softwareupdate`) are not, just as Windows Update is separate from WinGet. Most managed macOS fleets have no Homebrew. The agent detects that and reports "nothing to do".
- Homebrew refuses to run as root. The agent runs as a root LaunchDaemon and runs `brew` as the Homebrew installation's non-root owner with `sudo -u`. If it cannot find a non-root owner, it does nothing and says why.
- Pilot the same way as Linux: one sandbox endpoint with `DryRun=true`, confirm the pending count, then set `DryRun=false`.
- `Deployment.FleetRolloutPaused` applies here too.

### macOS deployment

Use **Deploy agents** to generate macOS enrollment packages or commands. Distribute the package or command through your MDM, RMM or remote-support tool. Do not store reusable enrollment tokens.

## Deployment mode

Choose one mode and keep it.

- **Enterprise mode:** the Core runs enterprise-aligned operations. The Standard Agent API is off.
- **Standard mode:** agent enrollment, check-in, jobs, tags and repository are on. LDAP, OIDC and domain assumptions are off.

## Tags

Use static tags for labels you control, such as `pilot`, `production`, `vip`, `server-room` and `branch-office`.

Use dynamic tags for classifications the server calculates:

- outdated agent
- missing EPP
- no recent check-in
- BitLocker not reported
- Windows build not reported

Manage tags on the **Tags** page.

## Service checks

Open **Compliance** and select **Service checks and products**. Use service checks for a short list of high-value controls: EPP and EDR agents, Wazuh, Tenable, backup agents, remote-support agents and other required security services. Do not list every service on the endpoint.

1. Start new rules with `ExpectedStatus=Present` if service names vary by platform or product version.
2. Change to `ExpectedStatus=Running` once the service name is proven reliable.
3. Fill in the platform-specific field, not a generic name: `WindowsServiceName`, `LinuxServiceName` or `MacOsServiceName`.
4. Keep `FailWhenMissing=true` for required security tooling.
5. Set `FailWhenNotRunning=true` only for services that must run all the time.
6. Pilot a new check on a small endpoint group first.

| Control | Windows example | Linux example | macOS example |
|---|---|---|---|
| Wazuh | `WazuhSvc` | `wazuh-agent.service` | `com.wazuh.agent` |
| Tenable/Nessus Agent | `Tenable Nessus Agent` | `nessusagent.service` | `com.tenablesecurity.nessusagent` |
| EndpointOps Agent | `EndpointOpsStandardAgent` | `endpointops-standard-agent.service` | `com.endpointops.standard.agent` |

The endpoint inventory search matches the values endpoints report. A service name or label such as `wazuh`, `missing` or `running` narrows the list. There is no `service:` prefix.

## Compliance products

Wazuh, Tenable and Commvault detection comes from the `ComplianceProducts.Products` list. Edit it in **Compliance > Service checks and products**. Each entry is `{Name, Enabled, WindowsProgramPatterns, WindowsServiceNames, WindowsServiceDisplayPatterns, LinuxPackageNames, LinuxServiceNames, MacOSPackageIds, MacOSLaunchdLabels}`.

- **Turn on what you run.** The feature and every example product ship disabled. Enable the feature and the products your environment uses.
- **Add your own products.** A new backup, EDR or agent product needs only pattern lists. No agent change is needed.
- **Separate patterns with commas.** A pattern can contain spaces, for example `Wazuh Agent, Wazuh`. Do not use spaces as separators.
- **Inventory columns follow the list.** Each endpoint reports one `ComplianceProducts` array, and the inventory shows one column per configured product. The old per-product fields (`WazuhInstalled`, `WazuhVersion`, `WazuhStatus` and similar) no longer exist. A saved column layout that names a removed column drops it. Reopen the column chooser to pick the current columns.
- **Version baselines use the product name.** `InventoryVersionBaselines` keys match each product's `Name` (for example `WazuhVersion` is now `Wazuh`). The old key names still work as a fallback, but enter the baseline under the new key.

## Software rules and the package picker

The **Software rules** page holds Exclusions (packages to hold back) and Removals (the uninstall list). **Compliance** holds the software compliance list. Each has a search box above its table. It searches the software your fleet has reported. Select a result to add a row. You can still type a package by hand for software no endpoint has reported yet.

- The picker needs `SoftwareInventory.Enabled=true` so endpoints report software.
- **On Windows, check the package ID.** The inventory records the registry `DisplayName` (for example "Google Chrome"). Exclusions, the uninstall list and the compliance list match the WinGet package ID (for example "Google.Chrome"). Windows results show a warning for this. Run `winget list` to confirm the real ID before you rely on a picked value.
- On Linux and macOS the inventoried names are the real apt, dnf, rpm and package identifiers, so picked values match directly.

## Endpoint inventory

The inventory comes from one Standard source, so no second view can disagree with it. If a figure looks wrong, check the server log and the endpoint's own last report.

Keep these columns visible:

- endpoint name
- OS
- Windows build/release
- last check-in
- agent version
- EPP and pattern version
- Wazuh/Tenable/Commvault
- Secure Boot/BitLocker/compliance

Open **Columns** to change them.

### Agent and server versions

The server, the Core and all three Standard agents (Windows, Linux, macOS) share one version number in the format `YY.MM.iteration`, so an endpoint is current or not by comparison with a single number. `README.md` has the detail.

**Help > About** shows the running server version and the bundled agent package version for each platform. Check both after patching. The server and the agent package are separate, and an agent's version changes only when that platform's agent code changes, so a server ahead of an agent is normal and a server behind one is not.

If an endpoint's Agent version does not match the current platform version in the Core despite a recent check-in, the endpoint runs an outdated build or its check-in left out the version field.

## Updates and maintenance

Use **Settings > Server > Updates & maintenance** for toolkit ZIP updates, operating system and kernel package updates inside the Linux server or LXC, and application dependency maintenance. Back up or snapshot the LXC before a major upgrade.

Set the policy flags like this:

| Flag | Recommended production default |
|---|---|
| `ToolkitUpdate.AllowWebUpdate` | `true` only for trusted Admin users and maintenance windows. |
| `SystemUpdate.AllowWebUpdate` | `false` unless you approve OS package updates through the console. |
| `Dependencies.AllowWebUpdate` | `true` only where you have tested the dependency broker. |

### Keep the maintenance broker's sandboxing as shipped

The root-privileged `endpointops-dependency-update.service` uses three sandboxing directives: `PrivateTmp`, `ProtectHome` and `NoNewPrivileges`. More directives break apt's privilege drop to the `_apt` user during a real `apt-get update`, so OS and dependency maintenance fails in a way the broker's logs do not explain. If you harden this unit further, test it against a real package operation, not an empty queue.

### Custom paths

If you use a custom `APP_ROOT`, `CONFIG_DIR`, `DATA_DIR` or `LOG_DIR`, check these after every upgrade:

```bash
systemctl cat endpointops-webapp.service
systemctl cat endpointops-dependency-update.path
grep -A20 '"WebServer"' /etc/endpointops/EndpointOps.config.json
```

The update tool keeps custom paths and patches the systemd path watchers to match.

## Update Options

Open **Settings > Endpoints & agents > Agent updates**.

`UpdateOptions.Enabled` is the master switch for the patch phases that Update Options controls.

### Windows Update and Microsoft Update

- Keep Windows Update and Microsoft Update patching off until you have run a pilot.
- Start with `ScanOnly`. `ScanOnly` and `-DryRun` only read. They report updates and EULA requirements. They do not accept EULAs or download or install anything.
- Turn on `Install` after you have reviewed the `ScanOnly` output and approved your maintenance and reboot policy.
- Keep `IncludeDrivers`, `IncludeFirmware` and `AutoReboot` off unless your maintenance policy allows them.

**`IncludeFirmware` is not a driver setting. It is the riskiest switch in this section.** OEM UEFI and BIOS updates arrive through Windows Update as driver packages, so `IncludeDrivers` alone would admit them. `IncludeFirmware` (default `false`) is the separate gate that keeps them out.

Leave it off unless you have decided that unattended firmware flashing is acceptable on these endpoints. A failed flash is the only patching outcome that can leave hardware unbootable. This phase does not suspend BitLocker, check that the machine is on AC power or stage the rollout. A firmware update it installs can also trigger a BitLocker recovery prompt at the next boot. If you turn it on, pilot on one machine you can physically recover, and make sure you can produce that machine's BitLocker recovery key first.

`IncludeFirmware` has no effect while `IncludeDrivers` is off, because the driver filter stops firmware updates being offered.

### WinGet applications and N-1

`PatchWinGetApplications` is set explicitly in the templates so the console and the runtime agree. `UpdateOptions.OnlyApplyNMinusOne=true` applies only to third-party WinGet applications. When it is on:

- Microsoft package IDs upgrade to the latest version immediately.
- Windows Update and Microsoft Update selections are never delayed.
- Other WinGet packages upgrade only to the previous available version, when WinGet offers one.

### Different options for a tag or group

`UpdateOptionsRules` is empty by default. Add entries to give a tag or group its own Update Options instead of the single `UpdateOptions` block. For example, put a `Servers` tag on `ScanOnly` while everything else runs `Install`. Use **Add scoped rule** in **Agent updates**.

Each entry is `{id, scope_type: "tag"|"group"|"agent"|"*", scope_value, Enabled, options: {...same keys as UpdateOptions}}`. The server picks one rule per endpoint, the most specific match (`agent`, then `tag`, then `group`, then `*`). A tie goes to the rule higher in the list. The agent fetches that rule from the server. If it has no server credentials or the request fails, it uses the flat `UpdateOptions` block. `Validate-EndpointOpsConfig.ps1` warns if two rules can match the same endpoint or a rule's scope is empty or not recognized.

### Maintenance windows

**Maintenance windows** in **Agent updates** records allowed days, patch hours and restart hours per tag. The server passes a matching window to the agent as advisory information. Agents do not enforce windows yet, and the dialog says so. Windows are off by default.

## Delivery Optimization

In a small office with no WSUS or SCCM, Delivery Optimization is the way to get bandwidth savings for Windows and Microsoft Update. Open **Settings > Endpoints & agents > Agent updates** (Advanced view). This is separate from Update Proxy / Cache. It sets only Microsoft's supported `DODownloadMode` policy and the `DoSvc` service state. It does not intercept, proxy or replace Windows Update traffic.

- `Enabled` is the master switch. It is off by default.
- `Mode`: `ScanOnly` reports whether `DODownloadMode` and `DoSvc` match policy and changes nothing. `Enforce` writes `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization\DODownloadMode` to your `DownloadMode` and starts `DoSvc` if `EnsureServiceRunning=true`. Pilot in `ScanOnly` first, as with Windows Update patching.
- `DownloadMode`: `0` Off, `1` LAN, `2` Group, `3` Internet peers, `99` Simple, `100` Bypass. Use `1` for a small office with no WSUS, so peers stay on the local subnet. Use `2` alongside domain WSUS or SCCM, which limits peer sharing to the AD site or domain.
- `EnsureServiceRunning` also corrects the `DoSvc` startup type and state when you enforce.

Results appear under the compliance category `DeliveryOptimization` (`PASS`, `FAIL` or `ERROR`), separate from service checks and Windows Update phases.

## Logs and audit history

### Where updates are logged

On the Linux server or LXC, a toolkit update repairs log and status file ownership before it restarts the web service. Status is written to:

- `/var/log/endpointops-app/toolkit-update.log`
- `/var/log/endpointops-app/system-maintenance.log`
- `/var/lib/endpointops-app/toolkit-update-last.json`
- `/var/lib/endpointops-app/system-update-last.json`

### Audit history survives updates

A toolkit update keeps server logs and audit history. Before it applies the new build, the updater takes a timestamped backup of `/var/log/endpointops-app`. It repairs ownership and permissions without deleting or truncating any log file. The backup path is recorded as `LogBackupPath` in `toolkit-update-last.json`.

The operator audit stream is `/var/log/endpointops-app/endpointops-audit.log`. **Audit Logs** also reads older audit-like entries from `/var/log/endpointops-app/endpointops-webapp.log`, so earlier history stays visible.

## Finding things in the console

The rail groups the pages. **Operate** holds Overview, Needs attention, Endpoints, Vulnerabilities and Reports. Under **Configure** are the other groups. **Settings** is one page of rows, and each row opens a dialog for that area. **Help & guides** holds these guides. Press `Ctrl`+`K` to search pages, settings, endpoints and commands at once. A setting found this way opens in its dialog with the setting highlighted. This is usually faster than remembering where a setting lives. `README.md` has the full map.

The bell in the top bar lists what needs you, worst first. **Open Needs Attention** at its foot opens the full list.

## Tray companion

The Windows tray companion runs in the logged-in user's session. It is on by default. Configure it in **Settings > Endpoints & agents > Tray companion**.

- It runs **without elevation**. Never use it to run a package manager or a privileged update script directly.
- A **Run updates now** request goes into the request queue with `Source=EndpointOpsTray` and `Choice=UpdateNow`. The elevated request processor treats it as untrusted input and validates it before it creates a controlled one-shot updater task. Keep that boundary: an unelevated process may ask, and only an elevated validator may act.
- The updater writes the companion's endpoint status to `LocalRoot\State\current-status.json`.
- Set `UseExecutionPolicyBypass` to `false` in production. It is only for an unsigned lab pilot. It turns off both the `AllSigned` launch enforcement and the pre-launch signature check.
- On Standard-only endpoints, keep the tray status-only unless you have deployed and tested the full elevated request processor.
- The companion allows one instance per logged-in user, so the scheduled task, the HKLM `Run` fallback and the common Startup shortcut cannot leave duplicate tray processes.
- The tray script comes through the authenticated agent API (`/api/agent/tray-companion`), so an enrolled endpoint missing the script still gets it. Start-up and fatal errors go to `%LOCALAPPDATA%\EndpointOps\EndpointOpsTray.log`.

### If the tray task is missing

On a Standard endpoint with `TrayCompanion.Enabled=true`, these appear after the Windows agent checks in:

- `C:\ProgramData\EndpointOpsStandard\EndpointOpsTray.ps1`
- `C:\ProgramData\EndpointOpsStandard\tray-config.json`
- Task Scheduler task `\EndpointOps\EndpointOpsTray`
- Common Startup shortcut `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\EndpointOpsTray.lnk`
- HKLM Run key value `HKLM\Software\Microsoft\Windows\CurrentVersion\Run\EndpointOpsTray`
- Diagnostic file `C:\ProgramData\EndpointOpsStandard\State\tray-deployment-last.json`
- Agent log `C:\ProgramData\EndpointOpsStandard\Logs\EndpointOpsStandardAgent.log`

If the script and config exist but the task does not, read `tray-deployment-last.json` and the agent log first. The agent treats the old placeholder task path `\YourOrg\` as `\EndpointOps\`.

## Wazuh log forwarding

Open **Settings > Logs & audit > Log forwarding**.

- Put the Wazuh API token in `LogForwarding.Wazuh.ApiTokenFile`. Never paste an API secret into a setting in the browser.
- Failed sends go to `LogForwarding.Wazuh.SpoolFile`. Limit it with `SpoolMaxEvents`, `SpoolMaxBytes` and `SpoolMaxAgeDays`, so an outage or a bad token cannot fill the server's disk.
- Keep `LogForwarding.Wazuh.VerifyTls=true` except in a temporary lab.
- Treat the spool as security telemetry. Include it in backup, disk-space and log-retention reviews.

## Update Proxy / Cache

Update Proxy / Cache is off by default. While `UpdateProxyCache.Enabled=false`, or when the section is missing from an older config, endpoints update directly from the vendor. Manage nodes in **Settings > Endpoints & agents > Cache & proxy nodes**.

### What it does

- Lets endpoints prefer one or more Linux proxy/cache servers for update traffic, where the vendor's delivery method allows it.
- Supports static proxy lists and a load balancer or traffic controller that picks a proxy for each endpoint.
- Allows direct vendor internet fallback when you permit it.
- Reports which proxy was selected, the selection mode, whether fallback was used, proxy health and cache hits and misses, where available.
- Adds a Linux proxy/cache role under `LinuxProxyCache/` with `/health`, `/api/proxy/status`, `/api/proxy/load`, `/api/proxy/cache-stats` and `/api/proxy/select` endpoints.

### What it does not do

- It does not intercept TLS, inspect HTTPS, substitute certificates or act as a man-in-the-middle.
- It does not turn off vendor certificate validation, package signature checks, repository metadata validation, WinGet trust or Windows Update trust.
- It cannot cache every vendor flow. Some sources are CDN-backed, tokenized, range-request heavy or pinned to vendor TLS. Use direct access or non-inspecting CONNECT forwarding for those.

### What caches well

- **Agent packages and internal EndpointOps artifacts:** good candidates when hosted on your proxy/cache or repository server.
- **Linux package managers:** often cacheable through native repository mirrors or a package-aware cache. apt, dnf, yum and zypper must still validate repository metadata and signatures. Pilot kernel and release-upgrade flows carefully.
- **WinGet:** manifests and installer URLs are cacheable only where the vendor's CDN allows it. WinGet source trust and installer signature validation stay in force.
- **Windows Update and Microsoft Update:** these use Microsoft Delivery Optimization, WSUS, Microsoft Connected Cache or direct Microsoft endpoints. EndpointOps does not replace them and cannot intercept Microsoft HTTPS traffic.
- **macOS updates:** Apple controls these flows. They may need direct Apple access or Apple-supported caching. EndpointOps records telemetry and selection only, for future agent support.

### Fallback behavior

- `DirectInternetFallback=true` lets endpoints go direct to the vendor after a proxy failure or an uncacheable flow.
- `RequireProxyWhenEnabled=true` or `Mode=ProxyRequiredNoDirectFallback` blocks direct fallback. If no healthy route exists, the endpoint stops safely and logs the reason.
- If the load balancer and the static proxies are both off, endpoints go direct when fallback is allowed. If it is not allowed, validation reports the policy as unsafe.

### Windows Update bandwidth

Update Proxy / Cache saves no WAN bandwidth for Windows Update or Microsoft Update, in any environment, because EndpointOps never intercepts Microsoft HTTPS traffic.

- **Small office, no SCCM or WSUS:** every endpoint downloads from Microsoft directly, or through Delivery Optimization peer caching if you enable it separately through Group Policy or Intune. To reduce this traffic, use [Delivery Optimization](#delivery-optimization) or Microsoft Connected Cache. The EndpointOps proxy does not help.
- **Domain with SCCM or WSUS:** the savings come from the WSUS or SCCM distribution point, which the Windows Update Agent already uses. EndpointOps scans, reports and, if enabled, drives installs on top of what WSUS or SCCM delivered.

Patch compliance reporting is not affected. Scan results, install status and update history come from the local Windows Update Agent, whichever route delivered the bytes. A `Blocked` proxy route affects reporting only if it stops the whole agent run before the Windows Update phase. Windows Update going direct to Microsoft never leaves a gap.

### Traffic-controller nodes (authentication)

This applies only if you run the traffic-controller role (`UpdateProxyCache.Enabled=true` with `LoadBalancer.Enabled=true`). It is off by default, and Standard-mode fleets do not use it.

1. Set `RequireAuthToken` and `AuthToken` in the proxy/cache server's own `config.json`. A fresh install generates a random token. Copy that exact value into every endpoint's `UpdateProxyCache.Security.AuthToken`.
2. Generate an RSA key and a self-signed certificate. Set `SigningKeyFile` and `SigningKeyId` on the server. Pin the certificate and KeyId on every endpoint in `TrustedProxyMetadataSigningCertificates` and `TrustedProxyMetadataSigningKeyIds`.

Endpoints enforce `UpdateProxyCache.Security.RequireSignedProxyMetadata` (default `true`). Until the server has a signing key, endpoints reject every `/api/proxy/select` response and use static or direct routing. This is intended. Configure the signing key. Do not turn the check off.

### Static proxies and multi-site selection

A proxy server entry has `Name`, `Url`, `Site`, `Priority`, `Enabled`, `HealthCheckUrl` and `MaxLoadPercent`. Names are unique. Use HTTPS URLs in production. The server picks a route in this order:

1. A healthy same-site proxy under the load threshold.
2. A healthy same-site proxy with the best priority and load score.
3. A healthy cross-site proxy, when cross-site fallback is allowed.
4. Direct internet fallback, when allowed.
5. No route, and the endpoint stops safely.

The traffic controller replies with this structure:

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

### Sizing

Start with a separate Linux server for each major site. Do not install it on the main EndpointOps server by default.

| Endpoint count | vCPU | RAM | Cache disk | Notes |
|---:|---:|---:|---:|---|
| Up to 250 | 2 | 4 GB | 100 GB | Small pilot or site cache |
| 250-1000 | 4 | 8 GB | 250-500 GB | Typical site cache |
| 1000+ | 8+ | 16+ GB | 1 TB+ SSD-backed | Consider several proxies and a traffic controller |

Use `LinuxProxyCache/install-endpointops-proxy-cache.sh` for the EndpointOps control-plane endpoints. Run a standard Linux caching or forwarding service beside it only where vendor terms allow, and without TLS interception. Set cache retention, maximum size and service logs to match local policy.

### Firewall

- Endpoints to proxy/cache: allow TCP 8443 by default, or your configured HTTPS port.
- Proxy/cache to vendor update sources: allow the vendor outbound HTTPS and repository traffic you need.
- Proxy/cache to the EndpointOps server: allow only if you use reporting or artifact synchronization.
- Admin access: limit SSH and management endpoints to admin networks.
- Never expose proxy/cache control-plane endpoints to the internet.

### EPP exclusions

Use narrow, path-based EPP exclusions only for cache directories and log folders, after you check the service account, ACLs and process identity. Do not exclude package-manager executables globally. Do not exclude downloaded installers from scanning, unless your EPP vendor requires a narrow cache-folder exclusion and you keep package signature validation.

### Validate and troubleshoot

- Run `Validate-EndpointOpsConfig.ps1` after you edit proxy/cache policy.
- In **Cache & proxy nodes**, check direct fallback, proxy URLs, the load-balancer URL, load thresholds and the warning text.
- Check endpoint logs for: proxy/cache enabled or disabled, selected proxy, selection reason, same-site or cross-site choice, health-check result, fallback used or blocked and the final update result.
- In a lab, query the role with `curl -k https://proxy.example.com:8443/health` and `curl -k https://proxy.example.com:8443/api/proxy/status`. In production, use valid certificates and drop `-k`.
- Once endpoints report telemetry, the inventory's proxy columns show the selected proxy and fallback status.

### Turn it off

Set `UpdateProxyCache.Enabled=false`, save the config and redeploy or sync it. Endpoints return to direct updates. Keep direct fallback on during the move unless your maintenance window can accept endpoints stopping with no route.
