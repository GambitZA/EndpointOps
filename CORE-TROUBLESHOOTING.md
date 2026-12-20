# Core troubleshooting guide

Each entry gives what you see, the likely cause and the fix. Search for the exact message you see on screen or in a log.

## Start here

Try these two tools before you read any entry.

1. Open **Settings > Health & support > Is EndpointOps healthy?** It checks the server clock, free disk space, every EndpointOps timer, the queue signer, trust pins, the licence authority and backup age. Each row that fails, warns or is unknown names its cause and the next step. Select **Check again** after you fix something.
2. If you need help from support, open **Settings > Health & support > Support bundle**. You see what the file contains and untick any section before you download it. Nothing is sent anywhere.

You can also run the **diagnostic wizard** from **Help > Troubleshooting**. It checks your server's live data and links each result to the matching entry here.

The server, the Core and every Standard agent share one version number. A component that reports a different number has not been updated. **About** shows what this Core runs and the bundled agent versions. `CHANGELOG.md` lists each release.

Two defaults change what "normal" looks like. The Tray Companion (`TrayCompanion.Enabled`) is **on** by default. A destructive restore can be approved with step-up MFA alone, with no root-approval file, once `Security.RequireStepUpForDestructive` is on.

## Agents and endpoints

### Agents never self-update, and the log says the manifest KeyId is not trusted

**Symptom.** The agent log repeats `Signed update artifact is not available: standard-agent manifest KeyId is not trusted by server config`. The Core's configuration validation reports a violation that begins `Agent update trust is corrupt`.

**Cause.** The stored agent update trust list is damaged. A certificate or key id that was saved as a single string was split into one character per entry and cut off, so no certificate can be rebuilt from it. Re-saving the old value does not repair it. Until you replace it, the server serves an empty trust list, and agents refuse unsigned updates.

**Fix.**
1. Open the agent update trust settings and enter the full certificate (PEM) and key id again.
2. Approve the queued request. It needs the usual root approval, like any change to that file (see "An agent update trust change or fleet job is Waiting for a root approval").

### WinGet packages are reported as updated but stay at the old version

**Symptom.** An endpoint reports a successful WinGet pass, but the packages keep their old version.

**Cause.** Older agents treated every WinGet command as a success because the exit code could not be read. Current agents log the result of each install and copy a failed command's output into the agent's `Logs` folder.

**Fix.**
1. Update the agent to the current version.
2. If packages still do not update, read the log in `State\..\Logs` on the endpoint. It records why each command failed.

### A Windows endpoint reports "The single-instance lock is held but no agent run is in progress"

**Symptom.** The agent refuses to run and logs this message.

**Cause.** Something holds the agent's single-instance lock while no agent run is behind it. This is deliberate. A run that quietly does nothing looks the same as a healthy endpoint. The message also appears when the last run's status is older than the scheduled task's `ExecutionTimeLimit`, so it is no longer believed.

A normal overlap does not produce this. When a run is genuinely in progress, the second run logs a warning, exits with 0 and leaves the status file alone.

**Fix.**
1. Look for a stuck agent process: `Get-Process powershell | Where-Object Path -like '*EndpointOpsStandard*'`.
2. Check Task Scheduler's history for the task's last result.
3. End the stuck process. The next scheduled run picks up normally.
4. If nothing holds the lock and the message continues, treat it as possible tampering. The lock name can be guessed, and holding it silences an endpoint.

### A laptop with no network connection records a failed run instead of skipping

**Symptom.** An endpoint that was offline shows `Failed` with a transport hint in `State\current-status.json`. Task Scheduler shows a non-zero `LastTaskResult`.

**Cause.** This is expected. The scheduled task does not use `RunOnlyIfNetworkAvailable`. A skipped run leaves no evidence, and anyone can cause one by disabling a network adapter. The endpoint is reporting honestly that it could not check in.

**Fix.** None needed. The next run with a connection checks in normally.

### The Core shows an endpoint as stale and its local log shows no errors

**Symptom.** The endpoint appears silent, and the agent log is clean.

**Cause.** The agent is running but not doing work. Two causes look like this: the single-instance lock entry above, and a run that fails before it can write a log.

**Fix.**
1. Check Task Scheduler's `LastTaskResult` for the agent task. It is set even when the agent writes nothing.
2. Check for the single-instance message in the agent log.
3. For a quiet endpoint, open **Needs attention > Health checks**. It gives a labelled best guess: credentials rejected, off the network, asleep or agent stopped.

### Agent is not checking in

**Symptom.** An endpoint does not appear, or its last check-in is old.

**Cause.** The endpoint cannot reach the Core, or the scheduled task is not running.

**Fix.**
1. Confirm the endpoint can reach the Core host and HTTPS port.
2. On Windows, check the task and config, and test the port:

```powershell
Get-ScheduledTask | Where-Object { $_.TaskName -like '*Endpoint*' }
Get-Content "$env:ProgramData\EndpointOpsStandard\agent-config.json" -Raw
Test-NetConnection <server-ip> -Port 4431
```

3. On the server, look for the agent in the log:

```bash
journalctl -u endpointops-webapp.service -n 200 --no-pager | grep -i agent
```

4. If the agent log or Task Scheduler shows a refusal, see "A retired endpoint tries to re-enroll", "Enrollment fails with Too many enrollment attempts" and "Invalid agent credentials fleet-wide".
5. If an agent receives an HTML page or Cloudflare error 1010 instead of an answer, a proxy or firewall in front of the Core is blocking it. Current agents identify themselves as `EndpointOps-StandardAgent/<version>`. Allow that agent through.

### Agent does not update automatically

**Symptom.** Agents stay on an old version. The wizard may report "Agent not updating to the latest policy".

**Cause.** Agent self-update is switched off, or the agents have not checked in since the change. Agents check for updates at normal check-in, so with a 60-minute interval an update can take up to an hour.

**Fix.**
1. Confirm the server policy:

```bash
grep -A20 '"AgentUpdate"' /etc/endpointops/EndpointOps.config.json
```

2. In Standard mode you expect:

```json
"Enabled": true,
"AllowAgentSelfUpdate": true,
"AllowServerDirectedUpdate": true
```

3. Check that a staged rollout is not stalled. A rollout with no progress for `AgentUpdate.StalledRingDays` (default 7, range 1 to 90) is reported in the rollout status and the health band. A pause does not reset that count.
4. If a rollout is paused (`Deployment.FleetRolloutPaused`), resume it.

### The Windows agent scheduled task fails after an upgrade, or stops running after a self-update

**Symptom.** The scheduled task fails. Task Scheduler history shows `PSSecurityException` or `UnauthorizedAccess`.

**Cause.** The task runs with `-ExecutionPolicy AllSigned`. PowerShell refuses any script that has no valid Authenticode signature from a trusted publisher. This happens when the deployed script is unsigned or the signing certificate is not trusted on the endpoint.

**Fix.**
1. Check the installed agent script: `Get-AuthenticodeSignature` on `EndpointOpsStandardAgent.ps1` must show `Valid` and a `SignerCertificate` that matches the certificate at `WindowsCodeSigningCertificatePath`.
2. If it is `NotSigned` or `UnknownError`, sign the script with `Sign-EndpointOpsScripts.ps1` and redeploy.
3. Check that the certificate is in `Cert:\LocalMachine\TrustedPublisher` and `Cert:\LocalMachine\Root` on the endpoint. The installer imports it only if the `.cer` file was in the install package. An endpoint installed before the certificate existed needs a fresh install or `Import-Certificate`.

The agent refuses to install an update that is not validly signed, so an unsigned script on an endpoint means the signing step was skipped before release.

### Tray Companion or User Prompt fails to launch, or the agent log says "is not validly Authenticode-signed"

**Symptom.** The log shows `Downloaded tray script is not validly Authenticode-signed` or `...user prompt script is not validly Authenticode-signed`.

**Cause.** The tray and user-prompt scripts are checked for a valid signature when downloaded and run with `-ExecutionPolicy AllSigned`. The server's copy of the script is not signed. The error does not clear on retry.

**Fix.**
1. Run `Sign-EndpointOpsScripts.ps1` against the script. Use the same certificate as the Standard agent script.
2. For a lab only, `TrayCompanion.UseExecutionPolicyBypass: true` runs an unsigned copy. It also switches off the signature check. Do not use it in production.

### Cannot edit the installed Standard agent script on Linux or macOS ("Permission denied")

**Symptom.** You get "Permission denied" when you edit the installed agent script.

**Cause.** The installer marks the script immutable (`chattr +i` on Linux, `chflags uchg` on macOS) so nobody can change it unnoticed.

**Fix.**
1. Clear the flag: `chattr -i /path/to/endpointops-standard-agent.py` or `chflags nouchg /path/to/endpointops-standard-agent.py`.
2. Make your change.
3. Set the flag again: `chattr +i` or `chflags uchg`. Self-update works either way, but the tamper protection stays off until you reapply it.

### A Windows Standard endpoint's agent-config.json is unreadable by a support or monitoring tool

**Symptom.** A monitoring or RMM tool that used to read `agent-config.json` is now denied.

**Cause.** The file holds the `AgentSecret` in plain text. Only `SYSTEM` and `Administrators` can read it, so a local standard user cannot. This is intentional.

**Fix.** Add the tool's service account to the local Administrators group, or read the data through the agent's own reporting. Do not loosen the permissions to `BUILTIN\Users`.

### A retired endpoint tries to re-enroll and gets "This device was retired and cannot re-enroll or check in until an administrator reactivates it"

**Symptom.** A retired device cannot enroll or check in.

**Cause.** This is deliberate. Re-enrolling must not silently reactivate a retired identity. The retired device's old `AgentSecret` was permanently voided.

**Fix.**
1. Open **Endpoint Inventory** and select the **Retired** tab.
2. Reactivate the device.
3. Enroll it again with a valid token.

### Enrollment fails with "Too many enrollment attempts from this address"

**Symptom.** Enrollment from one address is refused with this message.

**Cause.** The server limits failed enrollment attempts per source address. `AgentApi.EnrollThrottleMaxFailures` (default 10) failures within `EnrollThrottleWindowSeconds` (default 300) lock that address out for `EnrollThrottleLockoutSeconds` (default 900). Only failures count, and a successful enrollment clears the count. A script or RMM tool that retries a wrong, expired or used-up token causes this.

**Fix.**
1. Find the automation that keeps retrying and give it a valid token.
2. Wait for the lockout to end.
3. For a lab only, `AgentApi.EnrollThrottleEnabled: false` switches the limit off. Do not use it in production.

Every failed enrollment is audited with its reason, address, host name and platform. The token is never recorded.

### Changed AgentApi.ServerUrl in the console but an agent still uses the old address

**Symptom.** An agent keeps contacting the old server address.

**Cause.** The agent has not checked in since you saved the change, or the old address is unreachable. A new address can only be delivered over a working connection to the old one. The agent also refuses to move from `https://` to `http://`.

**Fix.**
1. Check the agent's log for `Server URL changed by console instruction`.
2. If the line is missing, wait for the next run or trigger one.
3. If the log says the change was "ignored", the new value is probably `http://` while the agent uses `https://`. Use an `https://` address.
4. If the old address is dead, edit `agent-config.json` on the endpoint or reinstall the agent.

### Endpoint appears twice

**Symptom.** One computer is listed two times in the inventory.

**Cause.** The agent was force re-enrolled, an old identity record remained, or the agent config was deleted before a reinstall.

**Fix.**
1. Confirm only one scheduled task or systemd timer is active on the endpoint. On Windows:

```powershell
Get-ScheduledTask | Where-Object { $_.TaskName -like '*Endpoint*' -or $_.TaskPath -like '*Endpoint*' }
Get-Content "$env:ProgramData\EndpointOpsStandard\agent-config.json" -Raw
```

2. Remove the old record in **Endpoint Inventory**.
3. Avoid force re-enrollment unless you mean to replace the endpoint's identity.

### "Invalid agent credentials" for the whole fleet with no config change

**Symptom.** Every agent is refused with valid credentials.

**Cause.** The endpoints datastore file is damaged, usually by a full disk, a permission change or a manual edit.

**Fix.** Check free disk space, the file's permissions and who edited it last. Restore from a backup if the file is damaged.

### Endpoint data looks wrong or out of date

**Symptom.** A figure on a page does not match what the endpoint reports.

**Cause.** The page shows what the server holds. Start with what the server has, not the screen.

**Fix.**
1. Check the server's copy:

```bash
python3 -m json.tool /var/lib/endpointops-app/standard/endpoints.json | head -80
journalctl -u endpointops-webapp.service -n 150 --no-pager
```

2. Compare it with what the page received, using **Debug payload** on the **Endpoint Inventory** page.
3. Refresh the inventory and remove stale endpoint records.
4. Compare with the endpoint's own last report.

### BitLocker passes but Disk Encryption reads "Not reported"

**Cause.** Disk Encryption uses the BitLocker compliance result when the agent sends no separate disk-encryption signal. The two agree unless the endpoint has not checked in with a current agent.

**Fix.** Update the agent and let the endpoint check in.

### The endpoint table is too wide to read

**Fix.** Use **Columns** to hide fields you do not need. Drag column edges to resize. Use the horizontal scroll bar for wide views. Column choices are stored per browser and do not follow you to another computer.

### "Cannot read properties of undefined" when the endpoint table draws

**Cause.** A saved column layout in your browser refers to a column that this version no longer has.

**Fix.** Open **Columns** and reset the layout, then reload the page with `Ctrl + F5`.

### A compliance product column (Wazuh, Tenable, Commvault) disappeared from the endpoint table

**Cause.** Product columns are built from `ComplianceProducts.Products`. A saved layout that names an old column key no longer matches.

**Fix.** Open **Columns** and add the product columns again.

### A compliance product never shows as installed, even though it is on the endpoint

**Cause.** A pattern list is not comma-separated, or the product is switched off. A pattern such as `Wazuh Agent` contains a space and must stay one entry. A disabled product is skipped. It is not reported as not installed.

**Fix.**
1. Separate patterns with commas, not spaces.
2. Confirm `ComplianceProducts.Enabled` and the product's own `Enabled` are both `true`.

### Endpoint inventory search does not find an endpoint

**Fix.** Use the Endpoint Inventory search box. It searches host name, OS, EPP, tags, group, agent version, status and the raw endpoint values. It is a plain substring match. Type the value you expect to see, not a query.

### Static and dynamic tags are not visible

**Fix.** Open **Tags**. Edit static tags from the endpoint's detail view. Dynamic tag rules are set on the Tags page and saved with it. If **New tag** is disabled, manual tags are switched off. The page says so and links to the setting.

### Package picker shows "No packages observed yet"

**Cause.** The picker searches a catalogue built from real fleet inventory. No Standard agent has checked in yet with `SoftwareInventory.Enabled=true`.

**Fix.** Turn on software inventory collection and wait for the next check-in. You can always type a package into the table row instead.

### Package picker suggests a Windows package that does not match my rule

**Cause.** On Windows the picker lists the registry `DisplayName` (for example "Google Chrome"). Software rules, the uninstall list and compliance software match the WinGet package ID (for example `Google.Chrome`). The picker marks Windows results with a warning.

**Fix.** Confirm the real ID with `winget list` before you rely on a picked value. Linux and macOS results do not have this issue.

## Application and OS updates

### WinGet phase never finishes or crashes on every run

**Fix.**
1. Check for a missing `winget.exe`. `Winget.WinGetPrereq.Enabled` can repair the prerequisites.
2. Read the endpoint's own WinGet output.

### Enabled LinuxAppUpdates but nothing gets installed

**Cause.** One of these:
- `DryRun` defaults to `true`, even when `Enabled=true`. It only reports how many updates are pending.
- A rollout is paused (`Deployment.FleetRolloutPaused`). The agent reports `Attempted=true` and installs nothing. This looks the same as a dry run unless you compare the `DryRun` field.
- The endpoint has no supported package manager (`apt`, `dnf`, `yum` or `zypper`). It reports `Attempted=true` with "No supported package manager found".

**Fix.** Set `Enabled=true` and `DryRun=false`. Resume a paused rollout. Check the package manager.

### Linux Standard app updates ran but reported zero UpdatedApps

**Cause.** The agent reports only packages whose installed version actually changed. If every update failed, zero is correct.

**Fix.** Read the endpoint's own apt, dnf or zypper logs to see why the updates failed.

### Enabled MacOSAppUpdates but nothing gets installed

**Cause.** The same causes as for Linux apply (see above), plus two for macOS:
- Homebrew is not installed. The agent reports `Attempted=true` with "Homebrew is not installed" and does nothing.
- The Homebrew prefix is owned by `root`. Homebrew refuses to run as root, so the agent stops and says so.

**Fix.** Run `brew --version` as the expected admin user. Install Homebrew or correct the prefix ownership.

### macOS Standard app updates ran but reported zero UpdatedApps

**Cause.** The agent reports only packages whose version changed after `brew upgrade`. Zero after a run with pending updates usually means the upgrade failed for those packages.

**Fix.** Check the endpoint's Homebrew logs.

### App Updates column has nothing to click, or the detail is empty

**Symptom.** You see "No recorded per-package update history for this endpoint yet", or "You do not have permission to view update history".

**Cause.** History is recorded for Windows, for Linux in both deployment modes and for macOS Standard endpoints, and only when that platform's `*AppUpdates.Enabled` is `true`. The message appears for an endpoint that has not run an update phase yet, a Standard endpoint whose policy is still off (the default) and an endpoint with nothing to update. The permission message means the account holds none of Operator, Deployer or Viewer.

**Fix.** Enable the platform's app updates and wait for a run. Assign a role that can view update history.

### A Linux update run succeeded but no per-package detail shows

**Cause.** `PackageUpdates.Mode` is `CheckOnly`. That mode does not record per-package detail because nothing is updated.

**Fix.**
1. Set `PackageUpdates.Mode` to `UpdateAll`, `TargetedPackages`, `SecurityOnly` or `KernelOnly`.
2. In Enterprise mode, check that the summary JSON reached the configured endpoint status directory or log share. The package update detail travels in that same file.

### Update Options: Windows Update or Microsoft Update installs nothing

**Fix.**
1. Confirm the matching toggle is on and the mode is `Install`, not `Disabled` or `ScanOnly`.
2. For Office and other Microsoft software, confirm Microsoft Update is available and registered on the endpoint. Endpoint policy and Microsoft Update registration control what Windows Update can see.
3. If N-1 is on and patches you expected are skipped, check the per-package WinGet version-history log. A package is skipped when WinGet shows fewer than two versions, or when the endpoint is already at the N-1 target.
4. If Microsoft or OS updates seem to ignore N-1, that is expected. N-1 applies only to third-party WinGet applications. Microsoft package IDs, Windows Update and Microsoft Update go to the latest version.

`UpdateOptions.Enabled` is the master switch for these phases. Pilot Windows Update and Microsoft Update in `ScanOnly` before you set `Install`.

### ScanOnly or DryRun reports updates that need EULA acceptance

This is expected. A scan or dry run can report that an update needs EULA acceptance. It never accepts the EULA, downloads or installs anything. EULA acceptance happens only when the phase is set to `Install` and the run is not a dry run.

### Firmware.Update refuses to run

**Symptom.** The run is refused, and the message names the missing condition.

**Cause.** All of these must be true:
- Every encrypted volume's recovery key is escrowed and confirmed.
- The endpoint is on AC power with the battery above 30%.
- No reboot is already pending.
- The policy's vendor matches what the firmware reports.
- The target version is not already installed.

The escrow condition surprises people. Firmware work suspends BitLocker, so an endpoint whose recovery key is not safely escrowed is refused.

**Fix.** Meet the condition the message names. See "No recovery keys are being escrowed" if escrow is the cause.

### The first firmware run reports "not yet converged"

This is expected. A flash takes effect at the next reboot, so the endpoint converges after it restarts.

### Firmware arrived through the patch phase instead

**Cause.** `UpdateOptions.IncludeFirmware` is on. It is off by default. OEM firmware comes through Windows Update as a driver package. The patch phase does not suspend BitLocker and does not check for AC power.

**Fix.** Turn `UpdateOptions.IncludeFirmware` off and use the `Firmware.Update` policy instead.

**Warning.** A failed flash is the only endpoint operation in this product that can leave hardware unbootable. Pilot on one machine you can physically recover.

## Sign-in, sessions and authorization

### Locked out after enabling or resetting MFA

**Cause.** Every local account needs TOTP MFA. You cannot skip enrollment. A user who has lost their authenticator and used all their backup codes cannot sign in.

**Fix.**
1. An admin opens **Settings > Sign-in & accounts**, selects the account and chooses **Reset MFA**.
2. The reset clears the stored secret and backup codes. The user enrolls again at next sign-in.
3. A reset, or a password change, also ends that account's sessions everywhere.

Accounts that sign in through LDAP or SSO do not use this flow. If one of them cannot sign in, check the identity provider.

### Signed in but keeps getting logged out ("idle timeout")

**Cause.** `Authentication.IdleTimeoutMinutes` (default 60) ends a session after that long with no activity. It is separate from the absolute `Authentication.SessionHours` limit.

**Fix.** Raise `Authentication.IdleTimeoutMinutes`, or set it to `0` to turn idle checking off and rely on `SessionHours` alone.

### "Sign out" seems to do nothing, or a copied session cookie still works

**Cause.** Sign out revokes the session on the server (`auth/revoked-sessions.json`), so this should not happen. If it does, treat it as a possible compromise.

**Fix.**
1. For one account, use **Revoke sessions for user** in **Settings > Sign-in & accounts**. It works for local, LDAP and SSO accounts.
2. For a fleet-wide incident, use **Revoke ALL sessions**. It replaces the session-signing key and ends every cookie at once, including yours. Sign in again straight away.
3. **Active sessions** lists console sign-ins. You can sign out one session or all others.

### Password rejected that used to be accepted (or the reverse)

**Cause.** `LocalAccounts.MinimumPasswordLength` is enforced. Earlier versions ignored it and always required 12 characters.

**Fix.** Check that `LocalAccounts.MinimumPasswordLength` matches your policy. Values outside `8` to `128` are clamped, not rejected.

### Saving the full config or an enrollment-token action is rejected for a role that used to work

**Cause.** Saving the full server config needs SuperAdmin. Enrollment-token and enrollment-package actions need Deployer or StandardAdmin. Both were once wider and were narrowed on purpose.

**Fix.** Give the account the role that owns the action. Do not widen the gate.

### A page is missing for one account but not another

**Cause.** The Core hides pages a role cannot use, and the server makes that decision. A page missing for one account and present for another is the role system working.

**Fix.** Check the account's roles.

### Cannot find a page in the Core

**Fix.**
1. Press `Ctrl`+`K` (`Cmd`+`K` on a Mac). It searches pages, settings, endpoints and commands. A setting result opens the dialog that holds it.
2. Look in the **Settings** hub. Most settings are rows that open dialogs.
3. Look in the **Help** hub for the guides.
4. Old links and bookmarks to merged pages still work. For example, Exclusions, Removals and the uninstall list are now **Software rules**, and WinGet Apps and Scheduled Tasks are now **WinGet and scheduled task**.
5. Every page has a `#tab-<id>` fragment in the address bar, so you can bookmark it or paste it to someone.

## Install, update and restore the server

### GUI toolkit update is blocked by policy

**Symptom and cause.** The message tells you which policy blocks the action.

```text
System maintenance is disabled by policy.
```
`SystemUpdate.Enabled` is `false`. This is the master switch for the whole **Updates & maintenance** dialog, including **Update to latest (verified)**. It defaults to `true`. For **Update to latest (verified)**, it is the only key to check. `AllowWebUpdate` and `GitAllowWebUpdate` do not control it.

```text
System maintenance web updates are disabled by policy.
```
`SystemUpdate.AllowWebUpdate` was set to `false` (the default is `true`). It controls **OS and kernel updates** and **raw ZIP toolkit uploads**, not **Update to latest (verified)**.

```text
Toolkit update failed: ...
```
This comes from the ZIP upload and uses `ToolkitUpdate.AllowWebUpdate`, a separate flag.

**Fix.** Set the flags for the action you want:

```json
// OS/kernel update and raw ZIP toolkit upload:
"SystemUpdate": { "Enabled": true, "AllowWebUpdate": true },
"ToolkitUpdate": { "AllowWebUpdate": true }

// Update to latest (verified), the primary update path:
"SystemUpdate": { "Enabled": true }
```

A root user on the server bypasses all web policy:

```bash
endpointops-toolkit-update --zip /root/EndpointOpsPlatform_vNEW.zip --sha256 <sha256>
```

### Toolkit update fails with "refusing a rollback/downgrade"

**Cause.** The release you applied (a ZIP, or a specific version you named) is older than the installed version in `/opt/endpointops-app/EndpointOps.manifest.json`. This is deliberate. It is not a signature or connection problem.

**Fix.**
1. Check that you are deploying the version you intend.
2. To roll back on purpose, set `AllowToolkitVersionRollback: true` in the root-only `toolkit-update-trust.json`, apply the older release, then set it back to `false` straight away.

### Toolkit update is queued but the version does not change

**Cause.** The request was rejected after it was queued, so the queue looks healthy. Two causes to rule out first: the web service fails to start because `/var/log/endpointops-app` or `endpointops-webapp.log` became root-owned, and the downgrade refusal above.

**Fix.**
1. Read the persistent logs and status files:

```bash
sudo tail -n 100 /var/log/endpointops-app/toolkit-update.log
sudo tail -n 100 /var/log/endpointops-app/system-maintenance.log
sudo cat /var/lib/endpointops-app/toolkit-update-last.json
sudo cat /var/lib/endpointops-app/system-update-last.json
sudo ls -ld /var/log/endpointops-app
sudo ls -l /var/log/endpointops-app
```

2. Confirm the installed version:

```bash
python3 - <<'PY'
import json, pathlib
p=pathlib.Path('/opt/endpointops-app/EndpointOps.manifest.json')
print(json.loads(p.read_text()).get('Version'))
PY
```

### Logs and audit history during a toolkit update

A toolkit update keeps your logs. It copies `/var/log/endpointops-app` to a timestamped backup before it applies the new build, then repairs ownership and permissions without deleting or truncating a log file. The backup path is saved in `/var/lib/endpointops-app/toolkit-update-last.json` as `LogBackupPath`.

The operator audit stream is `/var/log/endpointops-app/endpointops-audit.log`. The audit view also reads older audit entries from `endpointops-webapp.log`, so history stays visible after an upgrade.

### The server will not start after an update and the git-ref route cannot run

**Symptom.** The web service is down after an update.

**Fix.** Try the git-ref route first. Run this as root:

```bash
endpointops-toolkit-update --git-ref <previous-tag>
```

It reads the remote, tag fingerprints and deploy key from the root-owned `toolkit-git-update.json` and `toolkit-update-trust.json`, so it works with the web service down. If it fails, restore the pre-update tarball.

Every update writes `/var/backups/endpointops-app/endpointops-app-<old-version>-<timestamp>.tar.gz` before it changes anything. The archive's entries start with `endpointops-app/`, so extract into the parent, `/opt`. Extracting with `-C /` creates a stray `/endpointops-app` directory and leaves the broken install as it was. It looks like a rollback and is not.

```bash
BK=$(ls -1t /var/backups/endpointops-app/endpointops-app-*.tar.gz | head -1)   # newest; pick by version if unsure
tar -tzf "$BK" | head -3                  # must start with endpointops-app/ ; if it does not, stop
systemctl stop endpointops-webapp.service
mv /opt/endpointops-app /opt/endpointops-app.broken
tar -C /opt -xzpf "$BK"                   # as root, -p keeps the root:root ownership and modes
test -f /opt/endpointops-app/EndpointOps.manifest.json && grep Version /opt/endpointops-app/EndpointOps.manifest.json
ls -d /endpointops-app /Server /Tests /Standard 2>/dev/null   # strays from an earlier wrong -C /; remove only these
systemctl start endpointops-webapp.service
```

The failed update may also have copied the privileged helper, the toolkit-update script and the systemd units into `/usr/local/sbin` and `/etc/systemd/system`. Restoring the app root does not undo that. The `install` lines in `endpointops-toolkit-update.sh` show the destinations and modes. Copy the restored tree's versions over them, run `systemctl daemon-reload`, and restart the service. Keep `/opt/endpointops-app.broken` until the restored server has run cleanly, then remove it.

### Git-ref server deploy fails with "not a validly GPG-signed tag" or "tag not found"

**Cause.** `endpointops-toolkit-update --git-ref <ref>` needs a GPG-signed annotated tag that is pinned in `toolkit-update-trust.json` (`TrustedGitTagSigningFingerprints` and `TrustedGitTagSigningPublicKeys`). A branch name such as `main` does not work.

**Fix.**
1. Create and push a signed tag, and deploy that:

```bash
git tag -s v<version> -m "..."
git push origin v<version>
```

2. If the tag still fails, run `git verify-tag --raw <tag>` locally. It must show a `VALIDSIG` line that matches the fingerprint in the server's trust config.
3. Check that the public key block in the trust config is the complete armored key.

### Git-ref server deploy refuses to run, even for a correctly signed tag

**Cause.** `toolkit-update-trust.json` is missing, or `TrustedGitTagSigningFingerprints` and `TrustedGitTagSigningPublicKeys` are empty. `RequireSignedGitTag` defaults to `true`, and the broker refuses the whole operation when signing is required and nothing is pinned.

**Fix.** Fill in the trust file with the release signer's key.

### Core Status says other sources of affected versions could not be read

**Cause.** For advisories where NVD gives no usable version range, Core reads the vendor's own record from the public CVE List at `raw.githubusercontent.com`. The server could not reach that address (a firewall, a proxy, or no internet access).

**Fix.** Allow the server to reach `raw.githubusercontent.com` over HTTPS, then use Run scan now. Until then those advisories are decided from NVD data alone, and any NVD cannot settle stay open, never marked clean. To stop reading them, set `VulnerabilityScanning.KnowledgeBase.OtherSources` to `false`.

### A Core Status graph says the recorder is not installed or not running

**Cause.** The graphs are drawn from samples recorded every minute by `endpointops-metrics-sample.timer`. A server updated across several releases at once can be left without the timer, because the update runs the updater already installed.

**Fix.** As root: `install -m 0644 /opt/endpointops-app/Server/endpointops-metrics-sample.service /opt/endpointops-app/Server/endpointops-metrics-sample.timer /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now endpointops-metrics-sample.timer`. If the timer is installed but stopped, only `systemctl enable --now endpointops-metrics-sample.timer` is needed. A graph appears a few minutes later.

### Saving a Wazuh API token or NVD API key from the Core fails

**Cause.** On a server installed before this was corrected, `/etc/endpointops/secrets` is mode `0750`. The web service writes a new secret file there each time you paste a token or key, so it needs write access. "Update from git" does not change install-time permissions.

**Fix.** On the server, as root:

```bash
sudo chmod 0770 /etc/endpointops/secrets
```

Save the token or key again. You do not need to restart the service.

### Scheduled backups are enabled but no archives appear

**Cause.** Scheduled backups need all three of these:
- `Backup.ScheduledBackupEnabled=true` in the config.
- `endpointops-scheduled-backup.timer` enabled on the server.
- A passphrase file at `Backup.ScheduledBackupPassphraseFile` that the `endpointops` service account can read and that holds at least 12 characters.

A run with a missing, unreadable or short passphrase file fails without writing anything.

**Fix.**
1. Open **Settings > Health & support > Is EndpointOps healthy?** and read the backup rows. **Settings > Backup & restore** says "Daily, 7 kept, but not working" when the timer or the folder fails.
2. Enable the timer: `systemctl enable --now endpointops-scheduled-backup.timer`. You can also use the installer flag `ENABLE_SCHEDULED_BACKUP=1`.
3. Confirm it is scheduled: `systemctl list-timers endpointops-scheduled-backup.timer`.
4. Check the web app log for `Scheduled backup failed: ...` and `systemctl status endpointops-scheduled-backup.service`.
5. Use **Restore rehearsal** at the top of **Backup & restore** to prove the newest backup can be restored. It opens the backup in a scratch folder, reports "Readable: N endpoints, N users." or the step that failed, and always deletes the scratch copy. It needs free space of at least three times the archive size.

### Backup download or restore fails

**Cause and fix.**
- Web restore is off by default (`Backup.AllowWebRestore=false`). A restore that fails with no other error is often this flag.
- The backup passphrase is needed again at restore, and it cannot be recovered. A "failed to decrypt" error almost always means the wrong passphrase, not a damaged archive.
- Trust and signing material under `/etc/endpointops-privileged` is left out of backups on purpose. Set it up again on a new host. A restore alone does not bring back agent-update signing trust.

### An agent update trust change or fleet job is "Waiting for a root approval", or its approval is refused

**Cause.** These operations need an approval tied to the exact trust bundle or job batch. When the install has two or more admins, someone other than the requester must write it. A request with no approval is held as `<RequestFile>.awaiting-approval` for up to one hour.

**Fix.** A root operator approves it:
1. Run `sudo python3 /opt/endpointops-app/Server/Create-RootApproval.py --request-file <RequestFile> --approved-by <their console username>`.
2. Check the key IDs and certificate fingerprints, or every job and its target.
3. Type `APPROVE`. The tool hands the request back to the broker.

If an approval is refused, the message names the cause:
- **"carries no Sha256"**: the approval was written by hand or before this binding existed. Create it again with `--request-file`.
- **"Sha256 does not match"**: the request differs from what was approved. Do not approve it again until you know why. This is the substitution the binding is there to stop.
- **"given by its own requester"**: have a different admin approve it.
- **"has expired" or "Request is stale"**: queue the request again and approve the new one.

### A queued request fails with "Root approval file is not approved"

**Cause.** An approval file works once. After it authorizes one operation it is marked not approved, with `ConsumedAt` and `ConsumedByRequestId` set. A second request that reuses the same file is refused.

**Fix.**
1. Have root create a new approval file for the new operation.
2. To see which request used the old one, read `ConsumedByRequestId` in the approval file.

### A "Fix" button in the diagnostic wizard fails with "Operation is not present in root-owned allowlist"

**Cause.** The wizard's two Fix actions (`acme-renew-now` and `restart-broker-service`) are in the default allowlist. A server with its own `/etc/endpointops-privileged/operation-allowlist.json` replaces that default completely, so the new operations are not in it. That file is root-owned and specific to the host. A toolkit update does not touch it.

**Fix.** As root, add these entries under `"Operations"` alongside the existing ones, then try again:

```json
"acme-renew-now": {"Enabled": true},
"restart-broker-service": {"Enabled": true}
```

If you have not customized this file, this does not occur.

If a fleet job is refused for a similar reason, the message says to run the installer again as root, or add the entry and restart `endpointops-queue-signer.service`. A server installed earlier keeps its old file until then.

### A "Fix" button fails with "Root approval file is missing"

**Cause.** `Security.RequireRootApproval` applies to these Fix actions, as it does to a routine dependency update. You can replace the approval file with a fresh step-up MFA challenge for that click, but only when `Security.RequireStepUpForDestructive` is on.

**Fix.** Turn on step-up MFA, or have root place an approval file as for any queued request (see the entry above).

### Custom DATA_DIR actions do not run

**Cause.** The systemd path unit does not watch your custom queue directory.

**Fix.**
1. Check the unit: `systemctl cat endpointops-dependency-update.path` and `systemctl status endpointops-dependency-update.path --no-pager`.
2. Confirm `PathExistsGlob` points to your configured `DATA_DIR`.

### Empty or corrupt status JSON

**Fix.** The server accepts an empty or damaged first-run status file for the known status paths. If a status page still fails, check:

```bash
ls -l /var/lib/endpointops-app/*state*.json /var/lib/endpointops-app/*last*.json
journalctl -u endpointops-webapp.service -n 200 --no-pager
```

## The Core in your browser

### Quick health checks

On the server, run these four commands. For a fuller picture, use **Settings > Health & support > Is EndpointOps healthy?**.

```bash
systemctl status endpointops-webapp.service --no-pager
journalctl -u endpointops-webapp.service -n 150 --no-pager
ss -ltnp | grep -E ':4431\b'
grep -E '"SchemaVersion"|"InstalledVersion"' /etc/endpointops/EndpointOps.config.json
```

### Runtime context and agent build versions

**About** shows the running server build and the bundled Standard agent builds for Windows, Linux and macOS. After patching, check both. The server and the agent payload are separate. An agent's version rises only when that platform's agent changes. A server ahead of an agent is normal. A server behind an agent means something was deployed out of order.

### Browser still shows an old version or layout

**Symptom.** The Core reports an older version after an update, or the layout did not change.

**Cause.** Your browser cached the old files.

**Fix.**
1. Press `Ctrl + F5`.
2. Open a private window.
3. Confirm the server's version:

```bash
grep -E '"SchemaVersion"|"InstalledVersion"' /etc/endpointops/EndpointOps.config.json
```

4. Confirm the served files were replaced:

```bash
ls -l /opt/endpointops-app/EndpointOpsCore.html /opt/endpointops-app/EndpointOpsLogin.html
```

5. Make sure you opened the Core from the server and not an old local copy. Compare the installed version:

```bash
grep -E '"Version"|"ConfiguratorVersion"|"ServerVersion"' /opt/endpointops-app/EndpointOps.manifest.json
```

6. Restart the web service if the HTML was patched while it ran: `sudo systemctl restart endpointops-webapp.service`.

### Standard mode binds to 127.0.0.1

**Cause.** Standard mode should listen on the LAN with HTTPS. The deployment mode was changed or not applied.

**Fix.**

```bash
endpointops-set-deployment-mode --mode Standard
systemctl restart endpointops-webapp.service
ss -ltnp | grep -E ':4431\b'
```

The config should read:

```json
"WebServer": {
  "BindAddressMode": "auto-lan",
  "BindAddress": "auto-lan",
  "TlsEnabled": true
}
```

### Certificate warning in the browser

**Cause.** The installer makes a self-signed certificate unless you supply a trusted one. This is expected.

**Fix.** Set `WebServer.TlsMode` to one of these:
- **`letsencrypt`** (recommended for a public domain). EndpointOps gets and renews a browser-trusted certificate over ACME HTTP-01, so port 80 must reach the host. Set `WebServer.LetsEncrypt.{Enabled=true,Domains,AccountEmail,AgreeTos=true}`. Then run `systemctl start endpointops-acme-renew.service` for the first issue. The timer renews it after that. **Settings > Certificates** explains this.
- **`manual`**. Provide your own `TlsCertFile` and `TlsKeyFile` from your internal PKI or a public CA, or end TLS at a trusted reverse proxy.
- **`selfsigned`** (LAN, no public DNS). Keep the generated certificate. Agents pin its SHA-256 from the enrollment package and do not skip validation.

`Server/README-Server.md` ("TLS certificate modes") compares the three.

### The Core sends two Strict-Transport-Security headers

**Cause.** The app sends the header once. A second value comes from a proxy or Cloudflare in front of the Core.

**Fix.** Remove the extra value at the proxy or Cloudflare.

## Service checks

### Service checks section is missing

**Fix.**
1. Open **Compliance** and find **Service checks and products**. A dialog may hide it at the Default level. Switch it to **Advanced**.
2. Reload with `Ctrl + F5`.
3. Confirm you opened the Core from the server. See "Browser still shows an old version".

### Service checks are configured but no endpoint results appear

**Cause.** Standard agents collect service checks at normal check-in.

**Fix.** Confirm:
- `ServiceChecks.Enabled` is `true`.
- At least one rule in `ServiceChecks.Checks` is enabled.
- The platform-specific service field is filled in for the endpoint's OS.
- The endpoint checked in after you saved the rule.
- The endpoint runs an agent version that supports service checks.

Then search the endpoint inventory. The search is a plain substring match over the whole record. Type the value you expect, such as `running`, `missing`, `failed`, `wazuh` or `tenable`. A `service:` prefix matches nothing.

If the `ServiceChecks` field is absent from the record, the agent has not reported one yet. If it is present but empty, the agent ran the checks and no rule matched.

## Tray companion

| Symptom | Checks |
|---|---|
| Tray icon does not appear | Confirm `TrayCompanion.Enabled=true`, that the task at `TrayCompanion.TrayTaskPath` and `TrayCompanion.TrayTaskName` exists, and that the user has signed out and in since installation. |
| Check in now is missing | Confirm `TrayCompanion.AllowStandardUsersToRequestUpdate` is not false. The button is hidden when on-demand check-ins are off. |
| Contact service desk or Get help is missing | Turn on `TrayCompanion.ContactServiceDeskEnabled` and set `UserPrompt.ServiceDeskEmail`. Both options stay hidden until the address is set. |
| Manual request is rejected | Read the latest EndpointOps log for request warnings. Common causes: `TrayCompanion` is off, the request time is stale, the computer name is wrong, the source is unsupported or the throttle window applies. |
| Tray status is stale | Confirm the elevated updater has run at least once and created `LocalRoot\State\current-status.json`. |

### Windows tray companion task registration

With `TrayCompanion.Enabled=true`, these appear on a Windows Standard endpoint after the agent checks in:

- `C:\ProgramData\EndpointOpsStandard\EndpointOpsTray.ps1`
- `C:\ProgramData\EndpointOpsStandard\tray-config.json`
- Task Scheduler task `\EndpointOps\EndpointOpsTray`
- Startup shortcut `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\EndpointOpsTray.lnk`
- Run key value `HKLM\Software\Microsoft\Windows\CurrentVersion\Run\EndpointOpsTray`
- Diagnostic file `C:\ProgramData\EndpointOpsStandard\State\tray-deployment-last.json`
- Agent log `C:\ProgramData\EndpointOpsStandard\Logs\EndpointOpsStandardAgent.log`

If the script and config exist but the task is missing, read `tray-deployment-last.json` and the agent log first. The agent treats the old placeholder path `\YourOrg\` as `\EndpointOps\`.

### Duplicate tray icons for one user

**Cause.** The companion allows one instance per signed-in user, so the task, the Run key and the Startup shortcut cannot each start one. Duplicates mean the endpoint runs an old tray script. The agent downloads the current script at every check-in, so an endpoint that is not checking in keeps its old copy.

**Fix.** Fix the check-in problem (see "Agent is not checking in").

## BitLocker recovery-key escrow

### No recovery keys are being escrowed

**Cause.** Escrow is off by default. It stays off, with no weaker fallback, when it cannot work properly.

**Fix.** Check these in order:
1. `BitLockerEscrow.Enabled` is `true`.
2. `BitLockerEscrow.PublicKeyFile` points to a file the web service account can read. Without a readable public key, escrow reports itself off and gives the reason. **Compliance** says escrow is "Not ready" when no public key is chosen, and the **Recovery keys** page explains each cause.
3. The endpoint runs Windows and has at least one encrypted volume. An endpoint that cannot seal a recovery key does not collect one. There is no plain-text fallback.
4. The endpoint has checked in since you turned escrow on.

There is no public key to point at until you have made the escrow key pair. Open the Conform Signer, choose **Recovery-key escrow…** and follow the wizard (`HOW-TO-GUIDES.md`, "Create the escrow key pair").

### The Signer's escrow wizard refuses a folder

**Cause.** The folder already holds `endpointops-escrow.pub.pem` or `endpointops-escrow.key.json`. The wizard never overwrites an escrow key, because every recovery key already escrowed was sealed to that pair.

**Fix.** If that pair is the one your Core uses, you do not need a new one: copy it to the Core as described in the how-to. If you truly want a new pair, choose a different folder, and know that endpoints must re-seal their recovery keys to it before the old private key can be retired. Never delete the old private key while records sealed to it remain.

### A reveal is refused

**Cause.** A refusal is recorded in the audit log as a security event with its reason. Check the audit log first. A wrong passphrase, a request for a protector that does not exist and a missing escrow private key look the same from outside, on purpose.

Two things that look like faults and are not:
- Each wrong passphrase costs a fresh authenticator code. The step-up token is single-use and is used before the passphrase is checked. After a typo, confirm again.
- Security Auditor cannot reveal a key, only list details. An audit role that can read every recovery key in the fleet would not be an audit role. Use Standard Admin or above.

### The Core is gone and a key is needed now

Run `Server/Open-EscrowedBitLockerKey.py`. It opens an escrowed key from a backup copy of the database with no web app, no SQLCipher, no config and no network. It needs the wrapped private key and its passphrase, so keep both somewhere other than the Core. `HOW-TO-GUIDES.md` has the steps.

## Vulnerability scanning

### No findings are flagged as known-exploited

**Cause.** `endpointops-kev-refresh.timer` loads the CISA catalogue once a day with a random delay of up to four hours. A new server may not have run it yet. The job runs unless `VulnerabilityScanning.KevCatalog.Enabled` is `false`.

**Fix.**

```bash
systemctl status endpointops-kev-refresh.timer
systemctl start endpointops-kev-refresh.service
sudo tail -n 50 /var/log/endpointops-app/kev-refresh.log
```

### The catalogue count did not change after a refresh

This is by design. A fetch or parse failure keeps the previous catalogue. A payload with no usable entries counts as a failed refresh, not as CISA removing everything. The log says which happened. A bad feed can cause a wrong badge or sort order, nothing more.

### "No advisories found, but coverage is incomplete"

**Cause.** Some Windows endpoints could not be matched to a known OS build, or some software is unmapped. The scan has nothing to compare for them, so a clean result would be false. The status lists each endpoint and the reason.

**Fix.** Read the reason on the **Vulnerabilities** page and open **Settings > Vulnerability scanning** to act on it. An unrecognised Windows build is skipped and shown with its reason. It is not reported clean.

### How third-party apps are matched

Third-party Windows applications are matched against a local copy of each product's affected version ranges. `VulnerabilityScanning.ThirdPartyWindowsApps.Engine` chooses the matcher:

| Value | Behaviour |
|---|---|
| `auto` (default) | A product whose range cache has synced is matched locally. Any other product uses the NVD query, so nothing is skipped while the cache fills. |
| `local` | Local only. A product that has never synced is reported as an open case, never as clean. |
| `legacy` | The NVD query for every product. |

`endpointops-vuln-kb-sync.timer` refreshes the cache daily with a random delay, and once at the start of a scan when it is due. Only products found in your estate through the curated app list are fetched. After the first sync, later syncs ask only for CVEs changed since the last one. `VulnerabilityScanning.KnowledgeBase.MaxAgeHours` (default 24) and `MaxProductsPerRun` (default 25) set the limits.

### A product shows no findings and I expected some

**Cause.** The product is not assessed. A product is assessed only when it is on the curated list and its range cache has synced at least once. Software that is not identified, or is still a pending discovery candidate, is not assessed. That is different from clean. The scanning status shows products seen, identified, assessed and not assessed.

**Fix.**
1. Approve the candidate, or add the product to the curated list.
2. Run the sync:

```bash
systemctl start endpointops-vuln-kb-sync.service
sudo grep "knowledge base" /var/log/endpointops-app/endpointops-webapp.log | tail -n 20
```

The sync does nothing unless `ThirdPartyWindowsApps.Enabled` is `true` and the engine is not `legacy`.

### A sync failed

**Cause.** A request failed. The cached ranges stay as they were and the error is recorded, so the product keeps matching against what it holds. The next run tries again. The log line names the product and the HTTP status. NVD limits clients without an API key to a few requests per 30 seconds.

**Fix.** Add an NVD API key in the scanner settings. It raises the limit and shortens the pause between requests.

### VulnCheck NVD++ shows as refused or unreachable

**Cause.** VulnCheck answered 401 or 403 (the token is wrong, expired or revoked), or the server could not reach api.vulncheck.com (a proxy or firewall).

**Fix.** In Settings, Vulnerability scanning, choose Set VulnCheck token and paste a current free community token from vulncheck.com. If it is stored but still unreachable, allow outbound HTTPS to api.vulncheck.com. Scanning keeps working without it; the CVE List and CISA sources still apply.

### An endpoint's vulnerabilities are not clearing

**Cause.** With Conform, patching fixes findings. The card on the endpoint's Vulnerabilities tab names why one is waiting: patching is off, the N-1 rule is holding the update, or the endpoint has gone silent. An app that is not in WinGet, is pinned, or is excluded by a scoped rule is never patched by the patch run.

**Fix.** Turn on patching in Update options, or create a policy for that app. Findings clear on the scan after the next patch run.

### What an unresolved case means

A case opens when a vulnerability record's version range cannot be compared with the installed software. It appears under **Needs attention > Needs review**, grouped by cause. The reason says why:

| Reason | Meaning |
|---|---|
| `component-build` | The range uses build numbers of a component (an engine, a module), not product versions. The product version cannot be compared with it. |
| `scheme-mismatch` | The range and the installed version are different kinds of number, for example a date against a dotted version. |
| `version-unparseable` | A version contains letters or no digits and is never compared. |
| `no-version-bounds` | The source lists the product with no usable version. |
| `kb-not-synced` | `Engine` is `local` and the product's range cache has never synced. |

A case is never counted as a vulnerability and never as a pass. The endpoint is neither flagged nor cleared for that record. The case stays open until the scan no longer needs it. Where a case names a component, that component's version is missing. You can approve or reject a proposed rule, or dismiss the group with one reason.

## Log forwarding

### Wazuh forwarding spool growth or delivery failure

**Symptom.**
- `endpointops-webapp.log` contains Wazuh forwarding warnings.
- The file at `LogForwarding.Wazuh.SpoolFile` keeps growing.
- A test from the Core works only with TLS verification off.

**Fix.**
1. Confirm the Wazuh API URL is reachable from the EndpointOps server.
2. Confirm `LogForwarding.Wazuh.ApiTokenFile` exists, the web service account can read it and it holds the expected bearer token.
3. Keep `LogForwarding.Wazuh.VerifyTls=true` in production. Replace self-signed or lab certificates with a trusted certificate or reverse-proxy TLS.
4. Review `SpoolMaxEvents`, `SpoolMaxBytes` and `SpoolMaxAgeDays`. The server trims the failed-send spool to those limits whenever forwarding fails.
5. Open **Settings > Log forwarding**, send a test event and confirm Wazuh receives it.

## Update proxy and cache

The optional **Update Proxy / Cache** model is off by default. Endpoints update directly when `UpdateProxyCache.Enabled=false` or when an older config lacks the section. Manage it in **Settings > Cache & proxy nodes**.

### Enterprise-mode endpoint logs "Load-balancer response failed signature verification", or gets 401s from the proxy/cache traffic controller

**Cause.** `endpointops-proxy-cache-server.py` needs a bearer token on every request and signs `/api/proxy/select` responses.
- A **401** means `UpdateProxyCache.Security.AuthToken` on the endpoint does not match the traffic controller's `AuthToken`.
- A **failed signature verification** warning (not a 401) means the request worked but the traffic controller has no `SigningKeyFile` yet, so responses are unsigned. It can also mean the endpoint's `TrustedProxyMetadataSigningCertificates` or `TrustedProxyMetadataSigningKeyIds` do not match the signing key.

In either case the endpoint falls back to static or direct routing instead of trusting an unverified answer.

**Fix.** Give both sides the same `AuthToken`. Set the `SigningKeyFile` on the traffic controller, and make the endpoint's trusted certificates or key ids match it. For a lab only, `UpdateProxyCache.Security.RequireSignedProxyMetadata: false` switches the check off. Do not use it in production.

### What the feature does

- Lets endpoints prefer one or more Linux proxy/cache servers for update traffic where the vendor flow supports it.
- Supports static proxy lists and a traffic-controller selection contract.
- Allows direct vendor internet access as a fallback when policy permits.
- Reports route telemetry: selected proxy, selection mode, fallback use, proxy health and cache hit or miss when available.
- Provides a separate Linux proxy/cache role under `LinuxProxyCache/` with `/health`, `/api/proxy/status`, `/api/proxy/load`, `/api/proxy/cache-stats` and `/api/proxy/select`.

### What it does not do

- It does **not** intercept TLS, inspect HTTPS, substitute certificates or act as a man-in-the-middle.
- It does **not** switch off vendor certificate checks, package signature checks, repository metadata checks, WinGet trust or Windows Update trust.
- It does **not** promise that every vendor update flow can be cached. Some sources use a CDN, tokens, heavy range requests or pinned vendor TLS. They need direct access or non-inspecting CONNECT forwarding.

### What caches well, and what does not

- **Agent packages and internal EndpointOps files:** good candidates when hosted on your proxy/cache or repository server.
- **Linux package managers:** often cacheable through repository mirrors or a package-aware cache. apt, dnf, yum and zypper must still check metadata and signatures. Pilot kernel and release upgrades carefully.
- **WinGet:** manifests and installer URLs are cacheable only where the vendor CDN allows. WinGet source trust and installer signature checks must stay on.
- **Windows Update and Microsoft Update:** these normally use Delivery Optimization, WSUS, Microsoft Connected Cache or direct Microsoft endpoints. EndpointOps does not replace them and cannot safely intercept Microsoft HTTPS.
- **macOS updates:** Apple controls these flows. They may need direct Apple access or Apple-supported caching. EndpointOps documents telemetry and selection only for future agent support.

### Fallback behaviour

- `DirectInternetFallback=true` lets endpoints keep using the vendor directly after a proxy failure or an uncacheable flow.
- `RequireProxyWhenEnabled=true`, or `Mode=ProxyRequiredNoDirectFallback`, blocks direct fallback. Endpoints fail safely with clear logs when no healthy route exists.
- With both the load balancer and static proxies off, endpoints go direct when fallback is allowed. Otherwise the validator reports the policy as unsafe.

### Static proxies and multi-site selection

A proxy has a `Name`, `Url`, `Site`, `Priority`, `Enabled`, `HealthCheckUrl` and `MaxLoadPercent`. Names must be unique. Use HTTPS URLs in production. Selection runs in this order:

1. A healthy proxy at the same site and under the load limit.
2. A healthy same-site proxy with the best priority and load score.
3. A healthy proxy at another site, when cross-site fallback is allowed.
4. Direct internet fallback, when allowed.
5. Fail safely when no route is allowed.

The traffic controller answers like this:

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

### Linux proxy/cache sizing

Start with a separate Linux server for each major site. Do not install it on the main EndpointOps server by default.

| Endpoint count | vCPU | RAM | Cache disk | Notes |
|---:|---:|---:|---:|---|
| Up to 250 | 2 | 4 GB | 100 GB | Small pilot or site cache |
| 250-1000 | 4 | 8 GB | 250-500 GB | Typical site cache |
| 1000+ | 8+ | 16+ GB | 1 TB+ SSD-backed | Consider several proxies and a traffic controller |

Use `LinuxProxyCache/install-endpointops-proxy-cache.sh` for the EndpointOps control-plane endpoints. Run a standard Linux caching or forwarding service beside it only where vendor terms allow, and without TLS interception. Set cache retention, size and logs to your local policy.

### Firewall

- Endpoints to proxy/cache: allow TCP 8443, or your configured HTTPS port.
- Proxy/cache to vendor sources: allow the vendor HTTPS and repository traffic you need.
- Proxy/cache to the EndpointOps server: allow only if you use reporting or artifact sync.
- Admin access: limit SSH and management to admin networks.
- Do not expose the proxy/cache control-plane endpoints to the internet.

### EPP and security exclusions

Use narrow, path-based EPP exclusions for cache directories and log folders only, after you check the service account, permissions and process identity. Do not exclude vendor package-manager executables globally. Do not exclude downloaded installers from scanning unless your EPP vendor requires a narrow cache-folder exclusion and you keep package signature checks.

### Validate and troubleshoot a proxy/cache setup

- Run `Validate-EndpointOpsConfig.ps1` after you edit proxy/cache policy.
- In **Settings > Cache & proxy nodes**, check direct fallback, proxy URLs, the load-balancer URL, load limits and the warning text. Each node dialog shows its health and has **Refresh rejected requests**.
- Check endpoint logs for: proxy/cache on or off, selected proxy, selection reason, same-site or cross-site choice, health-check result, fallback used or blocked, and the final update result.
- In a lab, query the role with `curl -k https://proxy.example.com:8443/health` and `curl -k https://proxy.example.com:8443/api/proxy/status`. In production use valid certificates and drop `-k`.
- Confirm the endpoint inventory's proxy columns show the selected proxy and fallback status once endpoints report.

### Turn it off safely

Set `UpdateProxyCache.Enabled=false`, save the config and sync it to endpoints. Endpoints go back to direct updates. Keep direct fallback on during the change unless your maintenance window can tolerate no-route errors.
