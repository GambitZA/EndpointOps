# EndpointOps setup guide

This guide takes you from nothing installed to a working, monitored endpoint fleet. You do almost everything from the Core web console. The one step that needs a shell is standing up the server itself, because the console does not exist until the server runs.

To do a single task, such as adding a proxy/cache node or restoring a backup, use **[HOW-TO-GUIDES.md](HOW-TO-GUIDES.md)**. It is organised by task rather than by install order.

## Contents

1. [Stand up the server](#1-stand-up-the-server)
2. [First login and the first-run wizard](#2-first-login-and-the-first-run-wizard)
3. [Find your way around](#2a-find-your-way-around-before-you-go-further)
4. [Choose a deployment mode](#3-choose-a-deployment-mode)
5. [Deploy your first endpoint](#4-deploy-your-first-endpoint)
6. [Advanced Standard Settings](#5-advanced-standard-settings-optional)
7. [Update Options (Windows patching)](#6-update-options-windows-patching)
8. [Production hardening](#7-production-hardening)
9. [Optional hardening to plan for](#7a-optional-hardening-worth-planning-for-not-doing-on-day-one)
10. [Upgrading an existing installation](#8-upgrading-an-existing-installation)
11. [First validation](#9-first-validation)
12. [Backups](#10-backups)
13. [Reference: Update Proxy / Cache](#reference-update-proxy--cache)
14. [Reference: encrypting OIDC/Wazuh secrets at rest](#reference-encrypting-oidcwazuh-secrets-at-rest)
15. [Where to go next](#where-to-go-next)

---

## 1. Stand up the server

You need a Debian-based Linux host. A Proxmox LXC container is the documented, tested path. Any Debian or Ubuntu host works if you install directly.

### One command

On the Proxmox host or the Debian/Ubuntu machine that will run the server, as root:

```bash
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/GambitZA/EndpointOps/main/install.sh)"
```

The script finds the newest release, checks that its tag is signed by the EndpointOps release key (fingerprint `D182059CB5D45127683733172110E629FF780352`) and refuses anything else. It then starts the installer below: on a Proxmox host it offers to create the container (Option A), and on any other host it installs the server directly (Option B). Add `--version v<version>` to install a specific release, or `--mode lxc` or `--mode server` to skip the question.

The two options below do the same from a release folder you downloaded yourself.

### Option A: Fresh Proxmox LXC (recommended)

From the Proxmox host, as root, in the extracted release folder (`EndpointOpsPlatform_v<version>`):

```bash
bash Server/proxmox-create-endpointops-lxc.sh
```

The script asks for, in order:

1. Container ID and hostname.
2. The container's own Debian root password. This is for console or `pct enter` login to the container, and is separate from the Core admin account in step 7. Minimum 12 characters. Write it down: you need it again if you set up a co-located proxy/cache node in the first-run wizard.
3. Template and root filesystem storage, template, memory, swap, CPU cores, disk size, network bridge, and DHCP or a static IP.
4. Web app bind address and Core port. `auto-lan` picks the container's LAN address automatically. Use `127.0.0.1` only if a reverse proxy sits in front. The default port is `4431`.
5. Organization display name (optional, cosmetic).
6. Deployment mode: `enterprise` or `standard`. See [Choose a deployment mode](#3-choose-a-deployment-mode). You cannot change it later without reinstalling.
7. Initial Core admin username and password (minimum 12 characters). This is the account you sign into the Core with.

The script enables SSH with root password login on the container. The in-Core wizard needs it if you want to provision a proxy/cache node from the browser. SSH widens the container's attack surface, so keep the container off a public IP. If you do not plan to use SSH provisioning, disable password SSH login afterwards.

When it finishes, the script prints the console address:

```text
Core: https://<lxc-ip>:4431/
```

The certificate is self-signed at this point, so your browser shows a warning. Accept it to continue. You replace it later; see [Production hardening](#7-production-hardening).

### Option B: Existing Debian/Ubuntu host

```bash
sudo bash Server/install-endpointops-server-helper.sh
```

The prompts are the same as above, minus the Proxmox container settings.

---

## 2. First login and the first-run wizard

Open the Core URL and sign in.

![EndpointOps login page](Assets/Screenshots/login-page.png)

The first-run wizard opens after your first sign-in. To open it again, use the **Set up your site** row on **Overview**, or the **Guided setup** menu in the top bar (**Deployment setup**, **Compliance setup**). You can skip any step except the account step on a fresh install.

1. **Server URL.** The address endpoints use to reach this server, for example `https://192.168.1.50:4431`. Use the LAN address your endpoints can reach, not `localhost`. You can change it later.
2. **HTTPS certificate** (optional). Set up Let's Encrypt or a self-signed certificate now, or keep the current one. The options are the same as in [Production hardening](#7-production-hardening).
3. **Admin account.** Username and password (minimum 12 characters) for your first Core sign-in. Local accounts need TOTP multi-factor authentication; you enroll at your first sign-in (see below). Standard or Enterprise is not asked here: it was chosen when the server was installed.
4. **Company information.** Display name and optional logo, shown in the console and in endpoint prompts.
5. **Proxy/cache node** (optional). Set up a proxy/cache node on this same server now, over SSH to `127.0.0.1`, using the container's Debian root password from step 1. You can also do this later from **Settings › Cache & proxy nodes**. See [HOW-TO-GUIDES.md](HOW-TO-GUIDES.md#proxy-cache-node) for what a node is for and whether you need one.
6. **Deploy your first agent** (Standard mode only, optional). Generate a pilot enrollment package from the wizard. Leave **Allow self-signed certificate** unticked unless the server is still on its initial self-signed certificate.
7. **Vulnerability scanning** (optional). Turn on unattended CVE matching for Linux and macOS (OSV.dev), Windows OS (Microsoft's MSRC catalog, Standard mode only) and third-party Windows apps (NVD, needs a free API key). All are off by default. Change them later under **Settings › Vulnerability scanning**.
8. **Done.** Points you to the next step based on what you did and skipped.

If you close the wizard before finishing, it reopens at your next sign-in. Setup counts as complete when you reach the last step or explicitly skip it.

The wizard leaves out what has its own home: the agent update signing key is pinned for you by the server installer (check it under **Settings › Agent updates**), the Conform policy signing key is under **Conform › Policies**, and backups are under **Settings › Backup & restore**.

After the wizard, your first sign-in prompts for MFA enrollment. Scan the QR code with any TOTP authenticator app, then save the 10 backup codes somewhere safe.

![MFA enrollment: QR code and backup codes](Assets/Screenshots/mfa-enrollment.png)

---

## 2a. Find your way around before you go further

The left navigation is grouped by what you do. **Operate** holds the pages you use every day. The groups below it hold configuration. Pages you use less often sit behind a **More** link, which remembers whether you left it open.

| Group | What you use it for |
|---|---|
| **Operate** | **Overview**, **Needs attention**, **Endpoints**, **Vulnerabilities** and **Reports**. Start here each day. Overview shows endpoints, open vulnerabilities and fleet conformance, and lists what needs you, worst first. |
| **Fleet Inventory** | **Deploy agents**, **Tags** and **Recovery keys**. Under **More**: **Advanced Standard Settings** and **Linux servers**. Sections 5 and 6 below use these. |
| **Conform Desired State** | **Capabilities**, **Policies**, **Compliance** and **Conform Licensing**. Service checks and compliance settings are on **Compliance**. |
| **Software & Patches** | **WinGet and scheduled task**. Under **More**: **Software rules** (exclusions, removals and the uninstall list). |
| **System & Maintenance** | **Settings**, **Audit Logs**, **Agent Logs** and **Help & guides**. |

Four things help on day one:

- **Settings** is one page of rows. Each row opens a dialog with the real settings: **Updates & maintenance**, **Backup & restore**, **Sign-in & accounts**, **Certificates**, **Agent updates**, **Cache & proxy nodes**, **Log forwarding**, **User prompts**, **Tray companion**, **Branding**, **Appearance**, **Configuration files** and others. Each dialog has its own **Default**, **Advanced** and **Deep Dive** level. Settings hidden at a lower level are still there. If this guide names a setting you cannot see, raise the level.
- **`Ctrl`+`K` (`Cmd`+`K` on a Mac) searches** pages, settings, endpoints and commands at once, including pages behind **More**. A settings result opens the dialog that holds it and highlights the setting. Use it instead of remembering where a setting lives.
- **Every page has its own link.** The address bar carries `#tab-<id>` for the open page, so you can bookmark it, reload it in place or paste it to a colleague.
- **Clicking an endpoint opens a drawer, not a new page.** It slides in over the inventory, so you keep your place and your filter. It shows that endpoint's identity, Conform policies, installed software, CVE findings and recent agent log. Destructive actions (retire, uninstall, remove) sit behind its **Lifecycle actions** section so they cannot be hit by accident.

The bell in the top bar lists what needs you, worst first, and leads to **Needs attention**. Cases the automatic resolution could not close appear there as **Needs review**, grouped by cause, with the next action for each.

The navigation hides pages the signed-in account's roles cannot use, and the server enforces that. If a colleague has a page you do not, your role does not include it.

## 3. Choose a deployment mode

You choose the mode once, during install: LXC script step 6 or the wizard's Welcome step. Changing it later means reinstalling.

| Mode | Result |
|---|---|
| **Enterprise** | Core only, with local console users and optional [LDAP/OIDC](HOW-TO-GUIDES.md#ldap-and-ssooidc-sign-in). The Standard Agent API is disabled. You manage endpoints with GPO, your RMM or `EndpointOps.ps1`, not agent enrollment. |
| **Standard** | Agent enrollment, check-in, endpoint inventory, tags, jobs, repository and agent auto-update are enabled. LDAP, OIDC and domain options are hidden and disabled. This is the typical small-office path: a pull-based agent, no domain required. |

To see which mode is active without a shell, open **Settings › Configuration files › Core Settings**, or **Help & guides › About**. The shell equivalent is:

```bash
grep -A20 '"Deployment"' /etc/endpointops/EndpointOps.config.json
```

---

## 4. Deploy your first endpoint

The steps depend on the mode you chose in section 3.

### Standard mode

1. Open **Fleet Inventory › Deploy agents**.
2. Choose the platform (Windows, Linux or macOS) and a method:
   - **Download package**: a zip with an installer pre-filled with this server's URL and a one-time token. This is the easiest path.
   - **Copy command**: a command to paste on the endpoint.
   - **Offline handoff**: a package for an endpoint with no direct network path to the server during install.

   Network push is shown as **Not available**.
3. For the package method, download the zip and extract it.
   - **Windows:** the zip holds two installers and a `dependencies` folder. Keep them together. Right-click `Install_EndpointOps_GUI.exe` and choose Run as administrator. The setup window reads the folder next to it and pre-fills the server URL and token for you to confirm. For no window at all, for example in an RMM rollout, run `Install_EndpointOps_CLI.cmd` as administrator. The server URL and token are also in the zip's `README.txt`.
   - **Linux and macOS:** run `sudo bash install-example.sh`.

   The zip's own `README.txt` explains every file it contains.
4. The endpoint enrolls, receives its own `AgentId` and `AgentSecret`, and checks in every 60 minutes by default (`AgentApi.CheckInIntervalMinutes`). It then appears under **Endpoints**.

Windows endpoints also install the **Tray Companion** automatically: a status icon with a "request a manual update" option. To turn it off for the whole fleet, use **Settings › Tray companion**. [HOW-TO-GUIDES.md](HOW-TO-GUIDES.md#tray-companion) describes what it does.

On macOS, the installer needs `python3` and administrative privileges. It creates a LaunchDaemon (`com.endpointops.standard.agent`) and a config file at `/Library/Preferences/com.endpointops.standard.agent.json`.

**Plan for a server move.** The **Canonical server URL** setting in **Advanced Standard Settings › Agent API** lets enrolled agents move to a new server address at their next check-in. Leave it blank to turn auto-sync off. Every change or apply is recorded in **Audit Logs**, so check there if an endpoint's server address changes unexpectedly.

### Enterprise mode

There is no agent to enroll. `EndpointOps.ps1` runs on each domain-joined endpoint from a machine-context Scheduled Task. It reads policy from a signed config on a network share, plus a local copy of the toolkit. You deploy it with PowerShell scripts and GPO (or SCCM, Intune or your RMM). The Core builds the policy.

1. **Build the endpoint policy in the Core.** Everything you set for a Standard fleet applies here too: **Software rules**, **Compliance**, **Update Options** (the **Agent updates** dialog in **Settings**) and **WinGet and scheduled task**. They all write the same `config.json`. Two places are specific to Enterprise:
   - **Settings › Configuration files › Core Settings**: `LocalRoot` (default `C:\ProgramData\YourOrg\EndpointOps`, where the toolkit and its working files live on each endpoint); `NetworkRoot` and its three subfolders `ConfigShare`, `SupportShare` and `LogShare` (a UNC path every endpoint can reach, see step 2); and the `ExclusionList`, `UninstallList` and `RequiredFilesManifest` file names read from `ConfigShare`.
   - **WinGet and scheduled task**, in the scheduled task settings: `RunAsAccount` (a gMSA is recommended, see step 4), `RunLevelHighest`, `Trigger` with `DailyTime` or `AtLogon`, and `ExecutionTimeLimitMinutes`.

   When you are done, get the config file from **Settings › Configuration files › Raw config JSON**.

2. **Create the network share.** Create `NetworkRoot` (for example `\\SERVER\Share\EndpointOps`) with three subfolders matching your `ConfigShare`, `SupportShare` and `LogShare` settings:
   - `Config\` holds `EndpointOps.config.json`, `RequiredFiles.json`, `Exclusions.csv`, `UninstallList.csv` and `ComplianceSoftware.csv`. Endpoints need read only. Only admins need write.
   - `Support\` holds the files listed in `RequiredFiles.json` that endpoints sync locally, for example WinGet prerequisite MSIX bundles. Endpoints need read only.
   - `Logs\` is where each endpoint publishes its run log. Endpoints need write (create and append). Admins need read.

   Limit share and NTFS permissions to Domain Computers (read) and your admin group (write). Treat the share as untrusted until a file is signed. Step 3 does that.

3. **Sign every policy file before it reaches the share.** Signing is required by default. Three `LocalSecurityPolicy` flags are `true` on every endpoint and fail closed:
   - `RequireSignedConfig` covers `EndpointOps.config.json`.
   - `RequireSignedRequiredFilesManifest` covers `RequiredFiles.json`.
   - `RequireSignedComplianceCsv` covers all three CSV lists: `Exclusions.csv`, `UninstallList.csv` and `ComplianceSoftware.csv`.

   If any of these five files is on the share without a matching `.sig`, the updater stops at that file and does nothing else that run. It never falls back to running unprotected.

   1. Issue a dedicated config-signing certificate. Do not reuse a code-signing certificate. `Sign-EndpointOpsConfig.ps1` explains why.
   2. From an admin workstation with the certificate installed, sign each file you use:
      ```powershell
      .\Sign-EndpointOpsConfig.ps1 -Path .\EndpointOps.config.json -CertificateThumbprint <thumbprint>
      .\Sign-EndpointOpsConfig.ps1 -Path .\RequiredFiles.json -CertificateThumbprint <thumbprint>
      .\Sign-EndpointOpsConfig.ps1 -Path .\Exclusions.csv -CertificateThumbprint <thumbprint>
      .\Sign-EndpointOpsConfig.ps1 -Path .\UninstallList.csv -CertificateThumbprint <thumbprint>
      .\Sign-EndpointOpsConfig.ps1 -Path .\ComplianceSoftware.csv -CertificateThumbprint <thumbprint>
      ```
      Each run writes `<file>.sig` next to the file. Skip a file only if you leave its feature empty or disabled. A file that exists needs a `.sig`, even an empty `Exclusions.csv`. To skip a list, leave the file out entirely.
   3. Export the certificate's public half only (no private key) as PEM. Deploy it to every endpoint as `%ProgramData%\EndpointOps\config-signing-trust.json`, using GPO Group Policy Preferences (Files) or your management platform. `config-signing-trust.example.json` is the template. Never put this file on the network share. Anyone who can write the share must not be able to forge a trusted signature.
   4. Copy the signed files and their `.sig` files to `Config\` on the share. Repeat steps 2 to 4 each time one of these files changes.

4. **Create the service identity.** `ScheduledTask.RunAsAccount` needs read access to `ConfigShare` and `SupportShare` and write access to `LogShare`. A group-managed service account (gMSA) is recommended over a normal account with a stored password. Set `RunAsAccount` to `DOMAIN\gmsaName$` and `EndpointOps.ps1` never needs a password on disk. Create the gMSA once with `New-ADServiceAccount`, granting retrieval rights to the target OU or group. Then install it on each endpoint with `Install-ADServiceAccount` before you deploy.

5. **Validate before rollout.**
   ```powershell
   .\Validate-EndpointOpsConfig.ps1 -ProductionGate -FailOnWarning
   ```
   This flags placeholder values left over from the example config (`SERVER`, `YourOrg`, `DOMAIN\` and similar) and other production-readiness problems before you push anything to a live share.

6. **Stage the toolkit on each endpoint, then register the scheduled task.** The updater does not run from the share on every cycle. Only the config and list files it reads live there. Copy the toolkit folder to `LocalRoot` on each endpoint: `EndpointOps.ps1`, `EndpointOps.manifest.json`, the signed `EndpointOps.config.json` and its `.sig`, `Install-EndpointOpsScheduledTask.ps1` and the optional installers from step 7. Then run once:
   ```powershell
   .\Install-EndpointOpsScheduledTask.ps1
   ```
   This reads `ScheduledTask.*` from the local config and registers the recurring task (`TaskName`, `TaskPath`) that runs `EndpointOps.ps1` on the configured `Trigger`. A typical rollout is a GPO computer startup script that copies the toolkit from a staging share to `LocalRoot` and runs `Install-EndpointOpsScheduledTask.ps1` once. SCCM, an Intune Win32 app or your RMM work equally well, because there is no installer, only files and one registration script. If `RunAsAccount` is a normal service account rather than a gMSA, run `Install-EndpointOpsScheduledTask.ps1 -PromptForPassword` interactively. It asks once and lets Windows Task Scheduler store the credential. The credential is never written to config or scripts.

7. **Optional: the update prompt and tray icon.** Enterprise mode has no installer that bundles these, so deploy them as their own scheduled tasks if you want the update-now and postpone experience for users:
   - `Install-EndpointOpsTrayTask.ps1` installs a limited user-context tray icon. Settings are in **Settings › Tray companion**.
   - `Install-EndpointOpsUserPromptTask.ps1` installs the popup. Its header recommends deploying it through GPO Preferences or Intune rather than per machine. Settings are in **Settings › User prompts**.
   - `Install-EndpointOpsRequestProcessorTask.ps1` installs a second, elevated task. It turns a validated update-now request from the popup into a one-shot updater run, without doing a full package-update pass.

7a. **Optional: let the Enterprise agent update itself from the share.** This needs a trust pin on every endpoint. The agent replaces `EndpointOps.ps1` only if the release manifest is signed by a key the endpoint already trusts. An endpoint with no pin refuses every update. The pin lives in the endpoint's local `%ProgramData%\EndpointOps\local-security-policy.json`. You put it there; the share never does. Make a bundle from the public certificate once, on any machine. Then apply it on each endpoint from an elevated prompt:
   ```powershell
   .\Install-EndpointOpsTrustPins.ps1 -Action Bundle -CertificatePath .\Server\agent-update-signing.cert.pem -KeyId endpointops-agent-signing-v1 -OutFile .\trust-pins.json
   # read the certificate's thumbprint yourself (or note the one Bundle printed) and pass it to Apply:
   .\Install-EndpointOpsTrustPins.ps1 -Action Apply -BundlePath .\trust-pins.json -ExpectedThumbprint <SHA-1 or SHA-256>
   .\Install-EndpointOpsTrustPins.ps1 -Action Verify -ExpectedThumbprint <SHA-1 or SHA-256>
   ```
   You can run Apply again at any time. It changes nothing if the pin is already there, so it also re-provisions an endpoint set up earlier, without reinstalling. To rotate a key, Apply the new bundle (it is added beside the old one), publish releases signed by the new key, then run `-Action Revoke -KeyId <old id> -Thumbprint <old thumbprint>`. Pin a Linux endpoint with `python3 Linux/endpointops-trust-pins.py bundle|apply|revoke|verify`. Add `-AgentAccount DOMAIN\svc` if the scheduled task runs as a non-administrator account that must read the policy. The policy file and its folder are writable by Administrators and SYSTEM only, and `Verify` reports it if they are not.

8. **Confirm it worked.** On a pilot endpoint, check Task Scheduler for `TaskPath` and `TaskName`. Then check the local log under `LocalRoot` and the copy published to `LogShare`. A "requires a signature... none was found" or "signature verification failed" error at the top of the log means step 3 is incomplete on that endpoint. Either the `.sig` is missing from the share, or `config-signing-trust.json` is missing or does not match locally.

---

## 5. Advanced Standard Settings (optional)

Open **Fleet Inventory › More › Advanced Standard Settings**. The page is a list of rows that open dialogs, including **Agent API**, **Repository** and the Standard deployment settings. Each dialog has **Default**, **Advanced** and **Deep Dive** levels; raise the level to see more.

Some related controls are elsewhere:

- **Staged rollout** and **Pause all updates** are on **Fleet Inventory › Deploy agents**, next to package and command generation.
- Software inventory collection, **Service checks** and the security-product settings are on **Conform Desired State › Compliance**.
- Product detection (checking that Wazuh, Tenable or Commvault agents are present) is separate from the compliance checks for Secure Boot, BitLocker and required software. Both are on **Compliance**, in different dialogs.

### Repository

Leave the **Repository** settings at their defaults. The packages endpoints pull for self-update are configured in the **Standard deployment** settings on the same page (`AgentUpdate.WindowsAgentPath`, `LinuxAgentPath`, `MacOSAgentPath` and the matching manifest and signature paths). See [HOW-TO-GUIDES.md](HOW-TO-GUIDES.md#agent-update-signing).

### Staged agent rollout (canary/ring)

A staged rollout offers a new agent version to a small ring first, then widens it. Without one, every agent updates as soon as a new version is available. Each agent has a stable slot from 0 to 99 derived from its `AgentId`, so "10%" is always the same 10% of the fleet.

1. On **Deploy agents**, open **Staged rollout** and click **Start rollout**. Set a **target version** (it defaults to the running server build) and pick a ring preset: canary 10% to 50% to all, cautious 5% to 25% to all, 25% to all, or all at once (no staging).
2. Endpoints whose slot falls inside the active ring are offered the target version at their next check-in. Endpoints outside it are held back and log why. The panel shows progress per ring (updated and total) and the health of the active ring (percent on target, error count), live from endpoint inventory.
3. Click **Widen to next ring** when the active ring looks healthy.
4. **Pause** is an immediate brake. It freezes every agent that has not updated yet, in every ring, and keeps the rollout's progress. **Resume** lifts it.
5. **Halt rollout** ends the campaign. Endpoints already on the target version stay there and nothing more is offered under this campaign. A halted rollout cannot be resumed.

If a ring makes no progress for `AgentUpdate.StalledRingDays` (default 7, range 1 to 90), the rollout status, the troubleshooter and the health band report it. A pause does not reset that clock, and a finished final ring is never reported as stalled.

To make staging mandatory, turn on `AgentUpdate.RequireStagedRollout` in the **Standard deployment** settings. With it on, no agent update ships unless a rollout is active, so a forgotten rollout cannot let every agent update at once.

**Pause all updates** is a separate, faster brake on the same page. One click stops all new agent updates and admin-queued jobs going out fleet-wide at the next check-in, whether or not a staged rollout is active. Use it during a bad push. Endpoints already mid-update are unaffected. It requires the Patch Admin, Standard Admin, Super Admin or Admin role. The reason you enter goes to the audit log, and the page shows the paused state and reason until you resume.

### Software inventory collection

Software inventory collection is off by default. When on, Windows, Linux and macOS Standard agents (and the Enterprise-mode updater) report sanitized product names and versions at every check-in. The endpoint search and reports use them. Install paths and uninstall commands are never collected. Turn it on in **Compliance › Inventory collection**, or directly in the config:

```json
"SoftwareInventory": {
  "Enabled": true,
  "MaxItems": 2000,
  "IncludePublisher": true
}
```

`MaxItems` (default 2000) caps how many entries an endpoint reports, so a developer workstation or a server with hundreds of packages does not send an oversized report. `IncludePublisher` adds the vendor where the platform provides it.

Once endpoints report, find a package by typing its name into the **Endpoints** search, for example `chrome` or `adobe`. The search is a plain substring match over the whole endpoint record, so type the value itself. There are no `software:` or `publisher:` prefixes.

### Service checks

Service checks confirm that named services, such as AV or EDR agents and backup agents, are present and running. Each rule can define one identifier per platform:

| Platform | Identifier | Example |
|---|---|---|
| Windows | Windows service name | `WazuhSvc` |
| Linux | systemd unit name | `wazuh-agent.service` |
| macOS | launchd label | `com.wazuh.agent` |

Set `ExpectedStatus` to `Running` for strict running-state compliance, `Present` when the service only has to exist, or `Any` for inventory and reporting only, with no compliance failure.

```json
"ServiceChecks": {
  "Enabled": true,
  "FailWhenMissing": true,
  "FailWhenNotRunning": true,
  "Checks": [
    {
      "Name": "Wazuh agent",
      "Enabled": true,
      "WindowsServiceName": "WazuhSvc",
      "LinuxServiceName": "wazuh-agent.service",
      "MacOsServiceName": "com.wazuh.agent",
      "ExpectedStatus": "Running"
    }
  ]
}
```

After endpoints check in, results appear in the endpoint inventory as the `ServiceChecks` and `ServiceCheckSummary` fields. Search for them by value, for example `wazuh`, `missing` or `failed`. The settings are in **Compliance › Service checks and products**.

### Compliance products

Compliance products detect backup and EDR-adjacent agents you want confirmed as installed and running. This is presence and status detection reported to the endpoint inventory, not compliance scoring. It is off by default. Three disabled example rows (Wazuh, Tenable, Commvault) ship as templates to copy.

```json
"ComplianceProducts": {
  "Enabled": true,
  "Products": [
    {
      "Name": "Wazuh",
      "Enabled": true,
      "WindowsProgramPatterns": ["Wazuh Agent", "Wazuh"],
      "WindowsServiceNames": ["WazuhSvc"],
      "WindowsServiceDisplayPatterns": ["Wazuh"],
      "LinuxPackageNames": ["wazuh-agent"],
      "LinuxServiceNames": ["wazuh-agent"],
      "MacOSPackageIds": ["com.wazuh.pkg.wazuh-agent"],
      "MacOSLaunchdLabels": ["com.wazuh.agent"]
    }
  ]
}
```

Each platform matches differently. Windows checks installed-program display names and optionally a service. Linux checks package names and a systemd unit. macOS checks pkgutil package IDs and a launchd label. Leave a platform's fields blank if the product does not apply there. List fields accept comma-separated values. You can add or remove products freely, including the three examples.

### Hardware and software compliance

This is a different dialog from the two above, despite the similar name. It is in **Conform Desired State › Compliance**. It applies to Windows only. It reports Secure Boot and BitLocker state, and can enforce a required-software list with silent remediation.

1. In **Compliance checks**, tick **Require Secure Boot** and **Require BitLocker** as needed and click **Enable compliance checks with these settings** for sensible starting values. Or set `Compliance.Enabled`, `CheckSecureBoot`, `SecureBootRequired`, `CheckBitLocker` and `BitLockerRequired` directly.
2. For required software, turn on `Compliance.SoftwareChecksEnabled` and edit `ComplianceSoftware.csv` in **Software compliance list** (**Open CSV** or **Add row**, or search the software your fleet reports with the package picker). Key columns:
   - `ValidationType`: `WinGetId`, `RegistryDisplayNameContains`, `RegistryDisplayNameExact` or `FilePath`.
   - `InstallerType`: `Executable`, `MSI`, `PowerShell`, `PowerShellScript` or `CommandScript`.
   - `NetworkPath` (an absolute UNC path) or `InstallerRelativePath` (relative to `Compliance.InstallShare`, which defaults to `SupportShare` or `NetworkRoot` when blank), pointing at the installer or script.
3. Turn on `Compliance.InstallMissingSoftware` to run the remediation (installer or script plus `Arguments`) when software is missing, instead of only reporting it. Pilot a rule before you turn this on. `RecheckAfterInstall` (default on) re-runs detection straight after remediation and reports the real outcome, PASS or FAIL, not just that an install was attempted. `Compliance.FailRunOnComplianceInstallFailure` makes a failed remediation fail the whole run's exit code, so whatever wraps the scheduled task can alert.

Results appear in the endpoint inventory's `SecureBoot`, `BitLocker` and `RequiredSoftware` columns. The search matches the values, so `non-compliant` or `fail` narrows the list. Use the state filter buttons and the column chooser for finer control.

---

## 6. Update Options (Windows patching)

Update Options control which Windows patching phases the agent may run. They are in **Settings › Agent updates**. In `ScanOnly` mode the agent never accepts EULAs and never downloads or installs anything. It only reports what would be updated.

Roll out in this order:

1. Leave Windows Update and Microsoft Update disabled during initial deployment.
2. Enable **Patch Windows Update** in **ScanOnly** mode on a pilot group.
3. Review the agent log and **Reports**.
4. Move to **Install** mode only after you have confirmed maintenance windows, reboot policy and rollback expectations.
5. Enable **Patch other Microsoft software** only where Microsoft Update is available and approved, for example for Office.

**Only apply N-1 to third-party WinGet apps** governs which version each app gets. With it on, the updater does not run a bulk `winget upgrade --all`. It upgrades Microsoft package IDs to the latest version, and other packages to the previous available version when WinGet offers one.

---

## 7. Production hardening

Before this server handles real endpoints:

- **TLS.** The install script generates a self-signed certificate by default. If the server has a public domain, use Let's Encrypt. Set `WebServer.TlsMode="letsencrypt"` and fill in `WebServer.LetsEncrypt.{Enabled,Domains,AccountEmail,AgreeTos}`, or use **Settings › Certificates**. `endpointops-acme-renew.timer` then issues and renews the certificate, with no shell and no certbot. On a pure-LAN deployment with no public DNS, use `TlsMode="selfsigned"`. Agents pin the certificate's SHA-256, which the enrollment package delivers automatically, instead of skipping validation. `Server/README-Server.md` ("TLS certificate modes") compares the options.
- **Do not tick "Allow self-signed certificate"** when you generate enrollment packages or commands once you have a trusted certificate. It tells the agent to skip TLS validation and is only for a lab or pilot.
- **Enrollment tokens** are single-use and expire after 24 hours by default when generated from the first-run wizard or the quick path in Deploy agents. The full **Enrollment tokens** dialog lets you change expiry and maximum uses. Remove tokens you no longer need.
- **Step-up MFA for destructive actions.** In **Settings › Sign-in & accounts**, turn on **Require step-up for destructive actions** (off by default). Restore, fleet uninstall, fleet update and remote cache-node provisioning then need a fresh authenticator code. A restore can be authorised this way without touching the server's shell.
- **Trusted update signing certificate.** `AgentUpdate.RequireSignedAgentUpdates` is **on by default**, but the trust store it checks against (`AgentUpdate.TrustedUpdateSigningKeyIds` and `TrustedUpdateSigningCertificates`) ships **empty**. Until you fill it in, every Standard agent's self-update fails closed and rejects its updates. The Tray Companion and the update prompt can then keep reporting a version behind what the server offers, with no error anywhere except the endpoint's local log. Do this before you rely on self-update for a real fleet. [HOW-TO-GUIDES.md](HOW-TO-GUIDES.md#agent-update-signing) covers generating the certificate and the two Core fields to paste it into.

---

## 7a. Optional hardening worth planning for, not doing on day one

These three capabilities are off by default and need a deliberate decision, not a quick toggle. Each has a full walkthrough in `HOW-TO-GUIDES.md`. Know they exist before you have a fleet.

- **BitLocker recovery-key escrow.** Each recovery password is sealed on the endpoint to an escrow public key. The Core stores ciphertext it cannot read. Revealing a key needs a fresh step-up MFA code **and** the escrow passphrase, which the Core does not hold. Create the key pair with the Conform Signer's **Recovery-key escrow** wizard, and decide where the wrapped private key and its passphrase live **before** you turn escrow on. The disaster that makes you need a recovery key is the one most likely to take the Core with it. Escrow is set up under **Compliance › BitLocker key escrow**. Keys are listed and revealed on **Recovery keys**, and an offline tool can open an escrowed key with the Core gone.
- **`Firmware.Update`.** A Conform capability at the high risk tier. It checks preconditions, suspends BitLocker on every encrypted volume and hands over to the vendor's own tool. It needs an exact target version, never "latest". A failed flash is the only endpoint operation in this product that can leave hardware unbootable, so pilot it on one machine you can physically recover. Leave `UpdateOptions.IncludeFirmware` off. That patch phase arranges no BitLocker suspend and no AC-power check.
- **The CISA known-exploited catalogue.** `endpointops-kev-refresh.timer` loads it daily, and it is on unless you set `VulnerabilityScanning.KevCatalog.Enabled` to `false`. It flags which of your findings are being exploited in the wild and sorts those first. That is usually the difference between a plan for tonight and a plan for this quarter. To load it immediately instead of waiting for the first timer run, run `systemctl start endpointops-kev-refresh.service`.

## 8. Upgrading an existing installation

The preferred path is from the Core: **Settings › Updates & maintenance**. It offers two ways:

- **Update to latest (verified)** pulls and verifies the latest signed release directly from the EndpointOps git repository. You download and upload nothing. An optional version field at the Advanced level pins a specific version.
- **Update toolkit…** uploads a specific release ZIP. A SHA256 is optional but recommended. Use it to pin to, or roll back to, a particular version.

Either way you get a success message and a note to hard-refresh your browser (Ctrl+F5) to clear cached console pages, or a specific failure message.

If the web path is unavailable, for example because the web service will not start, use the command line as root on the server:

```bash
endpointops-toolkit-update --zip /path/to/EndpointOpsPlatform_v<version>.zip --sha256 <sha256>
# or, to pull the latest signed release directly:
endpointops-toolkit-update --git-ref v<version>
```

The updater keeps your configuration, endpoint data, logs and certificates referenced by config. It takes its own backup under `/var/backups/endpointops-app` before applying the package. It also backs up `/var/log/endpointops-app` first, so audit history (`endpointops-audit.log`) survives an upgrade.

---

## 9. First validation

After an install or upgrade, confirm the server is healthy from the Core. **Overview** shows overall health. **Settings › Health & support** runs the self-check, which tests the clock, disk space, server timers, backup recency and more. Each result is pass, warn, fail, off or unknown, and unknown is never shown as healthy. **Help & guides › About** and **Settings › Configuration files › Core Settings** show the running build and, in Standard mode, the bundled agent version per platform. Use them to confirm the console and the deployable agent payload are the release you expect.

From the shell on the server:

```bash
systemctl status endpointops-webapp.service --no-pager
ss -ltnp | grep -E ':4431\b'
journalctl -u endpointops-webapp.service -n 100 --no-pager
```

---

## 10. Backups

**Settings › Backup & restore** is the main way to back up and restore, with no shell. Backups are encrypted with your passphrase and include the config, `DataDir` and `/etc/endpointops/secrets`. The root-only `/etc/endpointops-privileged` trust tier is deliberately excluded, and you must provision it again on a new host.

- **Restore rehearsal** at the top of that dialog decrypts and checks the newest scheduled backup the way a real restore does. It opens the data read-only in a scratch folder, reports what it could read or the step that failed, and always deletes the scratch copy. Run it now and then, so you find a bad backup before you need it. It needs three times the archive size free.
- **Restore** needs `Backup.AllowWebRestore` turned on (in the same dialog). It also needs a step-up MFA code if step-up is on (see [Production hardening](#7-production-hardening)), or a typed confirmation.

[HOW-TO-GUIDES.md](HOW-TO-GUIDES.md#backup-and-restore) has the full walkthrough.

To recover from losing the whole VM or container, not just its data, take a Proxmox snapshot from the Proxmox host as well:

```bash
pct shutdown <CTID>
vzdump <CTID> --compress zstd --mode stop
pct start <CTID>
```

---

## Reference: Update Proxy / Cache

Update Proxy / Cache is optional and off by default. It lets endpoints prefer one or more Linux proxy/cache servers for update traffic where the vendor's update flow allows it. Endpoints are unaffected while it is off (`UpdateProxyCache.Enabled=false`). The settings are in **Settings › Cache & proxy nodes**.

### What it does and does not do

- It supports static proxy lists and a load-balancer or traffic-controller selection contract. It can allow direct internet fallback when the policy permits.
- It reports route-selection telemetry: selected proxy, selection mode, fallback use, health and cache hit or miss.
- It provides a separate Linux proxy/cache role under `LinuxProxyCache/`, with `/health`, `/api/proxy/status`, `/api/proxy/load`, `/api/proxy/cache-stats` and `/api/proxy/select` endpoints.
- It does **not** intercept TLS, inspect HTTPS or substitute certificates. It does **not** disable vendor certificate validation or package-signature checks anywhere in the pipeline.
- It does **not** guarantee that every vendor update flow can be cached. Some sources are CDN-backed, tokenized or pinned to vendor TLS behaviour, and should stay on direct access.

### What caches well

- **Agent packages and internal EndpointOps artifacts** cache well when hosted on your proxy/cache or repository server.
- **Linux package managers** are often cacheable through native repository mirrors. apt, dnf, yum and zypper still validate metadata and signatures.
- **WinGet** manifests and installer URLs may be cacheable, depending on the vendor's CDN. Source trust and installer signature validation stay intact.
- **Windows Update and Microsoft Update** normally use Delivery Optimization, WSUS, Connected Cache or direct Microsoft endpoints. EndpointOps does not replace those and cannot intercept Microsoft HTTPS flows.
- **macOS updates** are tightly controlled by Apple and usually need direct Apple access.

### Fallback behaviour

- `DirectInternetFallback=true` lets endpoints fall back to direct vendor access after a proxy failure.
- `RequireProxyWhenEnabled=true` (or `Mode=ProxyRequiredNoDirectFallback`) blocks fallback. If no healthy route exists, endpoints fail safely with clear logs.
- With both the load balancer and static proxies disabled, endpoints use direct mode if fallback is allowed. Otherwise the config check flags the policy as unsafe.

### Sizing a Linux proxy/cache host

Use a separate Linux server per major site rather than sharing the primary EndpointOps server, unless you are piloting. The first-run wizard's co-located option suits a single-site pilot.

| Endpoint count | vCPU | RAM | Cache disk | Notes |
|---:|---:|---:|---:|---|
| Up to 250 | 2 | 4 GB | 100 GB | Small pilot or site cache |
| 250–1000 | 4 | 8 GB | 250–500 GB | Typical site cache |
| 1000+ | 8+ | 16+ GB | 1 TB+ SSD-backed | Consider multiple proxies and a traffic controller |

### Firewall guidance

- Endpoints to proxy/cache: allow TCP 8443 by default, or the configured HTTPS port.
- Proxy/cache to vendor update sources: allow the vendor outbound HTTPS and repository traffic you need.
- Proxy/cache to EndpointOps server: allow only if you use reporting or artifact sync.
- Limit SSH and management endpoints to admin networks. Never expose proxy/cache control endpoints to the internet.

### Checking it works

- **Settings › Cache & proxy nodes** shows direct fallback, proxy URLs, the load-balancer URL, load thresholds and any policy warnings.
- Endpoint logs show whether proxy/cache is enabled, the selected proxy and why, the same-site or cross-site decision, the health-check result, whether fallback was used or blocked, and the final result.
- In a lab, run `curl -k https://proxy.example.com:8443/health` and `.../api/proxy/status`. In production, use valid certificates and drop `-k`.

To turn it off, set `UpdateProxyCache.Enabled=false` and save. Endpoints return to direct updates at their next check-in. Keep direct fallback enabled during the changeover unless your maintenance window can tolerate fail-safe no-route errors.

---

## Reference: encrypting OIDC/Wazuh secrets at rest

`Sso.ClientSecretFile` and `LogForwarding.Wazuh.ApiTokenFile` are provisioned outside the browser. Place the plaintext secret at the configured path yourself. The server decrypts a `.enc` file beside it if one exists, but nothing creates it automatically. After provisioning either secret, run as root on the server:

```bash
python3 /opt/endpointops-app/Server/encrypt-secret-at-rest.py /etc/endpointops/secrets/wazuh-api-token
```

This encrypts the file to `<path>.enc` with the same key-encryption key the server uses, removes the plaintext original and restricts the result to the web app's service account. Run it again whenever you rotate a secret.

---

## Where to go next

- **[HOW-TO-GUIDES.md](HOW-TO-GUIDES.md)** covers everything else, task by task: tags and groups, jobs, log forwarding, users and roles, the proxy/cache node wizard, backup and restore in detail, and [Conform](HOW-TO-GUIDES.md#conform), optional offline-signed policy enforcement (package install and remove, script runs) for Windows and macOS endpoints. Conform is free for the first 5 managed endpoints on any license, forever.
- **`Standard/README-Standard.md`** describes the Standard architecture (enrollment, check-in, tags, jobs) if you want the underlying model as well as the steps.
- **`BEST-PRACTICE-CONFIGURATION-GUIDE.md`** lists recommended production defaults once you are past the initial pilot.
- **`CHANGELOG.md`** is the full release history.
