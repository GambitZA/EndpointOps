# EndpointOps how-to guides

Find the task you need and follow the steps. This guide assumes the server is running and you are signed in. For the first-time journey, start with **[SETUP-GUIDE.md](SETUP-GUIDE.md)**.

Where to find things:

- **Settings** is a list of rows. Each row opens a dialog that holds the settings. Every dialog has three levels, **Default**, **Advanced** and **Deep Dive**; pick the level at the top of the dialog. A setting you cannot see is usually at a higher level.
- Press **Ctrl K** to search for a page, a setting or a policy.
- **Needs attention** lists what needs you, and the bell in the top bar shows the same items.
- Where this guide names a setting key such as `Conform.Enabled`, you can find it with Settings search or in **Settings > Configuration files > Raw config JSON**.

## Contents

- [Deploying agents](#deploying-agents)
- [Tray Companion](#tray-companion)
- [Proxy/cache node](#proxy-cache-node)
- [Managing endpoints, tags and groups](#managing-endpoints-tags-and-groups)
- [Uninstalling agents](#uninstalling-agents)
- [Agent jobs](#agent-jobs)
- [Backup and restore](#backup-and-restore)
- [Checking that EndpointOps is healthy](#checking-that-endpointops-is-healthy)
- [Core Status graphs and tile detail](#core-status-graphs-and-tile-detail)
- [Hardware inventory](#hardware-inventory)
- [BitLocker recovery-key escrow](#bitlocker-recovery-key-escrow)
- [Firmware (BIOS/UEFI) updates](#firmware-biosuefi-updates)
- [Log forwarding](#log-forwarding)
- [Toolkit updates](#toolkit-updates)
- [Login and MFA](#login-and-mfa)
- [User and role management](#user-and-role-management)
- [Active sessions, break-glass account and API tokens](#active-sessions-break-glass-account-and-api-tokens)
- [LDAP and SSO/OIDC sign-in](#ldap-and-ssooidc-sign-in)
- [Service checks and compliance](#service-checks-and-compliance)
- [Patch and update policy](#patch-and-update-policy)
- [Software rules: holding packages back and removing them](#software-rules-holding-packages-back-and-removing-them)
- [User update prompt](#user-update-prompt)
- [Scheduled task settings](#scheduled-task-settings)
- [Agent update signing](#agent-update-signing)
- [Expiry radar, review dates and end-of-life](#expiry-radar-review-dates-and-end-of-life)
- [Quiet endpoints and stalled rollouts](#quiet-endpoints-and-stalled-rollouts)
- [Finding devices with no agent](#finding-devices-with-no-agent)
- [Reports: framework evidence, weekly health and software bill of materials](#reports-framework-evidence-weekly-health-and-software-bill-of-materials)
- [Conform](#conform)
- [Searching agent and audit logs](#searching-agent-and-audit-logs)
- [Linux servers (beta)](#linux-servers-beta)
- [Branding and white-labeling](#branding-and-white-labeling)

---

## Deploying agents

**Where:** **Deploy agents**, row **Install on a computer**. This is for Standard mode. Enterprise mode uses `EndpointOps.ps1` and Group Policy; see [Deploy your first endpoint > Enterprise mode](SETUP-GUIDE.md#4-deploy-your-first-endpoint) in SETUP-GUIDE.md.

1. Pick a **deployment method**:
   - **Download package** (recommended): a ZIP with the installer, config, certificate trust details and a one-time token already filled in. Best for a first pilot endpoint.
   - **Copy command**: a one-line install command for RMM tools, remote support sessions or a quick pilot install.
   - **Offline handoff**: the same package, for delivery by USB or file share to an endpoint that cannot reach the server during install.
   - **Network push**: shown as **Not available**. A credential-based push is not offered yet.
2. Set the target options: platform (Windows, Linux or macOS), endpoint group, the server URL the endpoint should use, token expiry (24 hours is the default and the recommendation), maximum uses and the target hostname. Enter the target hostname: it pins the token, so a leaked token cannot enroll a different machine.
3. Leave **Allow self-signed HTTPS certificate** unticked unless the server is still on its initial self-signed certificate (see [Production hardening](SETUP-GUIDE.md#7-production-hardening) in SETUP-GUIDE.md). Ticking it tells the agent to skip TLS validation.
4. Choose **Generate and download package** or **Generate commands**. A **What this will do** panel shows the token lifetime, uses and pinning before anything is created; **Back** sends nothing. Then run the result on the endpoint:
   - **Windows (default):** extract the zip and keep the `dependencies` folder beside the installers. Right-click `Install_EndpointOps_GUI.exe` and choose **Run as administrator**. The setup wizard reads `dependencies\agent-config.json` and pre-fills the server URL and token. Both are also printed in the zip's `README.txt`.
   - **Windows (scripted):** right-click `Install_EndpointOps_CLI.cmd` and choose **Run as administrator**. The server URL and token are already filled in, and there is no window and no typing. Use this for RMM and unattended rollouts.
   - **Linux and macOS:** extract, then run `sudo bash install-example.sh` (or `install-example-macos.sh`).
5. Open **Enrollment watch** (and choose **Refresh enrollment watch**) to see the endpoint appear as it enrolls.

The package's own `README.txt` explains every file in it. **Guided setup** on the Deploy agents page walks through the same choices step by step.

Windows agents also install the Tray Companion automatically (it is on by default); see the next section.

**Enrollment tokens** (same page) lists every token with its group, pinned hosts, expiry and uses left. Revoke a live token there. **Staged rollout** and **Pause all updates** are covered under [Service checks and compliance](#service-checks-and-compliance).

---

## Tray Companion

The Tray Companion is a small Windows tray icon that shows update status and lets the signed-in user request a manual update run. It runs without elevation and cannot run anything privileged. A request goes through the same validated queue as every other update request, subject to policy.

- **Where:** **Settings > Tray companion**.
- **Default:** on for the whole fleet. Windows Standard endpoints get it installed at check-in.
- **Turn it off** for the whole fleet: clear **Tray companion enabled** and save.
- **What a user can do:** see their status on the tray card and choose **Check in now**, **Open update prompt** (while an update is waiting) or **Contact service desk** (when a service desk address is set). Right-click offers Get help, About and Exit.
- **If the icon is missing:** the icon appears at the endpoint's next user logon, not right after install. If it still does not appear, check the endpoint's log at `C:\ProgramData\EndpointOpsStandard\Logs\EndpointOpsStandardAgent.log` and the file `C:\ProgramData\EndpointOpsStandard\State\tray-deployment-last.json`. A successful install leaves the tray script and `tray-config.json` under `C:\ProgramData\EndpointOpsStandard\`, the Task Scheduler task `\EndpointOps\EndpointOpsTray`, a Startup shortcut and an `HKLM\...\Run\EndpointOpsTray` fallback entry.

---

## Proxy/cache node

A proxy/cache node is a Linux server that endpoints prefer for update downloads instead of going straight to the internet. You do not need one for a small fleet on a fast connection. Before you set one up, read [Reference: Update Proxy / Cache](SETUP-GUIDE.md#reference-update-proxy--cache) in SETUP-GUIDE.md to see what a node can and cannot cache.

**Where:** **Settings > Cache & proxy nodes**.

### Add a node (co-located or remote)

1. Choose **Add a cache node...**. Enter a unique **node name**, the **node URL** (the `https://host:port` endpoints use to reach it), a **site** label, a **priority** (lower wins within a site) and the **vendor mirror domains to allow**. The node caches nothing until you list domains; you can add them later.
2. Choose how the node gets installed:
   - **Create & download node package:** downloads an installer package. Run it on the target machine yourself. No SSH access from this server is needed.
   - **Create & provision node over SSH:** enter the target's host or IP, SSH port, username, authentication method (password or private key) and the credential. EndpointOps connects once and installs everything. The credential is never stored, logged or shown again. This also works for a co-located node (host `127.0.0.1` and the root password you set when you created the container), which is what the first-run wizard's proxy/cache step does for you.
3. A **What this will do** panel lists what is created and changed. Confirm to continue.
4. The node appears under **Nodes** right away, before the install has necessarily finished. If SSH provisioning fails, the node stays registered and the status says "remote install failed". Retry, or use the downloadable package instead.

**Add proxy/cache server...** adds a server you have already built, by hand.

### Manage what is cached

Open a node in the **Nodes** list. Your requests to the node are relayed through the server, so your browser does not need a direct route to it.

1. Choose **Fetch & pin now** once. This captures the node's TLS certificate so the server can trust its replies for every later list, delete and purge. Nothing else in the node dialog works until it succeeds.
   - If it fails, the message names what to check: DNS, connection refused or the TLS handshake. A DNS failure means the node's URL does not resolve from the server. Your browser may still reach it by another route, such as a hosts-file entry only your workstation has.
2. Use **Refresh cached files** to list what is stored and **Purge older than N days** to clear old entries.
3. Use **Refresh rejected requests** to see downloads the node refused because their domain is not on the list. You can approve or dismiss each one.

### Load balancing and cache policy

At Advanced level, **Cache & proxy nodes** also has **Load-balancer / traffic-controller** (how endpoints choose between nodes) and **Cache and security policy**. Keep **Validate TLS certificates** on outside of a lab.

**Standard app updates** (a button in the same dialog) lets Standard agents apply pending package updates (apt, dnf, yum, zypper, Homebrew and WinGet) at check-in, optionally through the cache node. It is off by default. Once on, it still runs as a dry run until you also turn off **DryRun**.

---

## Managing endpoints, tags and groups

**Where:** **Endpoint Inventory** for the fleet and **Tags** for tag rules.

- **Endpoint Inventory** filters by All, Needs attention, Recent online, Offline/stale and Failed/warning. The search box matches hostname, OS, security product, tag, agent version, group or status. **Columns** chooses which columns show.
- **Bulk actions** appear in the selection bar when you tick endpoints: apply a tag, remove a tag, update the Standard agent version, or uninstall the agent. Uninstalling asks for step-up confirmation if that policy is on.
- **Retiring an endpoint:** open the endpoint and choose **More > Retire**. Retired endpoints move to the **Retired** tab, are hidden from the main list and cannot check in or re-enroll until you reactivate them. Reactivating clears the retired flag but does not restore the endpoint's old credentials; the endpoint needs a fresh enrollment token to check in again.
- **Static tags** (added by hand): on **Tags**, choose **New tag** or open a tag and choose **Add to endpoints...**. Tags on other endpoints are kept. You can also edit an endpoint's tags in its dialog.
- **Dynamic tags** (calculated by a rule): on **Tags**, open a rule to match on Windows version or build, compliance status, agent version, detected security products, Wazuh, Tenable or Commvault, source IP or stale check-in state. The **Matches now** preview shows which endpoints match before you save. Choose **Save tag rules** to apply.

---

## Uninstalling agents

There are two paths: a normal remote uninstall through the server, and a local removal for an endpoint that cannot or should not go through the server.

### Remote uninstall (through the server)

**Where:** **Endpoint Inventory**.

1. Select one or more endpoints and choose **Uninstall** in the selection bar, or open one endpoint and choose **More > Uninstall agent**.
2. If **Require step-up for destructive actions** is on (**Settings > Sign-in & accounts**), enter a fresh authenticator code.
3. Type `UNINSTALL AGENT` when asked to confirm. The typed confirmation is deliberate because this affects the fleet.
4. The job is queued. The agent removes itself at its **next check-in**. An agent that has not checked in for a very long time may be on a version too old to understand the uninstall job; update it first.
5. This does not delete the endpoint's record. Choose **More > Remove from inventory** afterward to delete the record. If the agent is still running when you remove the record, it can check in again and recreate it.

### Local uninstall (no server round-trip)

Use this for a machine that was never enrolled, is unreachable, or must be wiped without waiting for a check-in. Run `Uninstall-EndpointOpsStandardAgent.ps1` (in the repo root) from an elevated PowerShell window on the endpoint.

- `.\Uninstall-EndpointOpsStandardAgent.ps1` removes the agent and Tray Companion scheduled tasks, the Tray Companion's `HKLM` Run-key fallback and Startup shortcut, the install root (`%ProgramData%\EndpointOpsStandard`) and the current user's Tray Companion state under `%LOCALAPPDATA%\EndpointOps`.
- `-WhatIf` previews what would be removed without changing anything.
- `-AllUserProfiles` also clears leftover Tray Companion state from every other local user profile.

The result is the same as a server-triggered uninstall. The script does not touch the endpoint's record, so retire or remove it in **Endpoint Inventory** if it should not reappear.

---

## Agent jobs

There is no Jobs page, and you do not create jobs by hand. A job is how an action reaches an endpoint. When you queue an agent version update or an uninstall from **Endpoint Inventory**, or a staged rollout on **Deploy agents** advances, the endpoint picks up the job at its next check-in. To schedule work on an endpoint, start from one of those pages.

---

## Backup and restore

**Where:** **Settings > Backup & restore**.

### Take a backup

1. Choose **Download backup...** and enter a **passphrase** (12 characters minimum). You need it again to restore, and it cannot be recovered if lost.
2. The download is a full, passphrase-encrypted archive of config, app data and the secrets under `/etc/endpointops/secrets`. It does not include the root-only `/etc/endpointops-privileged` trust tier. Re-provision that separately when you restore onto a brand-new host.

### Restore a backup

1. Turn on **Allow restore from the Core** in the Backup & restore dialog's settings. It is off by default. If a restore fails immediately with no other explanation, this is almost always the reason.
2. Choose **Restore from backup...**, select the backup file, enter the passphrase it was made with and confirm.
3. If **Require step-up for destructive actions** is on (**Settings > Sign-in & accounts**), a fresh authenticator code is all you need. If it is off, a restore needs an out-of-band root approval: as root on the server, create `<RootApprovalDir>/<id>.json` containing `{"Approved":true,"Operation":"restore-backup"}`, then enter that file's id in **Root approval ID**. Turn step-up on to avoid this.
4. The restore saves a safety copy of the current data, applies the archive and restarts the web service. The Core is unreachable for a short time. Refresh after a minute.

### Scheduled (unattended) backups

In the same dialog, turn on **Scheduled backups**, set a **retention count** and set **Passphrase file** to a root-provisioned file on the server that holds the passphrase. The passphrase is never typed in the browser for unattended backups. The server's `endpointops-scheduled-backup.timer` must also be enabled (installer flag `ENABLE_SCHEDULED_BACKUP=1`).

The Backup & restore row shows a status such as "Daily, 7 kept". It says "but not working" when the timer or the backup folder fails. The check for the backup taken before a toolkit update is a separate row, "Backup before toolkit updates".

### Rehearse a restore

At the top of the Backup & restore dialog, **Rehearse restore now** proves your newest scheduled backup can be restored, without touching live data.

1. Choose **Rehearse restore now**. If no scheduled-backup passphrase file is set, enter the backup passphrase. It is sent once and not stored.
2. EndpointOps decrypts the newest scheduled backup the way a real restore does, opens it read-only in a scratch folder and reports either **Restorable** with what it holds (for example "Readable: 12 endpoints, 4 users") or the exact step that failed. It always deletes the scratch copy.
3. It refuses to start unless the free space is at least three times the archive size. A rehearsal can take a minute and is recorded in the audit log.

Custom locations for the endpoint and user files are not read by the rehearsal.

---

## Checking that EndpointOps is healthy

**Where:** **Settings > Health & support**.

**Is EndpointOps healthy?** is one list of checks: the clock, disk space on the data, log and backup volumes, the server's scheduled timers, the queue signer, trust pins, the licence authority's last poll, and backup recency. Each row is **pass**, **warn**, **fail**, **off** or **unknown**, with a one-line cause and the next action. Unknown is never shown as healthy. At Default level you see only rows that need you; Advanced shows every row. Choose **Check again** to re-read.

- Disk space warns at 85% used and fails at 95% used or under 512 MB free.
- Backup recency warns after 36 hours and fails after 7 days.

**Support bundle** builds one file for support. Nothing is built until you choose **Download support bundle**, and you see what is in it first. It holds versions, an allow-list of settings, the self-check and the last 100 warning or error log lines, with a manifest of SHA-256 values. You can untick any section. Names, addresses, paths, keys, tokens and passwords are left out of the settings, and log lines keep only plain words, small numbers and file paths. Each download is recorded in the audit log. Look through the bundle before you send it.

---

## Core Status graphs and tile detail

**Where:** **Core Status** (Bridge).

The four tiles at the top of Core Status show CPU, memory, disk and network for the server itself. The **Graphs** selector above them sets the time range for the small trend lines on all four tiles. It opens on the last 24 hours, read from the history the Core records every minute (even when no page is open). **Live** draws the last 2 minutes from this browser's own readings, one every 2 seconds, and nothing is recorded.

Choose a tile to open its detail:

1. Choose **Range** to change the time shown. This also changes the range on the page and on the tiles behind the dialog.
2. Choose **Scale**. For CPU, memory and disk, **Fit to data** zooms the graph to the values shown and **0 to 100%** shows true proportions. For network, **Fit to data** zooms and **From zero** shows true proportions. A line under the graph states which scale is in use.
3. Move the pointer over the graph (or focus it and use the arrow keys, Home and End) to read the time and value at that point.
4. **Now**, **Average**, **Lowest** and **Peak** (with its time) are worked out from the points on the graph. CPU also lists the load averages, memory lists what is in use, disk lists each volume with a bar, and network lists current download and upload. Disk is recorded as one figure for the data volume. Network draws download and upload as two lines.

Press **Esc** or **Close** to leave. Focus returns to the tile you chose.

**If it shows no graph:** "Nothing has been recorded for this range yet" means the Core has not stored a sample for that range. A sample is recorded each minute, so wait a few minutes or choose **Live**. "The recorded history could not be read" means the server did not answer: check that it is running, then choose **Retry**.

---

## Hardware inventory

Standard agents collect hardware inventory when you turn it on. The Enterprise agents (`EndpointOps.ps1` and `LinuxEndpointOps.py`) can collect it too, but they read their own local setting (`HardwareInventory.Enabled`, off by default) because they never check in to the Core. They write the inventory into the run summary, and the Core shows the hardware views in Enterprise mode once any record carries hardware.

### Turn it on

**Where:** **Compliance**, row **Inventory collection**.

Tick **Collect hardware inventory** and save. It is off by default. Each agent picks up the setting at its next check-in and reports its inventory in that same run.

**Include serial numbers and asset tags** is on by default. Serial numbers, asset tags and the SMBIOS UUID identify a physical machine more precisely than anything else collected. Turn it off if your data-protection policy does not cover them. The Validate dialog warns while it is on.

Agents collect on every check-in but send only when something changes, or when **Resend unchanged inventory every N check-ins** elapses (default 24). A real change, such as a new disk or a BIOS update, shows up at the next check-in.

### See it

- **One endpoint:** open it from **Endpoint Inventory** and choose the **Hardware** tab: system, firmware, processor, memory modules, disks with media type and health, TPM and battery.
- **The fleet:** **Endpoint Inventory > Columns**. The hardware columns are off by default: manufacturer, model, serial, chassis, BIOS version and date, boot mode, CPU, cores, RAM, TPM and disk health. A drive that reports anything other than Healthy shows in red. Exports from **Reports** follow the columns you show.
- **Reports:** the CSV export carries the hardware columns, and the PDF adds a "Hardware and Firmware Inventory" page once any endpoint has reported.

Some fields cannot be collected on some platforms. They show as `n/a on macOS` or `n/a on Linux`. That is expected, not a fault.

| Field | Not available on | Why |
|---|---|---|
| TPM | macOS | A Secure Enclave is not a TPM. |
| BIOS release date, chassis, asset tag | macOS | Mac firmware exposes none of them. |
| Disk health | Linux | No SMART data without `smartctl`, and the agent has no dependencies. |

---

## BitLocker recovery-key escrow

Escrow keeps a copy of each Windows endpoint's BitLocker recovery key on the Core, sealed so the Core alone cannot read it. It is off by default and works for Windows Standard agents only.

**Where:** turn it on in **Compliance**, row **BitLocker key escrow**. See escrowed keys, reveal a key and track pending rotations on **Recovery keys**.

### Turn it on

1. Create the escrow key pair on your workstation with the Conform Signer's **Recovery-key escrow** wizard (see [Create the escrow key pair](#create-the-escrow-key-pair) below). On **Recovery keys**, open **Escrow key** and choose **Set up escrow** for the checklist.
2. Copy the **public** key to the server and set **Escrow public key file** (`BitLockerEscrow.PublicKeyFile`) to its path on the Core. The wizard's last screen prints the copy commands.
3. Copy the **wrapped private** key into the Core's `DataDir` so it travels inside passphrase-encrypted backups. The same commands do this.
4. Keep a second copy of the wrapped private key somewhere that is not the Core, and keep the passphrase in a password manager. The disaster that makes you need a recovery key is the one most likely to take the Core with it.
5. Tick **Escrow BitLocker recovery keys** and save. Open **Recovery keys > Escrow key** and check that the fingerprint matches the one the tool printed. If they differ, turn escrow off: endpoints would be sealing keys to something other than the key you hold.

If escrow is on but the public key cannot be read, escrow stays **off** and the Escrow key dialog says why. There is no weaker fallback: an endpoint that cannot seal a recovery key does not collect one.

### Create the escrow key pair

The key pair is made on your own workstation, never on the Core, with the **Conform Signer** (the same program that signs Conform policies; **Download Conform Signer** on the **Policies** page always has it). The escrow key is an encryption key, not a signing key: nothing it makes is ever used to sign anything, and you do not need a policy-signing key to use it.

1. Open the Conform Signer and choose **Recovery-key escrow…** at the bottom of the window. If you have not set the Signer up for policies, start it with `--escrow` (for example `EndpointOpsConformSigner.exe --escrow`) to open only the wizard.
2. **Where to save the keys.** Choose a folder on this computer. The wizard refuses a folder that already holds an escrow key pair: replacing it would make every recovery key already escrowed unopenable, while the records still looked fine. It warns if the folder is synced to a cloud service.
3. **Choose the passphrase.** At least 16 characters, typed twice. It is the only protection on the wrapped key and nothing can reset it, so save it in your password manager first and tick the box. The wizard never writes it anywhere and clears it from the window as soon as the keys exist.
4. **Fingerprint and second copy.** Note the fingerprint: you compare it with the one the Core reports before turning escrow on. Then make a second copy of `endpointops-escrow.key.json` on a USB drive or another machine. **Copy to a second location…** checks the copy is identical; the wizard will not continue until you have made one (or ticked that you made one another way).
5. **Put the keys on your Core.** Type your login for the Core and the wizard prints the exact `scp` and `ssh` commands. They install the public key at `/etc/endpointops/escrow/endpointops-escrow.pub.pem` and the wrapped private key in the Core's data folder (default `/var/lib/endpointops-app`), each with the right owner and permissions. Any file-transfer tool works instead.

The two files are named `endpointops-escrow.pub.pem` and `endpointops-escrow.key.json`. The Core looks for the second by that name in its data folder, so do not rename it. Keys made once are never rotated in place: a new pair cannot open anything sealed to the old one.

### See what is escrowed

**Recovery keys** lists every escrowed protector: endpoint, drive, protector GUID, when it was sealed and last seen, and who has revealed it. Use the **Active** and **Replaced** switch to include protectors that have been rotated away.

- A row marked **Sealed to an older escrow key** cannot be opened with the current key. It is replaced the next time that endpoint escrows.
- The Security Auditor role sees all of this, including the reveal history, but has no **Reveal key...** button.
- The list shows metadata only: endpoint, drive letter, protector GUID, when it was sealed and whether it has been revealed. It never contains key material.

The API route `POST /api/admin/bitlocker-escrow/list` returns the same metadata. It is open to Security Auditor, Standard Admin, System Admin and Super Admin, and takes an optional `{"Endpoint": "<hostname>"}`.

### Reveal a key

1. On **Recovery keys**, open a key and choose **Reveal key...**.
2. Enter the escrow passphrase, then your authenticator code.
3. The key is shown once in a dialog with a copy button, together with the exact policy arguments that replace the protector. Closing the dialog removes the key from the page.

Who can reveal: Standard Admin and above. Security Auditor is deliberately excluded, because an audit role that can read every recovery key in the fleet is not an audit role. A reveal needs two independent secrets, and the Core holds only one of them: it cannot produce the escrow passphrase itself.

Things to know:

- The passphrase is sent in the request body only, never in a URL or header, so it does not land in access logs.
- Each wrong passphrase costs a fresh authenticator code, because the code is single-use. A typo means confirming again.
- This step-up always applies. **Require step-up for destructive actions** does not switch it off, because this is the one read in the product that defeats disk encryption on a named machine.
- Every reveal is audited with who, when, which endpoint and which protector, never the key. A refused reveal is audited too, with the reason.

After a reveal the key is marked **spent**: it stays valid on that volume until its protector is replaced. It appears under **Waiting to be replaced** on **Recovery keys** with the exact `BitLocker.Ensure` policy arguments to sign. Nothing changes on the endpoint until that signed policy runs. The replacement adds the new protector and confirms it before removing the old one.

### When the Core is gone

```
python3 Server/Open-EscrowedBitLockerKey.py \
    --private-key endpointops-escrow.key.json \
    --from-backup-db endpointops.db \
    --endpoint <hostname>
```

`endpointops.db` is the copy inside a backup archive (`data/endpointops.db`). It is a plain SQLite file so you can read it on a host with nothing installed. The tool needs no web app, no SQLCipher, no config and no network.

---

## Firmware (BIOS/UEFI) updates

There are two separate controls. They are not alternatives.

**`UpdateOptions.IncludeFirmware`** (off by default) controls whether the Windows Update patch phase may install firmware. OEM firmware arrives through Windows Update as a driver package, so this setting is what keeps it out. The patch phase does not suspend BitLocker or check for AC power, so leave it off and use the capability below.

**`Firmware.Update`** is a Conform capability at the high risk tier. It checks preconditions, suspends BitLocker on every encrypted volume, runs the vendor's tool (Dell `dcu-cli`, HP, Lenovo Thin Installer) and checks the result.

A policy needs an exact `TargetVersion`, never "latest": a signed policy whose effect can change after signing is not worth signing. Take the value from the BIOS version column of the hardware inventory.

The capability refuses to run unless all of these hold:

- Every encrypted volume's recovery key is escrowed and confirmed.
- The endpoint is on AC power with the battery above 30%.
- No reboot is already pending.
- The policy's vendor matches what the firmware reports.
- The target version is not already installed.

A flash needs a reboot to take effect. The first run reports "not yet converged", and the endpoint converges after it restarts.

**Pilot on one machine you can physically recover.** A failed flash is the only endpoint operation in this product that can leave hardware unbootable.

---

## Log forwarding

Log forwarding sends audit and security events off the server to a Wazuh-compatible system.

**Where:** **Settings > Log forwarding**.

1. Turn on **Log forwarding enabled** and **Wazuh API forwarding enabled**.
2. Set the **Wazuh API endpoint URL**.
3. Put the bearer token in a file on the server (never paste it into the browser) and set **API token file** to it. To encrypt the file afterward, see [encrypting secrets at rest](SETUP-GUIDE.md#reference-encrypting-oidcwazuh-secrets-at-rest) in SETUP-GUIDE.md.
4. Leave **Verify TLS** on outside of a lab.
5. Optionally narrow **Event types** (space-separated: `Audit Security System Standard Config ToolkitUpdate`) and tune the batch size and timeout.
6. Choose **Send test event**. A **What this will do** panel comes first. The result is the real delivery outcome: delivered, or the specific connection, TLS or authentication error. **Check status** re-reads it.

Failed sends are kept in a local spool (**Spool file**, limited by **Spool max events/bytes/age days**) and replayed automatically when the SIEM is reachable again, so an outage does not lose events.

---

## Toolkit updates

The full procedure is in [Upgrading an existing installation](SETUP-GUIDE.md#8-upgrading-an-existing-installation) in SETUP-GUIDE.md. In short, go to **Settings > Updates & maintenance** and choose either:

- **Update to latest (verified):** pulls and verifies the newest signed release directly. No file is needed.
- **Update toolkit...:** upload a specific release ZIP when you need to pin to, or roll back to, a particular version.

---

## Login and MFA

Local accounts sign in with a password and an authenticator code. After 8 wrong passwords in 5 minutes an account is locked out for 15 minutes.

**Locked out, or forgot a password.** Another Super Admin can reset it in **Sign-in & accounts**. If nobody can sign in, run this on the server as root. It asks for the new password, keeps the account's roles and MFA enrolment, and does not put the password on the command line:

```bash
sudo -u endpointops python3 /opt/endpointops-app/Server/EndpointOpsServer.py --config /etc/endpointops/EndpointOps.config.json --reset-local-password USERNAME
systemctl restart endpointops-webapp
```

The restart clears any sign-in lockout that is still running.

**Lost the authenticator app and every backup code.** Another Super Admin can reset MFA in **Sign-in & accounts**. If nobody can sign in, run the same command with `--reset-local-mfa USERNAME`. The account enrols a new authenticator at its next sign-in.

Both commands are written to the audit log as `cli`. Run them as the `endpointops` account, not root: the key that opens the user store belongs to that account.

## User and role management

**Where:** **Settings > Sign-in & accounts**.

1. Choose **New account**. Enter a **username** (letters, numbers, dot, underscore, dash, @) and a **password** (12 characters minimum). Creating an account with a name that exists is refused; open the existing account to change it.
2. Tick one or more **permission roles**:

   | Role | Covers |
   |---|---|
   | Super Admin | Everything. Legacy plain "admin" accounts are treated as Super Admin. |
   | System Admin | System maintenance (toolkit, OS and dependency updates, backup and restore). |
   | Security Auditor | Audit log visibility and security-relevant read access. |
   | Standard Admin | Standard lifecycle (enrollment, tokens, agent policy). |
   | Deployer | Agent enrollment and deployment actions. |
   | Patch Admin | Patch policy (Update Options, WinGet, compliance remediation). |
   | Operator | General day-to-day operations, narrower than Super Admin. |
   | Viewer | Read-only: dashboards and reports. |

3. Save. The account list shows each account's roles, when it last changed and its MFA enrollment status.

Every local account enrolls in TOTP multi-factor sign-in the first time it signs in, and a local account cannot skip it. Administrator accounts that have not yet set up an authenticator are named at the top of the list. Each is asked to set one up at its next sign-in. If an account is no longer used, delete it or remove its administrator roles. LDAP and SSO/OIDC accounts rely on their identity provider for MFA.

LDAP and SSO/OIDC are configured in **Directory sign-in** and **Cloud sign-in**; see [LDAP and SSO/OIDC sign-in](#ldap-and-ssooidc-sign-in).

**Force a sign-out:** choose **Revoke sessions for a user...** to end one account's sessions. At Advanced level, **Revoke ALL sessions...** ends everyone's. Logout revokes the session on the server at once, not just in the browser.

---

## Active sessions, break-glass account and API tokens

All three are in **Settings**, in the **Security & sign-in** group.

### Active sessions

**Active sessions** lists where you are signed in: browser and OS, address, when the session was created and when it was last used. Your current session is marked **This session**.

- Choose **Sign out** on a row to end that session. No step-up is needed for your own sessions.
- Choose **Sign out everywhere else** to end all your other sessions.
- At Advanced level, administrators can see another person's sessions and sign one out. This needs step-up and is audited.
- Sessions that began before the feature existed are not listed. The list is a display only: it never decides whether a session is valid.

### Break-glass account

A break-glass account is a dedicated emergency administrator whose password is kept offline. Use it if your directory or cloud sign-in is down, or every other administrator is locked out.

1. Create a local Super Admin account for this purpose (see [User and role management](#user-and-role-management)).
2. Open **Break-glass account**, go to the Advanced level and choose the account. Set **Remind me after (days)**: 30 to 730, default 180. Save. This needs your authenticator code.
3. The dialog shows when the account was last verified, rotated and used. Resetting its password in **Sign-in & accounts** counts as a rotation. It warns when the rotation is stale, when the account has no authenticator, or when it has not been verified recently. A **Troubleshooter** check raises the same warnings.

Every sign-in and every failed attempt on this account is written to the audit log with severity High and forwarded if log forwarding is on. Multi-factor sign-in still applies: there is no bypass and no stored password. The break-glass account does not help if the password and its backup codes are both lost. It is off until you designate an account.

### API tokens

An API token lets a script read inventory or report data. A token is read-only: it can only make GET requests to the routes its scopes allow, and it can never change anything.

1. Open **API tokens**. Tokens are off until you make one, and they cannot be made while sign-in is off.
2. Enter a **Name**, tick what the token can read (**inventory** and **reports**) and set **Expires after (days)**: 1 to 365, default 90. You can have at most 50 tokens.
3. Choose **Create token...** and confirm with your authenticator code. The token is shown once. Copy it then; EndpointOps keeps only a SHA-256 digest.
4. To stop a token working, choose **Revoke** on its row (needs your authenticator code).

Each token is limited to 60 requests a minute, and the server answers 429 above that. Every use and every refusal is audited. The list shows each token's scopes, expiry, last use and address, and use count. At Advanced level, the dialog lists exactly which routes each scope reaches.

---

## LDAP and SSO/OIDC sign-in

Both are available in Enterprise mode only; they are hidden and disabled in Standard mode. Configure them in **Settings > Directory sign-in** (LDAP) and **Settings > Cloud sign-in** (OIDC).

### Active Directory / LDAP

Every LDAP sign-in makes two binds. A search bind, using an optional service account, finds the user's DN. Then an authentication bind uses that DN and the password the user typed. If the second bind succeeds, the user is signed in.

1. **Server URI**: `ldap://dc.example.com` or `ldaps://dc.example.com:636`. **Use StartTLS** is on by default for a plain `ldap://` URI. Keep that combination rather than plain LDAP with StartTLS off.
2. **Base DN**: where user searches start, for example `DC=example,DC=com` or narrower, `OU=Staff,DC=example,DC=com`.
3. **Bind DN** and **Bind password file** (optional but recommended): a dedicated read-only service account, for example `CN=svc-endpointops,OU=Service Accounts,DC=example,DC=com`, with its password in a file on the server. Encrypt the file afterward as you would the Wazuh token; see [encrypting OIDC/Wazuh secrets at rest](SETUP-GUIDE.md#reference-encrypting-oidcwazuh-secrets-at-rest) in SETUP-GUIDE.md. Leave both blank for an anonymous search bind, which works only if your directory allows it. Most production Active Directory does not.
4. **User search filter** already matches sAMAccountName, userPrincipalName or mail, so most Active Directory setups need no change: `(|(sAMAccountName={username})(userPrincipalName={username})(mail={username}))`. `{username}` is replaced with what the user types at the sign-in screen.
5. **Required group DN** (optional): only members of this group can sign in, for example `CN=EndpointOps Users,OU=Groups,DC=example,DC=com`. Leave it blank to let anyone your bind account can find sign in.
6. **Admin group DN** (optional): members get the `admin` role (full access) on top of the default roles.
7. **Default roles**: applied to every successful LDAP sign-in whatever the group membership, for example `viewer`. The names are the lowercase role names (`admin`, `viewer`, `operator`, `standardadmin`, `deployer`, `systemadmin`, `securityauditor`, `patchadmin`).
8. Turn on **LDAP enabled** and save.

**Test it:** sign out, go to `/login`, set **Sign-in method** to **Active Directory / LDAP** (selectable once LDAP is enabled) and sign in with a real directory account. A failure writes the actual reason to the server log: search failed, no matching DN, bind failed or missing required group. Read that before assuming the whole feature is broken.

### SSO / OIDC

EndpointOps uses the standard OIDC authorization-code flow with PKCE (S256). It works with Entra ID (Azure AD), Okta, Google Workspace, Keycloak and any standards-compliant provider.

1. Register an app (client) with your identity provider first. You need its **Authorization endpoint**, **Token endpoint** and **UserInfo endpoint**, a **Client ID** and, for a confidential client (most are), a **Client secret**.
2. Set **Redirect URI** to `https://<this-server>:<port>/auth/oidc/callback` and register that exact URL with your provider. It is required before SSO works at all: with SSO on, the server refuses to guess it from the request's Host header, which can be spoofed. Providers match it literally, so a trailing slash or wrong port fails at the provider, not at EndpointOps.
3. If your provider issued a client secret, put it in a file on the server and set **Client secret file** to it. Plain text on disk is fine to start with; encrypt it for production.
4. **Scopes** defaults to `openid email profile`, which suits most providers. EndpointOps reads the user's identity from the userinfo response's `email`, `upn` or `preferred_username` claim, in that order. If your provider returns none of them, sign-in fails with "SSO userinfo did not include email/upn/preferred_username."
5. **Allowed email domains** and **Allowed users** (optional) limit who can sign in beyond "anyone your provider authenticates". Leave both blank to allow any user the provider returns.
6. **Admin users** (optional): exact email or UPN matches get the `admin` role on top of the default roles.
7. Turn on **SSO enabled** and save.

**Test it:** sign out, go to `/login` and choose **Sign in with `<your Provider name>`** (shown once SSO is enabled). You go through your provider's own sign-in page and back. A failure such as a bad redirect URI, a missing claim or a block by Allowed users or Allowed email domains gives a specific error that names the field.

---

## Service checks and compliance

The full walkthrough is in [Advanced Standard Settings](SETUP-GUIDE.md#5-advanced-standard-settings-optional) in SETUP-GUIDE.md. Where each control lives:

- **Compliance** holds the compliance settings as rows that open dialogs:
  - **Compliance checks**: the checks and their remediation.
  - **Inventory collection**: software, hardware and security-product inventory, and neighbouring-device reporting. Software inventory is optional and off by default; once on, a package name typed into the endpoint search matches against it. Hardware inventory is covered in [Hardware inventory](#hardware-inventory).
  - **Service checks and products**: checks that named services (antivirus or EDR agents, backup agents and so on) are present and running, and detection of Wazuh, Tenable or Commvault-style products. Three disabled example rows ship for you to copy.
  - **Version baselines**: reference versions used to flag drift.
  - **BitLocker key escrow**: see [BitLocker recovery-key escrow](#bitlocker-recovery-key-escrow).
  - **Software compliance list**: the packages every endpoint must have (Secure Boot, BitLocker and required software, with optional silent remediation). You edit the list as a CSV, with a package picker that searches software the fleet has already reported.
- **Deploy agents > Staged rollout** rolls a new agent version out to a percentage-based ring before the whole fleet. It has Start, Widen, Pause, Resume and Halt controls and live health for each ring. **Pause all updates** stops updates fleet-wide until you resume them.
- **Advanced Standard Settings > Repository** has no effect on how Standard agents behave today. See the SETUP-GUIDE.md section above before spending time on its fields.

---

## Patch and update policy

These settings control what the Windows agent may patch, beyond the base "run WinGet" behavior.

**Where:** **Settings > Agent updates** for patch scope, and **WinGet and scheduled task > WinGet behavior** for WinGet's own behavior.

- **Windows Update** and **Microsoft Update** patching are off by default. WinGet application updates are on by default. Turn on `Patch Windows Update` and `Patch other Microsoft software` one at a time when you are ready, and choose each one's mode: scan only, or install.
- **N-1 (one version behind):** `Only apply N-1` applies only to third-party WinGet applications. Microsoft package IDs, Windows Update and Microsoft Update always patch to the latest version and are never delayed by it. The updater handles WinGet candidates one at a time, so it is not an all-or-nothing fleet setting.
- **Scoped rules** (Advanced): give a tag or group its own settings, for example scan only for a Servers tag while everything else installs. The most specific match wins, and if two rules match, the first in the list is used.
- **WinGet behavior:** silent or interactive behavior, source and package agreement acceptance, `Include unknown` and `Include pinned` (leave both off until tested), `Uninstall previous` and `Allow reboot` (leave reboot off unless you have planned for it).
- **Maintenance windows** (Settings > Agent updates, Maintenance windows): set per tag the allowed days, patch hours and restart hours. They are off by default. The server records them, but no agent enforces them yet, so they do not stop an update. The dialog says so.
- After you change these settings, open **Settings > Configuration files > Validate** and run the check. It flags common mistakes, such as a patch phase turned on while its mode is `Disabled`, before you save.

### Packages installed from the cache node

When a package's installer comes through the cache node, the agent runs the verified file itself instead of handing it back to WinGet. It knows the silent switches for `msi`, `wix`, `inno`, `burn` and `nullsoft` installers.

It does not guess for `exe` installers. A bare exe has no switch that works across vendors, so the agent refuses it and logs "no approved way to run it unattended". If direct internet fallback is allowed, a refused package is updated with an ordinary `winget upgrade`. If fallback is not allowed, the package stays at its current version until you supply its switches.

To supply them, add a `PackageInstall` section to the endpoint's agent config, keyed by WinGet package id (case does not matter), with one array entry per argument:

```json
"PackageInstall": {
  "SilentArguments": {
    "Vendor.PackageId": ["<switch>", "<switch>"]
  }
}
```

Take the values from the package's own WinGet manifest (`InstallerSwitches` > `Silent` in the winget-pkgs repository); `winget show` does not print them. An entry also overrides the built-in switches for a type that has them. The section survives a reinstall of the agent.

An install that finishes with exit code 3010 or 1641 ("installed, a reboot finishes it") counts as installed, and the log says a reboot is pending. When a built-in installer type fails, its own log is saved next to the agent log as `install-pinned-<package>-<time>-installer.log`.

Some packages cannot be installed this way. Their installer is a small bootstrapper that downloads the real product from the vendor and bypasses the cache; Visual Studio Build Tools is one. Do not add switches for these. Instead, map the package to a layout the cache node serves: in **Settings > Cache & proxy nodes**, open **Standard app updates...** and use **Windows web-bootstrapper layouts** (the node needs `ServeLayouts` turned on). For Conform `Package.Ensure` policies, put the same switches in the signed policy as `InstallerSilentArgs`; see `Server/Sign-ConformPolicy.py`.

---

## Software rules: holding packages back and removing them

**Where:** **Software rules**. One page holds two lists, **Held back from updates** and **Removed from computers**. Both come from a CSV file. The **CSV files** dialog opens, saves and starts files. **Add rule** adds a package, and a package search lists packages already seen in fleet inventory.

- **Held back** (`Exclusions.csv`): pin or block specific WinGet package IDs so they are never upgraded. Columns: `PackageId`, `Enabled`, `PinMode` (`Pin` or `Blocking`), an optional `Version` constraint, and `Reason`. The **Holding packages back** row shows whether pinning is on.
- **Removed** (`UninstallList.csv`): packages the agent actively uninstalls when uninstall processing is on. Columns: `PackageId`, `Enabled`, `Exact` (exact matching, to avoid removing the wrong package), `Scope` (usually `machine`) and `Reason`. Uninstall processing is off by default (`Uninstall.Enabled`, in **WinGet behavior**, Advanced level). Until you turn it on the rows do nothing, so you can stage rules ahead of time. The **Removing packages** row shows the current state.
- Use the package search rather than typing IDs from memory. A Windows "installed programs" display name is not always a verified WinGet ID, so confirm the ID before you rely on it for a removal rule.
- A blank package ID or a duplicate is refused on save, and the page says why.

---

## User update prompt

The user update prompt is an optional pop-up in the signed-in user's desktop session when updates are pending. It is separate from the elevated updater.

**Where:** **Settings > User prompts**.

1. Turn on **Prompt enabled** and set the **prompt message** the user sees.
2. Set **Postpone minutes** (how long one **Postpone** click defers) and **Maximum deferral minutes** (the ceiling across postpones).
3. At Advanced level: **Maximum skips**, whether to **run the updater when max skips is reached** and whether to reset the skip count after that run. **Allow pick date/time** lets the user schedule the update instead of postponing.
4. Optional **Contact Service Desk** button: turn it on and set a service-desk email, subject and body template.
5. The preview at the top of the dialog is visual only. It does not start the updater, send email or write any policy state, so you can click through it while you tune wording and timing.
6. Deep Dive shows the underlying task names, paths and request-queue settings. Most installs never need them.

**How the buttons work (Windows).** The prompt runs unelevated in the user's own session and can only write a request into a local queue. It never changes policy state or starts an update itself. A separate elevated scheduled task, `EndpointOpsPromptRequestProcessor`, reads the queue. It registers itself automatically, with no separate install. It recalculates the skip count and deferral itself instead of trusting the request file, saves the result in `HKLM:\Software\Policies\EndpointOps` (which a standard user cannot write) and starts the update, either immediately for **Update** or as a one-off run at the chosen time for **Pick Date and Time**. It runs on demand after a user choice and also every 15 minutes, because a standard user session cannot always start a SYSTEM task.

Linux and macOS Standard endpoints do not have this pop-up. Enterprise mode has an equivalent (`EndpointOps.ps1 -ProcessUserPromptRequestsOnly`).

---

## Scheduled task settings

**Where:** **WinGet and scheduled task**, row **Scheduled task**. These fields configure the Windows scheduled task that runs `EndpointOps.ps1`, the updater engine that Enterprise mode uses and that Standard mode can use as an option.

**The base Standard agent's own task is not affected.** `EndpointOpsStandardAgent` (enrollment, check-in, inventory and its own WinGet updates) is registered by the agent installer with fixed settings, not from these fields. In a normal Standard deployment this page changes nothing, and you can skip it.

It matters in two cases:

- **Enterprise mode:** always. `EndpointOps.ps1` only runs through the task these fields describe. The full ordered walkthrough (network share, config signing, service identity, task registration) is in [Deploy your first endpoint > Enterprise mode](SETUP-GUIDE.md#4-deploy-your-first-endpoint) in SETUP-GUIDE.md.
- **Standard mode with the optional local updater:** if you deployed `Install-EndpointOpsStandardLocalUpdater.ps1` on a standalone endpoint to bring it the same exclusion, uninstall and compliance-list engine Enterprise mode uses, this page configures that task.

Fields by level:

| Level | Fields |
|---|---|
| Default | `ScheduledTask.DailyTime`, `ScheduledTask.RunAsAccount` |
| Advanced | `ScheduledTask.Trigger`, `ScheduledTask.AtLogon`, `ScheduledTask.TaskName`, `ScheduledTask.TaskPath`, `ScheduledTask.ExecutionTimeLimitMinutes` |
| Deep Dive | `PowerShell.Executable`, `PowerShell.NoProfile`, `PowerShell.ExecutionPolicyBypass` (leave off; use signed scripts and a RemoteSigned or AllSigned policy instead), `ScheduledTask.RunLevelHighest` |

**A change here does not alter a task that is already registered.** The fields describe what `Install-EndpointOpsScheduledTask.ps1` creates, and nothing pushes the change to endpoints. It takes effect on an endpoint the next time that script runs there: at the next reboot if you deployed it as a persistent Group Policy computer startup script (which reruns every boot), or when you next run it by hand or through your RMM.

---

## Agent update signing

Standard agents verify a self-update package before they install it. They check the release's RSA signature over the update manifest, which is separate from the Authenticode signature on the script file. This section pins the certificate they use for that check.

**A new install does this for you.** The server installer pins the release signing key that ships with the version it installs, so agent self-update works from the first start. The rest of this section applies if you installed with `PIN_RELEASE_SIGNING_KEY=0` or upgraded from an install that never had a key pinned. `AgentUpdate.RequireSignedAgentUpdates` is on by default, but `AgentUpdate.TrustedUpdateSigningKeyIds` and `TrustedUpdateSigningCertificates` start empty. An agent with nothing pinned rejects every self-update it is offered. This is deliberate, not a bug, and the only error appears in the endpoint's local log (`C:\ProgramData\EndpointOpsStandard\Logs\EndpointOpsStandardAgent.log`, look for `Agent update signing key is not pinned`). In the Core everything looks normal: the endpoint just never reaches the latest version, and the Tray Companion and update prompt can keep showing stale settings.

**The release key is pinned for you.** The server installer pins the signing key this release ships, so there is nothing to do on a normal install. Use steps 1 and 2 below only if nothing is pinned. The certificate to pin is the one that ships with the release, `Server/agent-update-signing.cert.pem`, and its Key ID is `endpointops-agent-signing-v1`.

**Check whether it is already set:** open **Advanced Standard Settings > Agent updates and signing**. The **Agent update signing keys** panel at the top lists the key IDs and certificate fingerprints that are pinned, or says nothing is pinned.

### 1. Get the release certificate

The release signing certificate is the file `Server/agent-update-signing.cert.pem` in the release you installed. Open it in a text editor and copy the whole text, including the `-----BEGIN CERTIFICATE-----` and `-----END CERTIFICATE-----` lines. It is a public certificate and safe to paste into config files and tickets.

To inspect it before you paste it: `openssl x509 -in Server/agent-update-signing.cert.pem -text -noout`. If Windows reports that `openssl` is not recognized, Git for Windows includes one at `C:\Program Files\Git\mingw64\bin\openssl.exe`.

### 2. Pin it in the Core

Open **Advanced Standard Settings > Agent updates and signing**. In the **Agent update signing keys** panel, expand **Pin a key of your own**:

- **Key ID:** `endpointops-agent-signing-v1`. It must match exactly. The agent rejects an update whose manifest `KeyId` is not listed, even if the signature verifies.
- **Public certificate:** the full PEM text from step 1, including the `-----BEGIN CERTIFICATE-----` and `-----END CERTIFICATE-----` lines. The Core refuses anything that is not exactly one public certificate (a private key, a bundle, an expired or short-keyed certificate) and says why.
- **Replace:** leave it off to add this key beside the ones already pinned, which is how you rotate. Turn it on to stop trusting every key pinned now, which is how you retire an old one.

Choose **Queue the request**. Pinning is the one change the console cannot make alone, so the panel shows a command; a root operator on the server runs it within 1 hour (`Create-RootApproval.py`; the approver must be a different admin if the install has more than one). Use **Check again** afterwards to see the new list. At each endpoint's next check-in the server sends the pins and the agent stores them in its local `agent-config.json`. No re-enrollment is needed.

### 3. Allow for propagation

The agent receives the pins and tries the self-update in the same check-in, so on a current agent this usually resolves in one cycle. The newly installed version only starts running on the cycle after that: the update replaces the script on disk, but the running process keeps its old code until it finishes. If the endpoint still shows the old version after one manual trigger, check the log before you decide it failed.

**An endpoint that enrolled on a very old agent build cannot receive pins from the Core.** Self-update is what would deliver the newer agent, and self-update needs the pins, so this one-time bootstrap has to be done by hand. If your fleet is reasonably current, you can skip this step. Write the key ID and certificate directly into the endpoint's `C:\ProgramData\EndpointOpsStandard\agent-config.json` from an elevated session (only administrators and SYSTEM can write it):

```powershell
$configPath = "$env:ProgramData\EndpointOpsStandard\agent-config.json"
Copy-Item -LiteralPath $configPath -Destination "$configPath.bak-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
$config | Add-Member -NotePropertyName TrustedUpdateSigningKeyIds -NotePropertyValue @('endpointops-agent-signing-v1') -Force
$config | Add-Member -NotePropertyName TrustedUpdateSigningCertificates -NotePropertyValue @('<paste the full PEM certificate text here>') -Force
$config | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $configPath -Encoding UTF8
Start-ScheduledTask -TaskName 'EndpointOpsStandardAgent' -TaskPath '\EndpointOps\'
```

This is enough for the old agent to complete one self-update. After that the automatic sync works, and you never need the manual step again for that endpoint, including for later key rotations.

### Certificate files are paths on the endpoint

**Trusted update signing certificate files** takes file paths that each agent reads on its own filesystem. The product does not copy a file to endpoints. A path that exists on the endpoint (one your imaging or configuration management puts there) works as written. For a path that exists on the server, the Core reads the file and sends the certificate text to endpoints along with the path. An endpoint with no usable certificate refuses every self-update and every Tray Companion install with "No trusted update signing certificates are pinned on this endpoint." The simplest option is **Trusted update signing certificates**, where you paste the PEM text, so there is no question whose filesystem it refers to.

### Rotate the key later

Each field in the form holds one value, so pasting a second key ID or certificate replaces the first. To trust two keys during a rotation (so agents partway through an update are not locked out), edit the arrays directly in **Settings > Configuration files > Raw config JSON**. Use **Edit and apply JSON...** to make `AgentUpdate.TrustedUpdateSigningKeyIds` and `TrustedUpdateSigningCertificates` JSON arrays with both entries. Remove the old entries once the fleet has moved to a build signed with the new key.

---

## Expiry radar, review dates and end-of-life

**Where:** **Needs attention**, section **Expiry radar**, below the issue groups.

The radar is one list of everything that will stop working or stop being supported, soonest first. Each row has its date, the time left and what to do. It covers the Core TLS certificate, the Conform policy-signing certificates, the agent-update signing certificates, the Windows code-signing certificate, every Conform policy's expiry, the Conform licence, exclusion review dates, and end-of-life dates for operating systems and some products found on your endpoints. Anything expired or due within 7 days, and anything due within 30 days, also appears in the Needs attention queue. Tick **Also show items more than 90 days away** to see the rest.

- **End-of-life dates come from a table shipped with the release, not from the internet.** Each answer is **supported**, **end-of-life** or **unknown**, and unknown is never shown as supported. macOS is always unknown, because Apple publishes no end dates. Where Home and Pro editions end earlier than Enterprise and Education, the edition the endpoint reports decides. If it reports none, the earlier date is used and the row says so. When the table is more than 180 days old the radar says so. Updating EndpointOps refreshes it.
- **Only administrators see certificates, policies, the licence and exclusions.** Other roles see the fleet items (end of life, identity).
- **A source that cannot be read shows as a warning.** An empty section never means "nothing wrong".
- **Identity protection:** an info item lists endpoints that report no TPM or one older than 2.0. Every endpoint's agent credential is currently held in software. This list shows which endpoints could be bound to hardware later.

**Exclusion review dates.** Open **Exclusion review dates** beneath the radar. Each exclusion in `WindowsAppUpdates.Exclusions`, `LinuxAppUpdates.Exclusions` and `MacOSAppUpdates.Exclusions` can have a review date, a reason and an owner. This does not change which packages are excluded. It puts an overdue review on the radar, and exclusions with no review date are counted so none stays in force unnoticed. The Enterprise `Exclusions.csv` is read by the agents from the share and is not covered.

**Needs review.** Below the radar, **Needs review** lists cases EndpointOps could not close on its own, grouped by cause. For example, "40 endpoints share one cause" appears with the cause in plain words and the next action. For a group you can **Dismiss** (a reason is required and is recorded), **Try again** or **Reopen**. A proposed rule for a component-build case shows what was checked. Approving it needs step-up. Rejecting or withdrawing it needs only a reason.

---

## Quiet endpoints and stalled rollouts

Both appear on **Needs attention**, under **Health checks**. Each row opens a dialog.

- **Quiet endpoints** lists each endpoint that has been silent for longer than `Dashboard.StaleAfterHours` (72). It gives a labelled guess at the reason: credentials rejected, off the network, asleep or agent stopped. Where there is no evidence the reason is **Unknown**, not a guess. This is available for Standard fleets only.
- **Agent update ring** warns when a staged rollout has made no progress for `AgentUpdate.StalledRingDays` (default 7, range 1 to 90). A pause does not reset the clock, and a finished final ring is never reported as stalled. The dialog gives the cause and the next step.

---

## Finding devices with no agent

**Where:** **Endpoint Inventory**, below the table. Administrators only.

- **Standard mode: devices seen on the network.** Turn on **Report neighbouring devices** (`NeighbourDiscovery.Enabled`, off by default), using the switch above the devices panel. Each agent then reports the addresses in its own ARP table: IPv4 and MAC addresses of devices it has recently exchanged traffic with. Agents only read that table; they never ping, probe or scan. The Core lists the devices that no enrolled endpoint owns. Quiet devices do not appear, and printers and phones appear next to unmanaged PCs. Give the ones you recognise a **label** and a **review date**. A label with no review date is refused, so nothing is hidden forever. Switching the setting off deletes what was stored.
- **Enterprise mode: Active Directory.** The panel **Active Directory computer objects** runs a read-only `ldapsearch` with the LDAP server and bind account from **Settings > Directory sign-in**. It compares Active Directory computer objects with enrolled endpoints: in AD with no agent, and agent with no AD object. You can ignore disabled objects and chosen OUs. Each ignored OU needs a **reason and an expiry date**, and when it expires it stops being ignored and is called out. `lastLogonTimestamp` replicates only about every 14 days, so ages shown can be that far out of date. Machines match by short host name only. Linux and macOS endpoints are counted but not treated as missing from AD.

---

## Reports: framework evidence, weekly health and software bill of materials

**Where:** **Reports**.

### Framework evidence

Tick **Include framework evidence in the PDF**, pick a framework and download the fleet PDF. It needs the Security Auditor or an administrator role.

The extra pages map what EndpointOps measures to the controls of ASD Essential Eight, CIS Controls v8 IG1 or POPIA section 19. Each control is **Evidenced**, **Partly evidenced**, **Gaps found** or **Not evidenced by EndpointOps**, with the counts behind it. Controls the tool cannot see (application control, Office macros, breach procedures and so on) are listed as not evidenced, not left out. Only endpoints that checked in within 14 days count. This is configuration evidence for an assessor. It never says an organisation complies with anything.

### Weekly health report

Open **Weekly health report** and choose **Download PDF** or **Download web page (HTML)**. The report has the conformance trend, the top three causes with a next action, what is expiring, and what Conform fixed in the last 7 days. A new install shows "no trend yet" until history builds up. The downloads need `Dashboard.AllowPdfExport` to be on, and the row says so when it is off. A section that cannot be read is printed as unreadable, with the reason and a next step. Nothing is emailed.

### Software bill of materials

Open **Software bill of materials** under **Software checks**, pick an endpoint and a format (**CycloneDX 1.5 (JSON)** or **SPDX 2.3 (JSON)**) and download. The file is built on request from the software inventory the endpoint reported, and each export is audited. An endpoint with no inventory shows why and what to do, and nothing is downloaded. Turn on software inventory first, in **Compliance > Inventory collection**.

### Software watch list

Also under **Software checks**, **Software watch list** flags installed software that matches a deny list, or an optional allow list, by glob on name and publisher. It is off by default and read-only: findings are never acted on. Endpoints with no inventory show as "not evaluated". It does not read or change **Software rules** or the required-software list.

---

## Conform

Conform is policy-driven remediation. You sign a small "desired state" statement (for example "7-Zip must be Present") offline with your own private key. The Core relays it to eligible endpoints. A compiled capability broker on each endpoint independently checks the policy's signature and a separate execution ticket from your Licensing Authority before it does anything. The Core is never trusted to authorize a remediation on its own. It only relays what the Licensing Authority and your offline key both agreed to.

**The Core is unlimited and free, whether or not you use Conform.** Nothing below is needed to enroll endpoints, monitor them or run vulnerability scans. Conform is the one feature that needs a licence, and it has a permanent free tier; see [Conform licensing and seats](#conform-licensing-and-seats).

Capabilities:

| Capability | Windows | macOS | Notes |
|---|---|---|---|
| `Package.Ensure` | Yes (winget) | Yes (Homebrew) | Install or remove a package by its package-manager ID. |
| `Script.Run` | Yes (PowerShell) | Yes (Bash) | Runs a script whose final stdout line is a `{BeforeState, AfterState, Ok, Error}` JSON object. The script reports its own before and after state. |
| `Service.Ensure` | Yes | No | No macOS equivalent. |
| `BitLocker.Ensure` / `SecureBoot.Verify` | Yes | No | Windows only. |
| `Setting.Ensure` | Yes | No | One named Windows setting from a fixed list: screen lock timeout, SMBv1 off, RDP needs NLA, AutoRun off, UAC on, WDigest caching off, PowerShell script block logging. The endpoint broker knows only the list, so a policy can never name an arbitrary registry key. |
| `Firewall.Ensure` | Yes | No | Turns one Windows Defender Firewall profile (Domain, Private or Public) on or off. |
| `LocalAdmin.Audit` | Yes | No | Reports anyone in the local Administrators group who is not on your allowed list. It reports only and never removes anyone. |

Linux Standard endpoints run `Package.Ensure` only (apt, dnf or zypper). The other capabilities have no Linux broker.

**Observe-only mode.** In the policy wizard, `Package.Ensure`, `Service.Ensure`, `BitLocker.Ensure`, `Setting.Ensure` and `Firewall.Ensure` offer a **Mode**: Enforce, or Observe only. An observe-only policy makes the endpoint report what it would change and change nothing. The run shows as *Observed: would change* or *Observed: already conforms* and is never counted as converged. The mode is signed into the policy, so the Core cannot change it, and moving from observe to enforce means signing a new version. `Script.Run` and `Firmware.Update` cannot be observed and always enforce. An endpoint whose broker is too old for observe-only mode refuses the policy instead of enforcing it. A licence issued before `Setting.Ensure`, `Firewall.Ensure` and `LocalAdmin.Audit` existed does not grant them. Ask for it to be re-issued before you use them.

### 1. Get a license

There is one Licensing Authority, run by EndpointOps. It is a separate product, kept isolated from the Core. There is nothing to install. Contact EndpointOps to have a license provisioned, and you receive a **License ID** and an **API key**. The Core already knows the Licensing Authority address. A license with zero purchased seats is valid, because the first 5 Conform seats are free on every license.

### 2. Connect the Core to your Licensing Authority

**Where:** **Conform**, row **Licensing Authority**.

- **License ID**: as given to you. The Licensing Authority address is built into the Core, so there is nothing to enter for it.
- **TLS pin (SHA-256):** leave blank. The Licensing Authority uses a normal CA-trusted certificate. The field matters only for a private or test deployment with a self-signed one.
- **Licensing Authority API key:** paste it and choose **Save key securely**. It is stored encrypted on the server and never sent back to the browser.
- **Test connection** (on the **Licence** tile): checks the URL, License ID and API key, and shows what your license covers (tier, capabilities, total seats). It is a one-off admin check, not the per-endpoint authorization path.

That is the whole setup on your side. The certificate that lets the Core verify the Licensing Authority's signed responses ships with the Core.

### 3. Turn Conform on

Set `Conform.Enabled` to `true` in **Settings > Configuration files > Raw config JSON** (choose **Edit and apply JSON...**) and save. There is no checkbox for it. It is a manual master switch. Even when it is on, no policy goes to an endpoint unless that endpoint's own entitlement, checked continuously against the Licensing Authority, covers the capability. Endpoints pick up the setting at their next check-in, and nothing needs editing on them.

**To check it worked:** the **Conform status** panel on the **Conform** page shows **Conform on this server** as **On** or **Off**, the number of policy-signing keys the server trusts, the licence status, and every stored policy with whether it can be served and, if not, why.

### 4. Stage the capability broker

The broker is a small compiled program, one per platform, that does the privileged work. It ships pre-built and signed: `Standard/windows/dist/endpointops-broker.exe` for Windows and `Standard/linux/dist/endpointops-broker` for Linux, each with nothing to build or sign. A macOS broker is not included in this release.

Pin which signer you trust in **Settings > Configuration files > Raw config JSON**, under `AgentUpdate`:

- `TrustedAuthenticodeThumbprints` (Windows): the signing certificate's thumbprint. The pin is mandatory and lives on each endpoint. The installer writes it from the bundled `EndpointOpsCodeSigning.cer`, and the agent pins its own signer if the list is ever empty. An empty list makes the endpoint refuse the broker instead of accepting any validly signed binary.
- `TrustedCodesignIdentities` (macOS): the exact `Authority=` string from `codesign -dv --verbose=4`. On macOS an empty list still means "accept any validly signed binary". Fill it in once you have settled on a signing identity for production.

Endpoints never take either list from the Core after enrolment, so if a later release is signed with a different certificate, add that certificate on each endpoint before you roll the release out.

### 5. Author and sign a policy

Always sign **offline**, on the machine that holds your policy-signing private key. The Core never signs a policy itself. It only verifies one it is given.

**Recommended: the guided wizard.** On **Policies**, choose **New policy**. To change an existing policy, open it and choose **Update policy**. The wizard walks you through capability, scope, the capability's own settings and a final review, using dropdowns, radio buttons and text fields. No JSON is needed. A blast-radius sentence tells you who is affected, for example "This reaches 12 endpoints: 7 Windows, 5 Linux. 2 are offline." A `Firmware.Update` policy cannot be fleet-wide. When you reach Review, the wizard hands the policy to the Conform Signer, a small local app on the machine that holds your private key. It shows a native confirmation window with a plain-language summary of exactly what it is about to sign. Approve it and the wizard submits the result automatically.

![Conform Policies tab, companion app not yet detected](Assets/Screenshots/conform-policies-tab.png)

**Finding a package by name.** On the settings step for `Package.Ensure`, a search box above the **Package ID** field takes a product name such as "ccleaner", "7-zip" or "chrome" and returns the real package identifiers, so you do not have to know that CCleaner's is `Piriform.CCleaner`.

To switch it on: open **WinGet and scheduled task**, open **Package catalogue**, tick **Package catalogue enabled**, save, then choose **Refresh catalogue now**. The first build takes under a minute, and a daily timer keeps it current. Tick **Include Microsoft Store results** if you also want Store apps listed for reference. Until the catalogue is built, the field still accepts a hand-typed identifier. The search is a convenience, not a requirement.

**Where the server needs the internet.** A Conform package install does not let the endpoint reach the internet: the installer's address and hash are signed into the policy, and the endpoint fetches it through your cache node. That suits endpoints with no direct route out. It does not make a site isolated. The server looks packages up, and the cache node fetches the installer from the vendor the first time anyone asks for it, so both need internet access. At a fully air-gapped site, place the installer on the cache node by hand.

Two things about search results:

- **Microsoft Store results appear but cannot be selected.** A Conform policy cannot install a Store package: Store packages are per-user, the `msstore` source refuses device-wide installs, licensing needs an Entra ID user context, and the capability broker runs as SYSTEM. If the same app is also in WinGet, the WinGet entry is listed first, and that is the one a policy can act on.
- **The search covers the upstream catalogue, not your endpoints.** It tells you what a package is called, not whether any endpoint has it. The fleet pickers on **Software rules** and **Compliance** answer that.

**The wizard checks the identifier before signing.** On the way to Review it looks the identifier up. If it is not in the catalogue, it stops and names the closest matches. A mistyped identifier would otherwise produce a valid signature on a policy that fails to converge on every endpoint, and fixing it costs another full signing pass. If the catalogue is behind upstream (for example, a package published in the last day), tick **Use '<id>' anyway**. If the catalogue has never been built, no warning appears, because "could not check" is not the same as "that package does not exist".

![New Conform policy wizard, Package.Ensure settings step](Assets/Screenshots/conform-policy-wizard-settings.png)

![New Conform policy wizard, review step](Assets/Screenshots/conform-policy-wizard-review.png)

**First-time setup for the Conform Signer.** **Download Conform Signer** on the **Policies** page is always available.

- **Windows:** download and run `EndpointOpsConformSigner.exe`. No Python install is needed. Choose **Generate a new key for me** (recommended the first time). It creates an RSA key pair and certificate for you, with no OpenSSL and no typed commands. One step needs a person with root access to your Core server on purpose: trusting the certificate, because the server never trusts a key just because a web page asked. You can do it two ways. In Core's **Set up Core** wizard, **Signing key** step, choose **Check the signer's key**, compare the fingerprint shown there with the **Key fingerprint** in the Conform Signer, tick that it matches and choose **Ask the server to trust this key** (it asks for your authenticator code). Core then shows a command for a root operator to run on the server; it prints the same fingerprint again and waits for them to type APPROVE. If a different key is already trusted, the wizard shows it and asks you to confirm replacing it. Or use the command the app shows, with a **Copy to clipboard** button.
- **macOS and Linux:** run `python3 Server/EndpointOpsConformSigner.py`. It is the same tool with the same **Generate a new key for me** flow, not yet packaged as a standalone binary.

The same window has a **Recovery-key escrow…** button, which opens the wizard that makes the BitLocker escrow key pair (see [Create the escrow key pair](#create-the-escrow-key-pair)). That key encrypts and never signs, and it needs no policy-signing setup.

Your answers are written to `Server/Sign-ConformPolicy.config.json`, the file the command-line signer also reads, so both tools always use the same key and key ID. To rotate your key later, start the app and choose **Change settings > Generate a new key for me**. It walks you through registering the new certificate.

**Alternative: the command line, for scripting or bulk authoring.** Copy `Server/Sign-ConformPolicy.example.json` to `Server/Sign-ConformPolicy.config.json` and point it at your key. Then write the policy JSON yourself:

```json
{
  "id": "policy-win-7zip-latest",
  "version": 1,
  "scope_type": "tag",
  "scope_value": "standard-windows",
  "capability": "Package.Ensure",
  "desired_args_json": "{\"PackageId\":\"7zip.7zip\",\"State\":\"Present\"}",
  "risk_tier": "low",
  "maintenance_window_id": null,
  "signed_by_key_id": "endpointops-conform-policy-signing-v1",
  "created_at": "2026-09-19T00:00:00+00:00",
  "expires_at": "2026-12-19T00:00:00+00:00"
}
```

```bash
python3 Server/Sign-ConformPolicy.py --policy my-policy.json --out my-policy.signed.json
```

`scope_type` is `tag`, `group` or `*` (every endpoint); an optional `exclude` list leaves tags and groups out of it. Each capability has a minimum `risk_tier`. `Script.Run` can only be `high`, because the Core cannot independently verify the safety of arbitrary script content. You can overstate the tier but never understate it.

`Script.Run` policies can also carry resource limits, `MaxProcesses` and `MaxMemoryMB`. The Windows broker enforces them, so a script that starts one process too many or allocates past the ceiling fails at that call. Both are optional, and leaving them out means unlimited. The wizard offers both fields, and the signer refuses a value outside the broker's range. The broker must be rebuilt and signed to enforce them. An endpoint whose broker has not reported that it supports limits is not sent such a policy, and the policy list says why.

**Apply a policy to everything except some endpoints.** On the **Where** step, below **Applies to**, **Except** leaves endpoints out of the policy. Choose **+ Add exception**, pick **Tag** or **Group**, and choose a name from the list. Add as many as you need. The line under it shows the result, for example "This reaches 212 endpoints (38 excluded)". The Review step says it in words ("All endpoints, except those tagged engineering") and **Show the policy as it will be signed** lists the `exclude` entries.

For "install CAD on engineering, remove it everywhere else", sign two policies: one that installs it for the tag `engineering`, and one that sets `State` to `Absent` for all endpoints with `engineering` as an exception. `Absent` is the value that removes a package. Before you sign, the wizard warns when another policy sets the same package to the opposite state on endpoints this one also reaches. The warning names the policy and the fix, which is to add an exception to one of them or narrow its scope.

How exceptions behave:

- The exceptions are signed with the policy. What you review is what is signed, and a policy with exceptions is written as policy format version 2. A Core older than this release cannot verify it and refuses it, so update the Core before you store one. Endpoints need nothing: Core decides who is excepted before it sends the policy. Policies without exceptions are unchanged.
- An exception only stops the policy being evaluated for that endpoint. When an endpoint gains an excepted tag, or moves into an excepted group, the policy stops being sent to it. Nothing that was already installed or removed is put back.
- When an endpoint leaves the exception (its tag is removed, or it moves to another group) it is back in scope, and the policy applies at its next check-in. Dynamic tags are worked out again on every check-in, so a rule-based tag counts straight away.
- A policy with exceptions that cannot be read is not applied to any endpoint, and the endpoint's Conform log says why. If an endpoint's tags cannot be read, policies that depend on its tags (a tag scope or a tag exception) wait until they can.
- A tag or group name must match exactly, capitals included. The wizard warns when an exception matches no endpoint (check the spelling or pick from the list) and when the exceptions cover every endpoint the policy reaches (the policy would do nothing). Dynamic tag rules can create a tag such as "everything except Windows 11" from a field with the `not_equals` operator, and an exception can then name that tag.
- The command-line signer reads the same list: add `"exclude": [{"scope_type": "tag", "scope_value": "engineering"}]` to the policy file. It refuses a malformed list, an entry that is not a tag or group, a repeated entry, and an exception equal to the policy's own scope.

### 6. Submit the signed policy

If you used the wizard, this already happened when you approved the Conform Signer's confirmation. If you signed on the command line, open **Policies**, choose **Paste a signed policy file**, paste the full contents of the `.signed.json` file into **Submit signed policy** and submit it. The Core checks the signature again before it stores anything. A tampered or wrongly signed file is rejected here. The **Policies** list shows everything on file, including disabled policies. A policy past its expiry shows **Expired**.

**High-risk policies.** Policies that carry a `Script.Run` or `Firmware.Update` capability can be held for review before they are served. The **Conform status** panel shows the `Conform.HighRiskHold` setting (a cooling-off period with its minutes, a second administrator, or no review). An administrator can change it there, with step-up where your site asks for it. The change is audited with the old and new value. The panel also lists high-risk policies stored in the last seven days. Held policies waiting for you appear under **Approvals**, with large **Approve** and **Deny** buttons that work on a phone. You cannot approve your own policy.

### 7. Endpoints: nothing to do

Endpoints follow the server's `Conform.Enabled` setting at every check-in, on Windows, Linux and macOS. Each enrollment package also carries the server's policy-signing **public** key(s) as `conform-policy-trust.json`, which the installer places beside the agent. The broker verifies every policy against that file. It is set only at enrollment, and the Core cannot change it on an enrolled endpoint.

**An endpoint enrolled with an older enrollment package** has no `conform-policy-trust.json`, and its broker refuses every policy. Either run a fresh enrollment package on it, or place the file by hand beside the agent (`C:\ProgramData\EndpointOpsStandard\`, `/opt/endpointops-standard-agent/` or `/Library/Application Support/EndpointOpsStandard/`):

```json
{ "TrustedPublicKeysPkcs1DerBase64": ["<your policy-signing public key, PKCS#1 DER, base64>"] }
```

The easiest source of the value is `conform-policy-trust.json` inside a new enrollment package. The broker reads bare PKCS#1 RSA public keys, not certificates.

### 8. Check status

Three places show the same decision the server makes when an endpoint asks for its policies:

- **The endpoint's dialog** (**Endpoint Inventory**, open an endpoint, **Conform** tab): each policy that targets it, with **Conformed**, **Failed** or **Converging** once it has run. Before that it shows **Waiting for check-in** while the policy is being sent, or **Not served** with the reason: Conform off, no trusted key, policy expired, not licensed for that capability, or backing off after a failure.
- **Conform status** (the **Conform** page): server-wide. It shows whether Conform is on, how many policy-signing keys are trusted, the licence, and which stored policies can be served at all.
- **The endpoint's own log:** one `Conform:` line per check-in saying what happened. It records whether Conform was switched off on the server, how many plans arrived, each policy held back and why, and each plan's result. On Windows the log is `C:\ProgramData\EndpointOpsStandard\Logs\EndpointOpsStandardAgent.log`.

The **Audit & activity** page records the policy problems an administrator has to act on: failed signature verification, risk-tier failures and "not entitled". It does not record expired policies on every check-in. The three places above show those.

**Compliance** can compare today with an earlier day. With one day of history it says "History starts today".

**A setting that keeps being put back.** If something keeps reverting a setting that a policy enforces, EndpointOps stops retrying and adds a case to **Needs review**. It shows the endpoint, the policy and how often the setting was set and put back, and says plainly that the cause is not known. The case closes when you sign a new version of the policy.

### Script.Run risk review

A `Script.Run` policy sends a script to every endpoint in its scope, so the script is analysed before you can sign it.

1. Start a new policy, choose `Script.Run` and paste the script.
2. Choose **Next**. The Core shows a **risk score from 0 to 100** and a band (Minimal, Low, Moderate, High or Critical), with each finding and what to do about it. **How this score is calculated** next to it gives the method and a table of what contributed how many points. The same table is kept with the policy and shown in its inspector. The analysis looks for passwords, keys and tokens; account, server and network names; personal and financial data; hidden or encoded code; downloads and uploads; changes to security controls, logging and startup items; account and privilege changes; destructive commands; and scripts that would hang or misreport without a user present. Each check has a point weight. A check counts in full the first time it is hit and 20% more for each further hit, up to double. The points are added, capped at 100, and the total sets the band. Never-permitted behaviour overrides this and makes the script **Prohibited**.
3. Fix the script and go **Back** and forward to run the analysis again, or tick the box to **accept the score** for exactly that script. Editing the script clears the acceptance.
4. The score is signed into the policy beside the script and shown against it in the policy list and inspector. The local signer recalculates the score from the script's own bytes and refuses to sign if it differs. The server checks it again when you submit the signed policy.

**Script library and authoring window.** In the wizard's `Script.Run` step you choose a script from the **library** and fill in its parameters. Library scripts were reviewed when they were added, are pinned by hash and cannot be edited. A changed script is a new version.

- To create a new script (paste one, or add one to the library), open the **authoring window** from the same step. It needs your authenticator, lasts 1 to 8 hours and closes by itself. While it is closed, the wizard offers library scripts only.
- Beside the new-script box, **Save to library** stores the script under a short id and name. List its parameters one per line as `Name | type | Label | extra` (types: text, number, yesno, choice). In the script, read a parameter as `$EndpointOpsParams.Name`. Parameters are written into the policy in plain text, so never use one for a password or token. Have the script read secrets on the endpoint.
- **Manage library scripts** lists every version. **Revoke** (authenticator and a reason required) stops a version being used in new policies. Policies already signed from it keep running until they expire or you disable them.
- The Conform Signer and `Sign-ConformPolicy.py` sign a new (non-library) script only if `AllowNewScripts` is `true` in `Sign-ConformPolicy.config.json` on that machine, or you pass `--allow-new-script` on the command line. Leave it `false` day to day. Set it, sign, and set it back.

Some behaviour is **never permitted** and cannot be accepted: credential dumping, clearing logs, disabling Defender or security agents, wiping disks or backups, running downloaded or decoded code, process injection, reverse shells, embedded private keys or card numbers, and anything that stops, edits or removes EndpointOps itself. The page says which rule was hit and what to remove.

The analysis is pattern matching, not proof. It cannot see anything encoded, assembled while the script runs, or fetched from elsewhere. Treat the score as a measure of how closely a reviewer should look, not a guarantee. To sign from the command line, run `Sign-ConformPolicy.py` with `--accept-script-risk N`, where `N` is the score it prints for your script.

### Conform licensing and seats

- **The Core is unlimited and free, forever.** There is no license, no seat count and no restriction on enrolling endpoints, monitoring them or running vulnerability scans.
- **Conform's first 5 seats are free, forever, on any license**, including one with zero purchased seats. One seat is one managed endpoint actively using Conform.
- **A license adds seats on top of the free 5.** Total seats are 5 plus the license's `SeatsAllowed`. A license for 20 seats gives you 25.
- **Over the limit, the earliest-enrolled endpoints keep working.** The newest do not get tickets until a seat frees up or you add more. Core and fleet monitoring are not affected. Only Conform's policy dispatch is limited by seats.
- **A license is bound to exactly one Core installation.** The first Core server to use a given `LicenseId` and `ApiKey` claims it, and a different Core server with the same credentials is rejected. If you are moving the Core to new hardware or reinstalling, contact EndpointOps to release the old binding first. Otherwise the new install cannot use the license.
- Decommissioning an endpoint does not free its seat automatically. Contact EndpointOps to release it once the endpoint is gone.

---

## Searching agent and audit logs

**Where:** **Agent logs** (reports and check-in events from Standard agents) and **Audit & activity** (administrator and operator activity: who changed what).

- Both pages load their data when you open them. Filter by endpoint, severity or message text on Agent logs the same way you search any other fleet view.
- **Audit & activity** is the first place to look after an unexpected change (a policy flipped, an account created) and for reconstructing an incident. It comes from server-side audit events, not from anything an endpoint reports, so a compromised endpoint cannot spoof it. It shows one row per administrator action, and a bulk dismissal appears as a single row such as "Resolution case dismiss (N cases)". Every failed agent enrolment is audited with the reason, address, host name and platform, but never the token.
- For long-term retention and alerting in a SIEM, see [Log forwarding](#log-forwarding).
- **History** on **Settings** shows who changed which setting, with **Restore** to put one back.

---

## Linux servers (beta)

This is unattended patch and compliance management for Linux servers that are not part of the Standard fleet. It uses separate files under the `Linux/` folder: `LinuxEndpointOps.py`, a JSON config template, `LinuxRequiredSoftware.csv` and a systemd service and timer.

**Where:** **Linux servers**.

- Start each distro family in **CheckOnly** mode before you enable patching. This is a beta feature, and CheckOnly shows what it would do first.
- Required package, service and file compliance comes from `LinuxRequiredSoftware.csv`, which you edit like the other CSV-backed pages.
- Deploy on the target machine with the systemd `endpointops.service` and `.timer` pair shipped in `Linux/`, not with the Standard agent installer used for Windows, Linux and macOS endpoints.

---

## Branding and white-labeling

**Where:** **Settings > Branding**.

- Upload a client **logo**: pick a file, then preview it locally (nothing is saved) or choose **Upload logo to server** to keep it. **Clear embedded logo** removes a logo you only previewed.
- The uploaded logo appears in the Branding preview (the **Show in Core** switch, `Branding.ConfiguratorLogoEnabled`) and in the user update prompt preview (`Branding.UserPromptLogoEnabled`). It never appears on the sign-in page, because a logo identifies an organisation as precisely as its name and the sign-in page is public.
- The same dialog configures the **Linux-hosted web app** (the Core's port and local storage paths). If you are setting that up from scratch, see `Server/README-Server.md`.
