# EndpointOps Platform

EndpointOps manages Windows, Linux and macOS endpoints from one web console, the Core. The Core runs on Linux over HTTPS. Pull-based Standard agents run on the endpoints, and a privileged maintenance broker does the root-level work on the Core. A small office with a single administrator can run the whole platform from the Core and rarely needs the Linux shell.

To see which build you are running, open **Help & guides > About**. It also lists the bundled Windows, Linux and macOS agent builds. The **Changelog** in the same hub lists what changed in each release.

## Contents

- [Install](#install)
- [How EndpointOps protects your fleet](#how-endpointops-protects-your-fleet)
- [Guided workflows](#guided-workflows)
- [Finding your way around the Core](#finding-your-way-around-the-core)
- [Deployment modes](#deployment-modes)
- [Main capabilities](#main-capabilities)
- [Version model](#version-model)
- [Local roles](#local-roles)
- [Standard agent update model](#standard-agent-update-model)
- [System maintenance policy](#system-maintenance-policy)
- [Where to configure Service Checks](#where-to-configure-service-checks)
- [Windows Update ScanOnly and DryRun safety](#windows-update-scanonly-and-dryrun-safety)
- [Windows tray companion](#windows-tray-companion)
- [Audit and log preservation during toolkit updates](#audit-and-log-preservation-during-toolkit-updates)
- [Documentation](#documentation)
- [Licence](#licence)
- [Update Proxy / Cache guidance](#update-proxy-cache-guidance)

## Install

On the Proxmox host or the Debian/Ubuntu machine that will run the server, as root:

```bash
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/GambitZA/EndpointOps/main/install.sh)"
```

The script installs the newest release only if its tag is signed by the EndpointOps release key (fingerprint `D182059CB5D45127683733172110E629FF780352`). On a Proxmox host it creates the EndpointOps container, and anywhere else it installs the server directly. The [Setup guide](SETUP-GUIDE.md) covers the prompts and what to do next.

## How EndpointOps protects your fleet

Every task and process that touches a fleet is treated as a possible point of compromise. These are the protections you get:

- **Access.** Eight roles, from Super Admin down to read-only Viewer. Each role sees and does only what it allows. The server enforces this, so hiding a control in the console is not the only barrier. Every local account requires MFA.
- **Enrollment.** An endpoint joins with a token that is short-lived, single-use and pinned to that one host. A leaked token expires quickly and cannot be used on another machine.
- **Data at rest.** Endpoint inventory, enrollment tokens and the rest of the datastore are encrypted, not only the disk they sit on.
- **Updates.** Agent updates are signed and checked against a pinned key. They roll out through rings: 10% of the fleet first, then 50%, then everyone.
- **Destructive actions.** Wiping a device or restoring from backup asks for a fresh MFA step-up first, so a hijacked session alone cannot do the damage. Backups also carry their own passphrase.
- **Vulnerability scanning.** The fleet is checked against live threat feeds on every check-in.
- **Audit trail.** Events are forwarded off the Core, with spooling and replay if the connection drops, so the record survives the device it describes.

## Guided workflows

Three guided workflows replace steps that used to need the Linux terminal.

- **Staged agent rollout.** A new agent version reaches a small ring first: canary 10%, then 50%, then all. An agent updates only when its stable slot is inside the active ring, so a bad build cannot reach the whole fleet at once. **Pause** freezes every agent that has not updated yet. To make staging mandatory, set `AgentUpdate.RequireStagedRollout`. The panel is on **Deploy agents**, with progress and health for each ring.
- **Add a cache node.** Set up a branch proxy/cache node without hand-editing a second machine. EndpointOps creates the node's signing key, auth token and config, registers it so endpoints trust and authenticate to it, and gives you a deployment package. It is in **Settings > Cache & proxy nodes**.
- **Connect a log destination.** Send logs to Wazuh or another SIEM from the browser. The API token is stored encrypted, never in the config file. **Send test event** reports the real result: delivered, or a connection, TLS or authentication error. It is in **Settings > Log forwarding**.

### TLS certificate modes

Choose the mode in **Settings > Certificates**. The setting is `WebServer.TlsMode`.

| `WebServer.TlsMode` | Certificate source | Agent trust | Use when |
|---|---|---|---|
| `manual` (default) | Your own files, `TlsCertFile` and `TlsKeyFile` | Normal CA validation | You have a certificate, or you end TLS at a reverse proxy |
| `selfsigned` | Generated automatically and kept stable | Pinned: the SHA-256 is in each enrollment package | LAN with no public DNS |
| `letsencrypt` | Issued by Let's Encrypt | Normal CA validation (never pinned) | Preferred when you have a public domain. Issuance and renewal are automatic |

With `letsencrypt`, the Core gets a browser-trusted certificate and renews it with no shell steps. The web app only loads the certificate, so certificate issuance never stops the Core from starting.

## Finding your way around the Core

The left rail starts with the pages you use every day. The pages you configure sit below them.

| Where | What you do there |
|---|---|
| **Overview** | Your daily landing page. It shows active endpoints, conformance rate, active drift and critical advisories, a worst-first conformance table, and what needs you today. |
| **Needs attention** | The list of everything waiting on an administrative decision. **Needs review** holds cases the automatic fix could not close, grouped by cause. |
| **Endpoint Inventory** | Every endpoint. Click one to open its drawer. |
| **Vulnerabilities** and **Reports** | Findings, graphs, saved views and exportable reports. Scanner settings are in **Settings > Vulnerability scanning**. |
| **Deploy agents**, **Tags**, **Recovery keys** | Install agents, group endpoints, and reveal escrowed BitLocker keys. **Advanced Standard Settings** and **Linux servers** are also here. |
| **Capabilities**, **Policies**, **Compliance**, **Conform licensing** | Conform desired-state policies and their results. **Capabilities** appears when Conform is licensed. **Policies** is a three-pane studio: catalogue, policy inspector and fleet-impact simulator. |
| **Software rules**, **WinGet and scheduled task** | Exclusions, removals and the uninstall list are one page, Software rules. WinGet apps and the scheduled task are one page. |
| **Audit logs**, **Agent logs** | What administrators and agents did. |
| **Settings** | A list of rows. Each row opens a dialog that holds that group of settings: Updates & maintenance, Backup & restore, Sign-in & accounts, Certificates, Agent updates, Cache & proxy nodes, User prompts, Tray companion, Log forwarding, Branding, Appearance and more. |
| **Help & guides** | The guides, Troubleshooting with its diagnostic wizard, the Changelog and About. |

Good to know:

- **The bell** in the top bar holds everything that needs you, worst first. **Open Needs attention** is at its foot.
- **Every page has a link.** The address bar carries `#tab-<page>` for the open page. You can bookmark it, reload in place or paste it to a colleague. Older links, such as `#tab-conform`, `#tab-software` and `#tab-secops`, open the page that holds that content now.
- **`Ctrl`+`K` (`Cmd`+`K` on a Mac) opens search.** It searches pages, settings, endpoints and commands at once. A setting result opens the dialog that holds it and highlights it.
- **Each settings dialog has Default, Advanced and Deep Dive levels.** The switch remembers your choice per dialog. **Compare to best practice** is in every settings dialog.
- **Clicking an endpoint opens a drawer, not a new page.** It slides in over the inventory, so you keep your place and filter. It shows the endpoint's identity, Conform policies and convergence, installed software, vulnerability findings and recent agent log. **Fix this endpoint** reads the endpoint and offers the likely remedies in order, asking before each one. Retire, Uninstall and Remove are in the **More** menu.

Two things the Core shows as unavailable, on purpose:

- **Update postponements left.** That counter stays in protected state on the endpoint and is never sent in a check-in report. The Core says so on screen.
- **Force Poll.** No route commands a check-in, so the control is **Refresh**, and its tooltip explains why.

The Core also ingests CISA's known-exploited catalogue on a timer. A finding says whether it is being exploited in the wild, not only how severely it scores.

## Deployment modes

You choose the deployment mode during Linux/LXC setup. The two modes are exclusive.

| Mode | Use when | Enabled | Not available |
|---|---|---|---|
| Enterprise | You manage endpoints with domain tooling, GPO/SCCM-style workflows or LDAP/OIDC identity. | The Core, including the endpoint inventory built from agent report files. Local console users. Optional LDAP/OIDC sign-in. | Standard enrollment and the Agent API. Inventory columns and row actions that need an enrollment identity: tags, group, agent version, agent jobs. |
| Standard | You want endpoints to enroll themselves, without AD/GPO/SCCM. | The Core with the full endpoint inventory from the enrollment store. Enrollment tokens, the Agent API, the repository, Standard deployment, agent jobs and endpoint tags. | LDAP/OIDC and domain integration. |

For Standard, use the web binding `auto-lan` with HTTPS enabled. The service binds to the current non-loopback LAN IPv4 address at startup, so a changed DHCP address does not break it.

## Main capabilities

- Linux-hosted Core over HTTPS, with fleet inventory, vulnerability and reporting views.
- A first-run setup wizard: deployment mode, server URL, first admin, MFA and an optional first backup.
- Standard enrollment with short-lived, single-use, host-pinned tokens.
- Pull-based Standard agents for Windows, Linux and macOS.
- Agent check-in and reporting every `AgentApi.CheckInIntervalMinutes` minutes (default `60`).
- Optional full installed-software inventory, for inventory search and CSV reports.
- Optional hardware inventory: manufacturer, model, serial, asset tag, chassis, BIOS vendor, version and release date, CPU, memory modules, disks with media type and SMART health, TPM spec version, UEFI or legacy boot mode, and battery. Hardware is collected at every check-in but sent only when it changes, so a change is reported at once. Serial numbers, asset tags and the SMBIOS UUID have their own switch, so you can leave them out.
- Endpoint inventory that includes Windows build and release, EPP/AV product and pattern version, Wazuh, Tenable, Commvault, Secure Boot, BitLocker and required-software state.
- Signed agent self-update, and server-directed update jobs that endpoints pull at their next check-in.
- Optional BitLocker recovery-key escrow. Each recovery password is sealed on the endpoint to an escrow public key, so the Core stores ciphertext it cannot read. Revealing a key needs a fresh step-up MFA and the escrow passphrase. The reveal is audited without the key, and that protector is marked for rotation. An offline break-glass tool opens escrowed keys when the Core is gone.
- The `Firmware.Update` Conform capability (Windows, high risk tier). It checks preconditions, suspends BitLocker on every encrypted volume and hands the BIOS/UEFI update to the vendor's own tool. It requires an exact target version, never "latest".
- Fleet vulnerability scanning: Linux and macOS through OSV.dev, Windows through MSRC and NVD. Findings include severity and fix-version guidance.
- Static tags, and dynamic tags the server calculates.
- Several local Core users with role levels (see Local roles). MFA is mandatory for local accounts.
- An encrypted datastore (SQLCipher) for users, endpoints, tokens and jobs.
- Passphrase-encrypted backups, scheduled or on demand, with retention. You restore from the browser with MFA step-up, or with a root-run disaster-recovery restore command.
- Off-box log forwarding to Wazuh or a SIEM, with disk spooling and replay.
- A system maintenance broker for toolkit ZIP updates, OS and kernel package updates, and app dependency updates.
- **Conform**: desired-state policy enforcement with offline-signed policies. It covers package install and remove, script runs, and the Windows-only Service, BitLocker and SecureBoot checks. A compiled capability broker on each endpoint carries them out, authorized by signed execution tickets from a separate Licensing Authority. The Core relays them but never authorizes a remediation itself. Conform is free for the first 5 managed endpoints on any license. See the [Conform](HOW-TO-GUIDES.md#conform) section of the How-To guides.

## Version model

The server, the Core and all three Standard agents share one version number. **Help & guides > About** shows it, along with each bundled agent package build.

The format is `YY.MM.iteration`, for example `26.09.1`: two-digit year, two-digit month, and a release counter that starts at `1` each month. Older five-part numbers such as `20.26.09.1.2` come from before the format changed at `26.09.1`. Both formats compare correctly against each other.

## Local roles

| Role | Intended use |
|---|---|
| Super Admin | Everything. Legacy plain "admin" accounts are treated as Super Admin. |
| System Admin | System maintenance: toolkit, OS and dependency updates, backup and restore. |
| Security Auditor | Audit log visibility and security-relevant read access. |
| Standard Admin | Standard lifecycle: enrollment, tokens, agent policy. |
| Deployer | Agent enrollment and deployment actions. |
| Patch Admin | Patch policy: agent updates, WinGet, compliance remediation. |
| Operator | General day-to-day operations, narrower than Super Admin. |
| Viewer | Read-only: dashboards and reports. |

A local account can hold more than one role. The server checks roles on every administrative request, so do not rely on hidden controls for security. For the full walkthrough, see [User and role management](HOW-TO-GUIDES.md#user-and-role-management) in the How-To guides.

## Standard agent update model

Agents do not need inbound connectivity from the server. They connect to the server on a schedule, authenticate with their AgentId and AgentSecret, report inventory, request jobs and check for a newer agent package.

The default policy in Standard mode is:

```json
"AgentUpdate": {
  "Enabled": true,
  "AllowAgentSelfUpdate": true,
  "AllowServerDirectedUpdate": true,
  "AutoEnableInStandard": true,
  "RequireSignedAgentUpdates": true
}
```

A server-directed update works like this: the server queues a job, and the endpoint pulls and runs it at a normal check-in. This works through NAT and firewalls, because nothing is pushed in. An endpoint installs an agent update only when it carries a valid offline-signed manifest.

## System maintenance policy

The Core queues maintenance only when policy allows it. Set these in **Settings**, in the dialogs shown.

| Policy flag | Controls | Where |
|---|---|---|
| `ToolkitUpdate.AllowWebUpdate` | Toolkit ZIP updates from the console. | Updates & maintenance |
| `SystemUpdate.AllowWebUpdate` | OS and kernel package maintenance from the console. | Updates & maintenance |
| `Dependencies.AllowWebUpdate` | App dependency maintenance from the console. | Server dependencies |

Root-owned systemd broker units do the privileged work. The web app runs as an unprivileged service account and must not have sudo access. The git-tag server deploy path accepts only a GPG-signed release tag that verifies against a pinned key.

## Where to configure Service Checks

Open **Compliance** and choose **Service checks and products**.

| Platform | Field | Example |
|---|---|---|
| Windows | `WindowsServiceName` | `WazuhSvc` |
| Linux | `LinuxServiceName` | `wazuh-agent.service` |
| macOS | `MacOsServiceName` | `com.endpointops.standard.agent` |

The expected states are `Running`, `Present`, `Any` and `ReportOnly`. Results appear in the endpoint inventory as `ServiceChecks`, `ServiceCheckSummary` and `ServiceChecksCollectedAt`.

To find endpoints by service, type the value itself in the inventory search, for example `wazuh`, `running` or `missing`. The search is a plain substring match over the whole endpoint record, so a `service:` prefix does not work.

## Windows Update ScanOnly and DryRun safety

`WindowsUpdateMode=ScanOnly`, `OtherMicrosoftSoftwareMode=ScanOnly` and the PowerShell `-DryRun` switch are read-only pilot controls. The Windows/Microsoft Update phase does not accept EULAs while it builds the list of selected updates. ScanOnly and DryRun log whether an update would need EULA acceptance. Acceptance happens only in the real `Install` branch.

Keep Windows/Microsoft Update in ScanOnly until you have reviewed pilot results across your supported Windows client and server versions, reboot scenarios and driver-inclusion policy.

## Windows tray companion

The tray companion is a helper that runs in the user's session. It is not a privileged updater, and it keeps the security separation:

```text
Logged-in user tray companion
    -> writes request JSON to the existing request queue
    -> elevated request processor validates the request
    -> controlled one-shot EndpointOps task is created only when policy allows it
```

It is on by default. Turn it on or off for the whole fleet in **Settings > Tray companion**. In production, keep scripts signed and avoid `UseExecutionPolicyBypass` where you can. The PowerShell tray is an interim step. A signed native companion is the long-term direction.

## Audit and log preservation during toolkit updates

Toolkit updates keep server logs and audit history. Before applying a new build, the updater backs up `/var/log/endpointops-app`. It then repairs ownership and permissions without deleting or truncating existing log files. The administrator audit stream is `/var/log/endpointops-app/endpointops-audit.log`. The update status records the log backup path as `LogBackupPath` in `/var/lib/endpointops-app/toolkit-update-last.json`.

## Documentation

All guides are in the console under **Help & guides**. The same guides are in this repository: `SETUP-GUIDE.md`, `HOW-TO-GUIDES.md`, `BEST-PRACTICE-CONFIGURATION-GUIDE.md`, `EPP-FRIENDLY-CONFIGURATION-GUIDE.md` and `CORE-TROUBLESHOOTING.md`.

## Licence

EndpointOps is source-available. The terms are in the `LICENSE` file in this repository and apply to every file here except the third-party components it lists.

## Update Proxy / Cache guidance

An update proxy/cache lets endpoints fetch update traffic from a Linux server at their own site. It is off by default. Endpoints keep their current direct update behavior while `UpdateProxyCache.Enabled=false`, or when an older configuration file has no such section.

Manage it in **Settings > Cache & proxy nodes**.

### What it does

- Lets endpoints prefer one or more Linux proxy/cache servers for update traffic, where the vendor's update flow supports it.
- Supports static proxy lists and selection through a load balancer or traffic controller.
- Allows direct vendor internet fallback when policy permits it.
- Reports route selection: the selected proxy, selection mode, fallback use, proxy health, and cache hit or miss when available.
- Provides a Linux proxy/cache control-plane role under `LinuxProxyCache/`. It answers `/health`, `/api/proxy/status`, `/api/proxy/load`, `/api/proxy/cache-stats` and `/api/proxy/select`.

### What it does not do

- It does **not** intercept TLS, inspect HTTPS, substitute certificates or act as a man-in-the-middle proxy.
- It does **not** turn off vendor certificate validation, package signature checks, repository metadata validation, WinGet trust or Windows Update trust.
- It cannot cache every vendor update flow. Some sources are CDN-backed, tokenized, range-request heavy or pinned to vendor TLS. Use direct access or non-inspecting CONNECT forwarding for those.

### What caches well

- **Agent packages and internal EndpointOps artifacts** cache well when hosted on your proxy/cache or repository server.
- **Linux package managers** can often use native repository mirrors or a package-aware cache. apt, dnf, yum and zypper keep validating repository metadata and signatures. Pilot kernel and release-upgrade flows carefully.
- **WinGet** manifests and installer URLs cache only where the vendor CDN allows it. WinGet source trust and installer signature validation stay in place.
- **Windows Update and Microsoft Update** normally use Microsoft Delivery Optimization, WSUS, Microsoft Connected Cache or direct Microsoft endpoints. EndpointOps does not replace those and cannot safely intercept Microsoft HTTPS traffic.
- **macOS updates** are tightly controlled by Apple and may need direct Apple access or Apple-supported caching. The Core records route selection for macOS only once the macOS agent supports it.

### Fallback behavior

- `DirectInternetFallback=true` lets endpoints continue direct to the vendor after a proxy failure or an uncacheable flow.
- `RequireProxyWhenEnabled=true`, or `Mode=ProxyRequiredNoDirectFallback`, blocks direct fallback. If no healthy route exists, the update fails safely and logs why.
- If both the load balancer and static proxies are off, endpoints use direct mode when fallback is allowed. Otherwise the validator reports the policy as unsafe.

### Static proxy and multi-site selection

Each proxy server has `Name`, `Url`, `Site`, `Priority`, `Enabled`, `HealthCheckUrl` and `MaxLoadPercent`. Names must be unique, and production needs HTTPS URLs. The Core picks a route in this order:

1. A healthy same-site proxy under the load threshold.
2. A healthy same-site proxy with the best priority and load score.
3. A healthy cross-site proxy, when cross-site fallback is allowed.
4. Direct internet fallback, when allowed.
5. No route: the update fails safely.

A traffic controller answers with this response:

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

Use a separate Linux server for each major site. Do not install it on the primary EndpointOps server. Starting points:

| Endpoint count | vCPU | RAM | Cache disk | Notes |
|---:|---:|---:|---:|---|
| Up to 250 | 2 | 4 GB | 100 GB | Small pilot or site cache |
| 250-1000 | 4 | 8 GB | 250-500 GB | Typical site cache |
| 1000+ | 8+ | 16+ GB | 1 TB+ SSD-backed | Consider several proxies and a traffic controller |

Run `LinuxProxyCache/install-endpointops-proxy-cache.sh` to install the EndpointOps control-plane endpoints. Run a standard Linux caching or forwarding service beside it only where vendor terms allow, and without TLS interception. Set cache retention, maximum size and service logs to match your local policy.

### Firewall guidance

- Endpoints to proxy/cache: allow TCP 8443, or your configured HTTPS port.
- Proxy/cache to vendor update sources: allow the required vendor outbound HTTPS and repository traffic.
- Proxy/cache to the EndpointOps server: allow only if you use reporting or artifact synchronization.
- Admin access: restrict SSH and management endpoints to admin networks.
- Never expose proxy/cache control-plane endpoints directly to the internet.

### EPP and security exclusions

Use narrow, path-based EPP exclusions, and only for cache directories and log folders. Check the service account, ACLs and process identity first. Do not exclude vendor package-manager executables globally. Do not exclude downloaded installers from scanning unless your EPP vendor requires a narrow cache-folder exclusion and you keep package signature validation.

### Validation and troubleshooting

- Run `Validate-EndpointOpsConfig.ps1` after you edit proxy/cache policy.
- In **Settings > Cache & proxy nodes**, check direct fallback, proxy URLs, load-balancer URL, load thresholds and the warning text.
- In endpoint logs, look for: proxy/cache enabled or disabled, selected proxy, selection reason, same-site or cross-site decision, health-check result, fallback used or blocked, and the final update result.
- In a lab, query the proxy/cache role with `curl -k https://proxy.example.com:8443/health` and `curl -k https://proxy.example.com:8443/api/proxy/status`. In production, use valid certificates and drop `-k`.
- Check that the endpoint inventory's proxy columns show the selected proxy and fallback status when endpoints report it.

### Disable safely

Set `UpdateProxyCache.Enabled=false`, save the config and redeploy or sync the configuration. Endpoints return to direct update behavior. Keep direct fallback on during the transition, unless your maintenance window can tolerate fail-safe no-route errors.
