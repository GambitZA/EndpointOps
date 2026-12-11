# EndpointOps Linux server app

Current build: **v26.10.1**. The TLS certificate modes section below (further down this file) is current; the version-history entries are historical and remain valid unless noted.

Current source-tree maintenance included with this build:

- Windows Standard agent `8.26.07.0.1` now submits agent reports as UTF-8, preserves last-success metadata in local status, and emits richer API failure details.
- Refreshed tray companion payloads stop stale versioned tray processes before claiming the single-instance guard so current tray payloads can replace older red tray instances after check-in.
- Toolkit updater paths now create and repair Standard runtime directories under `/var/lib/endpointops-app` for endpoint status, reports, repository content, enrollment packages, upload staging, and maintenance request queues.

## v8.26.06.0.1 release-blocking maintenance build

This maintenance build packages the corrected EndpointOps Platform release as `v8.26.06.0.1` and bundles EndpointOps Standard Agent package `v8.26.06.0.3`. The Windows Standard Agent carries the `8.26.06.0.3` tray/prompt hardening hotfix; Linux and macOS Standard Agent builds remain `8.26.06.0.1`.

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
| Server / Core / Dashboard | 8.26.06.0.1 | Major-version rebase with v7 schema compatibility. |
| Bundled Standard agent package | 8.26.06.0.3 | Carries the Windows Standard Agent 8.26.06.0.3 hotfix; Linux and macOS agents remain 8.26.06.0.1. |
| Windows Standard agent | 8.26.06.0.3 | Tray/prompt hardening hotfix. |
| Linux Standard agent | 8.26.06.0.1 | Aligned for the v8 major baseline. |
| macOS Standard agent | 8.26.06.0.1 | Aligned for the v8 major baseline. |


The server hosts Core (admin console, fleet inventory, vulnerability and reporting views), the Standard Agent API, repository endpoints, and the System maintenance queue.

## Versioning

| Component | Version |
|---|---:|
| Linux web app / Core / Dashboard | 8.26.06.0.2 |
| Bundled Standard Agent package | 8.26.07.0.1 |

## Services

Primary service:

```bash
endpointops-webapp.service
```

Privileged maintenance broker:

```bash
endpointops-dependency-update.path
endpointops-dependency-update.service
```

The web app should run unprivileged as `endpointops`. Do not grant sudo to the web service.

## Default paths

| Path | Purpose |
|---|---|
| `/opt/endpointops-app` | App root and served assets. |
| `/etc/endpointops` | Configuration. |
| `/var/lib/endpointops-app` | Runtime data, Standard records, queues, reports. |
| `/var/log/endpointops-app` | Logs. |
| `/var/backups/endpointops-app` | Toolkit update backups. |

Custom paths are supported by installer/updater environment variables. Validate systemd units after advanced custom-path installs.

## Bind behavior

Standard mode should normally use:

```json
"BindAddressMode": "auto-lan",
"BindAddress": "auto-lan",
"TlsEnabled": true
```

Enterprise mode may use localhost binding when intentionally fronted by a reverse proxy.

## TLS certificate modes

`WebServer.TlsMode` selects how the server obtains the certificate it presents on the Core and Agent-API ports:

| Mode | Cert source | Agent trust | When to use |
|---|---|---|---|
| `manual` (default) | Operator-supplied `TlsCertFile` / `TlsKeyFile` | Normal trust-store validation | You already have a CA-trusted cert, or terminate TLS at a reverse proxy. |
| `selfsigned` | Auto-generated, stable self-signed cert | **Pinned** -- the SHA-256 rides in each enrolment package | LAN / no public DNS. Agents trust *exactly* that cert and reject a rogue server. |
| `letsencrypt` | ACME-issued, CA-trusted (Let's Encrypt) | Normal trust-store validation (**never pinned** -- an LE cert rotates ~every 90 days) | **Preferred** for a public-domain deployment. Fully automatic issue + renewal, no shell. |

### Let's Encrypt (automatic, no shell)

For a deployment reachable on a public domain, this is the recommended path -- a browser-trusted cert with zero manual renewal.

1. Point the domain's DNS at this host and make sure **inbound TCP :80** reaches it from the internet (the HTTP-01 challenge is validated over plain HTTP on port 80). The web app itself keeps serving on its HTTPS ports; :80 is only used briefly during issuance/renewal.
2. In `EndpointOps.config.json` set:

   ```json
   "WebServer": {
     "TlsEnabled": true,
     "TlsMode": "letsencrypt",
     "LetsEncrypt": {
       "Enabled": true,
       "Domains": ["endpointops.example.com"],
       "AccountEmail": "admin@example.com",
       "AgreeTos": true,
       "Staging": false
     }
   }
   ```

   Use `"Staging": true` for the first run to validate the flow without spending against Let's Encrypt's production rate limit, then flip it back to `false` and re-issue.
3. Obtain the first certificate:

   ```bash
   sudo systemctl start endpointops-acme-renew.service
   ```

   (running `python3 /opt/endpointops-app/Server/EndpointOpsServer.py --config /etc/endpointops/EndpointOps.config.json --run-acme-renew` as root does the same: it starts that unit rather than renewing as root). This writes `fullchain.pem` + `privkey.pem` under `/var/lib/endpointops-app/tls/letsencrypt/` (override with `LetsEncrypt.CertDir`, which must be writable by the `endpointops` account), owned by the `endpointops` service account, and restarts the web app so it presents the new cert. `LetsEncrypt.DirectoryUrl`, if set, must be an `https://` URL.
4. Renewal is automatic: **`endpointops-acme-renew.timer`** runs twice daily and renews only when fewer than `RenewBeforeDays` (default 30) remain. Nothing else to do.

The renewal service is a short-lived oneshot that runs as the `endpointops` service account, not root: everything it reads and writes (the config, the data directory, the challenge directory) is writable by that account, so running it as root would let that account steer root's file writes. Its only extra privilege is `CAP_NET_BIND_SERVICE` for the :80 challenge listener. A root `ExecStartPost=` step restarts the web app, and only when the job reports that it issued a certificate. The timer is a safe no-op in every other mode, so it is enabled by default.

The account key, issued-cert key, and challenge tokens live under `…/tls/letsencrypt/` and `…/tls/acme-challenges/`. Because an LE cert is CA-trusted and rotates, agents validate it through the normal trust store and enrolment packages carry **no** server-cert pin -- the opposite of `selfsigned` mode.

## System maintenance

Core > System can queue toolkit, dependency, and OS/kernel package updates only when policy allows it. The root-owned broker performs the privileged work.

Policy flags:

- `ToolkitUpdate.AllowWebUpdate`
- `SystemUpdate.AllowWebUpdate`
- `Dependencies.AllowWebUpdate`

## Standard mode

Standard mode enables:

- `/api/agent/*` endpoints;
- enrollment tokens;
- endpoint inventory file;
- job queue;
- repository downloads;
- agent update payloads.

Agents check in on `AgentApi.CheckInIntervalMinutes`, default `60`.

## Common diagnostics

```bash
systemctl status endpointops-webapp.service --no-pager
journalctl -u endpointops-webapp.service -n 150 --no-pager
ss -ltnp | grep -E ':4431\b'
python3 -m json.tool /etc/endpointops/EndpointOps.config.json >/dev/null
```


## Patching an existing v8.26.06.0.1 server

To apply a refreshed package with the same version number, copy the ZIP to the server and run:

```bash
sudo endpointops-toolkit-update --zip /path/to/EndpointOpsPlatform_v8.26.06.01.zip
```

Use this for documentation refreshes or same-version package corrections. Configuration and endpoint data are preserved.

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

## v8.26.06.01 Update Proxy / Cache guidance

EndpointOps v8 adds an optional **Update Proxy / Cache** configuration model. It is disabled by default and existing endpoints continue to use their current direct update behavior when `UpdateProxyCache.Enabled=false` or when the section is missing from older configuration files.

### What the feature does

- Allows endpoints to prefer one or more Linux-based proxy/cache servers for update-related traffic where the underlying vendor flow supports it.
- Supports static proxy lists and a forward-looking load-balancer / traffic-controller selection contract.
- Allows direct vendor internet fallback when explicitly enabled by policy.
- Reports route-selection telemetry such as selected proxy, selection mode, fallback use, proxy health, and cache hit/miss when available.
- Provides a separate Linux proxy/cache control-plane role under `LinuxProxyCache/` with `/health`, `/api/proxy/status`, `/api/proxy/load`, `/api/proxy/cache-stats`, and `/api/proxy/select` endpoints.

### What it does not do

- It does **not** perform TLS interception, HTTPS inspection, certificate substitution, or man-in-the-middle proxying.
- It does **not** disable vendor certificate validation, package signature checks, repository metadata validation, WinGet trust behavior, Windows Update trust behavior, or package-manager verification.
- It does **not** guarantee every vendor update flow can be cached. Some sources are CDN-backed, tokenized, range-request heavy, or pinned to vendor TLS behavior and should use direct access or non-inspecting CONNECT forwarding.

### Realistic cache candidates and known limitations

- **Agent packages and internal EndpointOps artifacts:** good cache candidates when hosted on your proxy/cache or repository server.
- **Linux package managers:** often cacheable through native repository mirrors or a package-aware cache, but repository metadata/signatures must remain validated by apt/dnf/yum/zypper. Kernel and release-upgrade flows need conservative pilot testing.
- **WinGet:** package manifests and installer URLs may be cacheable only where vendor CDN semantics allow it. WinGet source trust and installer signature validation must remain intact.
- **Windows Update / Microsoft Update:** normally relies on Microsoft Delivery Optimization, WSUS, Microsoft Connected Cache, or direct Microsoft endpoints. EndpointOps does not replace those platforms and cannot safely intercept Microsoft HTTPS flows.
- **macOS updates:** Apple update flows are tightly controlled and may require direct Apple access or Apple-supported caching. EndpointOps documents telemetry/selection only for future agent support.

### Fallback behavior

- `DirectInternetFallback=true` allows endpoints to continue direct vendor access after proxy failure or unsupported cache behavior.
- `RequireProxyWhenEnabled=true` or `Mode=ProxyRequiredNoDirectFallback` blocks direct fallback and fails safely with clear logs if no healthy route is available.
- If both load-balancer and static proxies are disabled, endpoints use direct mode when fallback is allowed; otherwise the validator reports the policy as unsafe.

### Static proxy and multi-site selection

Proxy server objects include `Name`, `Url`, `Site`, `Priority`, `Enabled`, `HealthCheckUrl`, and `MaxLoadPercent`. Names must be unique. HTTPS URLs are required for production. The selection order is:

1. Healthy same-site proxy under the load threshold.
2. Healthy same-site proxy with the best priority/load score.
3. Healthy cross-site proxy when cross-site fallback is allowed.
4. Direct internet fallback when allowed.
5. Fail safely when no route is allowed.

The traffic-controller response contract is:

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

Start with a separate Linux server per major site. Do not install it on the primary EndpointOps server by default. Suggested starting points:

| Endpoint count | vCPU | RAM | Cache disk | Notes |
|---:|---:|---:|---:|---|
| Up to 250 | 2 | 4 GB | 100 GB | Small pilot/site cache |
| 250-1000 | 4 | 8 GB | 250-500 GB | Typical site cache |
| 1000+ | 8+ | 16+ GB | 1 TB+ SSD-backed | Consider multiple proxies and a traffic-controller |

Use `LinuxProxyCache/install-endpointops-proxy-cache.sh` for the EndpointOps control-plane endpoints. Deploy a standard Linux caching/forwarding service beside it only where allowed by vendor terms and without TLS interception. Configure cache retention, maximum size, and service logs according to local policy.

### Firewall guidance

- Endpoints to proxy/cache: allow TCP 8443 by default, or the configured HTTPS port.
- Proxy/cache to vendor update sources: allow required vendor outbound HTTPS and repository traffic.
- Proxy/cache to EndpointOps server: allow only if reporting or artifact synchronization is used.
- Admin access: restrict SSH and management endpoints to admin networks.
- Do not expose proxy/cache control-plane endpoints directly to the internet.

### EPP and security exclusions

Use narrow, path-based EPP exclusions only for cache directories and log folders after validating the service account, ACLs, and process identity. Do not exclude vendor package-manager executables globally. Do not exclude downloaded installers from scanning unless your EPP vendor explicitly requires a narrow cache-folder exclusion and you retain package signature validation.

### Validation and troubleshooting

- Run `Validate-EndpointOpsConfig.ps1` after editing proxy/cache policy.
- In Core, open **Update Proxy / Cache** and verify direct fallback, proxy URLs, load-balancer URL, load thresholds, and warning text.
- Check endpoint logs for: proxy/cache enabled/disabled, selected proxy, selection reason, same-site/cross-site decision, health-check result, fallback used/blocked, and final update result.
- Query the proxy/cache role: `curl -k https://proxy.example.com:8443/health` and `curl -k https://proxy.example.com:8443/api/proxy/status` during lab testing. In production use valid certificates and remove `-k`.
- Confirm the endpoint inventory's proxy columns show selected proxy and fallback status when endpoints report telemetry.

### Disable safely

Set `UpdateProxyCache.Enabled=false`, save the config, and redeploy/sync configuration. Endpoints then return to direct update behavior. Keep direct fallback enabled during the transition unless your maintenance window can tolerate fail-safe no-route errors.

