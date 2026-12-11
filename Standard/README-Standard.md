# EndpointOps Standard mode

Current build: **v26.10.1**.

Standard mode lets endpoints self-enroll and be managed without AD/GPO/SCCM assumptions. Pull-based agents for Windows, Linux, and macOS check in on a schedule, report inventory, and pull update jobs. This document covers the Standard architecture, agent enrollment, check-in, inventory, tags, jobs, and the agent update model.

## Version model

The server, Core/Dashboard, and all three Standard agents (Windows, Linux, macOS) share one version number, derived from a single constant in code so components cannot drift apart. The bundled Standard agent package always matches the current build. The full toolkit always bundles the latest known agent package.

## Mode exclusivity

Standard mode and Enterprise mode cannot co-exist in the same server/LXC installation.

Expected Standard settings:

```json
"Deployment": {
  "Mode": "Standard",
  "EnableStandardFeatures": true
},
"AgentApi": { "Enabled": true },
"Repository": { "Enabled": true },
"StandardDeployment": { "Enabled": true }
```

## Intended flow

1. Admin logs into Core.
2. Admin opens `Deploy Agents`.
3. Admin creates a short-lived enrollment token or package.
4. Endpoint installs the Windows, Linux, or macOS Standard agent.
5. Agent enrolls and receives AgentId/AgentSecret.
6. Agent checks in periodically, uploads inventory, receives jobs, and checks for agent updates.
7. Core and Dashboard show the normalized endpoint inventory.

## Check-in interval

Default:

```json
"AgentApi": { "CheckInIntervalMinutes": 60 }
```

Agents report inventory and request jobs during normal check-in. For testing, the interval can be lowered temporarily; production values of 30–60 minutes are usually sensible.

## Inventory collected

Windows agent reports where available:

- Windows display version and build/UBR;
- OS name;
- EPP/AV product, preferring third-party endpoint protection over Defender when both are registered;
- EPP pattern where available, plus Defender signature version in a separate field;
- Wazuh Agent installed/version;
- Tenable Agent installed/version;
- Commvault installed/version;
- Secure Boot;
- BitLocker/disk encryption;
- required software/compliance summary.

Linux and macOS agents report comparable package/service indicators where available.

Optional service checks can be enabled with `ServiceChecks.Enabled=true`. Windows checks service names, Linux checks systemd unit names, and macOS checks launchd labels. Results are included in `ServiceChecks`, `ServiceCheckSummary`, and compliance status.

Optional installed-software inventory can also be enabled with `SoftwareInventory.Enabled=true`. When enabled, agents collect sanitized software name, version, and optional publisher only. Install paths and uninstall commands are not collected.

## Agent updates

Agents check `/api/agent/update` during normal check-in when enabled:

```json
"AgentUpdate": {
  "Enabled": true,
  "AllowAgentSelfUpdate": true,
  "AllowServerDirectedUpdate": true,
  "AgentPackageVersion": "8.26.07.0.1",
  "RequireSignedAgentUpdates": true
}
```

Server-triggered update and uninstall jobs are also pull-based. The server queues the job, and the endpoint retrieves it on check-in. Remote uninstall requires Standard Agent v5.26.06.0.26 or newer because earlier agents do not understand the `UninstallAgent` job action.

## Tags

Static tags are manually assigned in Core. Dynamic tags are calculated by the server from endpoint state. Tags can be used to filter inventory and target jobs.

Examples:

- `pilot`
- `prod`
- `stale-checkin`
- `missing-epp`
- `old-agent`

## Endpoint removal

Use Core > Endpoints to remove stale endpoint records. Do not manually edit `endpoints.json` except as a last-resort recovery step after taking a backup.

## Admin API overview

Common admin routes include:

- `GET /api/admin/standard/status`
- `POST /api/admin/standard/enrollment-token`
- `POST /api/admin/standard/endpoint/delete`
- `POST /api/admin/standard/endpoint/tags`
- `POST /api/admin/standard/agent-update-job`
- `POST /api/admin/standard/agent-uninstall-job`

Agent routes require enrolled agent identity/secret and HTTPS when configured.


## Service checks

Standard agents can report selected service states when `ServiceChecks.Enabled=true` in the server configuration. Configure the rules in the Core under:

`Advanced Standard > Service checks`

Each rule can include platform-specific service identifiers:

- `WindowsServiceName` for Windows service names.
- `LinuxServiceName` for systemd unit names.
- `MacOsServiceName` for launchd labels.

Expected statuses are `Running`, `Present`, and `Any`. Results are sent during normal agent check-in as `ServiceChecks`, `ServiceCheckSummary`, and `ServiceChecksCollectedAt`.

Dashboard search supports service queries such as `service:wazuh`, `service:running`, and `service:missing`.

## Update Proxy / Cache guidance

EndpointOps includes an optional **Update Proxy / Cache** configuration model. It is disabled by default and existing endpoints continue to use their current direct update behavior when `UpdateProxyCache.Enabled=false` or when the section is missing from older configuration files.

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
- In the Core, open **Update Proxy / Cache** and verify direct fallback, proxy URLs, load-balancer URL, load thresholds, and warning text.
- Check endpoint logs for: proxy/cache enabled/disabled, selected proxy, selection reason, same-site/cross-site decision, health-check result, fallback used/blocked, and final update result.
- Query the proxy/cache role: `curl -k https://proxy.example.com:8443/health` and `curl -k https://proxy.example.com:8443/api/proxy/status` during lab testing. In production use valid certificates and remove `-k`.
- Confirm Dashboard columns show selected proxy and fallback status when endpoints report telemetry.

### Disable safely

Set `UpdateProxyCache.Enabled=false`, save the config, and redeploy/sync configuration. Endpoints then return to direct update behavior. Keep direct fallback enabled during the transition unless your maintenance window can tolerate fail-safe no-route errors.
