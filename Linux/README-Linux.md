# Linux EndpointOps components

**Not the server install guide.** This folder is the Enterprise-mode Linux *endpoint* compliance tooling (the Linux analogue of `EndpointOps.ps1`) -- not the Core/Dashboard server. If you're looking to install the server, see `Server/PROXMOX-LXC-INSTALL-GUIDE.md` or `Server/README-Server.md` instead.

Current build: **v26.10.1**.

## v8.26.06.0.1 release-blocking maintenance build

This maintenance build packages the corrected EndpointOps Platform release as `v8.26.06.0.1`. It keeps the bundled EndpointOps Standard Agent package at `v8.26.06.0.1` because the Windows, Linux, and macOS Standard Agent payloads did not change in this maintenance pass. The non-Standard Linux EndpointOps metadata and Linux config template now correctly report `v8.26.06.0.1` instead of the old v5 baseline.

Release-blocking fixes included in this build:

- Added ZIP entry/path validation to both bootstrap patch scripts before extraction, matching the safety checks already present in the main Linux toolkit updater.
- Standardized the standalone Standard package filename to `EndpointOpsStandardAgents_v8.26.06.0.3.zip`.
- Added Wazuh failed-forwarding spool retention controls: `SpoolMaxEvents`, `SpoolMaxBytes`, and `SpoolMaxAgeDays`.
- Added production TLS guidance for the Core, Dashboard, Agent API, and Wazuh forwarding.

This folder contains the non-Standard Linux EndpointOps components used by the broader EndpointOps Platform. Standard agents are under `Standard/linux` and are versioned with the Standard Agent package.

Use this Linux updater only after validating distribution-specific package manager behavior and EPP/EDR policy.

Recommended validation:

```bash
python3 -m py_compile LinuxEndpointOps.py
sudo bash install-linux-endpointops.sh --check-only
systemctl status endpointops.timer --no-pager
```

For Standard-mode Linux endpoints, prefer `Standard/linux/install-endpointops-standard-agent.sh`.

## Integrity, self-update and endpoint facts

All of these are config blocks in `linux-endpointops.json`; the defaults leave existing endpoints behaving as before except for the additive summary fields noted below.

| Block | Default | What it does |
|---|---|---|
| `IntegrityCheck` | on, not strict | Verifies `LinuxEndpointOps.py` against `LinuxEndpointOps.py.manifest.json` and `.manifest.sig` beside it. The manifest's `KeyId` must be in `TrustedUpdateSigningKeyIds` and the signature must verify against a pinned certificate. `RequireInstalledArtifactSignature=true` makes a failure, or a missing manifest, refuse the run (exit 30). With no manifest installed the check reports `NotDeployed` and does nothing. `install-linux-endpointops.sh` installs the manifest pair beside the script and the public signing certificate to `/etc/endpointops/`, and pins the key id and certificate in a **newly created** config only; an existing config is never edited. |
| `AgentUpdate` | off | When enabled, applies a newer agent from the absolute directory `SourceDir` (the script plus its manifest and signature), only if the manifest passes the same pinned-key gate, advances the version, and the script compiles and carries the signed version. A failed update restores the previous script and manifest. Skipped under `--check-only`. |
| `HardwareInventory` | off | Reports DMI, CPU, memory, disk, TPM and battery facts in `summary.json`, only when they change or every `CollectEveryNRuns` runs. |
| `EppInventory` | on | Reports an installed endpoint-protection product and its version. Set `Enabled` to `false` to collect and report nothing; Core then shows the endpoint's protection as not reported, not as missing. |
| `ComplianceProducts` | off | Reports whether each configured product's package or service is present. |
| `SoftwareInventory` | off | Reports the installed package list (name, version, and publisher unless `IncludePublisher` is false) from dpkg or rpm in `summary.json`, capped by `MaxItems` (1 to 10000, default 2000). Only sanitized text is reported; no install paths or scripts. |
| `ServiceChecks` | off | Evaluates each enabled entry in `Checks` that names a `LinuxServiceName` or `SystemdUnit` and reports `ServiceChecks` and `ServiceCheckSummary`. `ExpectedStatus` is `Running` (default), `Present`, `Any` or `ReportOnly`; `FailWhenMissing` and `FailWhenNotRunning` default to true. A check with no Linux unit name is skipped. |

`summary.json` also gains `MachineGuid` (the systemd machine-id) and `IntegrityCheck`. The Enterprise agent's manifest is signed with each release.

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
- In the Core, open **Update Proxy / Cache** and verify direct fallback, proxy URLs, load-balancer URL, load thresholds, and warning text.
- Check endpoint logs for: proxy/cache enabled/disabled, selected proxy, selection reason, same-site/cross-site decision, health-check result, fallback used/blocked, and final update result.
- Query the proxy/cache role: `curl -k https://proxy.example.com:8443/health` and `curl -k https://proxy.example.com:8443/api/proxy/status` during lab testing. In production use valid certificates and remove `-k`.
- Confirm Dashboard columns show selected proxy and fallback status when endpoints report telemetry.

### Disable safely

Set `UpdateProxyCache.Enabled=false`, save the config, and redeploy/sync configuration. Endpoints then return to direct update behavior. Keep direct fallback enabled during the transition unless your maintenance window can tolerate fail-safe no-route errors.
