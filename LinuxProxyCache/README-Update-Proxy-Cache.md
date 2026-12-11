# EndpointOps Update Proxy / Cache Role

Current build: **v26.10.1**.

This folder contains a Linux proxy/cache role for EndpointOps. It provides health, status, cache-statistics, traffic-controller selection and -- opt-in via `MirrorLinuxPackages` -- an explicit pull-through mirror for Linux (apt/dnf) packages:

- `/health`
- `/api/proxy/status`
- `/api/proxy/cache-stats`
- `/api/proxy/load`
- `/api/proxy/select`
- `/mirror/apt/<scheme>/<host>/<path>`, `/mirror/dnf/<scheme>/<host>/<path>` -- pull-through package mirror (requires `AuthToken`)
- `/api/cache/list`, `/api/cache/delete`, `/api/cache/purge` -- cache manager (requires `AllowCacheManagement=true` + a separate `ManagementToken`; off by default)
- `/api/cache/mirror-domains` (GET, POST), `/api/cache/mirror-domains/delete` (POST) -- add/enable/disable/remove individual `MirrorAllowedDomains` entries without hand-editing `config.json` (same `ManagementToken` gate as the cache manager above)
- `/api/cache/mirror-rejections` (GET), `/api/cache/mirror-rejections/dismiss` (POST) -- every domain an endpoint asked this node to mirror that got refused for not being on `MirrorAllowedDomains`, with a request count and first/last-seen timestamp (same `ManagementToken` gate). Closes the gap between "an endpoint's download failed" and knowing which vendor domain to add -- previously only visible in that one endpoint's own local log.

The role does **not** perform TLS interception, man-in-the-middle inspection or vendor certificate bypass -- including for the pull-through mirror, which fetches upstream URLs itself as an ordinary HTTPS client, never intercepting an endpoint's own session. Package integrity is verified independently of transport (GPG-signed repo metadata for apt/dnf), so mirroring doesn't weaken it. See `PROXY-CACHE-HARDENING.md` for the destination-allowlist and DNS-rebind controls this requires -- `MirrorAllowedDomains` is empty by default, so the mirror fetches nothing until you list the vendor domains it's allowed to reach. WinGet/other HTTPS-CDN-only vendor flows aren't covered by this mirror and still need direct endpoint internet access or non-inspecting CONNECT forwarding via a standard Squid/nginx service run alongside this role.

`MirrorAllowedDomains` entries can be plain domain strings (legacy, implicitly enabled) or `{"Domain": ..., "Enabled": true|false}` objects -- the latter lets you disable a domain temporarily without retyping it later. The Core's Update Proxy/Cache tab has a **Mirror domains** panel (add/toggle/remove, per registered node) that manages this remotely over the same relayed, TLS-pinned management-token channel as Cached files -- no manual `config.json` edit or service restart needed once a node is registered and pinned.

## Install

```bash
sudo bash LinuxProxyCache/install-endpointops-proxy-cache.sh
sudo nano /etc/endpointops-proxy-cache/config.json
sudo systemctl restart endpointops-proxy-cache.service
```

Configure `TlsCertFile` and `TlsKeyFile` or terminate TLS on a reverse proxy. Do not ship private keys in the toolkit package.

## Service account

The service runs as the unprivileged `endpointops-cache` account, not root. The installer creates it and, on a node that was installed earlier, moves ownership of the config, cache and log directories to it. Re-running the installer is the upgrade path and is safe to repeat: only entries not already owned by the account are touched, symlinks are never followed, and squid's own cache under `<cache>/squid` is left to squid. The unit is switched only after the migration succeeds; if the migration fails or the service will not start as the new account, the installer leaves the node running as root, prints a `WARNING`, and can simply be re-run after the cause is fixed. The application code under `/opt/endpointops-proxy-cache` stays root-owned so the service cannot rewrite itself. Key files named in `config.json` that live outside those directories are handed to the account individually, but their parent directories are never widened: if the account cannot traverse one, the installer reports it.

## Firewall

Allow inbound TCP only from managed endpoint networks to the proxy/cache control-plane port, normally 8443/TCP. Allow outbound vendor update traffic from the proxy/cache server according to vendor requirements. Do not expose the role publicly unless protected by network policy.

## Uninstall

```bash
sudo systemctl disable --now endpointops-proxy-cache.service
sudo rm -f /etc/systemd/system/endpointops-proxy-cache.service
sudo systemctl daemon-reload
sudo rm -rf /opt/endpointops-proxy-cache
# Optional after retention/export review:
# sudo rm -rf /etc/endpointops-proxy-cache /var/cache/endpointops-proxy-cache /var/log/endpointops-proxy-cache
```
