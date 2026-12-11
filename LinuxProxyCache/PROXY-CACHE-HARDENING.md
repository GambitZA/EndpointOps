# Proxy / Cache Data-Plane Hardening Baseline

Current build: **v26.10.1**.

The EndpointOps proxy-cache **control plane** (`endpointops-proxy-cache-server.py`)
does health, status, signed route selection and -- as of the pull-through
Linux package mirror (`MirrorLinuxPackages`) -- an **explicit, opt-in fetch of
agent-requested upstream URLs**. It still never intercepts TLS: on a cache
miss it makes an ordinary outbound HTTPS request as a ordinary client (no
forged certs, no interception of anyone else's session), caches the bytes
under a real name and serves them to the next endpoint that asks. This is
now itself an SSRF surface (an authenticated endpoint gets to name an
upstream URL for the node to fetch), which is why the destination-allowlist
and DNS-rebind guard below are enforced **in-process** by the mirror code
(`validate_mirror_destination`), not just left to an optional data-plane
service. You may still run a **standard Squid/nginx service alongside it**
for traffic this mirror doesn't cover (transparent CONNECT-tunnelled HTTPS
that isn't cacheable without TLS interception) -- that remains its own SSRF
surface if left open. This baseline is the set of controls the
"no-TLS-interception is safe" argument depends on, for BOTH paths. Treat it
as required, not optional, for any deployment reachable by untrusted hosts.

## Why the endpoint is still safe even if the cache is wrong

Every endpoint **re-verifies package integrity and vendor TLS itself** (package
manager signatures, `RequireSigned*` on agent/toolkit updates, `RequireSigned
ProxyMetadata` on route selection). A poisoned or malicious cache therefore
cannot cause *accepted* code -- it can at most cause a failed/denied update. This
baseline exists to remove the SSRF/DoS/topology-disclosure surface, not because
the endpoint trusts the cache.

## The five controls

1. **No open forward proxy.** Restrict `CONNECT` to the vendor destination
   allowlist and standard TLS ports only. An open `CONNECT` relay is an SSRF
   pivot into the internal network -- this is the single most important control.
   *Mirror path:* `validate_mirror_destination` only permits `http`/`https` on
   their standard ports (80/443) -- never an arbitrary port.
2. **Source allowlist.** Accept requests only from managed-endpoint subnets, and
   bind to the LAN interface. Never expose the cache to the internet.
   *Mirror path:* every mirror request still requires the existing per-endpoint
   `AuthToken` (`_check_auth`) -- an unauthenticated request never reaches the
   fetch logic at all.
3. **Destination allowlist.** Forward/cache only the vendor update domains you
   actually use (`dstdomain`). Deny everything else -- this stops the cache being
   used to reach `169.254.169.254`, `localhost`, RFC1918 internals, etc.
   *Mirror path:* `MirrorAllowedDomains` (empty by default -- fail-closed, mirrors
   nothing until configured). Entries can be a plain domain string or a
   `{"Domain": ..., "Enabled": true|false}` object; `validate_mirror_destination`
   rejects any host not equal to or a subdomain of an allowlisted AND enabled
   entry (a disabled entry is fail-closed exactly like an absent one, but stays
   listed instead of being deleted). Managed via `/api/cache/mirror-domains`
   (GET/POST) and `/api/cache/mirror-domains/delete`, or the Core's
   Update Proxy/Cache → Mirror domains panel.
4. **No internal/link-local destinations.** Explicitly deny RFC1918, loopback,
   and cloud metadata IPs as destinations, even if a domain later resolves to
   one (defence against DNS rebinding).
   *Mirror path:* `validate_mirror_destination` resolves the host via
   `socket.getaddrinfo` and rejects the request if **any** resolved address is
   private/loopback/link-local/multicast/reserved (`_is_disallowed_destination_ip`)
   -- checked after DNS resolution, not just by string-matching the hostname.
5. **Do not serve unverifiable metadata as authoritative.** Cache is transparent
   pass-through; the endpoint validates signatures. Do not add any rule that
   rewrites, injects or synthesises index/manifest/redirect content.
   *Mirror path:* the mirror only ever writes back the exact bytes it fetched
   from the validated upstream URL -- it never rewrites, injects or synthesises
   content, and apt/dnf still verify GPG-signed repo metadata independently.

## Example: hardened Squid

See `squid-endpointops.conf.example` in this directory. It implements controls
1–4 (source subnets, destination allowlist, `CONNECT` restricted to the
allowlist + 443 and an explicit deny of internal/metadata destinations). Adjust
`endpoint_subnets` and `vendor_updates` to your environment and vendors, then
`squid -k parse` to validate before reload. This remains useful for HTTPS
CONNECT-tunnelled traffic the pull-through mirror doesn't cover (it never
performs TLS interception either, so it still can't cache HTTPS objects -- it
only adds egress/domain-allowlist control for that traffic).

## Verifying the baseline

**Squid data plane:**
- `curl -x <cache>:3128 http://169.254.169.254/` → must be **denied** (SSRF/metadata).
- `curl -px <cache>:3128 https://example.com/` (non-allowlisted) → **denied**.
- `curl -px <cache>:3128 https://<allowlisted-vendor>/...` from a managed subnet → allowed.
- From a non-managed source IP → **denied**.
- Confirm the cache is not reachable from outside the endpoint subnets (port scan).

**Pull-through mirror (`endpointops-proxy-cache-server.py`):**
- `GET /mirror/apt/https/169.254.169.254/x` (with a valid `AuthToken`) → must be **denied**
  (SSRF/metadata -- rejected even if you tried to allowlist that literal IP as a "domain").
- `GET /mirror/apt/https/not-allowlisted.example.com/x` → **denied** (not in `MirrorAllowedDomains`).
- `GET /mirror/apt/https/<allowlisted-vendor>/<real-path>` with a valid `AuthToken` → fetched,
  cached, served; a second identical request should be visibly faster and not re-hit upstream
  (confirm via the node's own logs or `LastServedAt` in `/api/cache/list`).
- Without a valid `AuthToken` → **401**, regardless of destination.
- With `MirrorAllowedDomains` empty (the shipped default) → every mirror request **403s**.
- Toggling an entry's `Enabled` to `false` via `POST /api/cache/mirror-domains` (or the Core panel) → that domain **403s** again immediately, without needing a restart, while remaining visible in `GET /api/cache/mirror-domains`/the panel's list (not silently dropped).
