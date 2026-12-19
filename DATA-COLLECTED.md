# What EndpointOps Collects, Where It Lives and How to Bound It

This is a **factual** reference so an operator can meet whatever data-protection
obligations apply in their jurisdiction (UK GDPR, POPIA or anywhere else).
EndpointOps deliberately ships the *technical controls* -- it does not, and cannot,
give legal advice or make retention/lawful-basis decisions for you.

## Data collected from managed endpoints

On each check-in / report, a Standard agent may send:

| Category | Examples | Personal-data potential |
|---|---|---|
| Device identity | hostname, AgentId, MachineGuid, platform, OS build/version | Often identifies a device, and by extension a user |
| Network | last source IP | Can be personal data under some regimes |
| Inventory | installed software names + versions | Low, but can hint at a user |
| Hardware | manufacturer, model, chassis, CPU, memory, disks + health, TPM spec version, BIOS vendor/version/release date, UEFI vs legacy boot | Low in itself |
| Hardware identifiers | **serial number, SMBIOS asset tag, SMBIOS UUID** | **Higher than the rest of this table** -- see below |
| Neighbouring devices (opt-in, off by default) | the IPv4 and MAC addresses in an endpoint's own ARP table, plus the endpoint's own addresses (`NeighbourDiscovery.Enabled`) | **Higher than the rest of this table**: MAC addresses identify other people's devices on the network. Read from the table only; never probed. Turning the setting off deletes what was stored |
| Directory objects (Enterprise, opt-in) | AD computer names, OS, enabled flag and last-logon time, read by a read-only LDAP query when an administrator runs the reconciliation; only the last result is kept | Low; names a machine, not a person |
| Security posture | Secure Boot, BitLocker/disk encryption, EPP product + pattern version, compliance results | Low |
| BitLocker recovery keys (opt-in) | **sealed** recovery passwords, plus the protector GUID, volume GUID, drive letter and encryption method in clear | The key material is unreadable to the Core; the metadata is low |
| Update/telemetry | update run status, exit codes, applied packages, vulnerability findings | Low |

The agent does **not** collect document contents, keystrokes, screen contents, or
browsing history. What is gathered is controlled by the server-side policy blocks
(`SoftwareInventory`, `HardwareInventory`, `ServiceChecks`, `Compliance`,
`VulnerabilityScanning`, …) -- disable any you do not need for data minimisation.

### Hardware identifiers deserve a separate decision

`HardwareInventory` is **off by default**, and so is worth a deliberate choice
rather than a default one. Most of what it collects (model, CPU, memory, TPM
spec version, BIOS version) is low-sensitivity fleet metadata. Three fields are
not, and are grouped under one switch for that reason:

- **serial number**
- **SMBIOS asset tag**
- **SMBIOS UUID**

These identify a specific physical device permanently and, unlike an
installed-software list, they are exactly the keys an asset register, a
purchase record or a warranty database uses -- which is what links a device to
a named person. Set `HardwareInventory.IncludeIdentifiers` to `false` to collect
the hardware facts without them. Everything else in the block still works; only
those three fields, and per-disk serial numbers, are omitted.

Unprogrammed SMBIOS fields are normalised away rather than stored: real
hardware frequently reports `Standard`, `To Be Filled By O.E.M.` or
`Default string` in these fields, and storing those verbatim would create a
fleet of apparently identically-serialled devices.

Hardware is collected on every check-in but **sent only when it changes** or
when `CollectEveryNCheckIns` (default 24) elapses, so it does not accumulate a
fresh copy in every retained report. That reduces how much of this data is held
at rest without reducing how quickly a change is noticed.

### BitLocker recovery keys are stored so the Core cannot read them

`BitLockerEscrow` is **off by default**. When it is on, each recovery password
is sealed **on the endpoint** to an escrow public key, and only the ciphertext
is submitted -- over a dedicated write-only endpoint, never in a check-in
report, because report bodies are persisted as plaintext JSON on disk.

The escrow private key is held only in passphrase-wrapped form, so the
datastore, a stolen disk and a stolen backup all yield nothing on their own.
Revealing one key requires a fresh step-up MFA **and** the escrow passphrase,
and is recorded in the audit trail with who, when and which protector -- never
the key itself. A revealed key is then marked for rotation, because a recovery
password read out to a person stays valid on that volume until the protector is
replaced.

What is stored in clear alongside the ciphertext is deliberately limited to
what a help desk needs to find the right record: the protector GUID (the Key ID
shown on the recovery screen), the volume GUID, the drive letter and label, the
encryption method, and the disclosure history. None of it is key material.

Escrow turned on without a readable escrow public key stays **disabled**, with
the reason reported, rather than letting an endpoint collect recovery keys it
cannot seal. There is no weaker fallback path.

BitLocker **key packages** -- the larger blob `repair-bde` needs to recover a
physically damaged volume -- are deliberately **not** collected. A sealed
payload travels inside a single RSA-OAEP block, which carries 446 bytes; a key
package is 1-2 KB. Carrying one would need a hybrid envelope, and the sealing
happens in the Windows agent under Windows PowerShell 5.1, which has no
AES-GCM -- so it would mean hand-rolling encrypt-then-MAC on every endpoint for
a specialist recovery path. The recovery password, which is what almost every
recovery actually needs, fits comfortably.

## Where it lives at rest (on the server)

| Store | Path | Protection |
|---|---|---|
| Operational + query DB (local users incl. password hashes/MFA secrets, standard endpoints, enrollment tokens, jobs, update history, vuln findings, patch catalog) | `<DataDir>/endpointops.db` | **SQLCipher whole-database encryption** |
| Per-endpoint check-in reports (including any hardware block that check-in carried) | `<DataDir>/endpoint-status/standard/<host>/*.json` | file perms; bounded by retention (below) |
| Audit + web logs | `<LogDir>/endpointops-audit.log`, `endpointops-webapp.log` | file perms; size-capped |
| Backups | operator-chosen path | **Fernet + PBKDF2 passphrase encryption** |

Agent credentials are stored **hashed** (never plaintext) server-side. On the
endpoint, the agent secret is protected by an OS mechanism (Windows ACL/DPAPI;
Linux/macOS `0600` + a privileged key file).

## Bounding retention

`Retention.*` in the config (Core → System Maintenance → **Data retention**):

- `EndpointReportRetentionDays` (default 90) -- age cap on per-endpoint reports; `0` keeps everything.
- `EndpointReportKeepLatest` (default 10) -- always kept per endpoint regardless of age.
- `AuditLogMaxBytes` (default 50 MB) -- audit/web logs are trimmed to their most recent lines above this.
- `VulnerabilityHistoryRetentionDays` (default 180) -- age cap on daily vulnerability-scan history snapshots (Dashboard Graphs tab trend data); `0` keeps everything.
- `MetricsHistoryRetentionDays` (default 90) -- how long the minute-level host and fleet figures behind the Overview and Core status graphs are kept; `0` keeps the hourly rows indefinitely.

Enforcement: old reports are pruned opportunistically on **every check-in**, logs
are capped inline at the write path, and `endpointops-retention.timer` runs a
daily global sweep. There is no unbounded growth.

## Removal on decommission

Remotely uninstalling the agent (or the endpoint's local uninstaller) performs a
**clean data removal**: the install tree, the agent config (with its secret), the
privileged agent-secret key, cached tray status and tray autostart are all
deleted. No EndpointOps identity or telemetry lingers on a decommissioned host.
Server-side, retire/revoke voids the endpoint's credential immediately.

## External transmission: Let's Encrypt (only if you enable it)

If -- and only if -- you set `WebServer.TlsMode="letsencrypt"`, the server contacts
the Let's Encrypt ACME service to obtain and renew its TLS certificate. What
leaves the box in that case is exactly what the ACME protocol requires: the
**public domain name(s)** you configured in `LetsEncrypt.Domains` and, if you
set it, the **account email** in `LetsEncrypt.AccountEmail` (used by the CA for
expiry reminders). These become part of a public Certificate Transparency log,
as is true of any publicly-trusted certificate. No endpoint inventory, user, or
telemetry data is sent. In `manual` or `selfsigned` mode nothing is transmitted
to any CA at all.

## Cross-site / cross-border note

If you deploy proxy/cache nodes in different sites or jurisdictions, package data
transported through them stays end-to-end integrity-checked and is not decrypted
by the cache (no TLS interception). Whether any resulting data flow constitutes a
cross-border transfer for your organisation is a determination only you can make.
