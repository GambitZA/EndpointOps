#!/bin/bash
# EndpointOps Standard Agent Installer v12.26.07.0.26 for macOS
set -euo pipefail
INSTALL_ROOT="/Library/Application Support/EndpointOpsStandard"
CONFIG_PATH="/Library/Preferences/com.endpointops.standard.agent.json"
PLIST_PATH="/Library/LaunchDaemons/com.endpointops.standard.agent.plist"
LABEL="com.endpointops.standard.agent"
# Policy-check and telemetry run as their own LaunchDaemons so a slow check-in never delays them.
POLICY_CHECK_LABEL="com.endpointops.standard.agent.policy-check"
POLICY_CHECK_PLIST_PATH="/Library/LaunchDaemons/$POLICY_CHECK_LABEL.plist"
TELEMETRY_LABEL="com.endpointops.standard.agent.telemetry"
TELEMETRY_PLIST_PATH="/Library/LaunchDaemons/$TELEMETRY_LABEL.plist"
SERVER_URL="${SERVER_URL:-}"
ENROLLMENT_TOKEN="${ENROLLMENT_TOKEN:-}"
ALLOW_SELF_SIGNED="${ALLOW_SELF_SIGNED:-0}"
INTERVAL_SECONDS="${INTERVAL_SECONDS:-3600}"
# Opt-in to discard an existing identity and enrol again.
FORCE_REENROLL="${FORCE_REENROLL:-0}"
while [ $# -gt 0 ]; do
  case "$1" in
    --server-url) SERVER_URL="$2"; shift 2;;
    --enrollment-token) ENROLLMENT_TOKEN="$2"; shift 2;;
    --allow-self-signed) ALLOW_SELF_SIGNED="1"; shift;;
    --no-allow-self-signed) ALLOW_SELF_SIGNED="0"; shift;;
    --interval-seconds) INTERVAL_SECONDS="$2"; shift 2;;
    --force-reenroll) FORCE_REENROLL="1"; shift;;
    *) echo "Unknown option: $1" >&2; exit 2;;
  esac
done
if [ "$(id -u)" -ne 0 ]; then echo "Run as root: sudo ./install-endpointops-standard-agent.sh" >&2; exit 1; fi

# Move an install from the pre-rename Workgroup paths to the Standard paths. The config holds the
# endpoint's identity and the privileged dir its secret-encryption key, so both are moved, not recreated.
migrate_pre_rename_path() {
  old="$1"; new="$2"
  [ -e "$old" ] || return 0
  if [ -e "$new" ]; then
    echo "WARNING: both $old and $new exist; leaving $old untouched." >&2
    return 0
  fi
  mkdir -p "$(dirname "$new")"
  mv "$old" "$new"
  echo "Migrated $old -> $new"
}
PRE_RENAME_PLIST="/Library/LaunchDaemons/com.endpointops.workgroup.agent.plist"
if [ -e "$PRE_RENAME_PLIST" ]; then
  launchctl bootout system/com.endpointops.workgroup.agent >/dev/null 2>&1 || true
  launchctl bootout system "$PRE_RENAME_PLIST" >/dev/null 2>&1 || true
  rm -f "$PRE_RENAME_PLIST"
fi
migrate_pre_rename_path /Library/Preferences/com.endpointops.workgroup.agent.json "$CONFIG_PATH"
migrate_pre_rename_path "/Library/Application Support/EndpointOpsWorkgroupPrivileged" "/Library/Application Support/EndpointOpsStandardPrivileged"
migrate_pre_rename_path /var/lib/endpointops-workgroup /var/lib/endpointops-standard
migrate_pre_rename_path /var/log/endpointops-workgroup-agent.log /var/log/endpointops-standard-agent.log
migrate_pre_rename_path /var/log/endpointops-workgroup-agent.err /var/log/endpointops-standard-agent.err
if [ -d "/Library/Application Support/EndpointOpsWorkgroup" ]; then
  # Moved whole: it can hold the broker's locally provisioned conform-policy-trust.json. The installed
  # agent is chflags uchg, which blocks the move until cleared; it is reapplied below.
  chflags -R nouchg "/Library/Application Support/EndpointOpsWorkgroup" 2>/dev/null || true
  migrate_pre_rename_path "/Library/Application Support/EndpointOpsWorkgroup" "$INSTALL_ROOT"
fi

# Resolve one interpreter and use it for the dependency install, the config helper and the
# LaunchDaemon's ProgramArguments. `cryptography` is required, so it must be installed for the
# interpreter that runs the agent. /usr/bin/python3 is preferred because a LaunchDaemon can rely on it
# at boot regardless of PATH or a Homebrew prefix; it is only a shim until the Command Line Tools are
# installed, which the import probe below detects.
AGENT_PY=""
for candidate in /usr/bin/python3 "$(command -v python3 2>/dev/null || true)" /opt/homebrew/bin/python3 /usr/local/bin/python3; do
  if [ -n "$candidate" ] && [ -x "$candidate" ] && "$candidate" -c 'import sys, json, ssl' >/dev/null 2>&1; then
    AGENT_PY="$candidate"
    break
  fi
done
if [ -z "$AGENT_PY" ]; then
  echo "ERROR: no working python3 was found. /usr/bin/python3 exists on every Mac but only works once the Command Line Tools are installed -- run 'xcode-select --install', or install Python 3, then re-run this installer." >&2
  exit 1
fi
echo "Using interpreter: $AGENT_PY"

# Already enrolled: no enrolment token is needed, and re-running does not consume one.
ALREADY_ENROLLED=0
if [ "$FORCE_REENROLL" != "1" ] && [ -f "$CONFIG_PATH" ]; then
  if "$AGENT_PY" - "$CONFIG_PATH" <<'PYENROLLED' >/dev/null 2>&1
import json, sys
with open(sys.argv[1], 'r', encoding='utf-8') as fh: cfg = json.load(fh)
raise SystemExit(0 if (str(cfg.get('AgentId') or '').strip() and str(cfg.get('AgentSecretEnc') or cfg.get('AgentSecret') or '').strip()) else 1)
PYENROLLED
  then
    ALREADY_ENROLLED=1
    echo "This endpoint is already enrolled; keeping its existing identity (pass --force-reenroll to discard it and enrol again)."
  fi
fi

# Hidden interactive prompt, so the token stays out of argv and shell history.
if [ -z "$ENROLLMENT_TOKEN" ] && [ "$ALREADY_ENROLLED" -ne 1 ] && [ -t 0 ]; then
  printf "Enrollment token: " >&2
  IFS= read -r -s ENROLLMENT_TOKEN
  echo >&2
fi
# Unattended runs (MDM, scripts) have no terminal to prompt on, so they fail here with a clear message.
if [ -z "$SERVER_URL" ] && [ "$ALREADY_ENROLLED" -ne 1 ]; then echo "SERVER_URL is required (pass --server-url or set the SERVER_URL environment variable; there is no terminal to prompt on in an unattended run)." >&2; exit 1; fi
if [ -z "$ENROLLMENT_TOKEN" ] && [ "$ALREADY_ENROLLED" -ne 1 ]; then echo "ENROLLMENT_TOKEN is required for a new enrollment (pass --enrollment-token or set the ENROLLMENT_TOKEN environment variable; there is no terminal to prompt on in an unattended run). This endpoint has no existing AgentId/AgentSecret to keep." >&2; exit 1; fi
# `cryptography` is required: the agent encrypts AgentSecret and the client certificate's private key
# at rest with it, so a failure is reported. rumps + pyobjc are best-effort and only power the
# optional tray icon. pip runs through $AGENT_PY so packages land in the interpreter the agent uses.
PIP="$AGENT_PY -m pip"
if ! $PIP --version >/dev/null 2>&1; then
  if command -v pip3 >/dev/null 2>&1; then PIP="pip3"; else PIP=""; fi
fi
if [ -n "$PIP" ]; then
  if ! $PIP install cryptography >/dev/null 2>&1; then
    # Retry with --break-system-packages: a PEP 668 "externally managed environment" refusal is normal
    # for Apple's and Homebrew's python3. Not fatal; the import check below is authoritative.
    if ! $PIP install --break-system-packages cryptography >/dev/null 2>&1; then
      echo "WARNING: could not install the 'cryptography' package with '$PIP'. The agent needs it to encrypt its stored secrets and will refuse to run without it." >&2
    fi
  fi
  # Hash-locked with no unverified fallback: these install as root, and --require-hashes refuses the
  # whole resolution if any hash does not match. Without the tray icon the endpoint loses only a convenience.
  tray_reqs="$(dirname "$0")/requirements-tray.txt"
  if [ -f "$tray_reqs" ]; then
    if ! $PIP install --require-hashes -r "$tray_reqs" >/dev/null 2>&1; then
      echo "WARNING: could not install the hash-verified tray dependencies from $tray_reqs. The optional tray companion will not be available on this endpoint. NOT falling back to an unverified install -- re-run with a reachable index, or refresh the pinned versions if they have been yanked." >&2
    fi
  else
    echo "WARNING: $tray_reqs is missing from this package, so the optional tray companion was not installed. Not installing its dependencies unverified." >&2
  fi
else
  echo "WARNING: no pip was found for $AGENT_PY, so the required 'cryptography' package could not be installed. The agent needs it to encrypt its stored secrets." >&2
fi

# Authoritative check: however the package arrived, the interpreter that runs the agent must be able
# to import it, or the agent cannot handle its own secrets and the install must not report success.
if ! "$AGENT_PY" -c 'import cryptography' >/dev/null 2>&1; then
  echo "" >&2
  echo "ERROR: $AGENT_PY cannot import 'cryptography', which this agent requires to encrypt its" >&2
  echo "       stored secrets. It will refuse to run, so this install would leave the endpoint dead." >&2
  echo "       Install it for THAT interpreter and re-run:" >&2
  echo "         sudo $AGENT_PY -m pip install --break-system-packages cryptography" >&2
  echo "       Nothing has been scheduled; no LaunchDaemon was installed." >&2
  exit 1
fi
mkdir -p "$INSTALL_ROOT"
# Clear the immutable flag set by a previous install, or this cp fails with "Operation not permitted".
chflags nouchg "$INSTALL_ROOT/endpointops-standard-agent.py" 2>/dev/null || true
cp "$(dirname "$0")/endpointops-standard-agent.py" "$INSTALL_ROOT/endpointops-standard-agent.py"
chmod 755 "$INSTALL_ROOT/endpointops-standard-agent.py"
# Deploy the release's manifest+signature pair, if the package includes one, for the agent's startup self-check.
for ext in .manifest.json .manifest.sig; do
  src="$(dirname "$0")/endpointops-standard-agent.py$ext"
  if [ -f "$src" ]; then cp "$src" "$INSTALL_ROOT/endpointops-standard-agent.py$ext"; chmod 644 "$INSTALL_ROOT/endpointops-standard-agent.py$ext"; fi
done
# Make the installed script immutable; clearing it requires an explicit chflags nouchg.
chflags uchg "$INSTALL_ROOT/endpointops-standard-agent.py" 2>/dev/null || true
if [ -f "$(dirname "$0")/endpointops-tray-companion.py" ]; then cp "$(dirname "$0")/endpointops-tray-companion.py" "$INSTALL_ROOT/endpointops-tray-companion.py"; chmod 755 "$INSTALL_ROOT/endpointops-tray-companion.py"; fi
# The Conform broker's policy trust anchor, when the package carries one. Public
# keys only, but root-owned and not writable by anyone else: whoever can edit it
# chooses which signed policies this endpoint obeys.
if [ -f "$(dirname "$0")/conform-policy-trust.json" ]; then cp "$(dirname "$0")/conform-policy-trust.json" "$INSTALL_ROOT/conform-policy-trust.json"; chown root:wheel "$INSTALL_ROOT/conform-policy-trust.json"; chmod 644 "$INSTALL_ROOT/conform-policy-trust.json"; fi
if [ -f "$(dirname "$0")/EndpointOpsUserCompanion.py" ]; then cp "$(dirname "$0")/EndpointOpsUserCompanion.py" "$INSTALL_ROOT/EndpointOpsUserCompanion.py"; chmod 755 "$INSTALL_ROOT/EndpointOpsUserCompanion.py"; fi
if [ -f "$(dirname "$0")/EndpointOpsUserPrompt.py" ]; then cp "$(dirname "$0")/EndpointOpsUserPrompt.py" "$INSTALL_ROOT/EndpointOpsUserPrompt.py"; chmod 755 "$INSTALL_ROOT/EndpointOpsUserPrompt.py"; fi
# EndpointOps Conform's capability broker, staged when the package carries one. The agent
# re-verifies the binary before every invocation; the checks below stop a tampered or mismatched
# binary from being installed world-executable in the first place.
if [ -f "$(dirname "$0")/endpointops-broker" ]; then
  broker_src="$(dirname "$0")/endpointops-broker"
  broker_ok=1

  # Hash against the shipped manifest when there is one, to catch a corrupted or mismatched pair.
  broker_manifest="$broker_src.manifest.json"
  if [ -f "$broker_manifest" ]; then
    expected_sha="$(/usr/bin/python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("Sha256") or "").strip().lower())' "$broker_manifest" 2>/dev/null || true)"
    actual_sha="$(/usr/bin/shasum -a 256 "$broker_src" 2>/dev/null | awk '{print tolower($1)}')"
    if [ -n "$expected_sha" ] && [ "$expected_sha" != "$actual_sha" ]; then
      echo "ERROR: endpointops-broker does not match its manifest (manifest $expected_sha, file $actual_sha). Refusing to install it." >&2
      broker_ok=0
    fi
  else
    echo "WARNING: endpointops-broker ships without a .manifest.json, so its contents cannot be checked at install time. The agent still refuses to invoke a binary that fails codesign verification." >&2
  fi

  # Apply the agent's runtime codesign check before the file is made executable. An unsigned binary
  # only warns (a locally built dev broker is unsigned); a signed binary that fails verification is refused.
  if [ "$broker_ok" = "1" ] && [ -x /usr/bin/codesign ]; then
    if /usr/bin/codesign -dv "$broker_src" >/dev/null 2>&1; then
      if ! /usr/bin/codesign --verify --strict "$broker_src" >/dev/null 2>&1; then
        echo "ERROR: endpointops-broker is codesigned but fails verification. Refusing to install it." >&2
        broker_ok=0
      fi
    else
      echo "WARNING: endpointops-broker is not codesigned. The agent will refuse to invoke it once Conform is enabled." >&2
    fi
  fi

  if [ "$broker_ok" = "1" ]; then
    cp "$broker_src" "$INSTALL_ROOT/endpointops-broker"
    chmod 755 "$INSTALL_ROOT/endpointops-broker"
    # Deploy the manifest+signature pair alongside it, as for the agent script.
    for ext in .manifest.json .manifest.sig; do
      if [ -f "$broker_src$ext" ]; then
        cp "$broker_src$ext" "$INSTALL_ROOT/endpointops-broker$ext"
        chmod 644 "$INSTALL_ROOT/endpointops-broker$ext"
      fi
    done
  else
    echo "WARNING: endpointops-broker was NOT installed. Conform remediation will be unavailable on this endpoint until a verified broker is installed." >&2
  fi
fi
# Public codesign certificate (no private key) for reference and support bundles. The expected
# codesign Authority is pinned in agent-config.json (TrustedCodesignIdentities), so nothing is
# imported into a system trust store.
if [ -f "$(dirname "$0")/EndpointOpsCodeSigningMacOS.pem" ]; then
  cp "$(dirname "$0")/EndpointOpsCodeSigningMacOS.pem" "$INSTALL_ROOT/EndpointOpsCodeSigningMacOS.pem"
  chmod 644 "$INSTALL_ROOT/EndpointOpsCodeSigningMacOS.pem"
fi
# Stop any running agent before its config is rewritten: a run still in flight would write its
# stale in-memory copy of agent-config.json back over the installer's. Booted out by label and by
# path (the path form needs the plist to exist); nothing to unload is the normal case.
launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
launchctl bootout system "$PLIST_PATH" >/dev/null 2>&1 || true
launchctl bootout "system/$POLICY_CHECK_LABEL" >/dev/null 2>&1 || true
launchctl bootout system "$POLICY_CHECK_PLIST_PATH" >/dev/null 2>&1 || true
launchctl bootout "system/$TELEMETRY_LABEL" >/dev/null 2>&1 || true
launchctl bootout system "$TELEMETRY_PLIST_PATH" >/dev/null 2>&1 || true

# The enrollment token reaches the helper through the environment, not argv, which any local user
# can read (ps, /proc/<pid>/cmdline). stdin is taken by the helper's source.
EO_ENROLLMENT_TOKEN="$ENROLLMENT_TOKEN" "$AGENT_PY" - "$CONFIG_PATH" "$SERVER_URL" "$ALLOW_SELF_SIGNED" "$INTERVAL_SECONDS" "$(dirname "$0")/agent-config.json" "$FORCE_REENROLL" <<'PYAGENTCFG'
import json, os, pathlib, sys
path, server, allow, interval, package_path, force = sys.argv[1:7]
token = os.environ.get('EO_ENROLLMENT_TOKEN', '')
package={}
try:
    with open(package_path, 'r', encoding='utf-8') as fh: package=json.load(fh)
except Exception:
    package={}
# Read the existing config so a re-install keeps AgentId, AgentSecretEnc, the mTLS client
# certificate and key, AgentMtlsPort and LastAppliedPolicy instead of returning to the
# pre-enrolment state. Encrypted blobs are copied verbatim; their key lives at a fixed path this
# installer never touches.
existing={}
try:
    with open(path, 'r', encoding='utf-8') as fh: existing=json.load(fh)
except Exception:
    existing={}
if not isinstance(existing, dict): existing={}
force_reenroll = str(force or '').lower() in ('1','true','yes','y')
if force_reenroll: existing={}
def cfg_value(name, default=None):
    return existing.get(name, package.get(name, default))
agent_id = str(existing.get('AgentId') or '')
agent_secret_enc = str(existing.get('AgentSecretEnc') or '')
legacy_secret = str(existing.get('AgentSecret') or '')
enrolled = bool(agent_id) and bool(agent_secret_enc or legacy_secret)
p=pathlib.Path(path)
p.parent.mkdir(parents=True, exist_ok=True)
data={
    'ServerUrl':(server or existing.get('ServerUrl') or package.get('ServerUrl') or '').rstrip('/'),
    # Only carry a token when there is no identity to use instead, and never
    # leave a spent one behind next to a working identity.
    'EnrollmentToken':'' if enrolled else (token or package.get('EnrollmentToken') or ''),
    'AgentId':agent_id,
    'AllowSelfSignedCertificate':allow.lower() in ('1','true','yes','y') or bool(cfg_value('AllowSelfSignedCertificate', False)),
    # The package wins for the pin: it is minted from the server's live certificate, so a fresh
    # package after a certificate change must replace a stale stored pin. The trust fields below
    # prefer the stored value because the check-in trust sync refreshes them.
    'PinnedServerCertSha256':str(package.get('PinnedServerCertSha256') or existing.get('PinnedServerCertSha256') or ''),
    'CheckInIntervalMinutes':max(5,int(int(interval or '3600')/60)),
    'PolicyCheckIntervalMinutes':int(existing.get('PolicyCheckIntervalMinutes') or 10),
    'TelemetryIntervalMinutes':int(existing.get('TelemetryIntervalMinutes') or 1440),
    'AutoUpdate':bool(existing.get('AutoUpdate', True)),
    'RequireSignedAgentUpdates':bool(cfg_value('RequireSignedAgentUpdates', True)),
    'TrustedUpdateSigningKeyIds':cfg_value('TrustedUpdateSigningKeyIds', []),
    'TrustedUpdateSigningCertificates':cfg_value('TrustedUpdateSigningCertificates', []),
    'TrustedUpdateSigningCertificateFiles':cfg_value('TrustedUpdateSigningCertificateFiles', []),
    'UpdateSignatureAlgorithm':str(cfg_value('UpdateSignatureAlgorithm', 'rsa-pkcs1v15-sha256')),
    'UpdateSignatureCanonicalization':str(cfg_value('UpdateSignatureCanonicalization', 'json-sort-keys-no-whitespace-v1')),
    'RequireInstalledArtifactSignature':bool(cfg_value('RequireInstalledArtifactSignature', False)),
    'TrustedCodesignIdentities':cfg_value('TrustedCodesignIdentities', []),
    # Carried at install so the first self-update enforces the manifest freshness floor.
    'MaxManifestAgeDays':int(cfg_value('MaxManifestAgeDays', 0) or 0),
    'AgentPackageVersion':'26.12.21',
}
# Carried through untouched: the sealed values stay valid across a re-install.
for _carry in ('AgentSecretEnc','AgentSecret','ClientCertificatePem','ClientCertificatePrivateKeyEnc','ClientCertificatePrivateKeyPem','AgentMtlsPort','LastAppliedPolicy'):
    if _carry in existing: data[_carry]=existing[_carry]
if not data['ServerUrl']:
    raise SystemExit('ServerUrl is required.')
if not data['EnrollmentToken'] and not enrolled:
    raise SystemExit('EnrollmentToken is required for a new enrollment. No existing AgentId/AgentSecret was found to keep.')
# Created 0600 so the file never exists with looser permissions.
fd=os.open(str(p), os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
try:
    os.write(fd, (json.dumps(data, indent=2)+'\n').encode('utf-8'))
finally:
    os.close(fd)
os.chmod(str(p), 0o600)
PYAGENTCFG
chmod 600 "$CONFIG_PATH"
# Three independent LaunchDaemons (checkin, policy-check, telemetry), each a short-lived invocation of
# the same script with a different --mode, so a slow check-in never delays policy checks.
cat > "$PLIST_PATH" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>$AGENT_PY</string><string>$INSTALL_ROOT/endpointops-standard-agent.py</string><string>$CONFIG_PATH</string><string>--mode</string><string>checkin</string></array>
  <key>StartInterval</key><integer>$INTERVAL_SECONDS</integer>
  <key>RunAtLoad</key><true/>
  <key>StandardOutPath</key><string>/var/log/endpointops-standard-agent.log</string>
  <key>StandardErrorPath</key><string>/var/log/endpointops-standard-agent.err</string>
</dict></plist>
PLIST
chmod 644 "$PLIST_PATH"
cat > "$POLICY_CHECK_PLIST_PATH" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$POLICY_CHECK_LABEL</string>
  <key>ProgramArguments</key><array><string>$AGENT_PY</string><string>$INSTALL_ROOT/endpointops-standard-agent.py</string><string>$CONFIG_PATH</string><string>--mode</string><string>policy-check</string></array>
  <key>StartInterval</key><integer>600</integer>
  <key>RunAtLoad</key><true/>
  <key>StandardOutPath</key><string>/var/log/endpointops-standard-agent-policy-check.log</string>
  <key>StandardErrorPath</key><string>/var/log/endpointops-standard-agent-policy-check.err</string>
</dict></plist>
PLIST
chmod 644 "$POLICY_CHECK_PLIST_PATH"
cat > "$TELEMETRY_PLIST_PATH" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$TELEMETRY_LABEL</string>
  <key>ProgramArguments</key><array><string>$AGENT_PY</string><string>$INSTALL_ROOT/endpointops-standard-agent.py</string><string>$CONFIG_PATH</string><string>--mode</string><string>telemetry</string></array>
  <key>StartInterval</key><integer>86400</integer>
  <key>RunAtLoad</key><true/>
  <key>StandardOutPath</key><string>/var/log/endpointops-standard-agent-telemetry.log</string>
  <key>StandardErrorPath</key><string>/var/log/endpointops-standard-agent-telemetry.err</string>
</dict></plist>
PLIST
chmod 644 "$TELEMETRY_PLIST_PATH"
# Boot out again to cover the plist just replaced: bootstrap refuses a label that is still loaded.
launchctl bootout system "$PLIST_PATH" >/dev/null 2>&1 || true
launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
launchctl bootout system "$POLICY_CHECK_PLIST_PATH" >/dev/null 2>&1 || true
launchctl bootout "system/$POLICY_CHECK_LABEL" >/dev/null 2>&1 || true
launchctl bootout system "$TELEMETRY_PLIST_PATH" >/dev/null 2>&1 || true
launchctl bootout "system/$TELEMETRY_LABEL" >/dev/null 2>&1 || true
launchctl bootstrap system "$PLIST_PATH"
launchctl bootstrap system "$POLICY_CHECK_PLIST_PATH"
launchctl bootstrap system "$TELEMETRY_PLIST_PATH"
launchctl kickstart -k "system/$LABEL" >/dev/null 2>&1 || true
launchctl kickstart -k "system/$POLICY_CHECK_LABEL" >/dev/null 2>&1 || true
launchctl kickstart -k "system/$TELEMETRY_LABEL" >/dev/null 2>&1 || true

# The first run proves the install: it enrols this endpoint and performs the first check-in. launchd
# is asynchronous, so the end state is polled. The failure shape is an AgentId/AgentSecret still
# empty with the one-time token still present.
ENROL_DETAIL=""
ENROL_RC=1
WAITED=0
while [ "$WAITED" -lt 120 ]; do
  ENROL_RC=0
  ENROL_DETAIL="$("$AGENT_PY" - "$CONFIG_PATH" 2>&1 <<'PYENROLCHECK'
import json, sys
try:
    with open(sys.argv[1], 'r', encoding='utf-8') as fh: cfg = json.load(fh)
except Exception as exc:
    raise SystemExit(f'{sys.argv[1]} could not be read or parsed after install: {exc}')
if not str(cfg.get('AgentId') or '').strip():
    raise SystemExit('no AgentId was written, so the server never issued this endpoint an identity')
if not str(cfg.get('AgentSecretEnc') or '').strip():
    raise SystemExit('no encrypted AgentSecret was written, so the endpoint cannot authenticate its next check-in')
if str(cfg.get('EnrollmentToken') or '').strip():
    raise SystemExit('the one-time EnrollmentToken was not cleared, so enrolment did not complete')
print(json.dumps({'AgentId': cfg.get('AgentId'), 'ServerUrl': cfg.get('ServerUrl'), 'Version': cfg.get('AgentPackageVersion')}))
PYENROLCHECK
)" || ENROL_RC=$?
  [ "$ENROL_RC" -eq 0 ] && break
  # A non-running job with a non-zero launchd exit code has finished and failed, so stop waiting.
  # "(never exited)" and a running job are not failures and the poll continues.
  AGENT_PRINT="$(launchctl print "system/$LABEL" 2>/dev/null || true)"
  AGENT_STATE="$(printf '%s\n' "$AGENT_PRINT" | sed -n 's/^[[:space:]]*state = \(.*\)$/\1/p' | head -n 1)"
  AGENT_EXIT="$(printf '%s\n' "$AGENT_PRINT" | sed -n 's/^[[:space:]]*last exit \(code\|status\) = \(-\{0,1\}[0-9][0-9]*\)[[:space:]]*$/\2/p' | head -n 1)"
  if [ -n "$AGENT_EXIT" ] && [ "$AGENT_EXIT" != "0" ] && [ "$AGENT_STATE" != "running" ]; then
    ENROL_DETAIL="$ENROL_DETAIL (the agent's first run already ended with launchd exit code $AGENT_EXIT)"
    break
  fi
  sleep 3
  WAITED=$((WAITED + 3))
done

if [ "$ENROL_RC" -ne 0 ]; then
  {
    echo ""
    echo "EndpointOps: INSTALL INCOMPLETE -- the agent is installed but this endpoint is not enrolled."
    echo "  Reason after waiting ${WAITED}s: $ENROL_DETAIL"
    echo ""
    echo "  Files are in place ($INSTALL_ROOT, $CONFIG_PATH) and the LaunchDaemon is loaded, so a"
    echo "  transient failure will retry on its own -- but nothing has checked in yet."
    echo ""
    echo "  The agent's own last output (/var/log/endpointops-standard-agent.err):"
    if [ -f /var/log/endpointops-standard-agent.err ]; then
      tail -n 25 /var/log/endpointops-standard-agent.err | sed 's/^/    /'
    else
      echo "    (no error log yet -- the agent may not have been started at all; check: sudo launchctl print system/$LABEL)"
    fi
    echo ""
    echo "  Most likely causes, in the order worth checking:"
    echo "    1. $SERVER_URL is not reachable from this endpoint (firewall, wrong port, server down)."
    echo "    2. The enrollment token has expired or is already used up -- generate a fresh"
    echo "       package from Core > Deploy Agents."
    echo "    3. The server's certificate has changed since the package was generated, so the"
    echo "       pinned fingerprint no longer matches. A fresh package carries the current pin."
    echo "    4. $AGENT_PY cannot run the agent (try it by hand:"
    echo "       sudo $AGENT_PY \"$INSTALL_ROOT/endpointops-standard-agent.py\" \"$CONFIG_PATH\")."
    echo ""
    echo "  Retry after fixing: sudo launchctl kickstart -k system/$LABEL"
  } >&2
  exit 1
fi

echo "EndpointOps macOS Standard Agent installed and enrolled."
echo "  Agent script:  $INSTALL_ROOT/endpointops-standard-agent.py"
echo "  Config:        $CONFIG_PATH (0600)"
echo "  Interpreter:   $AGENT_PY"
echo "  Enrolled as:   $(printf '%s' "$ENROL_DETAIL" | "$AGENT_PY" -c 'import json,sys; print(json.load(sys.stdin)["AgentId"])')"
echo "  Server:        $(printf '%s' "$ENROL_DETAIL" | "$AGENT_PY" -c 'import json,sys; print(json.load(sys.stdin)["ServerUrl"])')"
echo "  Agent version: $(printf '%s' "$ENROL_DETAIL" | "$AGENT_PY" -c 'import json,sys; print(json.load(sys.stdin)["Version"])')"
echo "  Schedule:      LaunchDaemon $LABEL, StartInterval ${INTERVAL_SECONDS}s, RunAtLoad"
echo "  Logs:          /var/log/endpointops-standard-agent.log (+ .err)"
echo "First check-in completed. This endpoint should now be visible in Core > Endpoints."
