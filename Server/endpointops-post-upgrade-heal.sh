#!/usr/bin/env bash
# endpointops-post-upgrade-heal.sh: finishes, as root and from the NEW tree, the steps an older updater could not run.
#
# A toolkit update runs the updater that is already installed, so a server upgraded from an older release never runs the new
# updater's own steps (the allowlist merge, enabling the timers a release adds). The web service unit asks systemd to run this
# script a short time after every service start. Every step is additive and idempotent, so on an up-to-date server it changes
# nothing. Run as root: sudo bash /opt/endpointops-app/Server/endpointops-post-upgrade-heal.sh
set -uo pipefail

APP_ROOT="${APP_ROOT:-/opt/endpointops-app}"
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "This script changes root-owned files and units. Run it as root:  sudo bash $0" >&2
  exit 1
fi

if [[ -f "$APP_ROOT/Server/merge-operation-allowlist.sh" && -f /etc/endpointops-privileged/operation-allowlist.json ]]; then
  bash "$APP_ROOT/Server/merge-operation-allowlist.sh" \
    || echo "WARNING: the operation allowlist was not updated. Run: sudo bash $APP_ROOT/Server/merge-operation-allowlist.sh" >&2
fi

for timer in endpointops-vuln-kb-sync endpointops-vulnerability-scan endpointops-conform-license-poll endpointops-conform-ticket-refresh; do
  if [[ -f "/etc/systemd/system/$timer.timer" ]] && ! systemctl is-enabled --quiet "$timer.timer" 2>/dev/null; then
    systemctl enable --now "$timer.timer" >/dev/null 2>&1 \
      || echo "WARNING: $timer.timer could not be enabled. Run: sudo systemctl enable --now $timer.timer" >&2
  fi
done
exit 0
