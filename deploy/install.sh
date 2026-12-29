#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=0
if [ "${1:-}" = "--dry-run" ]; then
  DRY_RUN=1
fi

run_cmd() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

OS="$(uname -s)"
if [ "$OS" = "Linux" ]; then
  if ! id -u valet >/dev/null 2>&1; then
    run_cmd useradd --system --home-dir /var/lib/valet --shell /usr/sbin/nologin valet
  fi
  if ! getent group valet-agent >/dev/null 2>&1; then
    run_cmd groupadd --system valet-agent
  fi
  SERVICE_USER="valet"
  SERVICE_GROUP="valet"
elif [ "$OS" = "Darwin" ]; then
  SERVICE_USER="_valet"
  SERVICE_GROUP="_valet"
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] create macOS service user _valet via dscl (if missing)"
  fi
else
  echo "Unsupported OS: $OS" >&2
  exit 1
fi

run_cmd mkdir -p /etc/valet /var/lib/valet /run/valet
run_cmd chown "root:$SERVICE_GROUP" /etc/valet
run_cmd chmod 0755 /etc/valet
run_cmd chown "$SERVICE_USER:$SERVICE_GROUP" /var/lib/valet
if [ "$OS" = "Linux" ]; then
  run_cmd chown "$SERVICE_USER:valet-agent" /run/valet
else
  run_cmd chown "$SERVICE_USER:$SERVICE_GROUP" /run/valet
fi
run_cmd chmod 0700 /var/lib/valet
run_cmd chmod 02750 /run/valet

echo "Valet host directories prepared for $SERVICE_USER."
