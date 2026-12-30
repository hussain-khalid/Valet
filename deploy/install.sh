#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

DRY_RUN=0
AGENT_USER="${VALET_AGENT_USER:-}"
PASSPHRASE_FILE="/etc/valet/vault_passphrase"
CONFIG_FILE="/etc/valet/daemon.yaml"
POLICY_FILE="/etc/valet/policy.yaml"
VAULT_PATH="/var/lib/valet/valet/vault.enc"

usage() {
  cat <<'EOF'
Usage: deploy/install.sh [--dry-run] [--agent-user USER]

Installs valet/valetd, systemd units, tmpfiles.d entry, config, policy and
generated vault passphrase for isolated host mode. Existing vault, passphrase,
daemon config, and policy files are never overwritten.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --agent-user)
      if [ "$#" -lt 2 ]; then
        echo "Error: --agent-user requires a username" >&2
        exit 1
      fi
      AGENT_USER="$2"
      shift 2
      ;;
    --agent-user=*)
      AGENT_USER="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

run_cmd() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

OS="$(uname -s)"
if [ "$OS" = "Linux" ]; then
  if ! getent group valet >/dev/null 2>&1; then
    run_cmd groupadd --system valet
  fi
  if ! id -u valet >/dev/null 2>&1; then
    run_cmd useradd --system --gid valet --home-dir /var/lib/valet \
      --shell /usr/sbin/nologin valet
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

if [ "$OS" = "Linux" ]; then
  if [ -n "$AGENT_USER" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[dry-run] usermod -a -G valet-agent $AGENT_USER"
    else
      if ! id -u "$AGENT_USER" >/dev/null 2>&1; then
        echo "Error: agent user '$AGENT_USER' does not exist" >&2
        exit 1
      fi
      usermod -a -G valet-agent "$AGENT_USER"
    fi
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] install -d -o root -g valet -m 0755 /etc/valet"
    echo "[dry-run] install -d -o valet -g valet -m 0700 /var/lib/valet"
  else
    install -d -o root -g "$SERVICE_GROUP" -m 0755 /etc/valet
    install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0700 /var/lib/valet
  fi

  # systemd-tmpfiles recreates /run/valet with the correct owner/mode on every boot.
  echo "Installing tmpfiles entry: d /run/valet 2750 valet valet-agent -"
  run_cmd install -d -m 0755 /etc/tmpfiles.d
  run_cmd install -m 0644 "$SCRIPT_DIR/tmpfiles.d/valet.conf" \
    /etc/tmpfiles.d/valet.conf
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] systemd-tmpfiles --create /etc/tmpfiles.d/valet.conf"
  elif command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create /etc/tmpfiles.d/valet.conf
  else
    mkdir -p /run/valet
    chown "$SERVICE_USER:valet-agent" /run/valet
    chmod 02750 /run/valet
  fi

  # Install valet/valetd into a dedicated venv so systemd has stable binaries.
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] create /opt/valet/venv and install deploy/requirements.txt"
    echo "[dry-run] copy src/valet to /opt/valet/lib/valet"
    echo "[dry-run] install /usr/local/bin/valetd and /usr/local/bin/valet"
  else
    if ! command -v python3 >/dev/null 2>&1; then
      echo "Error: python3 is required" >&2
      exit 1
    fi
    install -d -m 0755 /opt/valet /opt/valet/lib
    if [ ! -x /opt/valet/venv/bin/python ]; then
      python3 -m venv /opt/valet/venv
    fi
    if ! /opt/valet/venv/bin/python -c \
      'import cryptography, httpx, keyring, pydantic, starlette, typer, uvicorn, yaml' \
      >/dev/null 2>&1; then
      if ! /opt/valet/venv/bin/python -m pip --version >/dev/null 2>&1; then
        echo "Error: pip is missing in /opt/valet/venv (install python3-venv)" >&2
        exit 1
      fi
      /opt/valet/venv/bin/python -m pip install --disable-pip-version-check \
        --require-hashes -r "$SCRIPT_DIR/requirements.txt"
    fi
    rm -rf /opt/valet/lib/valet
    cp -R "$REPO_ROOT/src/valet" /opt/valet/lib/valet
    chmod -R a+rX /opt/valet/lib
    cat > /usr/local/bin/valetd <<'EOF'
#!/bin/sh
PYTHONPATH=/opt/valet/lib exec /opt/valet/venv/bin/python -m valet.daemon "$@"
EOF
    cat > /usr/local/bin/valet <<'EOF'
#!/bin/sh
PYTHONPATH=/opt/valet/lib exec /opt/valet/venv/bin/python -m valet.cli "$@"
EOF
    chmod 0755 /usr/local/bin/valetd /usr/local/bin/valet
    echo "Installed /usr/local/bin/valetd and /usr/local/bin/valet."
  fi

  if [ -e "$PASSPHRASE_FILE" ]; then
    echo "Keeping existing passphrase file $PASSPHRASE_FILE (not overwritten)."
  elif [ -e "$VAULT_PATH" ]; then
    echo "Error: existing vault $VAULT_PATH found but $PASSPHRASE_FILE is missing;" \
      "refusing to generate a new passphrase for an existing vault." >&2
    exit 1
  elif [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] generate random vault passphrase in $PASSPHRASE_FILE (0400 valet:valet) if missing"
  else
    pass_tmp="$(mktemp)"
    trap 'rm -f "$pass_tmp"' EXIT
    python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$pass_tmp"
    install -m 0400 -o "$SERVICE_USER" -g "$SERVICE_GROUP" "$pass_tmp" "$PASSPHRASE_FILE"
    rm -f "$pass_tmp"
    trap - EXIT
    echo "Generated vault passphrase file $PASSPHRASE_FILE (0400 $SERVICE_USER:$SERVICE_GROUP)."
  fi

  if [ -e "$CONFIG_FILE" ]; then
    echo "Keeping existing daemon config $CONFIG_FILE (not overwritten)."
  elif [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] create $CONFIG_FILE (isolated mode, systemd socket, allowed_gids=[valet-agent], vault_passphrase_file=$PASSPHRASE_FILE)"
  else
    AGENT_GID="$(getent group valet-agent | cut -d: -f3)"
    cfg_tmp="$(mktemp)"
    trap 'rm -f "$cfg_tmp"' EXIT
    cat > "$cfg_tmp" <<EOF
version: 1
mode: isolated
strict: true
socket_path: /run/valet/valet.sock
allowed_gids: [$AGENT_GID]
policy_path: $POLICY_FILE
token_file: /run/valet/session.token
audit_log: /var/lib/valet/audit.jsonl
vault_passphrase_file: $PASSPHRASE_FILE
EOF
    install -m 0644 -o root -g root "$cfg_tmp" "$CONFIG_FILE"
    rm -f "$cfg_tmp"
    trap - EXIT
    echo "Installed default daemon config $CONFIG_FILE (allowed_gids=[$AGENT_GID] valet-agent)."
  fi

  if [ -e "$POLICY_FILE" ]; then
    echo "Keeping existing policy $POLICY_FILE (not overwritten)."
  else
    run_cmd install -m 0644 -o root -g root \
      "$SCRIPT_DIR/policy.host.yaml" "$POLICY_FILE"
  fi

  run_cmd install -m 0644 -o root -g root \
    "$SCRIPT_DIR/systemd/valetd.service" /etc/systemd/system/valetd.service
  run_cmd install -m 0644 -o root -g root \
    "$SCRIPT_DIR/systemd/valetd.socket" /etc/systemd/system/valetd.socket

  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] systemctl daemon-reload"
    echo "[dry-run] systemctl enable valetd.socket valetd.service"
    echo "[dry-run] systemctl start valetd.socket"
    echo "[dry-run] systemctl restart valetd.service"
  elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable valetd.socket valetd.service
    systemctl start valetd.socket
    systemctl restart valetd.service
    systemctl --no-pager --full status valetd.socket valetd.service || true
  else
    echo "systemd is not running; units installed. Enable with:"
    echo "  systemctl daemon-reload && systemctl enable --now valetd.socket valetd.service"
  fi

  echo "Valet host installation complete for $SERVICE_USER."
  exit 0
fi

# macOS launchd directory preparation (units are installed per deploy/install.md).
run_cmd mkdir -p /etc/valet /var/lib/valet /run/valet
run_cmd chown "root:$SERVICE_GROUP" /etc/valet
run_cmd chmod 0755 /etc/valet
run_cmd chown "$SERVICE_USER:$SERVICE_GROUP" /var/lib/valet /run/valet
run_cmd chmod 0700 /var/lib/valet
run_cmd chmod 02750 /run/valet

echo "Valet host directories prepared for $SERVICE_USER."
