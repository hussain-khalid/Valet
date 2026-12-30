#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_FILE="$SCRIPT_DIR/docker-compose.yml"

echo "Starting zero-key demo stack..."
docker compose -f "$COMPOSE_FILE" up -d --build

echo "Waiting for Valet session token and proxy port..."
ready=0
for _ in $(seq 1 50); do
  if docker compose -f "$COMPOSE_FILE" exec -T agent python3 -c "
import socket
from pathlib import Path
assert Path('/run/valet/session.token').stat().st_size > 0
with socket.create_connection(('valet', 8443), timeout=1):
    pass
" 2>/dev/null; then
    ready=1
    break
  fi
  sleep 0.2
done

if [ "$ready" -ne 1 ]; then
  echo "FAIL: valet proxy or session token did not become ready" >&2
  exit 1
fi

set +e
docker compose -f "$COMPOSE_FILE" exec -T agent python3 /demo/agent_checks.py
CHECK_STATUS=$?
set -e

echo ""
echo "=== Audit Log Entries (/var/lib/valet/audit.jsonl) ==="
docker compose -f "$COMPOSE_FILE" exec -T valet cat /var/lib/valet/audit.jsonl

exit "$CHECK_STATUS"
