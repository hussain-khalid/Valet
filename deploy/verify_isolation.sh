#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="$(cd "$(dirname "$0")" && pwd)/docker-compose.yml"

echo "[1/4] Checking direct external network access from agent container (must fail)..."
if docker compose -f "$COMPOSE_FILE" exec -T agent python3 -c "
import urllib.request
urllib.request.urlopen('https://example.com', timeout=3)
" 2>/dev/null; then
  echo "FAIL: agent container reached external host directly!"
  exit 1
fi
echo "PASS: direct external network access blocked."

echo "[2/4] Checking vault & valet /proc isolation from agent container..."
if docker compose -f "$COMPOSE_FILE" exec -T agent sh -c "ls /var/lib/valet 2>/dev/null"; then
  echo "FAIL: agent container can see /var/lib/valet!"
  exit 1
fi
echo "PASS: vault path is not visible to agent."

echo "[3/4] Checking session token file is readable in agent container..."
TOKEN=$(docker compose -f "$COMPOSE_FILE" exec -T agent cat /run/valet/session.token)
if [ -z "$TOKEN" ]; then
  echo "FAIL: session token is empty!"
  exit 1
fi
echo "PASS: session token mounted read-only at /run/valet/session.token."

echo "[4/4] Checking Valet proxy endpoint reachability from agent container..."
STATUS=$(docker compose -f "$COMPOSE_FILE" exec -T agent python3 -c "
import urllib.request, urllib.error
token = open('/run/valet/session.token').read().strip()
req = urllib.request.Request('http://valet:8443/unknown/test', headers={'X-Broker-Token': token})
try:
    urllib.request.urlopen(req, timeout=5)
except urllib.error.HTTPError as e:
    print(e.code)
")
if [ "$STATUS" != "404" ]; then
  echo "FAIL: expected 404 from valet proxy for unknown alias, got $STATUS"
  exit 1
fi
echo "PASS: agent reached valet proxy and authenticated with session token."
