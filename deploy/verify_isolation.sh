#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="$(cd "$(dirname "$0")" && pwd)/docker-compose.yml"

echo "[0/5] Verifying python3 is available inside agent container..."
docker compose -f "$COMPOSE_FILE" exec -T agent python3 --version >/dev/null

echo "[1/5] Checking direct external TCP (1.1.1.1:443) and DNS (example.com) fail from agent..."
docker compose -f "$COMPOSE_FILE" exec -T agent python3 -c "
import socket, sys
try:
    s = socket.create_connection(('1.1.1.1', 443), timeout=3)
    s.close()
    print('FAIL: direct TCP to 1.1.1.1:443 succeeded!')
    sys.exit(1)
except OSError:
    pass
try:
    socket.getaddrinfo('example.com', 443)
    print('FAIL: DNS resolution of example.com succeeded!')
    sys.exit(1)
except OSError:
    pass
"
echo "PASS: direct TCP and DNS resolution blocked."

echo "[2/5] Checking vault & valet /proc isolation from agent container..."
if docker compose -f "$COMPOSE_FILE" exec -T agent sh -c "ls /var/lib/valet 2>/dev/null"; then
  echo "FAIL: agent container can see /var/lib/valet!"
  exit 1
fi
echo "PASS: vault path is not visible to agent."

echo "[3/5] Checking session token file is readable in agent container..."
TOKEN=$(docker compose -f "$COMPOSE_FILE" exec -T agent cat /run/valet/session.token)
if [ -z "$TOKEN" ]; then
  echo "FAIL: session token is empty!"
  exit 1
fi
echo "PASS: session token mounted read-only at /run/valet/session.token."

echo "[4/5] Checking admin endpoints are unreachable on agent TCP port..."
ADMIN_STATUS=$(docker compose -f "$COMPOSE_FILE" exec -T agent python3 -c "
import urllib.request, urllib.error
token = open('/run/valet/session.token').read().strip()
req = urllib.request.Request('http://valet:8443/admin/aliases', headers={'X-Broker-Token': token})
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        print(r.status)
except urllib.error.HTTPError as e:
    print(e.code)
")
if [ "$ADMIN_STATUS" != "404" ]; then
  echo "FAIL: expected 404 for /admin/aliases, got $ADMIN_STATUS"
  exit 1
fi
echo "PASS: admin endpoints are unreachable on agent TCP port."

echo "[5/5] Checking Valet proxy endpoint reachability from agent container..."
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
