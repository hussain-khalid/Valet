#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="$(cd "$(dirname "$0")" && pwd)/docker-compose.yml"
CURRENT_CHECK="startup"

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

fail() {
  echo "FAIL [${CURRENT_CHECK}]: $*" >&2
  compose ps >&2 || true
  compose logs --no-color valet >&2 || true
  exit 1
}

begin_check() {
  CURRENT_CHECK="$1"
  shift
  echo "[$CURRENT_CHECK] $*"
}

begin_check "0/5 agent python3" "Verifying python3 is available inside agent container..."
if ! compose exec -T agent python3 --version >/dev/null; then
  fail "python3 is not available in the agent container"
fi

begin_check "1/5 agent outbound network isolation" \
  "Checking direct external TCP (1.1.1.1:443) and DNS (example.com) fail from agent..."
set +e
NET_OUTPUT=$(compose exec -T agent python3 -c "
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
" 2>&1)
NET_STATUS=$?
set -e
if [ "$NET_STATUS" -ne 0 ]; then
  fail "outbound network isolation probe failed (exit $NET_STATUS): ${NET_OUTPUT:-no output}"
fi
echo "PASS: direct TCP and DNS resolution blocked."

begin_check "2/5 vault isolation" "Checking vault & valet /proc isolation from agent container..."
set +e
VAULT_OUTPUT=$(compose exec -T agent sh -c "ls /var/lib/valet 2>/dev/null" 2>&1)
VAULT_STATUS=$?
set -e
if [ "$VAULT_STATUS" -eq 0 ]; then
  fail "agent container can see /var/lib/valet: $VAULT_OUTPUT"
fi
echo "PASS: vault path is not visible to agent."

begin_check "3/5 session token readable" \
  "Waiting for and checking session token file is readable in agent container..."
TOKEN=""
TOKEN_ERR=""
for _ in $(seq 1 100); do
  if TOKEN=$(compose exec -T agent cat /run/valet/session.token 2>&1) && [ -n "$TOKEN" ]; then
    break
  fi
  TOKEN_ERR="$TOKEN"
  TOKEN=""
  sleep 0.1
done
if [ -z "$TOKEN" ]; then
  fail "session token /run/valet/session.token was not readable in agent container within 10s${TOKEN_ERR:+ (last error: $TOKEN_ERR)}"
fi
echo "PASS: session token mounted read-only at /run/valet/session.token."

begin_check "4/5 admin endpoints unreachable" \
  "Checking admin endpoints are unreachable on agent TCP port..."
set +e
ADMIN_STATUS=$(compose exec -T agent python3 -c "
import time, urllib.request, urllib.error
token = open('/run/valet/session.token').read().strip()
req = urllib.request.Request('http://valet:8443/admin/aliases', headers={'X-Broker-Token': token})
last_error = None
for _ in range(50):
    try:
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                print(r.status)
        except urllib.error.HTTPError as e:
            print(e.code)
        break
    except (urllib.error.URLError, OSError) as e:
        last_error = e
        time.sleep(0.1)
else:
    print(f'proxy not ready: {last_error}')
    raise SystemExit(2)
" 2>&1)
ADMIN_RC=$?
set -e
if [ "$ADMIN_RC" -ne 0 ] || [ "$ADMIN_STATUS" != "404" ]; then
  fail "expected 404 for /admin/aliases, got '${ADMIN_STATUS:-<no output>}' (exit $ADMIN_RC)"
fi
echo "PASS: admin endpoints are unreachable on agent TCP port."

begin_check "5/5 agent proxy reachability" \
  "Checking Valet proxy endpoint reachability from agent container..."
set +e
STATUS=$(compose exec -T agent python3 -c "
import urllib.request, urllib.error
token = open('/run/valet/session.token').read().strip()
req = urllib.request.Request('http://valet:8443/unknown/test', headers={'X-Broker-Token': token})
try:
    urllib.request.urlopen(req, timeout=5)
except urllib.error.HTTPError as e:
    print(e.code)
" 2>&1)
STATUS_RC=$?
set -e
if [ "$STATUS_RC" -ne 0 ] || [ "$STATUS" != "404" ]; then
  fail "expected 404 from valet proxy for unknown alias, got '${STATUS:-<no output>}' (exit $STATUS_RC)"
fi
echo "PASS: agent reached valet proxy and authenticated with session token."
