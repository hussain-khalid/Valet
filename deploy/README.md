# Container Sidecar Deployment (Isolated Mode)

This setup runs `valetd` and the coding agent in separate containers connected by an `internal: true` Docker network. The agent container has **no route to the internet** and **no access to the vault volume or Valet's `/proc`**.

> [!NOTE]
> The `agent` service in [docker-compose.yml](docker-compose.yml) uses `python:3.12-slim` as a minimal placeholder. For real coding-agent use, build your own hardened agent image from a minimal base (non-root user, no `curl`/`sudo`/setuid binaries, only your agent CLI and language runtimes installed) and point `services.agent.image` at it.

## 1. Create the Vault Passphrase Secret

In container mode, `valetd` reads the encrypted-vault passphrase from a Docker secret mounted **only** in the `valet` container at `/run/secrets/vault_passphrase` (`0400`, owned by `valet` `10001:10001`). Create the secret file before starting:

```bash
cp deploy/secrets/vault_passphrase.example deploy/secrets/vault_passphrase
# Edit deploy/secrets/vault_passphrase with a strong passphrase
sudo chown 10001:10001 deploy/secrets/vault_passphrase
sudo chmod 0400 deploy/secrets/vault_passphrase
```

> [!IMPORTANT]
> Outside Docker Swarm, Compose ignores `uid`, `gid`, and `mode` on file-backed
> secrets and bind-mounts the host file as-is. The host file must therefore be
> owned by `10001:10001` (`valet`) with mode `0400` so the non-root `valet`
> container can read it on Linux. Keep it out of version control; read or edit
> it later with `sudo`.

## 2. Start the Stack

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

`valet` runs `valetd` as non-root `10001:10001` with `container_mode: true`, writes the per-session `X-Broker-Token` to `/run/valet/session.token`, and keeps the vault and audit log on the private `valet_vault` volume. `agent` runs as a distinct UID/GID (`65532:65532`).

## 3. Add Secrets (Human-Only)

Never paste secrets into the agent chat or environment variables. Add them directly in the `valet` container from a human terminal:

```bash
docker compose -f deploy/docker-compose.yml exec valet valet admin add anthropic
docker compose -f deploy/docker-compose.yml exec valet valet admin add github
```

## 4. SDK Base-URL Setup & Telemetry

- **Default (brokered model API):** [policy.container.yaml](policy.container.yaml) includes `anthropic` and `openai` aliases. Point your agent's SDK at Valet with a dummy key and the session token:
  ```bash
  export ANTHROPIC_BASE_URL="http://valet:8443/anthropic"
  export ANTHROPIC_API_KEY="dummy-key-replaced-by-valet"
  ```
- **Alternative (allowlist egress proxy):** If your agent cannot override its model base URL, add a small allowlist HTTP/TLS proxy container (e.g., Squid/Envoy) on `valet_internal` + `egress` that permits **only** your model provider's domain.
- **Telemetry:** Because `valet_internal` has `internal: true`, agent telemetry endpoints will be blocked at the network layer. Disable telemetry in the agent container environment (already set in `docker-compose.yml`: `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_TELEMETRY=1`, `DO_NOT_TRACK=1`).

## 5. Attach a Terminal or IDE

```bash
docker compose -f deploy/docker-compose.yml exec agent bash
```

Or attach VS Code / Cursor Dev Containers to the `agent` service.

## 6. Verify Isolation & Long Streamed Responses

Run the automated isolation checks:

```bash
./deploy/verify_isolation.sh
```

Test a long streamed response through the proxy from the `agent` container:

```bash
docker compose -f deploy/docker-compose.yml exec -T agent python3 -c "
import urllib.request
token = open('/run/valet/session.token').read().strip()
req = urllib.request.Request('http://valet:8443/anthropic/v1/messages', headers={'X-Broker-Token': token})
# Verify streaming chunks arrive without buffering
"
```
