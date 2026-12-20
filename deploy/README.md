# Container Sidecar Deployment (Isolated Mode)

This setup runs `valetd` and the coding agent in separate containers connected by an `internal: true` Docker network. The agent container has **no route to the internet** and **no access to the vault volume or Valet's `/proc`**.

## 1. Start the Stack

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

`valet` runs `valetd` as non-root user `10001:10001` with `container_mode: true`, writes the per-session `X-Broker-Token` to `/run/valet/session.token` (shared read-only with `agent`), and keeps the vault and audit log on the private `valet_vault` volume.

## 2. Add Secrets (Human-Only)

Never paste secrets into the agent chat or environment variables. Add them directly in the `valet` container from a human terminal:

```bash
docker compose -f deploy/docker-compose.yml exec valet valet admin add anthropic
docker compose -f deploy/docker-compose.yml exec valet valet admin add github
```

## 3. Model API Access & Telemetry

- **Default (brokered model API):** [policy.container.yaml](policy.container.yaml) includes `anthropic` and `openai` aliases so the agent reaches its model provider through `http://valet:8443/anthropic` or `http://valet:8443/openai` with the model API key held only in `valet`.
- **Alternative (allowlist egress proxy):** If your agent cannot override its model base URL, add a small allowlist HTTP/TLS proxy container (e.g., Squid/Envoy) on `valet_internal` + `egress` that permits **only** your model provider's domain.
- **Telemetry:** Because `valet_internal` has `internal: true`, agent telemetry endpoints will be blocked at the network layer. Disable telemetry in the agent container environment (already set in `docker-compose.yml`: `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_TELEMETRY=1`, `DO_NOT_TRACK=1`).

## 4. Attach a Terminal or IDE

Attach an interactive shell to the agent container:

```bash
docker compose -f deploy/docker-compose.yml exec agent bash
```

Or attach VS Code / Cursor Dev Containers to the `agent` service.

## 5. Verify Isolation

```bash
./deploy/verify_isolation.sh
```
