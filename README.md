# valet

> A local credential broker for AI coding agents that prevents accidental secret leaks and limits prompt-injection damage, with no custom CA required and a clear path to container isolation.

## Threat Model

**Defends against:**
- Secrets echoed in command output, logs, or error messages
- Prompt injection that tells the agent to exfiltrate keys to an arbitrary host
- Agent hardcoding a secret into code or config
- Accidental commits of secrets

**What this does NOT protect (v1):**
- An agent actively trying to break out while running as the **same OS user** as the broker (it can inspect `/proc`, process memory, config files)
- A compromised host

Real adversarial isolation requires running the broker as a separate OS user or container, with the agent reaching it over a socket it cannot inspect. This is a documented future path, not a v1 claim.

> [!IMPORTANT]
> In isolated mode, **OS file ownership and permissions** (vault, audit log, token, policy, and daemon config owned by `_valet` / `root`, unreadable/unwritable by the agent UID) are the real security boundary—not CLI checks or environment variables.

## Quickstart

### 1. Install

```bash
uv sync --python 3.12
```

### 2. Add secrets (human-only terminal)

Secrets must be added **by the human in a separate terminal** — never paste a key into an agent chat (pasting a key into chat has already leaked it into the model context).

```bash
valet add stripe
valet add github
```

- `valet add <alias>` prompts for the secret via hidden terminal input (`getpass`) and rejects piped stdin or CLI arguments.
- Secrets are stored in the OS keychain via `keyring`, with an encrypted-file fallback (`~/.local/share/valet/vault.enc`, PBKDF2-HMAC-SHA256 + Fernet) when no keychain is available.
- `valet list` prints alias names only; there is no CLI command to print raw secret values.
- `valet remove <alias>` deletes a stored secret.

### 3. Start the HTTP egress proxy

```bash
valet serve --policy examples/policy.yaml --port 8443
```

`valet serve` prints the proxy URL (`http://127.0.0.1:8443/<alias>/<path>`) and the session token file location (`~/.local/share/valet/session.token`, `0600`). You can also bind a `0600` Unix domain socket with `--unix-socket /tmp/valet.sock`.

### 4. Run allowlisted CLIs with `valet exec`

```bash
valet exec github --policy examples/policy.yaml -- gh pr list
```

> [!NOTE]
> Allowed commands run with the invoking user's filesystem permissions and **can still write files** (for example, a command could write the injected environment variable to disk if its arguments permit it). Keep `exec.allowed_commands` tightly scoped to safe subcommands.

### Strict Mode (`strict: true`)

Setting `strict: true` in the policy or daemon config enforces proxy-only isolation:
- **Disables `valet exec` entirely:** `exec` requires injecting the real credential into a child process's environment and running under the agent's user/filesystem, which breaks strict secret isolation.
- **Requires isolated mode:** `valetd` refuses to start in `dev` mode or if any isolated file-permission self-checks fail.
- **Alternatives to `exec` in strict mode:** use HTTP proxy mode with short-lived minted credentials (e.g. `minter: { type: github_app, app_id: ..., installation_id: ... }`), or run the CLI inside the dedicated broker container rather than the agent's environment.

## Policy Reference

Policies are declarative YAML so teams can review them in a PR. Policy files contain **no secret values**. See [examples/policy.yaml](examples/policy.yaml).

```yaml
version: 1
aliases:
  stripe:
    allowed_hosts: ["api.stripe.com"]
    inject:
      type: header            # header | query (avoid query unless required)
      name: Authorization
      format: "Bearer {secret}"
    exec:
      env_name: STRIPE_API_KEY
      allowed_commands:
        - ["stripe", "charges", "list"]
```

Validation rules:
- `version` must be `1`.
- `allowed_hosts` entries must be exact hostnames or IPv4 addresses (no wildcards, schemes, paths, or ports in v1).
- `inject.format` must contain `{secret}`.
- `exec.allowed_commands` entries are `argv` prefixes; commands are resolved against a trusted `PATH` and run with `shell=False` and a minimal sanitized environment.
- Unknown fields are rejected (`extra="forbid"`), and any parsing or policy ambiguity fails closed.

## Audit Log

Every HTTP proxy request and `valet exec` invocation is recorded as append-only JSONL at `~/.local/share/valet/audit.jsonl` (mode `0600`), containing `timestamp`, `alias`, `mode` (`http` or `exec`), `target`, `status`, `caller`, `decision` (`allowed` or `denied`), and `reason` for denials. Secrets, request bodies, and response bodies are never logged.

> [!NOTE]
> When running as the same OS user as the agent, "append-only" is a convention rather than a kernel-enforced boundary. True append-only enforcement requires running the broker as a separate OS user (and/or setting `chattr +a` on Linux where available).

## SDK / CLI Compatibility & Next Steps

- **SDK base-URL override:** Point SDKs at `http://127.0.0.1:8443/<alias>` with a dummy API key and `X-Broker-Token`. See [examples/AGENT_INTEGRATION.md](examples/AGENT_INTEGRATION.md).
- **CLI wrapper:** Use `valet exec <alias> -- <cmd> [args...]` for CLI tools that read credentials from environment variables.
- **MCP wrapper:** [examples/mcp_server.py](examples/mcp_server.py) exposes `http_request(alias, method, path, body)` and `run(alias, argv)` over stdio MCP.
  - Note: the MCP server runs as the **agent's OS user**. Likewise, `X-Broker-Token` protects the local proxy against other OS users on the machine and browser/CSRF requests, **not** against the agent itself when running as the same OS user.
- **Recommended next step — short-lived token minting:** Where supported (e.g., GitHub App installation tokens, AWS STS `AssumeRole`, OIDC federation), mint short-lived, scope-limited tokens rather than holding long-lived static keys.
