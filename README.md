# valet

> A local credential broker for AI coding agents. Dev mode stops accidental leaks and naive prompt injection; isolated mode keeps secrets out of the agent's reach entirely.

## 30-Second Zero-Key Demo

Try Valet end-to-end in Docker with **no real API keys** required ([demo/README.md](demo/README.md)):

```bash
./demo/run_demo.sh
```

It starts an isolated `valetd` container, a local HTTPS fake upstream with a freshly generated fake key, and an unprivileged `agent` container on an `internal: true` network, then verifies:
1. Allowed request succeeds with `Authorization` injected upstream.
2. Base64-encoded key echo from upstream is scrubbed to `[REDACTED:demo]`.
3. Disallowed host/alias requests and direct internet egress are blocked.
4. Reading the vault, passphrase, or audit log as the agent user fails.

## Deployment Modes

**Isolated mode is the recommended default.** Dev mode is a **compat/dev mode, not a sandbox**.

| Mode | Protects against | Does NOT protect against |
|---|---|---|
| **Dev mode** (same user) | Accidental leaks, `.env` reads, naive prompt injection | An agent deliberately attacking the broker |
| **Isolated: separate user** | Agent reading the vault, broker memory, config, or audit log | Root-level compromise of the machine |
| **Isolated: container sidecar** | All of the above, plus direct exfiltration (agent has no other network path) | Container escape; kernel bugs |
| **Remote broker** (future) | Secrets never exist on the dev machine | A compromised broker host |

### Which mode should I use?

- **Running an untrusted or autonomous coding agent (recommended):** Use **Isolated: container sidecar** ([deploy/README.md](deploy/README.md)) so the agent has no direct internet route and no path to the vault, or **Isolated: separate user** ([deploy/install.md](deploy/install.md)) on Linux/macOS hosts. Enable `strict: true` for proxy-only enforcement with short-lived tokens.
- **Quick local testing / same-user compatibility:** Use **Dev mode** (`valetd --dev` or `valet serve`), understanding it is **compat/dev, not a sandbox**—a process running as the same OS user can inspect broker memory, config, and files.

## Threat Model (Per Mode)

- **Dev mode (same OS user):** Defends against secrets echoed in command output/logs, naive prompt injection attempting to send keys to non-allowlisted hosts, and accidental commits/hardcoding. Does **not** defend against an agent deliberately inspecting `/proc`, process memory, config files, or sockets owned by the same user.
- **Isolated: separate user (`valet` / `_valet`):** Adds OS-level isolation so the agent user cannot read the vault, daemon memory (`PR_SET_DUMPABLE=0` / `PT_DENY_ATTACH`, `RLIMIT_CORE=0`), config, or audit log; `valetd` verifies peer credentials (`SO_PEERCRED` / `getpeereid`) on the Unix socket. Does **not** defend against root-level host compromise.
- **Isolated: container sidecar:** Adds network-layer isolation (`internal: true` Docker network) so the agent cannot make direct outbound connections or bypass the proxy. Does **not** defend against container escape or kernel vulnerabilities.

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

## Future Work

- **Remote / hosted broker:** Run `valetd` off the developer machine so long-lived secrets never exist locally.
- **MicroVM sandboxes:** Run agents inside gVisor, Kata Containers, or Firecracker microVMs for stronger kernel-level isolation.
- **Hardware-backed signing keys:** Store signing keys in TPM/HSM/Secure Enclave (useful where APIs accept cryptographic signatures such as AWS SigV4 or JWT assertions; most bearer API keys still require plaintext at injection time).
