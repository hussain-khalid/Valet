# Agent Integration Guide (Claude Code, Cursor, etc.)

## 1. Start the Broker (Human Terminal)

Add your secrets in a **separate human terminal** (never paste secrets into agent chat):

```bash
valet add stripe
valet add github
```

Start the local HTTP egress proxy:

```bash
valet serve --policy examples/policy.yaml --port 8443
```

`valet serve` prints:
- Proxy URL: `http://127.0.0.1:8443/<alias>/<path>`
- Session token file: `~/.local/share/valet/session.token` (`0600`)

## 2. Configure SDKs with a Base-URL Override

For SDKs that support a custom base URL and `X-Broker-Token` header (or when routed via a local adapter), point the SDK at `http://127.0.0.1:8443/<alias>` and set a **dummy** API key so the SDK does not complain about a missing key:

```bash
export STRIPE_API_KEY="dummy-key-replaced-by-broker"
export STRIPE_API_BASE="http://127.0.0.1:8443/stripe"
```

Include the per-session token header on requests:

```
X-Broker-Token: <contents of ~/.local/share/valet/session.token>
```

## 3. Configure CLI Tools with `valet exec`

Instruct the agent to run allowlisted CLI commands through `valet exec`:

```bash
valet exec github --policy examples/policy.yaml -- gh pr list
```

Any attempt to run `env`, `printenv`, `sh -c ...`, or non-allowlisted subcommands is denied and logged to `~/.local/share/valet/audit.jsonl`.

## 4. MCP Server Wrapper

`examples/mcp_server.py` exposes two MCP tools over stdio:
- `http_request(alias, method, path, body=None)`
- `run(alias, argv)`

> [!NOTE]
> `examples/mcp_server.py` runs as the **agent's OS user**. The `X-Broker-Token` session token protects the local proxy against other OS users and browser/CSRF attacks, **not** against the agent itself when running as the same OS user.

Example `.mcp.json` / Cursor MCP configuration:

```json
{
  "mcpServers": {
    "valet": {
      "command": "python3",
      "args": ["examples/mcp_server.py"],
      "env": {
        "VALET_POLICY": "examples/policy.yaml",
        "VALET_PROXY_URL": "http://127.0.0.1:8443",
        "VALET_TOKEN_FILE": "~/.local/share/valet/session.token"
      }
    }
  }
}
```
