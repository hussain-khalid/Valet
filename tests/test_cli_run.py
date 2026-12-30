"""End-to-end tests for `valet run` dev-mode proxy + agent environment."""

from __future__ import annotations

import dataclasses
import json
import os
import sys
from pathlib import Path

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from typer.testing import CliRunner

from valet import cli
from valet.config import load_daemon_config
from valet.vault import EncryptedFileBackend, Vault

_FAKE_CLAUDE_SCRIPT = r'''
import http.client
import json
import os
import sys
from urllib.parse import urlsplit

result_path = sys.argv[1]
base = urlsplit(os.environ["ANTHROPIC_BASE_URL"])
dummy_key = os.environ["ANTHROPIC_API_KEY"]
custom_headers = {}
for line in os.environ.get("ANTHROPIC_CUSTOM_HEADERS", "").splitlines():
    if not line.strip():
        continue
    name, value = line.split(":", 1)
    custom_headers[name.strip()] = value.strip()


def post(headers):
    conn = http.client.HTTPConnection(base.hostname, base.port, timeout=10)
    conn.request(
        "POST",
        base.path + "/v1/messages",
        body=json.dumps({"model": "fake", "max_tokens": 1, "messages": []}),
        headers={"content-type": "application/json", **headers},
    )
    resp = conn.getresponse()
    body = resp.read().decode("utf-8")
    status = resp.status
    conn.close()
    return status, body


headers = dict(custom_headers)
headers["x-api-key"] = dummy_key
status_ok, body_ok = post(headers)
status_unauth, body_unauth = post({"x-api-key": dummy_key})
result = {
    "status_ok": status_ok,
    "body_ok": body_ok,
    "status_unauth": status_unauth,
    "body_unauth": body_unauth,
    "dummy_key": dummy_key,
    "has_auth_token": "ANTHROPIC_AUTH_TOKEN" in os.environ,
    "has_oauth_token": "CLAUDE_CODE_OAUTH_TOKEN" in os.environ,
}
with open(result_path, "w", encoding="utf-8") as fh:
    json.dump(result, fh)
'''


def _write_dev_setup(project: Path, secret: str) -> None:
    valet_dir = project / ".valet"
    valet_dir.mkdir(parents=True)
    policy_path = (valet_dir / "policy.yaml").resolve()
    policy_path.write_text(
        """version: 1
strict: true
aliases:
  anthropic:
    allowed_hosts:
      - api.anthropic.com
    inject:
      type: header
      name: x-api-key
      format: "{secret}"
""",
        encoding="utf-8",
    )
    passphrase_file = project.parent / "vault_passphrase"
    passphrase_file.write_text("test-dev-passphrase\n", encoding="utf-8")
    os.chmod(passphrase_file, 0o600)
    (valet_dir / "daemon.yaml").write_text(
        f"""version: 1
mode: dev
policy_path: "{policy_path}"
vault_passphrase_file: "{passphrase_file}"
""",
        encoding="utf-8",
    )
    vault = Vault(
        backend=EncryptedFileBackend(
            vault_path=project.parent / "xdg" / "valet" / "vault.enc",
            passphrase_file=passphrase_file,
        )
    )
    vault.store("anthropic", secret)


def test_valet_run_injects_broker_auth_and_proxy_rewrites_x_api_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "sk-ant-real-secret-1234567890"
    project = tmp_path / "proj"
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("VALET_DAEMON_CONFIG", raising=False)
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "inherited-real-token")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "inherited-oauth-token")
    monkeypatch.setenv("ANTHROPIC_CUSTOM_HEADERS", "X-Trace: keep-me\nX-Broker-Token: stale")
    _write_dev_setup(project, secret)

    captured: list[dict[str, str]] = []

    async def messages(request: Request) -> JSONResponse:
        captured.append(dict(request.headers))
        return JSONResponse({"id": "msg_fake", "type": "message", "content": []})

    upstream = Starlette(routes=[Route("/v1/messages", messages, methods=["POST"])])
    real_create_proxy_app = cli.create_proxy_app

    def patched_create_proxy_app(config: cli.ProxyConfig) -> object:
        return real_create_proxy_app(
            dataclasses.replace(
                config,
                upstream_scheme="http",
                allow_insecure_upstream_for_tests=True,
                upstream_transport=httpx.ASGITransport(app=upstream),
            )
        )

    monkeypatch.setattr(cli, "create_proxy_app", patched_create_proxy_app)
    fake_claude = tmp_path / "fake_claude.py"
    fake_claude.write_text(_FAKE_CLAUDE_SCRIPT, encoding="utf-8")
    result_path = tmp_path / "claude_result.json"

    res = CliRunner().invoke(
        cli.app,
        ["run", "--", sys.executable, str(fake_claude), str(result_path)],
    )
    assert res.exit_code == 0, res.output
    assert "Dev mode: not a security boundary" in res.output

    result = json.loads(result_path.read_text(encoding="utf-8"))
    assert result["status_ok"] == 200, result
    assert "msg_fake" in result["body_ok"]
    assert result["status_unauth"] == 401, result
    assert "unauthorized" in result["body_unauth"]
    assert result["dummy_key"] != secret
    assert result["has_auth_token"] is False
    assert result["has_oauth_token"] is False

    assert len(captured) == 1
    upstream_headers = {k.lower(): v for k, v in captured[0].items()}
    assert upstream_headers["x-api-key"] == secret
    assert "authorization" not in upstream_headers
    assert "x-broker-token" not in upstream_headers
    assert upstream_headers.get("x-trace") == "keep-me"


def test_build_agent_env_preserves_headers_and_removes_real_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_CUSTOM_HEADERS", "X-Trace: keep\nx-broker-token: old")
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "real-token")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "real-oauth")
    env = cli._build_agent_env(token="broker-token", port=12345)
    assert env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:12345/anthropic"
    assert env["ANTHROPIC_API_KEY"] != "real-token"
    assert env["ANTHROPIC_CUSTOM_HEADERS"] == "X-Trace: keep\nX-Broker-Token: broker-token"
    assert "ANTHROPIC_AUTH_TOKEN" not in env
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in env


def test_valet_run_refuses_isolated_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "proj"
    (project / ".valet").mkdir(parents=True)
    (project / ".valet" / "daemon.yaml").write_text(
        "version: 1\nmode: isolated\n", encoding="utf-8"
    )
    monkeypatch.chdir(project)
    monkeypatch.delenv("VALET_DAEMON_CONFIG", raising=False)
    res = CliRunner().invoke(cli.app, ["run", "--", sys.executable, "-c", "pass"])
    assert res.exit_code != 0
    assert "isolated" in res.output
    assert "dev-mode" in res.output


def test_dev_mode_vault_resolves_from_project_daemon_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("VALET_DAEMON_CONFIG", raising=False)
    _write_dev_setup(project, "sk-ant-from-project-vault-123456")
    dcfg = load_daemon_config(project / ".valet" / "daemon.yaml")
    assert dcfg.mode == "dev"
    assert cli._get_vault().retrieve("anthropic") == "sk-ant-from-project-vault-123456"
