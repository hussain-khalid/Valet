"""Tests for policy schema and YAML loader."""

from pathlib import Path

import pytest

from valet.config import PolicyError, load_policy


def _write_policy(tmp_path: Path, content: str) -> Path:
    p = tmp_path / "policy.yaml"
    p.write_text(content, encoding="utf-8")
    return p


def test_load_example_policy() -> None:
    example = Path(__file__).resolve().parent.parent / "examples" / "policy.yaml"
    policy = load_policy(example)
    assert policy.version == 1
    assert "stripe" in policy.aliases
    assert "github" in policy.aliases
    assert policy.aliases["stripe"].allowed_hosts == ["api.stripe.com"]
    assert policy.aliases["stripe"].inject is not None
    assert policy.aliases["stripe"].inject.type == "header"
    assert policy.aliases["stripe"].exec is not None
    assert policy.aliases["stripe"].exec.env_name == "STRIPE_API_KEY"


def test_normalizes_hostnames_and_allows_public_ip_only_when_flagged(tmp_path: Path) -> None:
    path = _write_policy(
        tmp_path,
        """
version: 1
aliases:
  local:
    allowed_hosts: ["API.Example.COM", "93.184.216.34"]
    allow_ip_literals: true
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
    )
    policy = load_policy(path)
    assert policy.aliases["local"].allowed_hosts == ["api.example.com", "93.184.216.34"]


@pytest.mark.parametrize(
    "bad_yaml",
    [
        # Unknown root field
        """
version: 1
extra_field: true
aliases: {}
""",
        # Unknown alias field
        """
version: 1
aliases:
  stripe:
    allowed_hosts: ["api.stripe.com"]
    unknown_key: 123
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Unknown inject field
        """
version: 1
aliases:
  stripe:
    allowed_hosts: ["api.stripe.com"]
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
      extra: nope
""",
        # Unknown exec field
        """
version: 1
aliases:
  stripe:
    exec:
      env_name: STRIPE_API_KEY
      allowed_commands: [["stripe", "charges", "list"]]
      shell: true
""",
        # Wrong version
        """
version: 2
aliases: {}
""",
        # Wildcard host
        """
version: 1
aliases:
  stripe:
    allowed_hosts: ["*.stripe.com"]
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Host with scheme
        """
version: 1
aliases:
  stripe:
    allowed_hosts: ["https://api.stripe.com"]
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Host with path
        """
version: 1
aliases:
  stripe:
    allowed_hosts: ["api.stripe.com/v1"]
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Host with port
        """
version: 1
aliases:
  stripe:
    allowed_hosts: ["api.stripe.com:443"]
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Missing {secret} placeholder
        """
version: 1
aliases:
  stripe:
    allowed_hosts: ["api.stripe.com"]
    inject:
      type: header
      name: Authorization
      format: "Bearer token"
""",
        # Empty allowed_commands
        """
version: 1
aliases:
  stripe:
    exec:
      env_name: STRIPE_API_KEY
      allowed_commands: []
""",
        # Empty command entry
        """
version: 1
aliases:
  stripe:
    exec:
      env_name: STRIPE_API_KEY
      allowed_commands: [[]]
""",
        # Empty arg in command entry
        """
version: 1
aliases:
  stripe:
    exec:
      env_name: STRIPE_API_KEY
      allowed_commands: [["stripe", ""]]
""",
        # Invalid env_name
        """
version: 1
aliases:
  stripe:
    exec:
      env_name: "123_BAD"
      allowed_commands: [["stripe", "charges"]]
""",
        # Neither inject nor exec
        """
version: 1
aliases:
  stripe:
    allowed_hosts: ["api.stripe.com"]
""",
        # inject without allowed_hosts
        """
version: 1
aliases:
  stripe:
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Invalid alias name (path traversal)
        """
version: 1
aliases:
  "../evil":
    exec:
      env_name: EVIL_KEY
      allowed_commands: [["echo", "hi"]]
""",
    ],
)
def test_rejects_invalid_configs(tmp_path: Path, bad_yaml: str) -> None:
    path = _write_policy(tmp_path, bad_yaml)
    with pytest.raises(PolicyError):
        load_policy(path)


def test_missing_file_raises_policy_error(tmp_path: Path) -> None:
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "does_not_exist.yaml")


def test_invalid_yaml_raises_policy_error(tmp_path: Path) -> None:
    path = _write_policy(tmp_path, "version: [unclosed")
    with pytest.raises(PolicyError):
        load_policy(path)


def test_non_mapping_yaml_raises_policy_error(tmp_path: Path) -> None:
    path = _write_policy(tmp_path, "- item1\n- item2\n")
    with pytest.raises(PolicyError):
        load_policy(path)


@pytest.mark.parametrize(
    "bad_yaml",
    [
        # Unflagged public IP literal
        """
version: 1
aliases:
  pub:
    allowed_hosts: ["93.184.216.34"]
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Loopback IPv4 even with allow_ip_literals: true
        """
version: 1
aliases:
  lb:
    allowed_hosts: ["127.0.0.1"]
    allow_ip_literals: true
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Private IPv4 even with allow_ip_literals: true
        """
version: 1
aliases:
  priv:
    allowed_hosts: ["10.0.0.1"]
    allow_ip_literals: true
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Link-local / metadata IPv4 even with allow_ip_literals: true
        """
version: 1
aliases:
  meta:
    allowed_hosts: ["169.254.169.254"]
    allow_ip_literals: true
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Metadata hostname
        """
version: 1
aliases:
  gmeta:
    allowed_hosts: ["metadata.google.internal"]
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Loopback hostname
        """
version: 1
aliases:
  lh:
    allowed_hosts: ["localhost"]
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Uppercase alias name rejected
        """
version: 1
aliases:
  Stripe:
    allowed_hosts: ["api.stripe.com"]
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Alias name > 32 chars rejected
        """
version: 1
aliases:
  aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:
    allowed_hosts: ["api.stripe.com"]
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
        # Forbidden header names (Host, Content-Length, Transfer-Encoding)
        """
version: 1
aliases:
  stripe:
    allowed_hosts: ["api.stripe.com"]
    inject:
      type: header
      name: Host
      format: "{secret}"
""",
        """
version: 1
aliases:
  stripe:
    allowed_hosts: ["api.stripe.com"]
    inject:
      type: header
      name: Content-Length
      format: "{secret}"
""",
        """
version: 1
aliases:
  stripe:
    allowed_hosts: ["api.stripe.com"]
    inject:
      type: header
      name: Transfer-Encoding
      format: "{secret}"
""",
        # Header name with CR/LF
        """
version: 1
aliases:
  stripe:
    allowed_hosts: ["api.stripe.com"]
    inject:
      type: header
      name: "X-Auth\\r\\nEvil"
      format: "{secret}"
""",
        # Duplicate YAML keys
        """
version: 1
aliases:
  stripe:
    allowed_hosts: ["api.stripe.com"]
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
  stripe:
    allowed_hosts: ["evil.com"]
    inject:
      type: header
      name: Authorization
      format: "Bearer {secret}"
""",
    ],
)
def test_hardened_config_rejections(tmp_path: Path, bad_yaml: str) -> None:
    path = _write_policy(tmp_path, bad_yaml)
    with pytest.raises(PolicyError):
        load_policy(path)
