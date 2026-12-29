"""Policy schema and YAML loader for valet."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

_ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FORBIDDEN_INJECT_HEADERS = frozenset({"host", "content-length", "transfer-encoding"})
_RESERVED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata.goog",
    }
)


class PolicyError(Exception):
    """Raised when a policy file cannot be loaded or fails validation."""


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that rejects duplicate mapping keys."""


def _construct_mapping_unique(
    loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping_unique
)


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _is_valid_exact_hostname(host: str) -> bool:
    """Return True if *host* is a valid exact hostname or IP literal (no wildcards/ports)."""
    if not host or len(host) > 253:
        return False
    if any(ch in host for ch in ("*", "?", "/", "\\", "@", " ", "\t", "\r", "\n")):
        return False

    if _parse_ip_literal(host) is not None:
        return True

    if ":" in host:
        return False

    labels = host.split(".")
    if any(not label for label in labels):
        return False
    return all(_HOSTNAME_LABEL_RE.match(label) is not None for label in labels)


class InjectPolicy(BaseModel):
    """HTTP credential injection configuration."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["header", "query"]
    name: str
    format: str

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        if not v or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in v):
            raise ValueError("inject.name must be a non-empty string without whitespace/control")
        return v

    @model_validator(mode="after")
    def _validate_header_name(self) -> InjectPolicy:
        if self.type == "header" and self.name.lower() in _FORBIDDEN_INJECT_HEADERS:
            raise ValueError(f"inject.name {self.name!r} is forbidden for header injection")
        return self

    @field_validator("format")
    @classmethod
    def _validate_format(cls, v: str) -> str:
        if "{secret}" not in v:
            raise ValueError("inject.format must contain '{secret}' placeholder")
        return v


class AllowedCommandRule(BaseModel):
    """Allowlisted command prefix with optional denied flags."""

    model_config = ConfigDict(extra="forbid")

    argv: list[str]
    denied_flags: list[str] = Field(default_factory=list)

    @field_validator("argv")
    @classmethod
    def _validate_argv(cls, v: list[str]) -> list[str]:
        if not v or any(not arg for arg in v):
            raise ValueError(
                "each entry in exec.allowed_commands must be a non-empty list of non-empty args"
            )
        return v

    @field_validator("denied_flags")
    @classmethod
    def _validate_denied_flags(cls, v: list[str]) -> list[str]:
        if any(not flag for flag in v):
            raise ValueError("denied_flags entries must be non-empty strings")
        return v


class ExecPolicy(BaseModel):
    """CLI execution wrapper configuration."""

    model_config = ConfigDict(extra="forbid")

    env_name: str
    allowed_commands: list[AllowedCommandRule]

    @field_validator("env_name")
    @classmethod
    def _validate_env_name(cls, v: str) -> str:
        if not _ENV_NAME_RE.match(v):
            raise ValueError("exec.env_name must be a valid environment variable name")
        return v

    @field_validator("allowed_commands", mode="before")
    @classmethod
    def _coerce_allowed_commands(cls, v: object) -> object:
        if not isinstance(v, list):
            return v
        coerced: list[object] = []
        for item in v:
            if isinstance(item, list):
                coerced.append({"argv": item})
            else:
                coerced.append(item)
        return coerced

    @field_validator("allowed_commands")
    @classmethod
    def _validate_allowed_commands(cls, v: list[AllowedCommandRule]) -> list[AllowedCommandRule]:
        if not v:
            raise ValueError("exec.allowed_commands must not be empty")
        return v


class MinterPolicy(BaseModel):
    """Optional short-lived token minter configuration for an alias."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["github_app"]
    app_id: str
    installation_id: str

    @field_validator("app_id", "installation_id")
    @classmethod
    def _validate_non_empty(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("minter app_id and installation_id must be non-empty")
        return v.strip()


class AliasPolicy(BaseModel):
    """Policy for a single credential alias."""

    model_config = ConfigDict(extra="forbid")

    allowed_hosts: list[str] = Field(default_factory=list)
    allow_ip_literals: bool = False
    inject: InjectPolicy | None = None
    exec: ExecPolicy | None = None
    minter: MinterPolicy | None = None

    @field_validator("allowed_hosts")
    @classmethod
    def _validate_allowed_hosts(cls, v: list[str]) -> list[str]:
        normalized: list[str] = []
        for raw in v:
            host = raw.strip().lower()
            if not _is_valid_exact_hostname(host):
                raise ValueError(
                    f"invalid allowed_hosts entry {raw!r}: must be an exact hostname without "
                    "wildcards, schemes, paths, or ports"
                )
            if host not in normalized:
                normalized.append(host)
        return normalized

    @model_validator(mode="after")
    def _validate_modes(self) -> AliasPolicy:
        for host in self.allowed_hosts:
            if host in _RESERVED_HOSTNAMES or host.endswith(".localhost"):
                raise ValueError(f"allowed_hosts entry {host!r} is a reserved/metadata address")
            ip = _parse_ip_literal(host)
            if ip is not None:
                if _is_disallowed_ip(ip):
                    raise ValueError(
                        f"allowed_hosts entry {host!r} is a loopback/private/link-local/reserved IP"
                    )
                if not self.allow_ip_literals:
                    raise ValueError(
                        f"IP literal {host!r} in allowed_hosts requires allow_ip_literals: true"
                    )

        if self.inject is None and self.exec is None:
            raise ValueError("alias must define at least one of 'inject' or 'exec'")
        if self.inject is not None and not self.allowed_hosts:
            raise ValueError(
                "alias with 'inject' must specify at least one host in 'allowed_hosts'"
            )
        return self


class PolicyConfig(BaseModel):
    """Top-level policy configuration."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    strict: bool = True
    aliases: dict[str, AliasPolicy] = Field(default_factory=dict)

    @field_validator("aliases")
    @classmethod
    def _validate_alias_names(cls, v: dict[str, AliasPolicy]) -> dict[str, AliasPolicy]:
        for alias in v:
            if not _ALIAS_RE.match(alias):
                raise ValueError(
                    f"invalid alias name {alias!r}: must match ^[a-z0-9][a-z0-9_-]{{0,31}}$"
                )
        return v


def load_policy(path: str | Path) -> PolicyConfig:
    """Load and validate a YAML policy file, failing closed on any error."""
    policy_path = Path(path)
    try:
        raw_text = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"failed to read policy file {policy_path}: {exc}") from exc

    try:
        data = yaml.load(raw_text, Loader=_UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        raise PolicyError(f"invalid YAML in policy file {policy_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyError(f"policy file {policy_path} must contain a YAML mapping")

    try:
        return PolicyConfig.model_validate(data)
    except ValidationError as exc:
        raise PolicyError(f"invalid policy in {policy_path}: {exc}") from exc


class DaemonConfig(BaseModel):
    """Configuration for `valetd` (typically root-owned or _valet-owned)."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    mode: Literal["dev", "isolated"] = "isolated"
    container_mode: bool = False
    socket_path: str | None = None
    admin_socket_path: str | None = None
    allowed_uids: list[int] = Field(default_factory=list)
    allowed_gids: list[int] = Field(default_factory=list)
    exec_uid: int | None = None
    exec_gid: int | None = None
    policy_path: str = "policy.yaml"
    token_file: str | None = None
    audit_log: str | None = None
    vault_passphrase_file: str | None = None
    strict: bool = True

    @model_validator(mode="after")
    def _validate_passphrase_file(self) -> DaemonConfig:
        if self.vault_passphrase_file is not None and not self.container_mode:
            raise ValueError("vault_passphrase_file is only allowed when container_mode=true")
        return self


def load_daemon_config(path: str | Path) -> DaemonConfig:
    """Load and validate a YAML daemon config file, failing closed on any error."""
    cfg_path = Path(path)
    try:
        raw_text = cfg_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"failed to read daemon config {cfg_path}: {exc}") from exc

    try:
        data = yaml.load(raw_text, Loader=_UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        raise PolicyError(f"invalid YAML in daemon config {cfg_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyError(f"daemon config {cfg_path} must contain a YAML mapping")

    try:
        return DaemonConfig.model_validate(data)
    except ValidationError as exc:
        raise PolicyError(f"invalid daemon config in {cfg_path}: {exc}") from exc
