"""Safe CLI execution wrapper with command prefix allowlist and scrubbed output."""

from __future__ import annotations

import codecs
import os
import shutil
import signal
import subprocess
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from valet.audit import AuditLogger
from valet.config import AllowedCommandRule, PolicyConfig
from valet.scrubber import StreamScrubber
from valet.vault import Vault

_BLOCKED_SHELL_COMMANDS = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "env", "printenv"}
)
_DEFAULT_SANDBOX_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"


class ExecError(Exception):
    """Raised when an exec request is denied by policy or fails."""


@dataclass(slots=True)
class ExecConfig:
    """Configuration for `valet exec`."""

    policy: PolicyConfig
    vault: Vault
    audit_logger: AuditLogger | None = None
    session_id: str = "session"
    timeout_seconds: float = 30.0
    max_output_bytes: int = 1024 * 1024
    trusted_path: str = _DEFAULT_SANDBOX_PATH
    strict: bool = True
    isolated: bool = False
    exec_uid: int | None = None
    exec_gid: int | None = None


@dataclass(slots=True)
class ExecResult:
    """Result of a brokered command execution."""

    exit_code: int
    stdout: str
    stderr: str
    truncated: bool = False


def _resolve_command(cmd: str, trusted_path: str) -> str | None:
    """Resolve *cmd* to an executable absolute path using only *trusted_path*."""
    if "/" in cmd:
        candidate = Path(cmd)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return os.path.realpath(candidate)
        return None
    found = shutil.which(cmd, path=trusted_path)
    if found is None:
        return None
    return os.path.realpath(found)


def _matches_prefix(
    argv: list[str],
    prefix: list[str],
    trusted_path: str,
) -> list[str] | None:
    """Return resolved argv if *argv* matches *prefix*, else None."""
    if len(argv) < len(prefix):
        return None
    if argv[1 : len(prefix)] != prefix[1:]:
        return None

    resolved_argv0 = _resolve_command(argv[0], trusted_path)
    resolved_prefix0 = _resolve_command(prefix[0], trusted_path)
    if resolved_argv0 is None or resolved_prefix0 is None:
        return None
    if resolved_argv0 != resolved_prefix0:
        return None
    return [resolved_argv0, *argv[1:]]


def _find_denied_flag(args: list[str], denied_flags: list[str]) -> str | None:
    """Return the offending denied flag if present in *args*, else None."""
    for arg in args:
        for flag in denied_flags:
            if arg == flag or arg.startswith(f"{flag}="):
                return flag
            if len(flag) == 2 and flag.startswith("-") and arg.startswith(flag):
                return flag
    return None


def _build_sanitized_env(trusted_path: str, env_name: str, secret: str) -> dict[str, str]:
    """Construct a minimal environment containing only safe base vars + the injected secret."""
    env: dict[str, str] = {
        "PATH": trusted_path,
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
    }
    for key in ("HOME", "TMPDIR"):
        if key in os.environ:
            env[key] = os.environ[key]
    env[env_name] = secret
    return env


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        if proc.poll() is None:
            proc.kill()


def _read_stream_scrubbed(
    pipe: object,
    known_secrets: dict[str, str],
    max_bytes: int,
    out_parts: list[str],
    truncated_flag: list[bool],
    on_cap_reached: Callable[[], None] | None = None,
) -> None:
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    scrubber = StreamScrubber(known_secrets, min_tail_len=32)
    total = 0

    while True:
        chunk = pipe.read(4096)  # type: ignore[attr-defined]
        if not chunk:
            break
        remaining = max_bytes - total
        if remaining <= 0:
            truncated_flag[0] = True
            if on_cap_reached is not None:
                on_cap_reached()
            break
        if len(chunk) > remaining:
            chunk = chunk[:remaining]
            truncated_flag[0] = True
            total += len(chunk)
            text = decoder.decode(chunk, final=False)
            if text:
                scrubbed = scrubber.feed(text)
                if scrubbed:
                    out_parts.append(scrubbed)
            if on_cap_reached is not None:
                on_cap_reached()
            break
        total += len(chunk)
        text = decoder.decode(chunk, final=False)
        if text:
            scrubbed = scrubber.feed(text)
            if scrubbed:
                out_parts.append(scrubbed)

    tail = decoder.decode(b"", final=True)
    if tail:
        scrubbed = scrubber.feed(tail)
        if scrubbed:
            out_parts.append(scrubbed)
    flushed = scrubber.flush()
    if flushed:
        out_parts.append(flushed)


def run_exec(alias: str, argv: list[str], config: ExecConfig) -> ExecResult:
    """Validate *argv* against policy, inject secret into child env, and scrub output."""
    target_display = " ".join(argv) if argv else "<empty>"

    def _audit(status: int | None, decision: str, reason: str | None = None) -> None:
        if config.audit_logger is not None:
            config.audit_logger.log(
                alias=alias,
                mode="exec",
                target=target_display,
                status=status,
                caller=config.session_id,
                decision=decision,  # type: ignore[arg-type]
                reason=reason,
            )

    if config.strict or config.policy.strict:
        _audit(None, "denied", "strict_mode_exec_disabled")
        raise ExecError(
            "exec is disabled in strict mode; use proxy mode or short-lived tokens"
        )

    if config.isolated:
        if config.exec_uid is None:
            _audit(None, "denied", "exec_uid_required")
            raise ExecError(
                "exec in isolated mode requires a separate unprivileged exec_uid"
            )
        if config.exec_uid == 0:
            _audit(None, "denied", "exec_uid_root_forbidden")
            raise ExecError("exec_uid must not be root (0)")
        if config.exec_uid == os.getuid():
            _audit(None, "denied", "exec_uid_matches_daemon")
            raise ExecError(
                "exec_uid must differ from the valetd daemon UID in isolated mode"
            )

    if not argv or any(not arg for arg in argv):
        _audit(None, "denied", "empty_command")
        raise ExecError("command must not be empty")

    alias_policy = config.policy.aliases.get(alias)
    if alias_policy is None:
        _audit(None, "denied", "unknown_alias")
        raise ExecError(f"unknown alias {alias!r}")

    if alias_policy.exec is None:
        _audit(None, "denied", "exec_not_configured")
        raise ExecError(f"exec is not configured for alias {alias!r}")

    exec_policy = alias_policy.exec

    # Reject shell / env-inspection commands unless explicitly allowlisted
    cmd_basename = Path(argv[0]).name.lower()
    explicitly_allowlisted_names = {
        Path(rule.argv[0]).name.lower() for rule in exec_policy.allowed_commands
    }
    if cmd_basename in _BLOCKED_SHELL_COMMANDS and cmd_basename not in explicitly_allowlisted_names:
        _audit(None, "denied", "shell_command_refused")
        raise ExecError(f"command {argv[0]!r} is refused (shell/env commands are not allowed)")

    matched_rule: AllowedCommandRule | None = None
    resolved_argv: list[str] | None = None
    for rule in exec_policy.allowed_commands:
        resolved_argv = _matches_prefix(argv, rule.argv, config.trusted_path)
        if resolved_argv is not None:
            matched_rule = rule
            break

    if resolved_argv is None or matched_rule is None:
        _audit(None, "denied", "command_not_allowlisted")
        raise ExecError(f"command {argv!r} is not in exec.allowed_commands for alias {alias!r}")

    if matched_rule.denied_flags:
        bad_flag = _find_denied_flag(argv[len(matched_rule.argv) :], matched_rule.denied_flags)
        if bad_flag is not None:
            _audit(None, "denied", "denied_flag")
            raise ExecError(f"flag {bad_flag!r} is denied for command {matched_rule.argv!r}")

    secret = config.vault.retrieve(alias)
    if secret is None:
        _audit(None, "denied", "secret_not_in_vault")
        raise ExecError(f"secret not found in vault for alias {alias!r}")

    known_secrets = config.vault.retrieve_all()
    if alias not in known_secrets:
        known_secrets[alias] = secret

    child_env = _build_sanitized_env(config.trusted_path, exec_policy.env_name, secret)

    popen_kwargs: dict[str, object] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": child_env,
        "shell": False,
        "start_new_session": True,
    }
    if config.exec_uid is not None:
        popen_kwargs["user"] = config.exec_uid
        popen_kwargs["group"] = (
            config.exec_gid if config.exec_gid is not None else config.exec_uid
        )
        popen_kwargs["extra_groups"] = []

    try:
        proc = subprocess.Popen(resolved_argv, **popen_kwargs)  # type: ignore[call-overload]
    except (PermissionError, OSError) as exc:
        _audit(None, "denied", "exec_drop_uid_failed")
        raise ExecError(
            f"failed to drop privileges for exec (uid={config.exec_uid}): {exc}"
        ) from exc

    stdout_parts: list[str] = []
    stderr_parts: list[str] = []
    truncated_flag = [False]
    terminated_by_signal: list[int] = []

    def _on_cap() -> None:
        _kill_process_group(proc)

    t_out = threading.Thread(
        target=_read_stream_scrubbed,
        args=(
            proc.stdout,
            known_secrets,
            config.max_output_bytes,
            stdout_parts,
            truncated_flag,
            _on_cap,
        ),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_read_stream_scrubbed,
        args=(
            proc.stderr,
            known_secrets,
            config.max_output_bytes,
            stderr_parts,
            truncated_flag,
            _on_cap,
        ),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    prev_sigint = None
    prev_sigterm = None
    in_main_thread = threading.current_thread() is threading.main_thread()
    if in_main_thread:
        def _handle_signal(signum: int, _frame: object) -> None:
            terminated_by_signal.append(signum)
            _kill_process_group(proc)

        prev_sigint = signal.signal(signal.SIGINT, _handle_signal)
        prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)

    try:
        exit_code = proc.wait(timeout=config.timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        _kill_process_group(proc)
        proc.wait()
        t_out.join(timeout=1.0)
        t_err.join(timeout=1.0)
        _audit(124, "denied", "exec_timeout")
        raise ExecError(f"command timed out after {config.timeout_seconds}s") from exc
    finally:
        if in_main_thread:
            if prev_sigint is not None:
                signal.signal(signal.SIGINT, prev_sigint)
            if prev_sigterm is not None:
                signal.signal(signal.SIGTERM, prev_sigterm)

    t_out.join()
    t_err.join()

    if terminated_by_signal:
        sig = terminated_by_signal[0]
        _audit(128 + sig, "denied", "exec_signal")
        raise ExecError(f"command terminated by signal {sig}")

    _audit(exit_code, "allowed")
    return ExecResult(
        exit_code=exit_code,
        stdout="".join(stdout_parts),
        stderr="".join(stderr_parts),
        truncated=truncated_flag[0],
    )
