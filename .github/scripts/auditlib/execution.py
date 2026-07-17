"""Bounded, redacted subprocess execution for audit checks.

Only explicitly allowlisted environment entries reach child processes.  The
executor never invokes a shell and rejects commands containing remote-action
verbs before process creation.
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from .models import Status


MAX_OUTPUT_BYTES = 8 * 1024
UNSAFE_ACTIONS = frozenset({"send", "publish", "delete", "deploy", "purchase"})
REDACTION_MARKER = "[REDACTED]"
TRUNCATION_MARKER = "[truncated]"

_SENSITIVE_LABEL = (
    r"(?:[a-z0-9.-]+[_-])?"
    r"(?:api[_-]?key|access[_-]?token|auth[_-]?token|token|key|password|"
    r"passwd|secret|credential)"
    r"(?:[_-][a-z0-9.-]+)?"
)
_QUOTED_SECRET = re.compile(
    rf"(?i)(?P<prefix>[\"']{_SENSITIVE_LABEL}[\"']\s*:\s*)"
    r"(?P<value>\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_ASSIGNED_SECRET = re.compile(
    rf"(?i)(?P<prefix>\b{_SENSITIVE_LABEL}\b\s*(?:=|:)\s*)"
    r"(?P<value>\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_FLAG_SECRET = re.compile(
    rf"(?i)(?P<prefix>--{_SENSITIVE_LABEL}(?:=|\s+))"
    r"(?P<value>[^\s,;]+)"
)
_SENSITIVE_NAME = re.compile(
    r"(?i)(?:^|[_-])(?:token|key|password|passwd|secret|credential)(?:$|[_-])"
)
_UNSAFE_ACTION = re.compile(
    rf"(?i)(?<![a-z0-9])({'|'.join(sorted(UNSAFE_ACTIONS))})(?![a-z0-9])"
)


@dataclass(frozen=True)
class ExecutionResult:
    """Captured evidence from one attempted subprocess check."""

    command: tuple[str, ...]
    status: Status
    exit_code: int | None
    duration_seconds: float
    stdout: str
    stderr: str
    message: str

    def to_dict(self) -> dict[str, object]:
        """Return a deterministic JSON-ready record."""
        return {
            "command": list(self.command),
            "duration_seconds": self.duration_seconds,
            "exit_code": self.exit_code,
            "message": self.message,
            "status": self.status.value,
            "stderr": self.stderr,
            "stdout": self.stdout,
        }


@dataclass(frozen=True)
class BackendClassification:
    """Availability classification for an explicitly selected backend."""

    status: Status
    message: str
    missing_applications: tuple[str, ...] = ()
    missing_services: tuple[str, ...] = ()
    missing_credentials: tuple[str, ...] = ()


def classify_backend(
    *,
    applications: Mapping[str, bool] | None = None,
    services: Mapping[str, bool] | None = None,
    credentials: Iterable[str] = (),
    environ: Mapping[str, str] | None = None,
    probe_available: bool = False,
) -> BackendClassification:
    """Classify missing backend requirements without exposing credential values.

    Callers provide already-observed application and service availability.  A
    backend cannot pass unless it also declares an explicit read-only probe.
    """
    application_state = applications or {}
    service_state = services or {}
    environment = os.environ if environ is None else environ
    missing_applications = tuple(
        sorted(name for name, available in application_state.items() if not available)
    )
    missing_services = tuple(
        sorted(name for name, available in service_state.items() if not available)
    )
    missing_credentials = tuple(
        sorted(name for name in credentials if not environment.get(name))
    )

    reasons: list[str] = []
    if missing_applications:
        reasons.append("applications: " + ", ".join(missing_applications))
    if missing_services:
        reasons.append("services: " + ", ".join(missing_services))
    if missing_credentials:
        reasons.append("credentials: " + ", ".join(missing_credentials))
    if not probe_available:
        reasons.append("no explicit read-only probe is available")

    if reasons:
        return BackendClassification(
            status=Status.BLOCKED,
            message="backend blocked; " + "; ".join(reasons),
            missing_applications=missing_applications,
            missing_services=missing_services,
            missing_credentials=missing_credentials,
        )
    return BackendClassification(
        status=Status.PASS,
        message="backend requirements and explicit read-only probe are available",
    )


def run_checked(
    command: Sequence[str | os.PathLike[str]],
    timeout: float,
    env_allowlist: Iterable[str] | Mapping[str, str],
) -> ExecutionResult:
    """Run one command without a shell and return bounded, redacted evidence."""
    command_parts = _normalise_command(command)
    environment = _allowlisted_environment(env_allowlist)
    secret_values = tuple(
        value
        for name, value in environment.items()
        if value and _SENSITIVE_NAME.search(name)
    )
    reported_command = _redact_command(command_parts, secret_values)
    unsafe_action = _find_unsafe_action(command_parts)
    if unsafe_action is not None:
        return ExecutionResult(
            command=reported_command,
            status=Status.BLOCKED,
            exit_code=None,
            duration_seconds=0.0,
            stdout="",
            stderr="",
            message=f"refused unsafe action command: {unsafe_action}",
        )

    started = time.monotonic()
    try:
        completed = subprocess.run(
            command_parts,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=environment,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired as error:
        duration = _duration_since(started)
        return ExecutionResult(
            command=reported_command,
            status=Status.FAIL,
            exit_code=None,
            duration_seconds=duration,
            stdout=_evidence(error.stdout, secret_values),
            stderr=_evidence(error.stderr, secret_values),
            message=f"command timed out after {timeout:g} seconds",
        )
    except (FileNotFoundError, PermissionError, OSError) as error:
        duration = _duration_since(started)
        executable = _redact_text(command_parts[0], secret_values)
        return ExecutionResult(
            command=reported_command,
            status=Status.BLOCKED,
            exit_code=None,
            duration_seconds=duration,
            stdout="",
            stderr=_evidence(str(error), secret_values),
            message=f"executable is not available: {executable}",
        )

    status = Status.PASS if completed.returncode == 0 else Status.FAIL
    return ExecutionResult(
        command=reported_command,
        status=status,
        exit_code=completed.returncode,
        duration_seconds=_duration_since(started),
        stdout=_evidence(completed.stdout, secret_values),
        stderr=_evidence(completed.stderr, secret_values),
        message=(
            "command completed successfully"
            if completed.returncode == 0
            else f"command exited with code {completed.returncode}"
        ),
    )


def _normalise_command(
    command: Sequence[str | os.PathLike[str]],
) -> tuple[str, ...]:
    if isinstance(command, (str, bytes)):
        raise TypeError("command must be a sequence of arguments, not a string")
    parts = tuple(os.fspath(part) for part in command)
    if not parts:
        raise ValueError("command must not be empty")
    return parts


def _allowlisted_environment(
    env_allowlist: Iterable[str] | Mapping[str, str],
) -> dict[str, str]:
    if isinstance(env_allowlist, Mapping):
        return {
            str(name): str(value)
            for name, value in env_allowlist.items()
            if value is not None
        }
    return {
        name: os.environ[name]
        for name in sorted(set(env_allowlist))
        if name in os.environ
    }


def _find_unsafe_action(command: Sequence[str]) -> str | None:
    for part in command:
        match = _UNSAFE_ACTION.search(part)
        if match is not None:
            return match.group(1).lower()
    return None


def _duration_since(started: float) -> float:
    return round(max(0.0, time.monotonic() - started), 6)


def _evidence(value: str | bytes | None, secret_values: Iterable[str]) -> str:
    if value is None:
        return ""
    text = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value
    return _bounded_text(_redact_text(text, secret_values))


def _redact_text(value: str, secret_values: Iterable[str]) -> str:
    redacted = _QUOTED_SECRET.sub(
        lambda match: match.group("prefix") + REDACTION_MARKER,
        value,
    )
    redacted = _ASSIGNED_SECRET.sub(
        lambda match: match.group("prefix") + REDACTION_MARKER,
        redacted,
    )
    redacted = _FLAG_SECRET.sub(
        lambda match: match.group("prefix") + REDACTION_MARKER,
        redacted,
    )
    for secret in sorted(set(secret_values), key=len, reverse=True):
        if secret:
            redacted = redacted.replace(secret, REDACTION_MARKER)
    return redacted


def _redact_command(
    command: Sequence[str], secret_values: Iterable[str]
) -> tuple[str, ...]:
    redacted: list[str] = []
    hide_next = False
    for part in command:
        if hide_next:
            redacted.append(REDACTION_MARKER)
            hide_next = False
            continue
        cleaned = _redact_text(part, secret_values)
        redacted.append(cleaned)
        if re.fullmatch(rf"(?i)--{_SENSITIVE_LABEL}", part):
            hide_next = True
    return tuple(redacted)


def _bounded_text(value: str) -> str:
    encoded = value.encode("utf-8")
    if len(encoded) <= MAX_OUTPUT_BYTES:
        return value
    marker = TRUNCATION_MARKER.encode("utf-8")
    prefix = encoded[: MAX_OUTPUT_BYTES - len(marker)].decode(
        "utf-8", errors="ignore"
    )
    return prefix + TRUNCATION_MARKER
