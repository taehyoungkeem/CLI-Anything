"""Fail-closed, bounded subprocess execution for audit checks.

Python's standard library does not provide a portable filesystem and network
sandbox.  The default policy therefore blocks before spawning.  An explicit
unisolated policy can authorize only an exact, audit-owned read-only probe for
an explicitly selected asset.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import threading
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from .models import OutcomeCategory, Status


MAX_OUTPUT_BYTES = 8 * 1024
UNSAFE_ACTIONS = frozenset({"send", "publish", "delete", "deploy", "purchase"})
REDACTION_MARKER = "[REDACTED]"
TRUNCATION_MARKER = "[truncated]"
BLOCKED_CONTEXT = "blocked/no-verified-sandbox"
UNISOLATED_CONTEXT = "unisolated/user-trusted"

_SENSITIVE_CORE = (
    r"(?:api[_-]?key|access[_-]?token|auth[_-]?token|token|key|password|"
    r"passwd|secret|credential|pat|cookie|session|"
    r"database[_-]?(?:url|uri)|db[_-]?(?:url|uri)|dsn|"
    r"connection[_-]?string)"
)
_SENSITIVE_LABEL = (
    r"(?:[a-z0-9.-]+[_-])?"
    + _SENSITIVE_CORE
    + r"(?:[_-][a-z0-9.-]+)?"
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
    rf"(?i)(?:^|[_-]){_SENSITIVE_CORE}(?:$|[_-])"
)
_ENVIRONMENT_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_UNSAFE_ACTION = re.compile(
    rf"(?i)(?<![a-z0-9])({'|'.join(sorted(UNSAFE_ACTIONS))})(?![a-z0-9])"
)


@dataclass(frozen=True)
class ProbeSpec:
    """One exact audit-owned read-only command and its prerequisites.

    Environment names are matched case-sensitively.  Every explicit secret is
    also a required environment value; omitting ``secret_environment`` keeps
    the legacy sensitive-name fallback for existing probe specifications.
    """

    asset_id: str
    probe_id: str
    argv: tuple[str, ...]
    read_only: bool
    required_executables: tuple[str, ...] = ()
    required_environment: tuple[str, ...] = ()
    required_applications: tuple[str, ...] = ()
    required_services: tuple[str, ...] = ()
    secret_environment: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        secret_environment = _normalise_environment_names(
            "secret_environment", self.secret_environment
        )
        required_environment = _normalise_environment_names(
            "required_environment", self.required_environment
        )
        object.__setattr__(self, "argv", tuple(str(part) for part in self.argv))
        object.__setattr__(
            self,
            "required_executables",
            tuple(str(item) for item in self.required_executables),
        )
        object.__setattr__(
            self,
            "required_environment",
            required_environment,
        )
        object.__setattr__(
            self,
            "required_applications",
            tuple(str(item) for item in self.required_applications),
        )
        object.__setattr__(
            self,
            "required_services",
            tuple(str(item) for item in self.required_services),
        )
        object.__setattr__(self, "secret_environment", secret_environment)
        if not self.asset_id or not self.probe_id or not self.argv:
            raise ValueError("probe requires asset_id, probe_id, and argv")
        required_names = set(required_environment)
        undeclared = tuple(
            name
            for name in secret_environment
            if name not in required_names
        )
        if undeclared:
            raise ValueError(
                "secret_environment must also be present in required_environment: "
                + ", ".join(undeclared)
            )


@dataclass(frozen=True)
class ExecutionPolicy:
    """Explicit authorization boundary for executable audit tiers."""

    execution_backend: str = "blocked"
    selected_asset_ids: tuple[str, ...] = ()
    allowed_probes: tuple[ProbeSpec, ...] = ()
    available_applications: tuple[tuple[str, bool], ...] = ()
    available_services: tuple[tuple[str, bool], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "selected_asset_ids",
            tuple(dict.fromkeys(str(item) for item in self.selected_asset_ids)),
        )
        object.__setattr__(self, "allowed_probes", tuple(self.allowed_probes))
        object.__setattr__(
            self,
            "available_applications",
            tuple(sorted((str(name), bool(value)) for name, value in self.available_applications)),
        )
        object.__setattr__(
            self,
            "available_services",
            tuple(sorted((str(name), bool(value)) for name, value in self.available_services)),
        )
        if self.execution_backend not in {"blocked", "unisolated"}:
            raise ValueError(f"unsupported execution backend: {self.execution_backend}")

    @classmethod
    def unisolated(
        cls,
        *,
        selected_asset_ids: Iterable[str],
        allowed_probes: Iterable[ProbeSpec],
        available_applications: Mapping[str, bool] | None = None,
        available_services: Mapping[str, bool] | None = None,
    ) -> "ExecutionPolicy":
        """Create explicit user-trusted authorization without claiming isolation."""
        return cls(
            execution_backend="unisolated",
            selected_asset_ids=tuple(selected_asset_ids),
            allowed_probes=tuple(allowed_probes),
            available_applications=tuple((available_applications or {}).items()),
            available_services=tuple((available_services or {}).items()),
        )

    @property
    def execution_context(self) -> str:
        if self.execution_backend == "unisolated":
            return UNISOLATED_CONTEXT
        return BLOCKED_CONTEXT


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
    execution_context: str
    started: bool
    outcome: OutcomeCategory | None = field(default=None, kw_only=True)

    def to_dict(self) -> dict[str, object]:
        """Return a deterministic JSON-ready record."""
        return {
            "command": list(self.command),
            "duration_seconds": self.duration_seconds,
            "execution_context": self.execution_context,
            "exit_code": self.exit_code,
            "message": self.message,
            "outcome": self.outcome.value if self.outcome is not None else None,
            "started": self.started,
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


class _BoundedStream:
    """Drain a pipe completely while retaining at most the evidence byte cap."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.truncated = False

    def drain(self, stream) -> None:
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    return
                available = MAX_OUTPUT_BYTES - len(self.data)
                if available > 0:
                    self.data.extend(chunk[:available])
                if len(chunk) > available:
                    self.truncated = True
        finally:
            stream.close()

    def render(self, secret_values: Iterable[str]) -> str:
        secrets = tuple(secret_values)
        data = bytes(self.data)
        if self.truncated:
            data = _redact_incomplete_secret_suffix(data, secrets)
        text = data.decode("utf-8", errors="replace")
        redacted = _redact_text(text, secrets)
        if self.truncated:
            return _with_truncation_marker(redacted)
        return _bounded_text(redacted)


def classify_backend(
    *,
    probe: ProbeSpec | None,
    policy: ExecutionPolicy,
    env_allowlist: Iterable[str] | Mapping[str, str] = (),
) -> BackendClassification:
    """Classify exact probe prerequisites without executing the probe."""
    if probe is None:
        return BackendClassification(
            status=Status.BLOCKED,
            message="backend blocked; no explicit read-only probe is available",
        )

    environment = _allowlisted_environment(env_allowlist)
    secret_values = secret_environment_values(
        probe,
        environment,
        authorized_probes=policy.allowed_probes,
    )
    reasons, missing_apps, missing_services, missing_credentials = (
        _probe_blockers(probe, policy, environment, require_read_only=True)
    )
    if reasons:
        return BackendClassification(
            status=Status.BLOCKED,
            message=_evidence(
                "backend blocked; " + "; ".join(reasons), secret_values
            ),
            missing_applications=missing_apps,
            missing_services=missing_services,
            missing_credentials=missing_credentials,
        )
    return BackendClassification(
        status=Status.PASS,
        message=_evidence(
            "exact read-only probe is authorized by "
            f"{policy.execution_context}",
            secret_values,
        ),
    )


def run_checked(
    command: Sequence[str | os.PathLike[str]],
    timeout: float,
    env_allowlist: Iterable[str] | Mapping[str, str],
    *,
    policy: ExecutionPolicy | None = None,
    probe: ProbeSpec | None = None,
    require_read_only: bool = False,
) -> ExecutionResult:
    """Run one exact authorized probe with bounded, redacted evidence."""
    command_parts = _normalise_command(command)
    execution_policy = policy or ExecutionPolicy()
    environment = _allowlisted_environment(env_allowlist)
    secret_values = secret_environment_values(
        probe,
        environment,
        authorized_probes=execution_policy.allowed_probes,
    )
    reported_command = redact_command(command_parts, secret_values)
    blocked_message = _authorization_failure(
        command_parts,
        probe,
        execution_policy,
        environment,
        require_read_only=require_read_only,
    )
    if blocked_message is not None:
        return _result(
            command=reported_command,
            status=Status.BLOCKED,
            message=_evidence(blocked_message, secret_values),
            context=execution_policy.execution_context,
            started=False,
            outcome=OutcomeCategory.POLICY_BLOCKED,
        )

    started_at = time.monotonic()
    try:
        process = subprocess.Popen(
            command_parts,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            start_new_session=os.name == "posix",
            creationflags=(
                getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                if os.name == "nt"
                else 0
            ),
        )
    except (FileNotFoundError, PermissionError, OSError) as error:
        return _result(
            command=reported_command,
            status=Status.BLOCKED,
            message="executable became unavailable before process start",
            context=execution_policy.execution_context,
            started=False,
            stderr=_evidence(str(error), secret_values),
            duration=_duration_since(started_at),
            outcome=OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE,
        )

    assert process.stdout is not None
    assert process.stderr is not None
    stdout_buffer = _BoundedStream()
    stderr_buffer = _BoundedStream()
    readers = (
        threading.Thread(
            target=stdout_buffer.drain,
            args=(process.stdout,),
            name="audit-stdout-drain",
            daemon=True,
        ),
        threading.Thread(
            target=stderr_buffer.drain,
            args=(process.stderr,),
            name="audit-stderr-drain",
            daemon=True,
        ),
    )
    for reader in readers:
        reader.start()

    timed_out = False
    wait_error: OSError | None = None
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _terminate_process_group(process)
    except OSError as error:
        wait_error = error
        _terminate_process_group(process)
    cleanup_anomaly: str | None = None
    if not timed_out and wait_error is None and _process_group_has_members(process):
        cleanup_anomaly = (
            "leader exited while descendant process-group members survived"
        )
        _terminate_process_group(process)

    readers_stopped = _join_readers(readers)
    if not readers_stopped:
        if cleanup_anomaly is None and not timed_out and wait_error is None:
            cleanup_anomaly = "leader exited with open descendant reader pipes"
        _terminate_process_group(process)
        readers_stopped = _join_readers(readers)
    if not readers_stopped:
        for stream in (process.stdout, process.stderr):
            try:
                stream.close()
            except OSError:
                pass
        _join_readers(readers)

    stdout = stdout_buffer.render(secret_values)
    stderr = stderr_buffer.render(secret_values)
    duration = _duration_since(started_at)
    if timed_out:
        return _result(
            command=reported_command,
            status=Status.FAIL,
            message=f"command timed out after {timeout:g} seconds",
            context=execution_policy.execution_context,
            started=True,
            stdout=stdout,
            stderr=stderr,
            duration=duration,
            outcome=OutcomeCategory.TIMEOUT,
        )
    if wait_error is not None:
        return _result(
            command=reported_command,
            status=Status.FAIL,
            message="started process could not be reaped cleanly",
            context=execution_policy.execution_context,
            started=True,
            stdout=stdout,
            stderr=_bounded_text(
                stderr + "\n" + _evidence(str(wait_error), secret_values)
            ),
            duration=duration,
            outcome=OutcomeCategory.EXECUTION_FAILURE,
        )

    return_code = process.returncode
    if cleanup_anomaly is not None:
        return _result(
            command=reported_command,
            status=Status.FAIL,
            message=cleanup_anomaly + "; process group terminated",
            context=execution_policy.execution_context,
            started=True,
            exit_code=return_code,
            stdout=stdout,
            stderr=stderr,
            duration=duration,
            outcome=OutcomeCategory.DESCENDANT_PROCESS_LEAK,
        )
    status = Status.PASS if return_code == 0 else Status.FAIL
    return _result(
        command=reported_command,
        status=status,
        message=(
            "command completed successfully"
            if return_code == 0
            else f"command exited with code {return_code}"
        ),
        context=execution_policy.execution_context,
        started=True,
        exit_code=return_code,
        stdout=stdout,
        stderr=stderr,
        duration=duration,
        outcome=(
            OutcomeCategory.SUCCESS
            if status is Status.PASS
            else OutcomeCategory.EXECUTION_FAILURE
        ),
    )


def _result(
    *,
    command: tuple[str, ...],
    status: Status,
    message: str,
    context: str,
    started: bool,
    exit_code: int | None = None,
    stdout: str = "",
    stderr: str = "",
    duration: float = 0.0,
    outcome: OutcomeCategory | None = None,
) -> ExecutionResult:
    return ExecutionResult(
        command=command,
        status=status,
        exit_code=exit_code,
        duration_seconds=duration,
        stdout=stdout,
        stderr=stderr,
        message=message,
        execution_context=context,
        started=started,
        outcome=outcome,
    )


def _authorization_failure(
    command: tuple[str, ...],
    probe: ProbeSpec | None,
    policy: ExecutionPolicy,
    environment: Mapping[str, str],
    *,
    require_read_only: bool,
) -> str | None:
    if policy.execution_backend == "blocked":
        return "no verified execution backend is available; process was not started"
    if probe is None:
        return "no explicit read-only ProbeSpec was declared"
    if tuple(command) != probe.argv:
        return "requested argv does not exactly match the declared probe"
    reasons, _, _, _ = _probe_blockers(
        probe,
        policy,
        environment,
        require_read_only=require_read_only,
    )
    if reasons:
        return "probe blocked; " + "; ".join(reasons)
    return None


def _probe_blockers(
    probe: ProbeSpec,
    policy: ExecutionPolicy,
    environment: Mapping[str, str],
    *,
    require_read_only: bool,
) -> tuple[list[str], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    reasons: list[str] = []
    if policy.execution_backend != "unisolated":
        reasons.append("no verified execution backend is available")
    if probe.asset_id not in policy.selected_asset_ids:
        reasons.append(f"asset is not explicitly selected: {probe.asset_id}")
    if probe not in policy.allowed_probes:
        reasons.append(f"probe is not explicitly allowed: {probe.probe_id}")
    if require_read_only and not probe.read_only:
        reasons.append(f"probe is not declared read-only: {probe.probe_id}")
    unsafe_action = _find_unsafe_action(probe.argv)
    if unsafe_action is not None:
        reasons.append(f"refused unsafe action command: {unsafe_action}")

    executable_names = tuple(dict.fromkeys((probe.argv[0], *probe.required_executables)))
    missing_executables = tuple(
        name
        for name in executable_names
        if not _executable_available(name, environment.get("PATH", ""))
    )
    if missing_executables:
        reasons.append(
            "executables not available: " + ", ".join(missing_executables)
        )

    missing_credentials = tuple(
        sorted(name for name in probe.required_environment if not environment.get(name))
    )
    if missing_credentials:
        reasons.append("credentials: " + ", ".join(missing_credentials))

    undeclared_sensitive_environment = tuple(
        sorted(
            name
            for name in environment
            if is_sensitive_environment_name(name)
            and name not in probe.required_environment
        )
    )
    if undeclared_sensitive_environment:
        reasons.append(
            "sensitive environment is not declared by probe: "
            + ", ".join(undeclared_sensitive_environment)
        )

    applications = dict(policy.available_applications)
    missing_applications = tuple(
        sorted(
            name
            for name in probe.required_applications
            if not applications.get(name, False)
        )
    )
    if missing_applications:
        reasons.append("applications: " + ", ".join(missing_applications))

    services = dict(policy.available_services)
    missing_services = tuple(
        sorted(name for name in probe.required_services if not services.get(name, False))
    )
    if missing_services:
        reasons.append("services: " + ", ".join(missing_services))
    return reasons, missing_applications, missing_services, missing_credentials


def _normalise_command(
    command: Sequence[str | os.PathLike[str]],
) -> tuple[str, ...]:
    if isinstance(command, (str, bytes)):
        raise TypeError("command must be a sequence of arguments, not a string")
    parts = tuple(os.fspath(part) for part in command)
    if not parts:
        raise ValueError("command must not be empty")
    return parts


def _normalise_environment_names(
    field: str,
    values: Iterable[object],
) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)):
        raise ValueError(f"{field} must be a sequence of environment names")
    try:
        items = tuple(values)
    except TypeError as error:
        raise ValueError(
            f"{field} must be a sequence of environment names"
        ) from error
    for item in items:
        if not isinstance(item, str) or _ENVIRONMENT_NAME.fullmatch(item) is None:
            raise ValueError(f"{field} contains an invalid environment name")
    return tuple(dict.fromkeys(items))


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


def is_sensitive_environment_name(name: str) -> bool:
    """Return whether a legacy environment name should be secret by default."""
    return _SENSITIVE_NAME.search(name) is not None


def secret_environment_values(
    probe: ProbeSpec | None,
    environment: Mapping[str, str],
    *,
    authorized_probes: Iterable[ProbeSpec] = (),
) -> tuple[str, ...]:
    """Return values that must never appear in execution evidence.

    Explicit declarations support arbitrary environment names.  The name-based
    fallback covers legacy ProbeSpecs and also protects accidentally allowlisted
    conventional credential variables before authorization fails closed.
    """
    names = [name for name in environment if is_sensitive_environment_name(name)]
    probes = tuple(
        dict.fromkeys(
            candidate
            for candidate in (probe, *tuple(authorized_probes))
            if candidate is not None
        )
    )
    for candidate in probes:
        names.extend(candidate.secret_environment)
        names.extend(
            name
            for name in candidate.required_environment
            if is_sensitive_environment_name(name)
        )
    return tuple(
        dict.fromkeys(
            environment[name]
            for name in names
            if environment.get(name)
        )
    )


def _executable_available(executable: str, path: str) -> bool:
    candidate = os.path.expanduser(executable)
    if os.path.dirname(candidate):
        return os.path.isfile(candidate) and os.access(candidate, os.X_OK)
    return shutil.which(candidate, path=path) is not None


def _find_unsafe_action(command: Sequence[str]) -> str | None:
    for part in command:
        match = _UNSAFE_ACTION.search(part)
        if match is not None:
            return match.group(1).lower()
    return None


def _process_group_has_members(process: subprocess.Popen[bytes]) -> bool:
    """Return whether the audit-owned POSIX process group still has members."""
    if os.name != "posix":
        return False
    try:
        os.killpg(process.pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _join_readers(
    readers: Sequence[threading.Thread], timeout: float = 1.0
) -> bool:
    """Join pipe drainers within one shared deadline."""
    deadline = time.monotonic() + timeout
    for reader in readers:
        reader.join(timeout=max(0.0, deadline - time.monotonic()))
    return all(not reader.is_alive() for reader in readers)


def _terminate_process_group(process: subprocess.Popen[bytes]) -> None:
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=0.2)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    elif os.name == "nt":
        try:
            process.send_signal(getattr(signal, "CTRL_BREAK_EVENT", signal.SIGTERM))
        except (OSError, ValueError):
            process.terminate()
        try:
            process.wait(timeout=0.2)
        except subprocess.TimeoutExpired:
            process.kill()
    else:
        process.terminate()
        try:
            process.wait(timeout=0.2)
        except subprocess.TimeoutExpired:
            process.kill()
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=1)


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


def _redact_incomplete_secret_suffix(
    value: bytes, secret_values: Iterable[str]
) -> bytes:
    matched_bytes = 0
    for secret in secret_values:
        encoded = secret.encode("utf-8")
        for size in range(min(len(value), len(encoded) - 1), 0, -1):
            if value.endswith(encoded[:size]):
                matched_bytes = max(matched_bytes, size)
                break
    if not matched_bytes:
        return value
    return value[:-matched_bytes] + REDACTION_MARKER.encode("utf-8")


def redact_command(
    command: Sequence[str], secret_values: Iterable[str]
) -> tuple[str, ...]:
    """Return argv evidence with sensitive flags and exact values redacted."""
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


def _with_truncation_marker(value: str) -> str:
    marker = TRUNCATION_MARKER.encode("utf-8")
    encoded = value.encode("utf-8")
    prefix = encoded[: MAX_OUTPUT_BYTES - len(marker)].decode(
        "utf-8", errors="ignore"
    )
    return prefix + TRUNCATION_MARKER
