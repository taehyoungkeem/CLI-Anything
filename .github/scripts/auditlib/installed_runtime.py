"""Plan and execute installed-tier checks without executing harness metadata."""

from __future__ import annotations

import ast
import hashlib
import io
import os
import re
import stat
import sys
import tempfile
import zipfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from email.parser import Parser
from functools import partial
from pathlib import Path
from typing import Any

from packaging.markers import default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from .build_backend import BuildBackendProvision
from .discovery import HarnessAsset
from .execution import BLOCKED_CONTEXT, UNISOLATED_CONTEXT, ExecutionResult
from .models import CheckResult, OutcomeCategory, Severity, Status


_LOCK_PATTERN = re.compile(
    r"^(?P<name>[A-Za-z0-9_.-]+)==(?P<version>[A-Za-z0-9_.!+~-]+) "
    r"--hash=sha256:(?P<sha256>[0-9a-f]{64})$"
)
_ENTRY_POINT_PATTERN = re.compile(
    r"^([A-Za-z0-9_.-]+)\s*=\s*[A-Za-z_][A-Za-z0-9_.]*:"
    r"[A-Za-z_][A-Za-z0-9_.]*$"
)


class InstalledRuntimeError(ValueError):
    """Installed-tier metadata or local dependency provisioning is incomplete."""


@dataclass(frozen=True)
class LockedRequirement:
    """One exact distribution pin and wheel digest from a local lock."""

    name: str
    version: str
    sha256: str

    @property
    def requirement_line(self) -> str:
        return f"{self.name}=={self.version} --hash=sha256:{self.sha256}"

    @property
    def filename(self) -> str:
        distribution = self.name.replace("-", "_")
        return f"{distribution}-{self.version}-py3-none-any.whl"


@dataclass(frozen=True)
class LockedWheel:
    """A hash-validated wheel plus its statically read runtime requirements."""

    lock: LockedRequirement
    path: Path
    requires_dist: tuple[Requirement, ...]


@dataclass(frozen=True)
class LockedWheelhouse:
    """The complete validated union of the applicable installed-tier locks."""

    wheelhouse: Path
    wheels: tuple[LockedWheel, ...]

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(wheel.lock.name for wheel in self.wheels)


@dataclass(frozen=True)
class LockedDependencyPlan:
    """The deterministic locked closure selected for one installed-tier stage."""

    wheelhouse: Path
    wheels: tuple[LockedWheel, ...]

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(wheel.lock.name for wheel in self.wheels)

    @property
    def requirement_lines(self) -> tuple[str, ...]:
        return tuple(wheel.lock.requirement_line for wheel in self.wheels)


@dataclass(frozen=True)
class InstalledAuditOperations:
    """Audit-owned hooks used by the modular installed-stage runner."""

    unsafe_source_action: Callable[..., Any]
    run_probe: Callable[..., Any]
    execution_environment: Callable[..., Any]
    environment_executable: Callable[..., Any]
    purge_backend: Callable[..., Any]
    verify_backend: Callable[..., Any]
    execution_check: Callable[..., Any]
    blocked: Callable[..., Any]
    failed: Callable[..., Any]
    console_command: Callable[..., Any]
    offline_test_files: Callable[..., Any]
    classify_outcome: Callable[..., Any]


@dataclass(frozen=True)
class _StaticSetupMetadata:
    keywords: dict[str, ast.expr]


def static_install_requires(setup_path: Path) -> tuple[Requirement, ...]:
    """Return a harness's literal ``install_requires`` without executing setup.py."""
    metadata = _static_setup_metadata(setup_path)
    value = metadata.keywords.get("install_requires")
    if value is None:
        return ()
    try:
        values = ast.literal_eval(value)
    except (ValueError, TypeError) as error:
        raise InstalledRuntimeError(
            "setup.py install_requires must be a literal list or tuple"
        ) from error

    if not isinstance(values, (list, tuple)) or not all(
        isinstance(value, str) for value in values
    ):
        raise InstalledRuntimeError(
            "setup.py install_requires must be a literal list or tuple of strings"
        )
    try:
        return tuple(Requirement(value) for value in values)
    except InvalidRequirement as error:
        raise InstalledRuntimeError(
            f"setup.py contains an invalid install_requires entry: {error}"
        ) from error


def static_console_command(setup_path: Path) -> str:
    """Return one literal console script from the recognized setup() call."""
    metadata = _static_setup_metadata(setup_path)
    entry_points_node = metadata.keywords.get("entry_points")
    if not isinstance(entry_points_node, ast.Dict):
        raise InstalledRuntimeError(
            "setup.py setup() must declare entry_points.console_scripts "
            "in a literal mapping"
        )
    try:
        entry_points = ast.literal_eval(entry_points_node)
    except (ValueError, TypeError) as error:
        raise InstalledRuntimeError(
            "setup.py entry_points must be a literal mapping"
        ) from error
    if not isinstance(entry_points, dict):
        raise InstalledRuntimeError(
            "setup.py entry_points must be a literal mapping"
        )
    console_nodes = [
        value
        for key, value in zip(
            entry_points_node.keys,
            entry_points_node.values,
            strict=True,
        )
        if isinstance(key, ast.Constant) and key.value == "console_scripts"
    ]
    if len(console_nodes) != 1 or "console_scripts" not in entry_points:
        raise InstalledRuntimeError(
            "setup.py entry_points must declare console_scripts exactly once"
        )
    console_node = console_nodes[0]
    console_scripts = entry_points["console_scripts"]
    if not isinstance(console_node, ast.List) or not isinstance(
        console_scripts, list
    ) or not all(isinstance(value, str) for value in console_scripts):
        raise InstalledRuntimeError(
            "setup.py console_scripts must be a literal string list"
        )
    if len(console_scripts) != 1:
        raise InstalledRuntimeError(
            "setup.py console_scripts must contain exactly one entry"
        )
    match = _ENTRY_POINT_PATTERN.fullmatch(console_scripts[0].strip())
    if match is None:
        raise InstalledRuntimeError(
            "setup.py console_scripts entry must use name=module:function"
        )
    return match.group(1)


def _static_setup_metadata(setup_path: Path) -> _StaticSetupMetadata:
    try:
        tree = ast.parse(setup_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError) as error:
        raise InstalledRuntimeError(
            f"cannot statically read setup.py {setup_path}: {error}"
        ) from error

    statements = tuple(_module_scope_statements(tree.body))
    imported_paths: dict[tuple[str, ...], list[int]] = {}
    binding_counts: dict[str, int] = {}
    for statement in statements:
        for local_name, setup_path_parts in _setup_import_bindings(statement):
            binding_counts[local_name] = binding_counts.get(local_name, 0) + 1
            if setup_path_parts is not None:
                imported_paths.setdefault(setup_path_parts, []).append(
                    statement.lineno
                )

    rebound_names: set[str] = set()
    for statement in statements:
        rebound_names.update(_statement_rebound_names(statement))

    setup_calls: list[ast.Call] = []
    for statement in statements:
        if not isinstance(statement, ast.Expr) or not isinstance(
            statement.value, ast.Call
        ):
            continue
        call = statement.value
        path = _expression_path(call.func)
        import_lines = imported_paths.get(path, [])
        if (
            len(import_lines) == 1
            and import_lines[0] < statement.lineno
            and binding_counts.get(path[0]) == 1
            and path[0] not in rebound_names
        ):
            setup_calls.append(call)

    if len(setup_calls) != 1:
        raise InstalledRuntimeError(
            "setup.py must contain exactly one recognized setuptools/distutils "
            f"setup() call; found {len(setup_calls)}"
        )
    call = setup_calls[0]
    if call.args:
        raise InstalledRuntimeError(
            "setup.py setup() metadata must use keyword arguments"
        )
    if any(keyword.arg is None for keyword in call.keywords):
        raise InstalledRuntimeError(
            "setup.py uses a dynamic setup keyword mapping"
        )
    keywords: dict[str, ast.expr] = {}
    for keyword in call.keywords:
        assert keyword.arg is not None
        if keyword.arg in keywords:
            raise InstalledRuntimeError(
                f"setup.py repeats setup() keyword: {keyword.arg}"
            )
        keywords[keyword.arg] = keyword.value
    return _StaticSetupMetadata(keywords=keywords)


def _module_scope_statements(
    statements: Sequence[ast.stmt],
) -> Sequence[ast.stmt]:
    flattened: list[ast.stmt] = []
    for statement in statements:
        flattened.append(statement)
        nested: list[Sequence[ast.stmt]] = []
        if isinstance(statement, (ast.If, ast.For, ast.AsyncFor, ast.While)):
            nested.extend((statement.body, statement.orelse))
        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            nested.append(statement.body)
        elif isinstance(statement, ast.Try):
            nested.extend(
                (
                    statement.body,
                    *(handler.body for handler in statement.handlers),
                    statement.orelse,
                    statement.finalbody,
                )
            )
        elif isinstance(statement, ast.Match):
            nested.extend(case.body for case in statement.cases)
        for child_statements in nested:
            flattened.extend(_module_scope_statements(child_statements))
    return flattened


def _setup_import_bindings(
    statement: ast.stmt,
) -> tuple[tuple[str, tuple[str, ...] | None], ...]:
    bindings: list[tuple[str, tuple[str, ...] | None]] = []
    if isinstance(statement, ast.ImportFrom):
        for imported in statement.names:
            local_name = imported.asname or imported.name
            setup_path: tuple[str, ...] | None = None
            if (
                statement.module in {"setuptools", "distutils.core"}
                and imported.name == "setup"
            ):
                setup_path = (local_name,)
            elif statement.module == "distutils" and imported.name == "core":
                setup_path = (local_name, "setup")
            bindings.append((local_name, setup_path))
    elif isinstance(statement, ast.Import):
        for imported in statement.names:
            local_name = imported.asname or imported.name.split(".", 1)[0]
            setup_path = None
            if imported.name == "setuptools":
                setup_path = (local_name, "setup")
            elif imported.name == "distutils.core":
                setup_path = (
                    (local_name, "setup")
                    if imported.asname
                    else ("distutils", "core", "setup")
                )
            bindings.append((local_name, setup_path))
    return tuple(bindings)


def _statement_rebound_names(statement: ast.stmt) -> set[str]:
    targets: list[ast.expr] = []
    names: set[str] = set()
    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        names.add(statement.name)
    elif isinstance(statement, ast.Assign):
        targets.extend(statement.targets)
    elif isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
        targets.append(statement.target)
    elif isinstance(statement, ast.Delete):
        targets.extend(statement.targets)
    elif isinstance(statement, (ast.For, ast.AsyncFor)):
        targets.append(statement.target)
    elif isinstance(statement, (ast.With, ast.AsyncWith)):
        targets.extend(
            item.optional_vars
            for item in statement.items
            if item.optional_vars is not None
        )
    for target in targets:
        names.update(
            node.id
            for node in ast.walk(target)
            if isinstance(node, ast.Name)
        )
    return names


def _expression_path(node: ast.expr) -> tuple[str, ...]:
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, ast.Attribute):
        parent = _expression_path(node.value)
        return (*parent, node.attr) if parent else ()
    return ()


def resolve_locked_requirements(
    requirements: tuple[Requirement, ...],
    wheelhouse: Path | None,
    lock_path: Path,
    *,
    catalog: LockedWheelhouse | None = None,
) -> LockedDependencyPlan:
    """Resolve only the declared locked roots and their wheel-metadata closure."""
    root = _validated_wheelhouse(wheelhouse)
    locks = _load_requirement_lock(lock_path)
    if catalog is None:
        catalog = validate_locked_wheelhouse(root, (lock_path,))
    elif catalog.wheelhouse != root:
        raise InstalledRuntimeError(
            "prevalidated installed wheelhouse does not match the requested path"
        )
    catalog_wheels = {wheel.lock.name: wheel for wheel in catalog.wheels}
    environment = default_environment()
    selected: dict[str, LockedWheel] = {}
    pending = list(requirements)
    while pending:
        requirement = pending.pop(0)
        if requirement.marker is not None and not requirement.marker.evaluate(
            environment={**environment, "extra": ""}
        ):
            continue
        if requirement.url is not None or requirement.extras:
            raise InstalledRuntimeError(
                f"requirement is not covered by the plain wheel lock: {requirement}"
            )
        name = canonicalize_name(requirement.name)
        lock = locks.get(name)
        if lock is None:
            raise InstalledRuntimeError(
                f"declared or transitive requirement is not covered by the lock: "
                f"{requirement}"
            )
        if Version(lock.version) not in requirement.specifier:
            raise InstalledRuntimeError(
                f"locked {lock.name}=={lock.version} does not satisfy {requirement}"
            )
        if name in selected:
            continue
        wheel = catalog_wheels.get(name)
        if wheel is None or wheel.lock != lock:
            raise InstalledRuntimeError(
                f"locked wheel catalog does not contain {lock.requirement_line}"
            )
        selected[name] = wheel
        pending.extend(wheel.requires_dist)
    return LockedDependencyPlan(
        wheelhouse=root,
        wheels=tuple(selected[name] for name in sorted(selected)),
    )


def write_selected_requirements(plan: LockedDependencyPlan, path: Path) -> None:
    """Write the exact selected closure for pip ``--require-hashes``."""
    path.write_text(
        "".join(f"{line}\n" for line in plan.requirement_lines),
        encoding="utf-8",
    )


def validate_locked_wheelhouse(
    wheelhouse: Path | None,
    lock_paths: Sequence[Path],
) -> LockedWheelhouse:
    """Validate that a wheelhouse is exactly the normalized lock union."""
    root = _validated_wheelhouse(wheelhouse)
    locks = _load_requirement_locks(lock_paths)
    seen: dict[str, LockedWheel] = {}
    try:
        entries = sorted(root.iterdir(), key=lambda path: path.name)
    except OSError as error:
        raise InstalledRuntimeError(
            f"cannot enumerate installed dependency wheelhouse {root}: {error}"
        ) from error
    for path in entries:
        try:
            metadata = path.lstat()
        except OSError as error:
            raise InstalledRuntimeError(
                f"cannot inspect installed wheelhouse entry {path}: {error}"
            ) from error
        if stat.S_ISLNK(metadata.st_mode):
            raise InstalledRuntimeError(
                "installed wheelhouse entry must be a private regular file, "
                f"not a symlink: {path.name}"
            )
        if not stat.S_ISREG(metadata.st_mode):
            raise InstalledRuntimeError(
                f"installed wheelhouse entry must be a regular file: {path.name}"
            )
        if metadata.st_nlink != 1:
            raise InstalledRuntimeError(
                f"installed wheelhouse entry must not be hard-linked: {path.name}"
            )
        if path.suffix != ".whl":
            raise InstalledRuntimeError(
                f"unexpected source or non-wheel file in wheelhouse: {path.name}"
            )
        try:
            parsed_name, parsed_version, build, tags = parse_wheel_filename(path.name)
        except (InvalidVersion, ValueError) as error:
            raise InstalledRuntimeError(
                f"malformed wheel filename in wheelhouse: {path.name}"
            ) from error
        name = canonicalize_name(parsed_name)
        lock = locks.get(name)
        if lock is None:
            raise InstalledRuntimeError(
                f"unexpected wheel distribution in wheelhouse: {path.name}"
            )
        if parsed_version != Version(lock.version):
            raise InstalledRuntimeError(
                f"unexpected wheel version in wheelhouse: {path.name}; "
                f"expected {lock.version}"
            )
        if build:
            raise InstalledRuntimeError(
                f"unexpected wheel build tag in wheelhouse: {path.name}"
            )
        if {str(tag) for tag in tags} != {"py3-none-any"}:
            raise InstalledRuntimeError(
                f"unexpected wheel compatibility tag in wheelhouse: {path.name}"
            )
        if path.name != lock.filename:
            raise InstalledRuntimeError(
                f"unexpected or duplicate wheel candidate in wheelhouse: {path.name}; "
                f"expected {lock.filename}"
            )
        if name in seen:
            raise InstalledRuntimeError(
                f"duplicate wheel candidate in wheelhouse: {path.name}"
            )
        seen[name] = _load_locked_wheel(path, lock)
    missing = tuple(sorted(set(locks) - set(seen)))
    if missing:
        raise InstalledRuntimeError(
            "locked wheel is missing for distributions: " + ", ".join(missing)
        )
    return LockedWheelhouse(
        wheelhouse=root,
        wheels=tuple(seen[name] for name in sorted(seen)),
    )


def _validated_wheelhouse(wheelhouse: Path | None) -> Path:
    if wheelhouse is None:
        raise InstalledRuntimeError(
            "installed dependencies require --installed-wheelhouse"
        )
    requested = wheelhouse.expanduser().absolute()
    try:
        root = requested.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise InstalledRuntimeError(
            f"cannot resolve installed dependency wheelhouse {requested}: {error}"
        ) from error
    if not root.is_dir():
        raise InstalledRuntimeError(
            f"installed dependency wheelhouse is not a directory: {root}"
        )
    return root


def _load_requirement_lock(path: Path) -> dict[str, LockedRequirement]:
    try:
        lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
    except (OSError, UnicodeError) as error:
        raise InstalledRuntimeError(
            f"cannot read installed dependency lock {path}: {error}"
        ) from error
    locks: dict[str, LockedRequirement] = {}
    for line in lines:
        match = _LOCK_PATTERN.fullmatch(line)
        if match is None:
            raise InstalledRuntimeError(
                "installed dependency lock entries must use "
                "NAME==VERSION --hash=sha256:DIGEST"
            )
        name = canonicalize_name(match.group("name"))
        try:
            Version(match.group("version"))
        except InvalidVersion as error:
            raise InstalledRuntimeError(
                f"installed dependency lock has invalid version: {line}"
            ) from error
        if name in locks:
            raise InstalledRuntimeError(
                f"installed dependency lock repeats distribution: {name}"
            )
        locks[name] = LockedRequirement(
            name=name,
            version=match.group("version"),
            sha256=match.group("sha256"),
        )
    return locks


def _load_requirement_locks(
    paths: Sequence[Path],
) -> dict[str, LockedRequirement]:
    if not paths:
        raise InstalledRuntimeError(
            "installed wheelhouse validation requires at least one lock"
        )
    locks: dict[str, LockedRequirement] = {}
    for path in paths:
        for name, lock in _load_requirement_lock(path).items():
            previous = locks.get(name)
            if previous is not None and previous != lock:
                raise InstalledRuntimeError(
                    f"installed dependency locks conflict for distribution: {name}"
                )
            locks[name] = lock
    return locks


def _load_locked_wheel(path: Path, lock: LockedRequirement) -> LockedWheel:
    wheel_bytes = _read_private_regular_file(path)
    digest = hashlib.sha256(wheel_bytes).hexdigest()
    if digest != lock.sha256:
        raise InstalledRuntimeError(
            f"locked wheel sha256 mismatch for {lock.name}=={lock.version}; "
            f"expected {lock.sha256}; observed {path.name}={digest}"
        )
    try:
        with zipfile.ZipFile(io.BytesIO(wheel_bytes)) as archive:
            metadata_names = sorted(
                name
                for name in archive.namelist()
                if name.count("/") == 1 and name.endswith(".dist-info/METADATA")
            )
            if len(metadata_names) != 1:
                raise InstalledRuntimeError(
                    f"locked wheel must contain exactly one METADATA file: {path.name}"
                )
            metadata_text = archive.read(metadata_names[0]).decode("utf-8")
    except (OSError, UnicodeError, KeyError, zipfile.BadZipFile) as error:
        raise InstalledRuntimeError(
            f"cannot statically inspect locked wheel {path.name}: {error}"
        ) from error
    metadata = Parser().parsestr(metadata_text)
    if canonicalize_name(metadata.get("Name", "")) != lock.name:
        raise InstalledRuntimeError(f"locked wheel metadata name mismatch: {path.name}")
    if metadata.get("Version") != lock.version:
        raise InstalledRuntimeError(
            f"locked wheel metadata version mismatch: {path.name}"
        )
    try:
        requires_dist = tuple(
            Requirement(value) for value in metadata.get_all("Requires-Dist", [])
        )
    except InvalidRequirement as error:
        raise InstalledRuntimeError(
            f"locked wheel has invalid Requires-Dist metadata: {path.name}: {error}"
        ) from error
    return LockedWheel(lock=lock, path=path, requires_dist=requires_dist)


def _read_private_regular_file(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise InstalledRuntimeError(
                    f"locked wheel must be a regular file: {path}"
                )
            if metadata.st_nlink != 1:
                raise InstalledRuntimeError(f"locked wheel is hard-linked: {path}")
            return stream.read()
    except InstalledRuntimeError:
        raise
    except OSError as error:
        raise InstalledRuntimeError(
            f"cannot read locked wheel without following links {path}: {error}"
        ) from error


def _locked_pip_command(
    python: Path,
    wheelhouse: Path,
    requirements_path: Path,
) -> list[str]:
    return [
        str(python),
        "-m",
        "pip",
        "install",
        "--disable-pip-version-check",
        "--no-input",
        "--no-index",
        "--no-deps",
        "--no-compile",
        "--only-binary=:all:",
        "--require-hashes",
        "--find-links",
        str(wheelhouse),
        "-r",
        str(requirements_path),
    ]


def _not_started_failure(
    command: Sequence[str],
    message: str,
    execution_context: str,
) -> ExecutionResult:
    return ExecutionResult(
        command=tuple(str(part) for part in command),
        status=Status.FAIL,
        exit_code=None,
        duration_seconds=0.0,
        stdout="",
        stderr="",
        message=message,
        execution_context=execution_context,
        started=False,
    )


def _with_execution_status(
    result: ExecutionResult,
    status: Status,
) -> ExecutionResult:
    return ExecutionResult(
        command=result.command,
        status=status,
        exit_code=result.exit_code,
        duration_seconds=result.duration_seconds,
        stdout=result.stdout,
        stderr=result.stderr,
        message=result.message,
        execution_context=result.execution_context,
        started=result.started,
    )


def _with_execution_message(
    result: ExecutionResult,
    detail: str,
) -> ExecutionResult:
    return ExecutionResult(
        command=result.command,
        status=result.status,
        exit_code=result.exit_code,
        duration_seconds=result.duration_seconds,
        stdout=result.stdout,
        stderr=result.stderr,
        message=f"{result.message}; {detail}",
        execution_context=result.execution_context,
        started=result.started,
    )


def render_installed_execution_check(
    classify_outcome: Callable[..., OutcomeCategory],
    execution_check: Callable[..., CheckResult],
    asset: HarnessAsset,
    check_id: str,
    result: ExecutionResult,
    *,
    stage: str,
    tier: int | None = None,
    dependency_install: bool = False,
) -> CheckResult:
    """Render missing prerequisites as BLOCKED and real test failures as FAIL."""
    outcome = (
        OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY
        if dependency_install and result.status is not Status.PASS
        else classify_outcome(result, stage=stage)
    )
    rendered_result = result
    if result.status is Status.FAIL and outcome in {
        OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY,
        OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE,
    }:
        rendered_result = _with_execution_status(result, Status.BLOCKED)
    return execution_check(
        asset,
        check_id,
        "installed",
        rendered_result,
        tier=tier,
        outcome=outcome,
    )


def _installed_pass(
    asset: HarnessAsset,
    check_id: str,
    message: str,
    *,
    tier: int,
    execution_context: str,
) -> CheckResult:
    return CheckResult(
        asset.asset_id,
        check_id,
        "installed",
        Status.PASS,
        Severity.INFO,
        True,
        message,
        execution_context=execution_context,
        tier=tier,
        duration_seconds=0.0,
        evidence_method="applicability-check",
        evidence_summary=message,
        remediation_hint="No remediation required.",
        outcome=OutcomeCategory.SUCCESS,
    )


def _render_blocked_installed_followups(
    blocked: Callable[..., CheckResult],
    asset: HarnessAsset,
    check_ids: Sequence[str],
    message: str,
    execution_context: str,
    outcome: OutcomeCategory | None,
) -> list[CheckResult]:
    return [
        blocked(
            asset,
            check_id,
            "installed",
            message,
            execution_context=execution_context,
            tier=(
                3
                if check_id in {"installed-test-toolchain", "installed-tests"}
                else 2
            ),
            outcome=outcome,
        )
        for check_id in check_ids
    ]


def run_installed_checks(
    harnesses: Sequence[HarnessAsset],
    timeout: float,
    *,
    unsafe_actions: frozenset[str],
    allow_unisolated: bool,
    build_backend_provision: BuildBackendProvision | None,
    installed_wheelhouse: Path | None,
    runtime_lock_path: Path,
    test_toolchain_lock_path: Path,
    pytest_root_requirement: Requirement,
    operations: InstalledAuditOperations,
) -> list[CheckResult]:
    _unsafe_source_action = operations.unsafe_source_action
    _run_declared_probe = operations.run_probe
    _execution_environment = operations.execution_environment
    _environment_executable = operations.environment_executable
    purge_build_backend_install_target = operations.purge_backend
    verify_installed_build_backend = operations.verify_backend
    _execution_check = operations.execution_check
    _installed_execution_check = partial(
        render_installed_execution_check,
        operations.classify_outcome,
        operations.execution_check,
    )
    _blocked = operations.blocked
    _blocked_installed_followups = partial(
        _render_blocked_installed_followups,
        operations.blocked,
    )
    _failed = operations.failed
    _console_command = operations.console_command
    _offline_test_files = operations.offline_test_files
    _classify_installed_outcome = operations.classify_outcome

    checks: list[CheckResult] = []
    installed_catalog: LockedWheelhouse | None = None
    installed_catalog_error: InstalledRuntimeError | None = None
    if installed_wheelhouse is not None:
        try:
            installed_catalog = validate_locked_wheelhouse(
                installed_wheelhouse,
                (runtime_lock_path, test_toolchain_lock_path),
            )
        except InstalledRuntimeError as error:
            installed_catalog_error = error
    if allow_unisolated:
        if build_backend_provision is None:
            raise RuntimeError("installed build-backend preflight was not performed")
        checks.append(
            CheckResult(
                "audit:installed-tier",
                "installed-build-backend-preflight",
                "installed",
                Status.PASS,
                Severity.INFO,
                True,
                (
                    f"validated {build_backend_provision.lock.name}=="
                    f"{build_backend_provision.lock.version} "
                    f"from one local wheelhouse for {len(harnesses)} harness(es)"
                ),
                execution_context=UNISOLATED_CONTEXT,
                tier=2,
                duration_seconds=0.0,
                evidence_method="wheelhouse-preflight",
                evidence_summary=(
                    f"validated {build_backend_provision.lock.name}=="
                    f"{build_backend_provision.lock.version}"
                ),
                remediation_hint="No remediation required.",
                outcome=OutcomeCategory.SUCCESS,
            )
        )

    with tempfile.TemporaryDirectory(prefix="audit-assets-installed-") as temporary:
        temporary_root = Path(temporary)
        backend_requirements_path: Path | None = None
        if build_backend_provision is not None:
            backend_requirements_path = temporary_root / "build-backend.lock"
            backend_requirements_path.write_text(
                f"{build_backend_provision.lock.name}=="
                f"{build_backend_provision.lock.version} "
                f"--hash=sha256:{build_backend_provision.lock.sha256}\n",
                encoding="utf-8",
            )

        for index, asset in enumerate(harnesses):
            setup_path = Path(asset.setup_path)
            context = (
                UNISOLATED_CONTEXT if allow_unisolated else BLOCKED_CONTEXT
            )
            unsafe = _unsafe_source_action([setup_path], unsafe_actions)
            if unsafe is not None:
                checks.extend(
                    [
                        _blocked(
                            asset,
                            "editable-install",
                            "installed",
                            f"refused setup source containing unsafe action: {unsafe}",
                            execution_context=context,
                            outcome=OutcomeCategory.UNSAFE_SOURCE,
                        ),
                        _blocked(
                            asset,
                            "installed-console-command",
                            "installed",
                            "editable install was not safely available",
                            execution_context=context,
                            tier=2,
                            outcome=OutcomeCategory.UNSAFE_SOURCE,
                        ),
                        *_blocked_installed_followups(
                            asset,
                            (
                                "installed-build-backend-cleanup",
                                "installed-runtime-dependencies",
                                "installed-tests",
                            ),
                            "editable install was not safely available",
                            context,
                            OutcomeCategory.UNSAFE_SOURCE,
                        ),
                    ]
                )
                continue

            environment_root = temporary_root / f"venv-{index}"
            python = _environment_executable(environment_root, "python")
            install_command = [
                str(python),
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-input",
                "--no-index",
                "--no-deps",
                "--no-compile",
                "--no-build-isolation",
                "--config-settings",
                "editable_mode=compat",
                "-e",
                asset.path,
            ]
            try:
                runtime_requirements = static_install_requires(setup_path)
                if installed_catalog_error is not None:
                    raise InstalledRuntimeError(
                        "installed wheelhouse preflight blocked: "
                        f"{installed_catalog_error}"
                    )
                runtime_plan = (
                    resolve_locked_requirements(
                        runtime_requirements,
                        installed_wheelhouse,
                        runtime_lock_path,
                        catalog=installed_catalog,
                    )
                    if runtime_requirements
                    else None
                )
            except InstalledRuntimeError as error:
                checks.extend(
                    [
                        _blocked(
                            asset,
                            "editable-install",
                            "installed",
                            "runtime dependency preflight did not pass; setup.py "
                            "was not executed",
                            command=install_command,
                            execution_context=context,
                            tier=2,
                            outcome=(
                                OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY
                            ),
                        ),
                        _blocked(
                            asset,
                            "installed-runtime-dependencies",
                            "installed",
                            f"runtime dependency preflight blocked: {error}",
                            execution_context=context,
                            tier=2,
                            outcome=(
                                OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY
                            ),
                        ),
                        *_blocked_installed_followups(
                            asset,
                            (
                                "installed-build-backend-cleanup",
                                "installed-console-command",
                                "installed-tests",
                            ),
                            "runtime dependency preflight did not pass; setup.py "
                            "was not executed",
                            context,
                            OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY,
                        ),
                    ]
                )
                continue
            create_command = [sys.executable, "-m", "venv", str(environment_root)]
            create_result = _run_declared_probe(
                asset,
                "installed-environment",
                create_command,
                timeout,
                _execution_environment({"PYTHONDONTWRITEBYTECODE": "1"}),
                allow_unisolated=allow_unisolated,
                read_only=False,
            )
            checks.append(
                _execution_check(
                    asset,
                    "installed-environment",
                    "installed",
                    create_result,
                    outcome=_classify_installed_outcome(
                        create_result,
                        stage="installed-environment",
                    ),
                )
            )
            if create_result.status is not Status.PASS:
                outcome = _classify_installed_outcome(
                    create_result,
                    stage="installed-environment",
                )
                checks.extend(
                    [
                        _blocked(
                            asset,
                            "editable-install",
                            "installed",
                            "isolated environment could not be created",
                            command=install_command,
                            execution_context=create_result.execution_context,
                            outcome=outcome,
                        ),
                        _blocked(
                            asset,
                            "installed-console-command",
                            "installed",
                            "isolated environment could not be created",
                            execution_context=create_result.execution_context,
                            tier=2,
                            outcome=outcome,
                        ),
                        *_blocked_installed_followups(
                            asset,
                            (
                                "installed-build-backend-cleanup",
                                "installed-runtime-dependencies",
                                "installed-tests",
                            ),
                            "isolated environment could not be created",
                            create_result.execution_context,
                            outcome,
                        ),
                    ]
                )
                continue

            if build_backend_provision is None:
                checks.extend(
                    [
                        _blocked(
                            asset,
                            "editable-install",
                            "installed",
                            "hash-locked build backend was not provisioned",
                            command=install_command,
                            execution_context=create_result.execution_context,
                            outcome=OutcomeCategory.MISSING_BUILD_BACKEND,
                        ),
                        _blocked(
                            asset,
                            "installed-console-command",
                            "installed",
                            "hash-locked build backend was not provisioned",
                            execution_context=create_result.execution_context,
                            tier=2,
                            outcome=OutcomeCategory.MISSING_BUILD_BACKEND,
                        ),
                        *_blocked_installed_followups(
                            asset,
                            (
                                "installed-build-backend-cleanup",
                                "installed-runtime-dependencies",
                                "installed-tests",
                            ),
                            "hash-locked build backend was not provisioned",
                            create_result.execution_context,
                            OutcomeCategory.MISSING_BUILD_BACKEND,
                        ),
                    ]
                )
                continue
            assert backend_requirements_path is not None

            pip_environment = _execution_environment(
                {
                    "PIP_DISABLE_PIP_VERSION_CHECK": "1",
                    "PIP_NO_INDEX": "1",
                    "PIP_CONFIG_FILE": os.devnull,
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "PYTHONNOUSERSITE": "1",
                }
            )
            backend_command = _locked_pip_command(
                python,
                build_backend_provision.wheelhouse,
                backend_requirements_path,
            )
            initial_purge = purge_build_backend_install_target(
                build_backend_provision,
                environment_root,
                temporary_root,
            )
            if initial_purge.valid:
                backend_result = _run_declared_probe(
                    asset,
                    "installed-build-backend",
                    backend_command,
                    timeout,
                    pip_environment,
                    allow_unisolated=allow_unisolated,
                    read_only=False,
                )
            else:
                backend_result = _not_started_failure(
                    backend_command,
                    (
                        "refused build-backend install before child Python; "
                        f"{initial_purge.message}"
                    ),
                    create_result.execution_context,
                )
            if backend_result.status is Status.PASS:
                backend_verification = verify_installed_build_backend(
                    build_backend_provision,
                    environment_root,
                    temporary_root,
                )
                if not backend_verification.valid:
                    backend_result = _with_execution_message(
                        _with_execution_status(backend_result, Status.FAIL),
                        backend_verification.message,
                    )
            backend_outcome = _classify_installed_outcome(
                backend_result,
                stage="installed-build-backend",
            )
            checks.append(
                _execution_check(
                    asset,
                    "installed-build-backend",
                    "installed",
                    backend_result,
                    outcome=backend_outcome,
                )
            )
            if backend_result.status is not Status.PASS:
                checks.extend(
                    [
                        _blocked(
                            asset,
                            "editable-install",
                            "installed",
                            "hash-locked build backend could not be installed",
                            command=install_command,
                            execution_context=backend_result.execution_context,
                            outcome=backend_outcome,
                        ),
                        _blocked(
                            asset,
                            "installed-console-command",
                            "installed",
                            "editable install was not available because the "
                            "build backend failed",
                            execution_context=backend_result.execution_context,
                            tier=2,
                            outcome=backend_outcome,
                        ),
                        *_blocked_installed_followups(
                            asset,
                            (
                                "installed-build-backend-cleanup",
                                "installed-runtime-dependencies",
                                "installed-tests",
                            ),
                            "editable install was not available because the "
                            "build backend failed",
                            backend_result.execution_context,
                            backend_outcome,
                        ),
                    ]
                )
                continue

            install_result = _run_declared_probe(
                asset,
                "editable-install",
                install_command,
                timeout,
                pip_environment,
                allow_unisolated=allow_unisolated,
                read_only=False,
            )
            install_check = _installed_execution_check(
                asset,
                "editable-install",
                install_result,
                stage="editable-install",
            )
            checks.append(install_check)
            if install_check.status is not Status.PASS:
                install_outcome = _classify_installed_outcome(
                    install_result,
                    stage="editable-install",
                )
                checks.extend(
                    [
                        _blocked(
                            asset,
                            "installed-console-command",
                            "installed",
                            "editable install did not complete; console check not run",
                            execution_context=install_result.execution_context,
                            tier=2,
                            outcome=install_outcome,
                        ),
                        *_blocked_installed_followups(
                            asset,
                            (
                                "installed-build-backend-cleanup",
                                "installed-runtime-dependencies",
                                "installed-tests",
                            ),
                            "editable install did not complete",
                            install_result.execution_context,
                            install_outcome,
                        ),
                    ]
                )
                continue

            cleanup_command = [
                str(python),
                "-I",
                "-B",
                "-c",
                (
                    "import importlib.metadata as m, importlib.util as u; "
                    "mods=('setuptools','pkg_resources','_distutils_hack'); "
                    "present=[name for name in mods if u.find_spec(name) is not None]; "
                    "assert not present, 'backend modules remain: ' + "
                    "', '.join(present); "
                    "\ntry:\n m.distribution('setuptools')\n"
                    "except m.PackageNotFoundError:\n pass\n"
                    "else:\n raise SystemExit('setuptools metadata remains')"
                ),
            ]
            cleanup_purge = purge_build_backend_install_target(
                build_backend_provision,
                environment_root,
                temporary_root,
                allowed_pth_targets=(Path(asset.path),),
            )
            if cleanup_purge.valid:
                cleanup_result = _run_declared_probe(
                    asset,
                    "installed-build-backend-cleanup",
                    cleanup_command,
                    timeout,
                    _execution_environment(
                        {
                            "PATH": str(python.parent),
                            "PYTHONDONTWRITEBYTECODE": "1",
                            "PYTHONNOUSERSITE": "1",
                        }
                    ),
                    allow_unisolated=allow_unisolated,
                    read_only=True,
                )
                cleanup_result = _with_execution_message(
                    cleanup_result,
                    cleanup_purge.message,
                )
            else:
                cleanup_result = _not_started_failure(
                    cleanup_command,
                    cleanup_purge.message,
                    install_result.execution_context,
                )
            checks.append(
                _execution_check(
                    asset,
                    "installed-build-backend-cleanup",
                    "installed",
                    cleanup_result,
                    tier=2,
                    outcome=(
                        OutcomeCategory.SUCCESS
                        if cleanup_result.status is Status.PASS
                        else OutcomeCategory.EXECUTION_FAILURE
                    ),
                )
            )
            if cleanup_result.status is not Status.PASS:
                checks.extend(
                    [
                        _blocked(
                            asset,
                            "installed-console-command",
                            "installed",
                            "build backend cleanup could not be proven",
                            execution_context=cleanup_result.execution_context,
                            tier=2,
                            outcome=OutcomeCategory.EXECUTION_FAILURE,
                        ),
                        *_blocked_installed_followups(
                            asset,
                            ("installed-runtime-dependencies", "installed-tests"),
                            "build backend cleanup could not be proven",
                            cleanup_result.execution_context,
                            OutcomeCategory.EXECUTION_FAILURE,
                        ),
                    ]
                )
                continue

            if runtime_requirements:
                runtime_lock = temporary_root / f"runtime-{index}.lock"
                assert runtime_plan is not None
                write_selected_requirements(runtime_plan, runtime_lock)
                runtime_command = _locked_pip_command(
                    python,
                    runtime_plan.wheelhouse,
                    runtime_lock,
                )
                runtime_result = _run_declared_probe(
                    asset,
                    "installed-runtime-dependencies",
                    runtime_command,
                    timeout,
                    pip_environment,
                    allow_unisolated=allow_unisolated,
                    read_only=False,
                )
                runtime_check = _installed_execution_check(
                    asset,
                    "installed-runtime-dependencies",
                    runtime_result,
                    stage="installed-runtime-dependencies",
                    tier=2,
                    dependency_install=True,
                )
            else:
                runtime_check = _installed_pass(
                    asset,
                    "installed-runtime-dependencies",
                    "setup.py declares no runtime dependencies; no wheels installed",
                    tier=2,
                    execution_context=cleanup_result.execution_context,
                )
            checks.append(runtime_check)
            if runtime_check.status is not Status.PASS:
                checks.extend(
                    [
                        _blocked(
                            asset,
                            "installed-console-command",
                            "installed",
                            "runtime dependencies could not be installed",
                            execution_context=runtime_check.execution_context,
                            tier=2,
                            outcome=runtime_check.outcome,
                        ),
                        *_blocked_installed_followups(
                            asset,
                            ("installed-tests",),
                            "runtime dependencies could not be installed",
                            runtime_check.execution_context,
                            runtime_check.outcome,
                        ),
                    ]
                )
                continue

            try:
                command_name = _console_command(setup_path)
            except InstalledRuntimeError as error:
                checks.append(
                    _failed(
                        asset,
                        "installed-console-command",
                        "installed",
                        f"setup.py console metadata blocked: {error}",
                        execution_context=UNISOLATED_CONTEXT,
                        tier=2,
                        outcome=OutcomeCategory.EXECUTION_FAILURE,
                    )
                )
                checks.extend(
                    _blocked_installed_followups(
                        asset,
                        ("installed-tests",),
                        "installed console command could not be resolved",
                        UNISOLATED_CONTEXT,
                        OutcomeCategory.EXECUTION_FAILURE,
                    )
                )
                continue

            command_path = _environment_executable(environment_root, command_name)
            console_command = [str(command_path), "--help"]
            command_result = _run_declared_probe(
                asset,
                "installed-console-command",
                console_command,
                timeout,
                _execution_environment(
                    {
                        "CLI_ANYTHING_FORCE_INSTALLED": "1",
                        "PATH": str(command_path.parent),
                        "PYTHONDONTWRITEBYTECODE": "1",
                        "PYTHONNOUSERSITE": "1",
                    }
                ),
                allow_unisolated=allow_unisolated,
                read_only=True,
            )
            command_check = _installed_execution_check(
                asset,
                "installed-console-command",
                command_result,
                stage="installed-console-command",
                tier=2,
            )
            checks.append(command_check)
            if command_check.status is not Status.PASS:
                checks.extend(
                    _blocked_installed_followups(
                        asset,
                        ("installed-tests",),
                        "installed console help did not pass before test tooling",
                        command_result.execution_context,
                        command_check.outcome,
                    )
                )
                continue

            test_files = _offline_test_files(asset)
            if not test_files:
                checks.append(
                    _installed_pass(
                        asset,
                        "installed-tests",
                        "no safe offline test modules selected; pytest was not "
                        "installed",
                        tier=3,
                        execution_context=command_result.execution_context,
                    )
                )
                continue

            test_lock = temporary_root / f"tests-{index}.lock"
            try:
                test_plan = resolve_locked_requirements(
                    (pytest_root_requirement,),
                    installed_wheelhouse,
                    test_toolchain_lock_path,
                    catalog=installed_catalog,
                )
                write_selected_requirements(test_plan, test_lock)
            except InstalledRuntimeError as error:
                checks.append(
                    _blocked(
                        asset,
                        "installed-tests",
                        "installed",
                        f"pytest toolchain provisioning blocked: {error}",
                        execution_context=command_result.execution_context,
                        tier=3,
                        outcome=OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY,
                    )
                )
                continue

            toolchain_command = _locked_pip_command(
                python,
                test_plan.wheelhouse,
                test_lock,
            )
            toolchain_result = _run_declared_probe(
                asset,
                "installed-test-toolchain",
                toolchain_command,
                timeout,
                pip_environment,
                allow_unisolated=allow_unisolated,
                read_only=False,
            )
            toolchain_check = _installed_execution_check(
                asset,
                "installed-test-toolchain",
                toolchain_result,
                stage="installed-test-toolchain",
                tier=3,
                dependency_install=True,
            )
            checks.append(toolchain_check)
            if toolchain_check.status is not Status.PASS:
                checks.append(
                    _blocked(
                        asset,
                        "installed-tests",
                        "installed",
                        "pytest toolchain could not be installed from the "
                        "locked wheelhouse",
                        execution_context=toolchain_result.execution_context,
                        tier=3,
                        outcome=OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY,
                    )
                )
                continue

            test_command = [
                str(python),
                "-I",
                "-B",
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                "--import-mode=importlib",
                *(str(path) for path in test_files),
            ]
            test_result = _run_declared_probe(
                asset,
                "installed-tests",
                test_command,
                timeout,
                _execution_environment(
                    {
                        "CLI_ANYTHING_FORCE_INSTALLED": "1",
                        "PATH": str(python.parent),
                        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                        "PYTHONDONTWRITEBYTECODE": "1",
                        "PYTHONNOUSERSITE": "1",
                    }
                ),
                allow_unisolated=allow_unisolated,
                read_only=False,
                required_environment=(
                    "CLI_ANYTHING_FORCE_INSTALLED",
                    "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
                ),
            )
            checks.append(
                _installed_execution_check(
                    asset,
                    "installed-tests",
                    test_result,
                    stage="installed-tests",
                    tier=3,
                )
            )
    return checks
