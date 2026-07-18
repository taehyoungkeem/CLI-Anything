"""Plan and execute installed-tier checks without executing harness metadata."""

from __future__ import annotations

import ast
import hashlib
import os
import re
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


@dataclass(frozen=True)
class LockedWheel:
    """A hash-validated wheel plus its statically read runtime requirements."""

    lock: LockedRequirement
    path: Path
    requires_dist: tuple[Requirement, ...]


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


def static_install_requires(setup_path: Path) -> tuple[Requirement, ...]:
    """Return a harness's literal ``install_requires`` without executing setup.py."""
    try:
        tree = ast.parse(setup_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError) as error:
        raise InstalledRuntimeError(
            f"cannot statically read setup.py {setup_path}: {error}"
        ) from error

    values: object = ()
    found = False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not _is_setup_call(node.func):
            continue
        if any(keyword.arg is None for keyword in node.keywords):
            raise InstalledRuntimeError(
                "setup.py uses a dynamic setup keyword mapping"
            )
        for keyword in node.keywords:
            if keyword.arg != "install_requires":
                continue
            if found:
                raise InstalledRuntimeError(
                    "setup.py has more than one install_requires declaration"
                )
            found = True
            try:
                values = ast.literal_eval(keyword.value)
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


def resolve_locked_requirements(
    requirements: tuple[Requirement, ...],
    wheelhouse: Path | None,
    lock_path: Path,
) -> LockedDependencyPlan:
    """Resolve only the declared locked roots and their wheel-metadata closure."""
    root = _validated_wheelhouse(wheelhouse)
    locks = _load_requirement_lock(lock_path)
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
        wheel = _load_locked_wheel(root, lock)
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


def _load_locked_wheel(root: Path, lock: LockedRequirement) -> LockedWheel:
    candidates: list[Path] = []
    for path in sorted(root.glob("*.whl")):
        try:
            name, version, _, _ = parse_wheel_filename(path.name)
        except (InvalidVersion, ValueError):
            continue
        if canonicalize_name(name) == lock.name and version == Version(lock.version):
            candidates.append(path)
    if not candidates:
        raise InstalledRuntimeError(
            f"locked wheel is missing for {lock.name}=={lock.version}"
        )
    matching: list[Path] = []
    observed: list[str] = []
    for path in candidates:
        if path.is_symlink() or not path.is_file():
            raise InstalledRuntimeError(f"locked wheel must be a regular file: {path}")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        observed.append(f"{path.name}={digest}")
        if digest == lock.sha256:
            matching.append(path)
    if len(matching) != 1:
        raise InstalledRuntimeError(
            f"locked wheel sha256 mismatch for {lock.name}=={lock.version}; "
            f"expected {lock.sha256}; observed {', '.join(observed)}"
        )
    path = matching[0]
    try:
        with zipfile.ZipFile(path) as archive:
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


def _is_setup_call(node: ast.AST) -> bool:
    return (isinstance(node, ast.Name) and node.id == "setup") or (
        isinstance(node, ast.Attribute) and node.attr == "setup"
    )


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
                runtime_plan = (
                    resolve_locked_requirements(
                        runtime_requirements,
                        installed_wheelhouse,
                        runtime_lock_path,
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

            command_name = _console_command(setup_path)
            if command_name is None:
                checks.append(
                    _failed(
                        asset,
                        "installed-console-command",
                        "installed",
                        "setup.py has no statically readable console_scripts entry",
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
