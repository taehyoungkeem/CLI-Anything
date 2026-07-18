#!/usr/bin/env python3
"""Discover, validate, and safely execute tiered asset audit checks."""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from auditlib.build_backend import (
    BuildBackendError,
    BuildBackendProvision,
    purge_build_backend_install_target,
    validate_build_backend_purge_platform,
    validate_build_backend_wheelhouse,
    verify_installed_build_backend,
)
from auditlib.discovery import (
    HarnessAsset,
    SkillAsset,
    SkillRoot,
    discover_harnesses,
    discover_skills,
)
from auditlib.execution import (
    BLOCKED_CONTEXT,
    UNISOLATED_CONTEXT,
    ExecutionPolicy,
    ExecutionResult,
    ProbeSpec,
    is_sensitive_environment_name,
    redact_command,
    run_checked,
    secret_environment_values,
)
from auditlib.models import (
    AuditReport,
    CheckResult,
    OutcomeCategory,
    Severity,
    Status,
    qualify_duplicate_asset_ids,
)
from auditlib.reporting import render_json, render_markdown
from auditlib.validation import (
    infer_harness_capabilities,
    validate_inventory,
    validate_harness,
    validate_skill,
)


SCRIPT_ROOT = Path(__file__).resolve().parent
POLICY_PATH = SCRIPT_ROOT / "audit-policy.json"
BUILD_BACKEND_LOCK_PATH = SCRIPT_ROOT / "requirements-build-backend.txt"
DEFAULT_TIMEOUT_SECONDS = 120.0
SAFE_ENVIRONMENT_NAMES = (
    "LANG",
    "LC_ALL",
    "PATH",
    "SYSTEMROOT",
    "TMPDIR",
)
ENTRY_POINT_PATTERN = re.compile(
    r"^([A-Za-z0-9_.-]+)\s*=\s*[A-Za-z_][A-Za-z0-9_.]*:"
    r"[A-Za-z_][A-Za-z0-9_.]*$"
)
ENVIRONMENT_LOOKUP_PATTERN = re.compile(
    r"(?:getenv\(\s*|environ\.get\(\s*|environ\[\s*)"
    r"[\"']([A-Z][A-Z0-9_]*)[\"']"
)
PYTHON_DEPENDENCY_PATTERN = re.compile(
    r"(?i)(?:ModuleNotFoundError|No module named)"
)
BUILD_BACKEND_DEPENDENCY_PATTERN = re.compile(
    r"(?i)(?:No module named ['\"]?(?:setuptools|wheel|build)\b|"
    r"(?:setuptools|wheel|build backend)[^\n]*(?:not found|missing|unavailable))"
)
EXTERNAL_EXECUTABLE_PATTERN = re.compile(
    r"(?i)(?:command not found|executables? not available|"
    r"executable[^\n]*(?:not found|missing))"
)
FILE_NOT_FOUND_PATTERN = re.compile(r"(?i)\bFileNotFoundError\b")
SUBPROCESS_EXEC_CONTEXT_PATTERN = re.compile(
    r"(?i)(?:subprocess\.py|_execute_child|posix_spawn|"
    r"\bos\.exec(?:l|le|lp|lpe|v|ve|vp|vpe)\b|"
    r"\bexec(?:ve|vp|vpe)\s*\()"
)
TRACEBACK_BLOCK_PATTERN = re.compile(
    r"(?ms)^Traceback \(most recent call last\):\n"
    r"(?P<body>.*?)(?=^Traceback \(most recent call last\):\n|\Z)"
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--codex-home", type=Path, required=True)
    parser.add_argument(
        "--mode",
        choices=("static", "offline", "installed", "backend"),
        required=True,
    )
    parser.add_argument("--select", action="append", default=[], metavar="ASSET_ID")
    parser.add_argument(
        "--allow-unisolated-execution",
        action="store_true",
        help=(
            "run exact audit-owned probes without a portable sandbox; "
            "requires explicit --select and labels all results user-trusted"
        ),
    )
    parser.add_argument(
        "--build-backend-wheelhouse",
        type=Path,
        help=(
            "explicit local wheelhouse containing the hash-locked installed-tier "
            "build backend; never downloaded by the audit"
        ),
    )
    parser.add_argument("--json-out", type=Path, required=True)
    parser.add_argument("--markdown-out", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    json_out = args.json_out.expanduser().resolve()
    markdown_out = args.markdown_out.expanduser().resolve()
    if _same_output_destination(json_out, markdown_out):
        parser.error("--json-out and --markdown-out resolve to the same destination")
    if args.mode == "backend" and not args.select:
        parser.error("--mode backend requires at least one --select harness:ASSET_ID")
    if args.allow_unisolated_execution and args.mode == "static":
        parser.error("--allow-unisolated-execution is invalid in static mode")
    if (
        args.allow_unisolated_execution
        and args.mode != "static"
        and not args.select
    ):
        parser.error("unisolated execution requires explicit --select values")
    if args.build_backend_wheelhouse is not None and args.mode != "installed":
        parser.error("--build-backend-wheelhouse is only valid in installed mode")

    repo_root = args.repo_root.expanduser().resolve()
    codex_home = args.codex_home.expanduser().resolve()
    policy = _load_policy(POLICY_PATH)
    assets = list(
        qualify_duplicate_asset_ids(_discover_assets(repo_root, codex_home, policy))
    )
    harnesses = [asset for asset in assets if isinstance(asset, HarnessAsset)]
    selected = _selected_harnesses(parser, harnesses, args.select, args.mode)

    checks = _static_checks(assets, policy)
    timeout = _policy_timeout(policy)
    build_backend_provision: BuildBackendProvision | None = None
    operational_preflight_passed = True
    if args.mode == "installed" and args.allow_unisolated_execution:
        try:
            build_backend_provision = validate_build_backend_wheelhouse(
                args.build_backend_wheelhouse,
                BUILD_BACKEND_LOCK_PATH,
            )
            validate_build_backend_purge_platform()
        except BuildBackendError as error:
            operational_preflight_passed = False
            checks.append(_installed_preflight_failure(error))
            checks.extend(_installed_preflight_blockers(selected, error))
    if args.mode in {"offline", "installed"}:
        checks.extend(
            _offline_checks(
                selected,
                timeout,
                policy,
                allow_unisolated=args.allow_unisolated_execution,
            )
        )
    if operational_preflight_passed and args.mode == "installed":
        checks.extend(
            _installed_checks(
                selected,
                timeout,
                policy,
                allow_unisolated=args.allow_unisolated_execution,
                build_backend_provision=build_backend_provision,
            )
        )
    if args.mode == "backend":
        checks.extend(
            _backend_checks(
                selected,
                policy,
                timeout,
                allow_unisolated=args.allow_unisolated_execution,
            )
        )

    report = AuditReport(assets, checks)
    _write_report(json_out, render_json(report) + "\n")
    _write_report(markdown_out, render_markdown(report))
    return report.exit_code


def _same_output_destination(json_out: Path, markdown_out: Path) -> bool:
    if json_out == markdown_out:
        return True
    if not json_out.exists() or not markdown_out.exists():
        return False
    try:
        return os.path.samefile(json_out, markdown_out)
    except OSError:
        return False


def _load_policy(path: Path) -> Mapping[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(f"cannot load audit policy {path}: {error}") from error
    if not isinstance(payload, dict):
        raise RuntimeError(f"audit policy must contain an object: {path}")
    return payload


def _policy_timeout(policy: Mapping[str, object]) -> float:
    timeout = policy.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if isinstance(timeout, (int, float)) and timeout > 0:
        return float(timeout)
    return DEFAULT_TIMEOUT_SECONDS


def _unsafe_actions(policy: Mapping[str, object]) -> frozenset[str]:
    configured = policy.get("unsafe_actions", ())
    if not isinstance(configured, list):
        return frozenset()
    return frozenset(
        action.lower() for action in configured if isinstance(action, str) and action
    )


def _discover_assets(
    repo_root: Path,
    codex_home: Path,
    policy: Mapping[str, object],
) -> list[SkillAsset | HarnessAsset]:
    skill_roots = [
        SkillRoot(repo_root / "skills", "repository", "agent-skills-standard"),
        SkillRoot(codex_home / "skills", "personal", "openai-codex"),
        SkillRoot(
            codex_home / "skills" / ".system",
            "system-managed",
            "openai-codex",
        ),
    ]
    plugin_cache = codex_home / "plugins" / "cache"
    skill_roots.append(
        SkillRoot(plugin_cache, "plugin-managed", "openai-codex")
    )
    extensions = policy.get("provider_extensions", {})
    if isinstance(extensions, Mapping) and plugin_cache.is_dir():
        providers = {
            name.lower() for name in extensions if isinstance(name, str) and name
        }
        for candidate in sorted(plugin_cache.rglob("*")):
            if candidate.is_dir() and candidate.name.lower() in providers:
                skill_roots.append(
                    SkillRoot(candidate, "plugin-managed", "provider-extension")
                )
    skills = discover_skills(skill_roots)
    harnesses = discover_harnesses(repo_root)
    return sorted(
        [*skills, *harnesses],
        key=lambda asset: (asset.asset_id, asset.kind, asset.owner, asset.path),
    )


def _selected_harnesses(
    parser: argparse.ArgumentParser,
    harnesses: Sequence[HarnessAsset],
    selections: Iterable[str],
    mode: str,
) -> list[HarnessAsset]:
    by_id = {asset.asset_id: asset for asset in harnesses}
    selected_ids = tuple(dict.fromkeys(selections))
    if not selected_ids:
        return list(harnesses) if mode in {"offline", "installed"} else []
    unknown = sorted(asset_id for asset_id in selected_ids if asset_id not in by_id)
    if unknown:
        parser.error("unknown or non-harness --select value(s): " + ", ".join(unknown))
    return [by_id[asset_id] for asset_id in selected_ids]


def _static_checks(
    assets: Sequence[SkillAsset | HarnessAsset],
    policy: Mapping[str, object],
) -> list[CheckResult]:
    checks: list[CheckResult] = []
    for asset in assets:
        checks.extend(validate_inventory(asset, assets))
        if isinstance(asset, SkillAsset):
            checks.extend(validate_skill(asset, policy))
        else:
            capabilities = infer_harness_capabilities(asset)
            checks.extend(validate_harness(asset, capabilities))
    return checks


def _offline_checks(
    harnesses: Sequence[HarnessAsset],
    timeout: float,
    policy: Mapping[str, object],
    *,
    allow_unisolated: bool,
) -> list[CheckResult]:
    checks: list[CheckResult] = []
    unsafe_actions = _unsafe_actions(policy)
    with tempfile.TemporaryDirectory(prefix="audit-assets-offline-") as temporary:
        temporary_root = Path(temporary)
        for index, asset in enumerate(harnesses):
            cache_root = temporary_root / f"pycache-{index}"
            environment = _execution_environment(
                {
                    "PYTHONPYCACHEPREFIX": str(cache_root),
                    "PYTHONPATH": _python_path(Path(asset.path)),
                }
            )
            compile_command = [
                sys.executable,
                "-m",
                "compileall",
                "-q",
                str(Path(asset.path) / "cli_anything"),
            ]
            compile_result = _run_declared_probe(
                asset,
                "offline-compile",
                compile_command,
                timeout,
                environment,
                allow_unisolated=allow_unisolated,
                read_only=False,
            )
            checks.append(
                _execution_check(asset, "offline-compile", "offline", compile_result)
            )

            test_files = _offline_test_files(asset)
            if not test_files:
                checks.append(
                    _not_applicable(
                        asset,
                        "offline-tests",
                        "offline",
                        "no unit or explicitly offline test module is present",
                        execution_context=(
                            UNISOLATED_CONTEXT
                            if allow_unisolated
                            else BLOCKED_CONTEXT
                        ),
                    )
                )
                continue
            test_command = [
                sys.executable,
                "-m",
                "pytest",
                *(str(path) for path in test_files),
                "-q",
                "-p",
                "no:cacheprovider",
            ]
            unsafe = _unsafe_source_action(test_files, unsafe_actions)
            if unsafe is not None:
                checks.append(
                    _blocked(
                        asset,
                        "offline-tests",
                        "offline",
                        f"refused test source containing unsafe action: {unsafe}",
                        command=test_command,
                        execution_context=(
                            UNISOLATED_CONTEXT
                            if allow_unisolated
                            else BLOCKED_CONTEXT
                        ),
                    )
                )
                continue
            test_environment = {
                **environment,
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            }
            test_result = _run_declared_probe(
                asset,
                "offline-tests",
                test_command,
                timeout,
                test_environment,
                allow_unisolated=allow_unisolated,
                read_only=False,
            )
            checks.append(
                _execution_check(asset, "offline-tests", "offline", test_result)
            )
    return checks


def _offline_test_files(asset: HarnessAsset) -> list[Path]:
    harness_root = Path(asset.path)
    tests = sorted(harness_root.glob("cli_anything/*/tests/test_*.py"))
    excluded_terms = ("backend", "e2e", "full", "integration", "live", "remote")
    return [
        path
        for path in tests
        if not any(term in path.name.lower() for term in excluded_terms)
    ]


def _installed_preflight_failure(error: BuildBackendError) -> CheckResult:
    return CheckResult(
        "audit:installed-tier",
        "installed-build-backend-preflight",
        "installed",
        Status.BLOCKED,
        Severity.WARNING,
        True,
        f"shared build-backend preflight blocked: {error}",
        execution_context=UNISOLATED_CONTEXT,
        tier=2,
        duration_seconds=0.0,
        evidence_method="wheelhouse-preflight",
        evidence_summary=str(error),
        remediation_hint=(
            "Provide the exact hash-locked build-backend wheelhouse and rerun "
            "the installed audit."
        ),
        outcome=OutcomeCategory.MISSING_BUILD_BACKEND,
    )


def _installed_preflight_blockers(
    harnesses: Sequence[HarnessAsset], error: BuildBackendError
) -> list[CheckResult]:
    """Keep every selected installed target visible after shared preflight fails."""
    message = f"shared build-backend preflight blocked this target: {error}"
    checks: list[CheckResult] = []
    for asset in sorted(harnesses, key=lambda item: item.asset_id):
        for check_id in (
            "installed-environment",
            "installed-build-backend",
            "editable-install",
            "installed-console-command",
        ):
            checks.append(
                _blocked(
                    asset,
                    check_id,
                    "installed",
                    message,
                    execution_context=UNISOLATED_CONTEXT,
                    outcome=OutcomeCategory.MISSING_BUILD_BACKEND,
                )
            )
    return checks


def _installed_checks(
    harnesses: Sequence[HarnessAsset],
    timeout: float,
    policy: Mapping[str, object],
    *,
    allow_unisolated: bool,
    build_backend_provision: BuildBackendProvision | None,
) -> list[CheckResult]:
    checks: list[CheckResult] = []
    unsafe_actions = _unsafe_actions(policy)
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
            unsafe = _unsafe_source_action([setup_path], unsafe_actions)
            if unsafe is not None:
                checks.extend(
                    [
                        _blocked(
                            asset,
                            "editable-install",
                            "installed",
                            f"refused setup source containing unsafe action: {unsafe}",
                            execution_context=(
                                UNISOLATED_CONTEXT
                                if allow_unisolated
                                else BLOCKED_CONTEXT
                            ),
                            outcome=OutcomeCategory.UNSAFE_SOURCE,
                        ),
                        _blocked(
                            asset,
                            "installed-console-command",
                            "installed",
                            "editable install was not safely available",
                            execution_context=(
                                UNISOLATED_CONTEXT
                                if allow_unisolated
                                else BLOCKED_CONTEXT
                            ),
                            outcome=OutcomeCategory.UNSAFE_SOURCE,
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
                "-e",
                asset.path,
            ]
            create_command = [
                sys.executable,
                "-m",
                "venv",
                str(environment_root),
            ]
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
                dependent_outcome = _classify_installed_outcome(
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
                            outcome=dependent_outcome,
                        ),
                        _blocked(
                            asset,
                            "installed-console-command",
                            "installed",
                            "isolated environment could not be created",
                            execution_context=create_result.execution_context,
                            outcome=dependent_outcome,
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
                            outcome=OutcomeCategory.MISSING_BUILD_BACKEND,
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
            backend_command = [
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
                str(build_backend_provision.wheelhouse),
                "-r",
                str(backend_requirements_path),
            ]
            purge_result = purge_build_backend_install_target(
                build_backend_provision,
                environment_root,
                temporary_root,
            )
            if purge_result.valid:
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
                backend_result = ExecutionResult(
                    command=tuple(backend_command),
                    status=Status.FAIL,
                    exit_code=None,
                    duration_seconds=0.0,
                    stdout="",
                    stderr="",
                    message=(
                        "refused build-backend install before child Python; "
                        f"{purge_result.message}"
                    ),
                    execution_context=create_result.execution_context,
                    started=False,
                )
            if backend_result.status is Status.PASS:
                backend_verification = verify_installed_build_backend(
                    build_backend_provision,
                    environment_root,
                    temporary_root,
                )
                if not backend_verification.valid:
                    backend_result = ExecutionResult(
                        command=backend_result.command,
                        status=Status.FAIL,
                        exit_code=backend_result.exit_code,
                        duration_seconds=backend_result.duration_seconds,
                        stdout=backend_result.stdout,
                        stderr=backend_result.stderr,
                        message=(
                            f"{backend_result.message}; "
                            f"{backend_verification.message}"
                        ),
                        execution_context=backend_result.execution_context,
                        started=backend_result.started,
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
                            "editable install was not available because the build backend failed",
                            execution_context=backend_result.execution_context,
                            outcome=backend_outcome,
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
            install_check = _execution_check(
                asset,
                "editable-install",
                "installed",
                install_result,
                outcome=_classify_installed_outcome(
                    install_result,
                    stage="editable-install",
                ),
            )
            checks.append(install_check)
            if install_check.status is not Status.PASS:
                install_outcome = _classify_installed_outcome(
                    install_result,
                    stage="editable-install",
                )
                checks.append(
                    _blocked(
                        asset,
                        "installed-console-command",
                        "installed",
                        "editable install did not complete; console check not run",
                        execution_context=install_result.execution_context,
                        outcome=install_outcome,
                    )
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
                        outcome=OutcomeCategory.EXECUTION_FAILURE,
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
            checks.append(
                _execution_check(
                    asset,
                    "installed-console-command",
                    "installed",
                    command_result,
                    outcome=_classify_installed_outcome(
                        command_result,
                        stage="installed-console-command",
                    ),
                )
            )
    return checks


def _backend_checks(
    harnesses: Sequence[HarnessAsset],
    policy: Mapping[str, object],
    timeout: float,
    *,
    allow_unisolated: bool,
) -> list[CheckResult]:
    checks: list[CheckResult] = []
    unsafe_actions = _unsafe_actions(policy)
    for asset in harnesses:
        package_root = Path(asset.path) / "cli_anything"
        source_files = sorted(package_root.rglob("*.py"))
        unsafe = _unsafe_source_action(source_files, unsafe_actions)
        probe, probe_error = _declared_backend_probe(asset, policy)
        context = UNISOLATED_CONTEXT if allow_unisolated else BLOCKED_CONTEXT
        secret_values = (
            secret_environment_values(
                probe,
                {
                    name: os.environ[name]
                    for name in probe.required_environment
                    if name in os.environ
                },
            )
            if probe is not None
            else ()
        )
        if unsafe is not None:
            checks.append(
                _blocked(
                    asset,
                    "backend-safety",
                    "backend",
                    f"backend source contains unsafe action {unsafe}; no probe executed",
                    command=probe.argv if probe is not None else (),
                    secret_values=secret_values,
                    execution_context=context,
                )
            )
            checks.append(
                _blocked(
                    asset,
                    "backend-availability",
                    "backend",
                    "static safety preflight refused backend execution",
                    command=probe.argv if probe is not None else (),
                    secret_values=secret_values,
                    execution_context=context,
                )
            )
            continue
        else:
            checks.append(
                CheckResult(
                    asset.asset_id,
                    "backend-safety",
                    "backend",
                    Status.PASS,
                    Severity.INFO,
                    True,
                    "selected harness has no statically executable unsafe action",
                    tier=3,
                    evidence_method="static-preflight",
                    evidence_summary="no unsafe backend action was found",
                    remediation_hint="No remediation required.",
                    outcome=OutcomeCategory.SUCCESS,
                )
            )

        if probe is None:
            source = "\n".join(_read_text(path) for path in source_files)
            inferred_credentials = sorted(
                name
                for name in set(ENVIRONMENT_LOOKUP_PATTERN.findall(source))
                if is_sensitive_environment_name(name)
            )
            message = probe_error or (
                "no explicit read-only probe (ProbeSpec) is available"
            )
            if inferred_credentials:
                message += "; undeclared credentials: " + ", ".join(
                    inferred_credentials
                )
            checks.append(
                _blocked(
                    asset,
                    "backend-availability",
                    "backend",
                    message,
                    execution_context=context,
                )
            )
            continue

        environment = _execution_environment(
            {
                name: os.environ[name]
                for name in probe.required_environment
                if name in os.environ
            }
        )
        execution_policy = ExecutionPolicy()
        if allow_unisolated:
            execution_policy = ExecutionPolicy.unisolated(
                selected_asset_ids=(asset.asset_id,),
                allowed_probes=(probe,),
                available_applications=_availability_mapping(
                    policy, "verified_applications"
                ),
                available_services=_availability_mapping(
                    policy, "verified_services"
                ),
            )
        result = run_checked(
            probe.argv,
            timeout,
            environment,
            policy=execution_policy,
            probe=probe,
            require_read_only=True,
        )
        checks.append(
            _execution_check(
                asset,
                "backend-availability",
                "backend",
                result,
            )
        )
    return checks


def _declared_backend_probe(
    asset: HarnessAsset,
    policy: Mapping[str, object],
) -> tuple[ProbeSpec | None, str | None]:
    configured = policy.get("backend_probes", {})
    if not isinstance(configured, Mapping):
        return None, "audit policy backend_probes must be an object"
    raw_probe = configured.get(asset.asset_id)
    if raw_probe is None:
        return None, "no explicit read-only probe (ProbeSpec) is available"
    if not isinstance(raw_probe, Mapping):
        return None, f"backend ProbeSpec for {asset.asset_id} must be an object"

    allowed_fields = {
        "probe_id",
        "argv",
        "read_only",
        "required_executables",
        "required_environment",
        "required_applications",
        "required_services",
        "secret_environment",
    }
    unsupported_fields = sorted(
        str(field) for field in raw_probe if field not in allowed_fields
    )
    if unsupported_fields:
        return (
            None,
            f"backend ProbeSpec {asset.asset_id} has unsupported fields: "
            + ", ".join(unsupported_fields),
        )

    probe_id = raw_probe.get("probe_id")
    argv = _string_sequence(raw_probe.get("argv"))
    read_only = raw_probe.get("read_only")
    if not isinstance(probe_id, str) or not probe_id:
        return None, f"backend ProbeSpec for {asset.asset_id} has no probe_id"
    if not argv:
        return None, f"backend ProbeSpec for {asset.asset_id} has no exact argv"
    if not isinstance(read_only, bool):
        return None, f"backend ProbeSpec for {asset.asset_id} has no read_only flag"

    requirement_fields: dict[str, tuple[str, ...]] = {}
    for field in (
        "required_executables",
        "required_environment",
        "required_applications",
        "required_services",
        "secret_environment",
    ):
        value = _string_sequence(raw_probe.get(field, []))
        if value is None:
            return None, f"backend ProbeSpec {asset.asset_id} has invalid {field}"
        requirement_fields[field] = value
    try:
        probe = ProbeSpec(
            asset_id=asset.asset_id,
            probe_id=probe_id,
            argv=argv,
            read_only=read_only,
            **requirement_fields,
        )
    except ValueError as error:
        return None, f"invalid backend ProbeSpec {asset.asset_id}: {error}"
    return probe, None


def _string_sequence(value: object) -> tuple[str, ...] | None:
    if not isinstance(value, list) or not all(
        isinstance(item, str) for item in value
    ):
        return None
    return tuple(value)


def _availability_mapping(
    policy: Mapping[str, object], key: str
) -> dict[str, bool]:
    configured = policy.get(key, {})
    if not isinstance(configured, Mapping):
        return {}
    return {
        str(name): value
        for name, value in configured.items()
        if isinstance(name, str) and isinstance(value, bool)
    }


def _execution_environment(
    additions: Mapping[str, str] | None = None,
) -> dict[str, str]:
    environment = {
        name: os.environ[name]
        for name in SAFE_ENVIRONMENT_NAMES
        if name in os.environ
    }
    if additions:
        environment.update({name: str(value) for name, value in additions.items()})
    return environment


def _run_declared_probe(
    asset: HarnessAsset,
    probe_id: str,
    command: Sequence[str],
    timeout: float,
    environment: Mapping[str, str],
    *,
    allow_unisolated: bool,
    read_only: bool,
    required_environment: Sequence[str] = (),
    required_applications: Sequence[str] = (),
    required_services: Sequence[str] = (),
    available_applications: Mapping[str, bool] | None = None,
    available_services: Mapping[str, bool] | None = None,
    require_read_only: bool = False,
) -> ExecutionResult:
    probe = ProbeSpec(
        asset_id=asset.asset_id,
        probe_id=probe_id,
        argv=tuple(str(part) for part in command),
        read_only=read_only,
        required_executables=(str(command[0]),),
        required_environment=tuple(required_environment),
        required_applications=tuple(required_applications),
        required_services=tuple(required_services),
    )
    execution_policy = ExecutionPolicy()
    if allow_unisolated:
        execution_policy = ExecutionPolicy.unisolated(
            selected_asset_ids=(asset.asset_id,),
            allowed_probes=(probe,),
            available_applications=available_applications,
            available_services=available_services,
        )
    return run_checked(
        command,
        timeout,
        environment,
        policy=execution_policy,
        probe=probe,
        require_read_only=require_read_only,
    )


def _python_path(harness_root: Path) -> str:
    paths = [str(harness_root), str(SCRIPT_ROOT)]
    return os.pathsep.join(paths)


def _environment_executable(environment_root: Path, name: str) -> Path:
    directory = "Scripts" if os.name == "nt" else "bin"
    suffix = ".exe" if os.name == "nt" and not name.endswith(".exe") else ""
    return environment_root / directory / f"{name}{suffix}"


def _console_command(setup_path: Path) -> str | None:
    try:
        tree = ast.parse(setup_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError):
        return None
    candidates = sorted(
        match.group(1)
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
        if (match := ENTRY_POINT_PATTERN.fullmatch(node.value.strip())) is not None
    )
    return candidates[0] if candidates else None


def _unsafe_source_action(
    paths: Iterable[Path], unsafe_actions: frozenset[str]
) -> str | None:
    if not unsafe_actions:
        return None
    pattern = re.compile(
        rf"(?i)(?<![a-z0-9])({'|'.join(re.escape(action) for action in sorted(unsafe_actions))})"
        r"(?![a-z0-9])"
    )
    for path in paths:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                match = pattern.search(node.name)
                if match is not None:
                    return match.group(1).lower()
            if not isinstance(node, ast.Call):
                continue
            call_name = _call_name(node.func)
            match = pattern.search(call_name)
            if match is not None:
                return match.group(1).lower()
            if call_name.split(".")[-1] in {"command", "group"}:
                declared_values = [
                    argument.value
                    for argument in node.args
                    if isinstance(argument, ast.Constant)
                    and isinstance(argument.value, str)
                ]
                declared_values.extend(
                    keyword.value.value
                    for keyword in node.keywords
                    if keyword.arg in {"name"}
                    and isinstance(keyword.value, ast.Constant)
                    and isinstance(keyword.value.value, str)
                )
                for value in declared_values:
                    match = pattern.search(value)
                    if match is not None:
                        return match.group(1).lower()
            if call_name.split(".")[-1] not in {
                "call",
                "check_call",
                "check_output",
                "Popen",
                "run",
                "system",
            }:
                continue
            for argument in node.args:
                if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                    match = pattern.search(argument.value)
                    if match is not None:
                        return match.group(1).lower()
                if isinstance(argument, (ast.List, ast.Tuple)):
                    for element in argument.elts:
                        if isinstance(element, ast.Constant) and isinstance(
                            element.value, str
                        ):
                            match = pattern.search(element.value)
                            if match is not None:
                                return match.group(1).lower()
    return None


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _execution_check(
    asset: HarnessAsset,
    check_id: str,
    profile: str,
    result: ExecutionResult,
    *,
    outcome: OutcomeCategory | None = None,
) -> CheckResult:
    classified_outcome = outcome or _classify_operational_outcome(
        result, stage=check_id
    )
    status = result.status
    if status is Status.FAIL and classified_outcome in {
        OutcomeCategory.MISSING_BUILD_BACKEND,
        OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE,
        OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY,
    }:
        status = Status.BLOCKED
    evidence = "\n".join(part for part in (result.stderr, result.stdout) if part)
    severity = (
        Severity.INFO
        if status is Status.PASS
        else Severity.WARNING
        if status is Status.BLOCKED
        else Severity.ERROR
    )
    message = (
        f"{result.message}; exit_code={result.exit_code}; "
        f"duration={result.duration_seconds:.3f}s"
    )
    if evidence:
        message += "; output=" + evidence.replace("\n", " | ")
    return CheckResult(
        asset.asset_id,
        check_id,
        profile,
        status,
        severity,
        True,
        message,
        command=redact_command(result.command, ()),
        execution_context=result.execution_context,
        tier=_operational_tier(profile, check_id),
        duration_seconds=result.duration_seconds,
        evidence_method="subprocess" if result.started else "execution-preflight",
        evidence_summary=(
            result.message
            if not evidence
            else result.message + "; output=" + evidence.replace("\n", " | ")
        ),
        remediation_hint=_remediation_hint(status, classified_outcome),
        outcome=classified_outcome,
    )


def _classify_installed_outcome(
    result: ExecutionResult,
    *,
    stage: str,
) -> OutcomeCategory:
    """Backward-compatible wrapper for operational outcome classification."""
    return _classify_operational_outcome(result, stage=stage)


def _classify_operational_outcome(
    result: ExecutionResult,
    *,
    stage: str,
) -> OutcomeCategory:
    """Separate unavailable prerequisites from an executed command failure."""
    if result.status is Status.PASS:
        return OutcomeCategory.SUCCESS
    if result.outcome is OutcomeCategory.DESCENDANT_PROCESS_LEAK:
        return OutcomeCategory.DESCENDANT_PROCESS_LEAK
    evidence = "\n".join((result.message, result.stderr, result.stdout))
    if "timed out" in result.message.lower():
        return OutcomeCategory.TIMEOUT
    missing_executable = (
        not result.started
        and "executable became unavailable" in result.message.lower()
    ) or bool(EXTERNAL_EXECUTABLE_PATTERN.search(evidence)) or (
        _has_subprocess_exec_file_not_found(evidence)
    )
    if missing_executable:
        return OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE
    if stage == "installed-build-backend" and (
        BUILD_BACKEND_DEPENDENCY_PATTERN.search(evidence)
    ):
        return OutcomeCategory.MISSING_BUILD_BACKEND
    if PYTHON_DEPENDENCY_PATTERN.search(evidence):
        return OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY
    if result.status is Status.BLOCKED:
        return OutcomeCategory.POLICY_BLOCKED
    return OutcomeCategory.EXECUTION_FAILURE


def _has_subprocess_exec_file_not_found(evidence: str) -> bool:
    return any(
        FILE_NOT_FOUND_PATTERN.search(block.group("body"))
        and SUBPROCESS_EXEC_CONTEXT_PATTERN.search(block.group("body"))
        for block in TRACEBACK_BLOCK_PATTERN.finditer(evidence)
    )


def _blocked(
    asset: HarnessAsset,
    check_id: str,
    profile: str,
    message: str,
    *,
    command: Sequence[str] = (),
    secret_values: Iterable[str] = (),
    execution_context: str | None = None,
    outcome: OutcomeCategory | None = None,
) -> CheckResult:
    return CheckResult(
        asset.asset_id,
        check_id,
        profile,
        Status.BLOCKED,
        Severity.WARNING,
        True,
        message,
        command=redact_command(command, secret_values),
        execution_context=execution_context,
        tier=_operational_tier(profile, check_id),
        duration_seconds=0.0,
        evidence_method="policy-preflight",
        evidence_summary=message,
        remediation_hint=_remediation_hint(
            Status.BLOCKED, outcome or OutcomeCategory.POLICY_BLOCKED
        ),
        outcome=outcome or OutcomeCategory.POLICY_BLOCKED,
    )


def _failed(
    asset: HarnessAsset,
    check_id: str,
    profile: str,
    message: str,
    *,
    execution_context: str | None = None,
    outcome: OutcomeCategory | None = None,
) -> CheckResult:
    return CheckResult(
        asset.asset_id,
        check_id,
        profile,
        Status.FAIL,
        Severity.ERROR,
        True,
        message,
        execution_context=execution_context,
        tier=_operational_tier(profile, check_id),
        evidence_method="operational-validation",
        evidence_summary=message,
        remediation_hint=_remediation_hint(
            Status.FAIL, outcome or OutcomeCategory.EXECUTION_FAILURE
        ),
        outcome=outcome or OutcomeCategory.EXECUTION_FAILURE,
    )


def _not_applicable(
    asset: HarnessAsset,
    check_id: str,
    profile: str,
    message: str,
    *,
    execution_context: str | None = None,
) -> CheckResult:
    return CheckResult(
        asset.asset_id,
        check_id,
        profile,
        Status.NOT_APPLICABLE,
        Severity.INFO,
        False,
        message,
        execution_context=execution_context,
        tier=_operational_tier(profile, check_id),
        evidence_method="applicability-check",
        evidence_summary=message,
        remediation_hint="No remediation required.",
        outcome=OutcomeCategory.NOT_APPLICABLE,
    )


def _operational_tier(profile: str, check_id: str) -> int:
    if profile == "backend" or check_id in {"offline-tests", "installed-tests"}:
        return 3
    return 2


def _remediation_hint(
    status: Status, outcome: OutcomeCategory
) -> str:
    if status in {Status.PASS, Status.NOT_APPLICABLE}:
        return "No remediation required."
    if outcome is OutcomeCategory.MISSING_BUILD_BACKEND:
        return (
            "Provide the exact hash-locked build backend and rerun the installed "
            "audit."
        )
    if outcome is OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY:
        return "Provision the declared Python runtime dependency and rerun the check."
    if outcome is OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE:
        return "Install or expose the required executable and rerun the check."
    if outcome is OutcomeCategory.DESCENDANT_PROCESS_LEAK:
        return "Make the command reap descendants and close inherited output pipes."
    if outcome is OutcomeCategory.TIMEOUT:
        return "Fix the hanging command or justify a bounded audit timeout change."
    if status is Status.BLOCKED:
        return "Satisfy the reported policy prerequisite and rerun the check."
    return "Inspect the captured evidence, correct the command failure, and rerun."


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return ""


def _write_report(path: Path, content: str) -> None:
    destination = path.expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
