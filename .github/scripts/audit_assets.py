#!/usr/bin/env python3
"""Discover, validate, and safely execute tiered asset audit checks."""

from __future__ import annotations

import argparse
import ast
import os
import re
import stat
import sys
import tempfile
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from packaging.requirements import Requirement

from auditlib import validation as audit_validation
from auditlib.build_backend import (
    BuildBackendError,
    BuildBackendProvision,
    purge_build_backend_install_target,
    validate_build_backend_purge_platform,
    validate_build_backend_wheelhouse,
    verify_installed_build_backend,
)
from auditlib.backend_policy import (
    BackendProbeDefinition,
    BackendProbePolicy,
    BackendProbePolicyError,
    UnsupportedBackendDefinition,
    load_policy_document,
    validate_backend_policy,
)
from auditlib.discovery import (
    HarnessAsset,
    SkillAsset,
    SkillRoot,
    discover_harnesses,
    discover_skills,
    hash_tree,
    read_python_source_no_follow,
)
from auditlib.execution import (
    BLOCKED_CONTEXT,
    UNISOLATED_CONTEXT,
    ExecutionPolicy,
    ExecutionResult,
    ProbeSpec,
    redact_command,
    run_checked,
)
from auditlib.installed_runtime import (
    InstalledAuditOperations,
    run_installed_checks,
    static_console_command,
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
RUNTIME_LOCK_PATH = SCRIPT_ROOT / "requirements-installed-runtime.txt"
TEST_TOOLCHAIN_LOCK_PATH = SCRIPT_ROOT / "requirements-installed-tests.txt"
PYTEST_ROOT_REQUIREMENT = Requirement("pytest==9.1.1")
DEFAULT_TIMEOUT_SECONDS = 120.0
SAFE_ENVIRONMENT_NAMES = (
    "LANG",
    "LC_ALL",
    "PATH",
    "SYSTEMROOT",
    "TMPDIR",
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
_BLOCKED_OUTCOMES = frozenset(
    {
        OutcomeCategory.POLICY_BLOCKED,
        OutcomeCategory.MISSING_BUILD_BACKEND,
        OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY,
        OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE,
    }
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
    parser.add_argument(
        "--installed-wheelhouse",
        type=Path,
        help=(
            "explicit local wheelhouse containing exact hash-locked runtime "
            "and installed-test wheels; never downloaded by the audit"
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
    if args.installed_wheelhouse is not None and args.mode != "installed":
        parser.error("--installed-wheelhouse is only valid in installed mode")

    repo_root = args.repo_root.expanduser().resolve()
    codex_home = args.codex_home.expanduser().resolve()
    policy = _load_policy(POLICY_PATH)
    assets = list(
        qualify_duplicate_asset_ids(_discover_assets(repo_root, codex_home, policy))
    )
    harnesses = [asset for asset in assets if isinstance(asset, HarnessAsset)]
    backend_policy: BackendProbePolicy | None = None
    backend_policy_error: str | None = None
    if args.mode == "backend":
        try:
            backend_policy = validate_backend_policy(
                policy,
                (asset.asset_id for asset in harnesses),
            )
        except BackendProbePolicyError as error:
            backend_policy_error = str(error)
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
                installed_wheelhouse=args.installed_wheelhouse,
            )
        )
    if args.mode == "backend":
        if backend_policy_error is not None:
            checks.extend(
                _backend_policy_blocked_checks(
                    selected,
                    backend_policy_error,
                    allow_unisolated=args.allow_unisolated_execution,
                )
            )
        else:
            assert backend_policy is not None
            checks.extend(
                _backend_checks(
                    selected,
                    backend_policy,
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
        return load_policy_document(path)
    except BackendProbePolicyError as error:
        raise RuntimeError(str(error)) from error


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


@dataclass(frozen=True)
class _PrivateHarnessSnapshot:
    asset: HarnessAsset | None
    expected_hash: str
    failure: str | None = None


def _current_harness_hash(asset: HarnessAsset) -> tuple[str | None, str | None]:
    try:
        return hash_tree(Path(asset.path)), None
    except (OSError, RuntimeError) as error:
        return None, (
            "original harness could not be hashed without following links "
            f"({type(error).__name__})"
        )


def _copy_repository_root_files(source_root: Path, snapshot_root: Path) -> None:
    """Copy repository-root regular support files through pinned no-follow fds."""
    source_fd = audit_validation._open_directory_no_follow(
        source_root, "repository root"
    )
    if source_fd is None:
        raise audit_validation._UnsafeSnapshotError(
            "repository root: path is missing"
        )
    try:
        for name in sorted(os.listdir(source_fd)):
            if name == ".git":
                continue
            try:
                entry = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
            except OSError:
                raise audit_validation._UnsafeSnapshotError(
                    f"repository root support {name}: entry changed during scan"
                ) from None
            if stat.S_ISLNK(entry.st_mode):
                raise audit_validation._UnsafeSnapshotError(
                    f"repository root support {name}: symbolic link is unsafe"
                )
            if not stat.S_ISREG(entry.st_mode):
                continue
            audit_validation._copy_regular_file_from_fd(
                source_fd,
                name,
                snapshot_root / name,
                entry,
                f"repository root support {name}",
            )
    finally:
        os.close(source_fd)


def _path_relative_to(root: Path, value: str, label: str) -> Path:
    absolute_root = Path(os.path.abspath(os.fspath(root)))
    candidate = Path(os.path.abspath(value))
    try:
        return candidate.relative_to(absolute_root)
    except ValueError:
        raise audit_validation._UnsafeSnapshotError(
            f"{label}: path escapes the declared repository root"
        ) from None


def _remap_snapshot_path(
    original_root: Path,
    snapshot_root: Path,
    value: str | None,
    label: str,
) -> str | None:
    if value is None:
        return None
    return str(snapshot_root / _path_relative_to(original_root, value, label))


def _prepare_private_harness_snapshot(
    asset: HarnessAsset,
    snapshot_container: Path,
) -> _PrivateHarnessSnapshot:
    """Copy one selected harness and its packaging context without links."""
    current_hash, hash_error = _current_harness_hash(asset)
    expected_hash = asset.content_hash or current_hash or ""
    if hash_error is not None:
        return _PrivateHarnessSnapshot(None, expected_hash, hash_error)
    assert current_hash is not None
    if current_hash != expected_hash:
        return _PrivateHarnessSnapshot(
            None,
            expected_hash,
            (
                "original harness content hash changed before execution: "
                f"expected {expected_hash}, found {current_hash}"
            ),
        )

    original_repository = Path(asset.source_root or "").absolute()
    original_harness = Path(asset.path).absolute()
    snapshot_repository = snapshot_container / "repository"
    try:
        harness_relative = _path_relative_to(
            original_repository, asset.path, "harness root"
        )
        os.mkdir(snapshot_container, 0o700)
        os.mkdir(snapshot_repository, 0o700)
        _copy_repository_root_files(original_repository, snapshot_repository)

        snapshot_harness = snapshot_repository / harness_relative
        if len(harness_relative.parts) > 1:
            software_relative = harness_relative.parent
            software_source = original_repository / software_relative
            software_snapshot = snapshot_repository / software_relative
            software_snapshot.parent.mkdir(parents=True, exist_ok=True)
            copied = audit_validation._copy_optional_directory_to_snapshot(
                software_source,
                software_snapshot,
                "software root",
            )
            if not copied:
                raise audit_validation._UnsafeSnapshotError(
                    "software root: path is missing"
                )
        else:
            snapshot_harness.parent.mkdir(parents=True, exist_ok=True)
            audit_validation._copy_asset_root_to_snapshot(
                asset, snapshot_harness
            )

        snapshot_canonical = _remap_snapshot_path(
            original_repository,
            snapshot_repository,
            asset.canonical_skill,
            "canonical skill",
        )
        if asset.canonical_skill and snapshot_canonical:
            canonical_source = Path(asset.canonical_skill).parent
            canonical_snapshot = Path(snapshot_canonical).parent
            if not canonical_snapshot.exists():
                copied = audit_validation._copy_optional_directory_to_snapshot(
                    canonical_source,
                    canonical_snapshot,
                    "canonical skill directory",
                )
                if not copied:
                    snapshot_canonical = None

        snapshot_setup = _remap_snapshot_path(
            original_harness,
            snapshot_harness,
            asset.setup_path,
            "setup.py",
        )
        snapshot_packaged = _remap_snapshot_path(
            original_repository,
            snapshot_repository,
            asset.packaged_skill,
            "packaged skill",
        )
        snapshot_tests = tuple(
            str(
                snapshot_harness
                / _path_relative_to(original_harness, test_file, "test file")
            )
            for test_file in asset.test_files
        )
        snapshot_asset = replace(
            asset,
            path=str(snapshot_harness),
            resolved_root=str(snapshot_harness),
            resolved_path=str(snapshot_harness),
            setup_path=snapshot_setup or str(snapshot_harness / "setup.py"),
            source_root=str(snapshot_repository),
            test_files=snapshot_tests,
            canonical_skill=snapshot_canonical,
            packaged_skill=snapshot_packaged,
            content_hash=expected_hash,
            is_symlink=False,
            broken_symlink=False,
            symlink_paths=(),
        )
        snapshot_hash = hash_tree(snapshot_harness)
        if snapshot_hash != expected_hash:
            raise audit_validation._UnsafeSnapshotError(
                "private snapshot content hash differs from discovered harness"
            )
        after_copy_hash, after_copy_error = _current_harness_hash(asset)
        if after_copy_error is not None or after_copy_hash != expected_hash:
            detail = after_copy_error or (
                "original harness content hash changed before execution: "
                f"expected {expected_hash}, found {after_copy_hash}"
            )
            return _PrivateHarnessSnapshot(None, expected_hash, detail)
    except audit_validation._UnsafeSnapshotError as error:
        return _PrivateHarnessSnapshot(
            None,
            expected_hash,
            f"private snapshot rejected unsafe source: {error.evidence}",
        )
    except (OSError, RuntimeError) as error:
        return _PrivateHarnessSnapshot(
            None,
            expected_hash,
            f"private snapshot could not be created ({type(error).__name__})",
        )
    return _PrivateHarnessSnapshot(snapshot_asset, expected_hash)


def _private_home_environment(root: Path) -> dict[str, str]:
    """Create audit-owned home and XDG locations below the private temp root."""
    environment_root = root / "environment"
    home = environment_root / "home"
    config = environment_root / "xdg-config"
    data = environment_root / "xdg-data"
    cache = environment_root / "xdg-cache"
    for directory in (home, config, data, cache):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    environment = {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(config),
        "XDG_DATA_HOME": str(data),
        "XDG_CACHE_HOME": str(cache),
    }
    if os.name == "nt":
        environment["USERPROFILE"] = str(home)
    return environment


def _private_execution_environment(
    private_home: Mapping[str, str],
    additions: Mapping[str, str] | None = None,
) -> dict[str, str]:
    merged = dict(additions or {})
    merged.update(private_home)
    return _execution_environment(merged)


def _source_integrity_check(
    asset: HarnessAsset,
    profile: str,
    expected_hash: str,
    *,
    failure: str | None = None,
) -> CheckResult:
    if failure is None:
        current_hash, hash_error = _current_harness_hash(asset)
        if hash_error is not None:
            failure = f"original harness hash verification failed after execution: {hash_error}"
        elif current_hash != expected_hash:
            failure = (
                "original harness content hash changed after execution: "
                f"expected {expected_hash}, found {current_hash}"
            )
    if failure is not None:
        return CheckResult(
            asset.asset_id,
            "source-integrity",
            profile,
            Status.FAIL,
            Severity.ERROR,
            True,
            failure,
            execution_context=UNISOLATED_CONTEXT,
            tier=2,
            duration_seconds=0.0,
            evidence_method="content-hash",
            evidence_summary=failure,
            remediation_hint=(
                "Restore the original harness source, remove unsafe filesystem "
                "entries, and rerun from a fresh inventory."
            ),
            outcome=OutcomeCategory.UNSAFE_SOURCE,
        )
    message = "original harness content hash remained unchanged"
    return CheckResult(
        asset.asset_id,
        "source-integrity",
        profile,
        Status.PASS,
        Severity.INFO,
        True,
        message,
        execution_context=UNISOLATED_CONTEXT,
        tier=2,
        duration_seconds=0.0,
        evidence_method="content-hash",
        evidence_summary=f"verified original harness SHA-256 {expected_hash}",
        remediation_hint="No remediation required.",
        outcome=OutcomeCategory.SUCCESS,
    )


def _snapshot_blocked_checks(
    asset: HarnessAsset,
    profile: str,
    message: str,
) -> list[CheckResult]:
    check_ids = (
        ("offline-compile", 2),
        ("offline-tests", 3),
    ) if profile == "offline" else (
        ("installed-environment", 2),
        ("installed-build-backend", 2),
        ("editable-install", 2),
        ("installed-build-backend-cleanup", 2),
        ("installed-runtime-dependencies", 2),
        ("installed-console-command", 2),
        ("installed-test-toolchain", 3),
        ("installed-tests", 3),
    )
    return [
        _blocked(
            asset,
            check_id,
            profile,
            f"private source snapshot unavailable: {message}",
            execution_context=UNISOLATED_CONTEXT,
            tier=tier,
            outcome=OutcomeCategory.POLICY_BLOCKED,
        )
        for check_id, tier in check_ids
    ]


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
        temporary_root = Path(temporary).resolve(strict=True)
        for index, original_asset in enumerate(harnesses):
            asset = original_asset
            private_home: Mapping[str, str] = {}
            snapshot: _PrivateHarnessSnapshot | None = None
            if allow_unisolated:
                snapshot_root = temporary_root / f"snapshot-{index}"
                snapshot = _prepare_private_harness_snapshot(
                    original_asset, snapshot_root
                )
                if snapshot.failure is not None:
                    checks.append(
                        _source_integrity_check(
                            original_asset,
                            "offline",
                            snapshot.expected_hash,
                            failure=snapshot.failure,
                        )
                    )
                    checks.extend(
                        _snapshot_blocked_checks(
                            original_asset, "offline", snapshot.failure
                        )
                    )
                    continue
                assert snapshot.asset is not None
                asset = snapshot.asset
                private_home = _private_home_environment(snapshot_root)

            cache_root = temporary_root / f"pycache-{index}"
            additions = {
                "PYTHONPYCACHEPREFIX": str(cache_root),
                "PYTHONPATH": _python_path(Path(asset.path)),
            }
            environment = (
                _private_execution_environment(private_home, additions)
                if allow_unisolated
                else _execution_environment(additions)
            )
            checks.extend(
                _offline_asset_checks(
                    asset,
                    timeout,
                    unsafe_actions,
                    allow_unisolated=allow_unisolated,
                    environment=environment,
                )
            )
            if snapshot is not None:
                checks.append(
                    _source_integrity_check(
                        original_asset,
                        "offline",
                        snapshot.expected_hash,
                    )
                )
    return checks


def _offline_asset_checks(
    asset: HarnessAsset,
    timeout: float,
    unsafe_actions: frozenset[str],
    *,
    allow_unisolated: bool,
    environment: Mapping[str, str],
) -> list[CheckResult]:
    checks: list[CheckResult] = []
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
                    UNISOLATED_CONTEXT if allow_unisolated else BLOCKED_CONTEXT
                ),
            )
        )
        return checks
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
                    UNISOLATED_CONTEXT if allow_unisolated else BLOCKED_CONTEXT
                ),
            )
        )
        return checks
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
    installed_wheelhouse: Path | None,
) -> list[CheckResult]:
    if not allow_unisolated:
        return _run_installed_checks(
            harnesses,
            timeout,
            policy,
            allow_unisolated=False,
            build_backend_provision=build_backend_provision,
            installed_wheelhouse=installed_wheelhouse,
            execution_environment=_execution_environment,
        )

    checks: list[CheckResult] = []
    with tempfile.TemporaryDirectory(prefix="audit-assets-installed-") as temporary:
        temporary_root = Path(temporary).resolve(strict=True)
        private_home = _private_home_environment(temporary_root)
        snapshots: list[tuple[HarnessAsset, _PrivateHarnessSnapshot]] = []
        for index, original_asset in enumerate(harnesses):
            snapshot = _prepare_private_harness_snapshot(
                original_asset,
                temporary_root / f"snapshot-{index}",
            )
            if snapshot.failure is not None:
                checks.append(
                    _source_integrity_check(
                        original_asset,
                        "installed",
                        snapshot.expected_hash,
                        failure=snapshot.failure,
                    )
                )
                checks.extend(
                    _snapshot_blocked_checks(
                        original_asset, "installed", snapshot.failure
                    )
                )
                continue
            assert snapshot.asset is not None
            snapshots.append((original_asset, snapshot))

        checks.extend(
            _run_installed_checks(
                [snapshot.asset for _, snapshot in snapshots if snapshot.asset],
                timeout,
                policy,
                allow_unisolated=True,
                build_backend_provision=build_backend_provision,
                installed_wheelhouse=installed_wheelhouse,
                execution_environment=lambda additions=None: (
                    _private_execution_environment(private_home, additions)
                ),
            )
        )
        checks.extend(
            _source_integrity_check(
                original_asset,
                "installed",
                snapshot.expected_hash,
            )
            for original_asset, snapshot in snapshots
        )
    return checks


def _run_installed_checks(
    harnesses: Sequence[HarnessAsset],
    timeout: float,
    policy: Mapping[str, object],
    *,
    allow_unisolated: bool,
    build_backend_provision: BuildBackendProvision | None,
    installed_wheelhouse: Path | None,
    execution_environment: Callable[
        [Mapping[str, str] | None], dict[str, str]
    ],
) -> list[CheckResult]:
    return run_installed_checks(
        harnesses,
        timeout,
        unsafe_actions=_unsafe_actions(policy),
        allow_unisolated=allow_unisolated,
        build_backend_provision=build_backend_provision,
        installed_wheelhouse=installed_wheelhouse,
        runtime_lock_path=RUNTIME_LOCK_PATH,
        test_toolchain_lock_path=TEST_TOOLCHAIN_LOCK_PATH,
        pytest_root_requirement=PYTEST_ROOT_REQUIREMENT,
        operations=InstalledAuditOperations(
            unsafe_source_action=_unsafe_source_action,
            run_probe=_run_declared_probe,
            execution_environment=execution_environment,
            environment_executable=_environment_executable,
            purge_backend=purge_build_backend_install_target,
            verify_backend=verify_installed_build_backend,
            execution_check=_execution_check,
            blocked=_blocked,
            failed=_failed,
            console_command=_console_command,
            offline_test_files=_offline_test_files,
            classify_outcome=_classify_installed_outcome,
        ),
    )


def _backend_policy_blocked_checks(
    harnesses: Sequence[HarnessAsset],
    error: str,
    *,
    allow_unisolated: bool,
) -> list[CheckResult]:
    checks: list[CheckResult] = []
    context = UNISOLATED_CONTEXT if allow_unisolated else BLOCKED_CONTEXT
    message = f"complete backend policy validation failed: {error}"
    for asset in harnesses:
        checks.append(
            _blocked(
                asset,
                "backend-safety",
                "backend",
                message + "; no probe was resolved",
                execution_context=context,
                tier=3,
            )
        )
        checks.append(
            _blocked(
                asset,
                "backend-availability",
                "backend",
                message + "; no probe executed",
                execution_context=context,
                tier=3,
            )
        )
    return checks


def _backend_checks(
    harnesses: Sequence[HarnessAsset],
    policy: BackendProbePolicy,
    timeout: float,
    *,
    allow_unisolated: bool,
) -> list[CheckResult]:
    checks: list[CheckResult] = []
    for asset in harnesses:
        definition = policy.entry_for(asset.asset_id)
        context = UNISOLATED_CONTEXT if allow_unisolated else BLOCKED_CONTEXT
        checks.append(
            CheckResult(
                asset.asset_id,
                "backend-safety",
                "backend",
                Status.PASS,
                Severity.INFO,
                True,
                (
                    "audit-owned controller does not import or execute "
                    "selected harness source"
                ),
                tier=3,
                evidence_method="policy-preflight",
                evidence_summary=(
                    "backend availability uses only an audit-owned controller probe"
                ),
                remediation_hint="No remediation required.",
                outcome=OutcomeCategory.SUCCESS,
            )
        )

        if isinstance(definition, UnsupportedBackendDefinition):
            checks.append(
                _blocked(
                    asset,
                    "backend-availability",
                    "backend",
                    definition.blocked_message,
                    execution_context=context,
                    tier=3,
                )
            )
            continue

        assert isinstance(definition, BackendProbeDefinition)
        probe = definition.to_probe_spec()
        execution_policy = ExecutionPolicy()
        if allow_unisolated:
            execution_policy = ExecutionPolicy.unisolated(
                selected_asset_ids=(asset.asset_id,),
                allowed_probes=(probe,),
            )
        result = run_checked(
            probe.argv,
            min(timeout, definition.timeout_seconds),
            _execution_environment(),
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
                tier=3,
            )
        )
    return checks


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
        working_directory=asset.path,
    )


def _python_path(harness_root: Path) -> str:
    paths = [str(harness_root), str(SCRIPT_ROOT)]
    return os.pathsep.join(paths)


def _environment_executable(environment_root: Path, name: str) -> Path:
    directory = "Scripts" if os.name == "nt" else "bin"
    suffix = ".exe" if os.name == "nt" and not name.endswith(".exe") else ""
    return environment_root / directory / f"{name}{suffix}"


def _console_command(setup_path: Path) -> str:
    return static_console_command(setup_path)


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
            tree = ast.parse(read_python_source_no_follow(path), filename=str(path))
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
    tier: int | None = None,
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
        tier=tier if tier is not None else _operational_tier(profile, check_id),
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
    tier: int | None = None,
    outcome: OutcomeCategory | None = None,
) -> CheckResult:
    blocked_outcome = (
        outcome
        if outcome in _BLOCKED_OUTCOMES
        else OutcomeCategory.POLICY_BLOCKED
    )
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
        tier=tier if tier is not None else _operational_tier(profile, check_id),
        duration_seconds=0.0,
        evidence_method="policy-preflight",
        evidence_summary=message,
        remediation_hint=_remediation_hint(Status.BLOCKED, blocked_outcome),
        outcome=blocked_outcome,
    )


def _failed(
    asset: HarnessAsset,
    check_id: str,
    profile: str,
    message: str,
    *,
    execution_context: str | None = None,
    tier: int | None = None,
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
        tier=tier if tier is not None else _operational_tier(profile, check_id),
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
