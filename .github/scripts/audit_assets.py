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

from auditlib.discovery import (
    HarnessAsset,
    SkillAsset,
    SkillRoot,
    discover_harnesses,
    discover_skills,
)
from auditlib.execution import (
    BackendClassification,
    ExecutionResult,
    classify_backend,
    run_checked,
)
from auditlib.models import AuditReport, CheckResult, Severity, Status
from auditlib.reporting import render_json, render_markdown
from auditlib.validation import (
    infer_harness_capabilities,
    validate_harness,
    validate_skill,
)


SCRIPT_ROOT = Path(__file__).resolve().parent
POLICY_PATH = SCRIPT_ROOT / "audit-policy.json"
DEFAULT_TIMEOUT_SECONDS = 120.0
SAFE_ENVIRONMENT_NAMES = (
    "LANG",
    "LC_ALL",
    "PATH",
    "SYSTEMROOT",
    "TMPDIR",
)
MISSING_DEPENDENCY_PATTERN = re.compile(
    r"(?i)(ModuleNotFoundError|No module named|DistributionNotFound|"
    r"command not found|could not find|not installed|No matching distribution)"
)
ENTRY_POINT_PATTERN = re.compile(
    r"^([A-Za-z0-9_.-]+)\s*=\s*[A-Za-z_][A-Za-z0-9_.]*:"
    r"[A-Za-z_][A-Za-z0-9_.]*$"
)
SENSITIVE_ENVIRONMENT_NAME = re.compile(
    r"(?i)(?:^|[_-])(?:token|key|password|passwd|secret|credential)(?:$|[_-])"
)
ENVIRONMENT_LOOKUP_PATTERN = re.compile(
    r"(?:getenv\(\s*|environ\.get\(\s*|environ\[\s*)"
    r"[\"']([A-Z][A-Z0-9_]*)[\"']"
)
APPLICATION_LOOKUP_PATTERN = re.compile(
    r"(?:shutil\.)?which\(\s*[\"']([^\"']+)[\"']\s*\)"
)
SERVICE_URL_PATTERN = re.compile(r"https?://[^\s\"']+")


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
    parser.add_argument("--json-out", type=Path, required=True)
    parser.add_argument("--markdown-out", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.mode == "backend" and not args.select:
        parser.error("--mode backend requires at least one --select harness:ASSET_ID")

    repo_root = args.repo_root.expanduser().resolve()
    codex_home = args.codex_home.expanduser().resolve()
    policy = _load_policy(POLICY_PATH)
    assets = _discover_assets(repo_root, codex_home, policy)
    harnesses = [asset for asset in assets if isinstance(asset, HarnessAsset)]
    selected = _selected_harnesses(parser, harnesses, args.select, args.mode)

    checks = _static_checks(assets, policy)
    timeout = _policy_timeout(policy)
    if args.mode in {"offline", "installed"}:
        checks.extend(_offline_checks(selected, timeout, policy))
    if args.mode == "installed":
        checks.extend(_installed_checks(selected, timeout, policy))
    if args.mode == "backend":
        checks.extend(_backend_checks(selected, policy))

    report = AuditReport(assets, checks)
    _write_report(args.json_out, render_json(report) + "\n")
    _write_report(args.markdown_out, render_markdown(report))
    return report.exit_code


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
            compile_result = run_checked(
                [
                    sys.executable,
                    "-m",
                    "compileall",
                    "-q",
                    str(Path(asset.path) / "cli_anything"),
                ],
                timeout,
                environment,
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
                    )
                )
                continue
            unsafe = _unsafe_source_action(test_files, unsafe_actions)
            if unsafe is not None:
                checks.append(
                    _blocked(
                        asset,
                        "offline-tests",
                        "offline",
                        f"refused test source containing unsafe action: {unsafe}",
                    )
                )
                continue
            test_environment = {
                **environment,
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            }
            test_result = run_checked(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    *(str(path) for path in test_files),
                    "-q",
                    "-p",
                    "no:cacheprovider",
                ],
                timeout,
                test_environment,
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


def _installed_checks(
    harnesses: Sequence[HarnessAsset],
    timeout: float,
    policy: Mapping[str, object],
) -> list[CheckResult]:
    checks: list[CheckResult] = []
    unsafe_actions = _unsafe_actions(policy)
    with tempfile.TemporaryDirectory(prefix="audit-assets-installed-") as temporary:
        temporary_root = Path(temporary)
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
                        ),
                        _blocked(
                            asset,
                            "installed-console-command",
                            "installed",
                            "editable install was not safely available",
                        ),
                    ]
                )
                continue

            environment_root = temporary_root / f"venv-{index}"
            create_result = run_checked(
                [sys.executable, "-m", "venv", str(environment_root)],
                timeout,
                _execution_environment(),
            )
            if create_result.status is not Status.PASS:
                checks.extend(
                    [
                        _execution_check(
                            asset,
                            "editable-install",
                            "installed",
                            create_result,
                        ),
                        _blocked(
                            asset,
                            "installed-console-command",
                            "installed",
                            "isolated environment could not be created",
                        ),
                    ]
                )
                continue

            python = _environment_executable(environment_root, "python")
            pip_environment = _execution_environment(
                {
                    "PIP_DISABLE_PIP_VERSION_CHECK": "1",
                    "PIP_NO_INDEX": "1",
                }
            )
            install_result = run_checked(
                [
                    str(python),
                    "-m",
                    "pip",
                    "install",
                    "--disable-pip-version-check",
                    "--no-input",
                    "--no-deps",
                    "--no-build-isolation",
                    "-e",
                    asset.path,
                ],
                timeout,
                pip_environment,
            )
            install_check = _execution_check(
                asset,
                "editable-install",
                "installed",
                install_result,
            )
            checks.append(install_check)
            if install_check.status is not Status.PASS:
                checks.append(
                    _blocked(
                        asset,
                        "installed-console-command",
                        "installed",
                        "editable install did not complete; console check not run",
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
                    )
                )
                continue
            command_path = _environment_executable(environment_root, command_name)
            command_result = run_checked(
                [str(command_path), "--help"],
                timeout,
                _execution_environment(
                    {
                        "CLI_ANYTHING_FORCE_INSTALLED": "1",
                        "PATH": str(command_path.parent),
                    }
                ),
            )
            checks.append(
                _execution_check(
                    asset,
                    "installed-console-command",
                    "installed",
                    command_result,
                )
            )
    return checks


def _backend_checks(
    harnesses: Sequence[HarnessAsset],
    policy: Mapping[str, object],
) -> list[CheckResult]:
    checks: list[CheckResult] = []
    unsafe_actions = _unsafe_actions(policy)
    for asset in harnesses:
        package_root = Path(asset.path) / "cli_anything"
        source_files = sorted(package_root.rglob("*.py"))
        unsafe = _unsafe_source_action(source_files, unsafe_actions)
        if unsafe is not None:
            checks.append(
                _blocked(
                    asset,
                    "backend-safety",
                    "backend",
                    f"backend source contains unsafe action {unsafe}; no probe executed",
                )
            )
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
                )
            )

        classification = _classify_harness_backend(asset, source_files)
        checks.append(_backend_check(asset, classification))
    return checks


def _classify_harness_backend(
    asset: HarnessAsset,
    source_files: Sequence[Path],
) -> BackendClassification:
    source = "\n".join(_read_text(path) for path in source_files)
    credential_names = sorted(
        name
        for name in set(ENVIRONMENT_LOOKUP_PATTERN.findall(source))
        if SENSITIVE_ENVIRONMENT_NAME.search(name)
    )
    application_names = sorted(set(APPLICATION_LOOKUP_PATTERN.findall(source)))
    applications = {
        name: _command_available(name)
        for name in application_names
    }
    services = {url: False for url in sorted(set(SERVICE_URL_PATTERN.findall(source)))}
    return classify_backend(
        applications=applications,
        services=services,
        credentials=credential_names,
        probe_available=False,
    )


def _command_available(command: str) -> bool:
    path = os.environ.get("PATH", "")
    for directory in path.split(os.pathsep):
        candidate = Path(directory) / command
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return True
    return False


def _backend_check(
    asset: HarnessAsset, classification: BackendClassification
) -> CheckResult:
    return CheckResult(
        asset.asset_id,
        "backend-availability",
        "backend",
        classification.status,
        Severity.INFO if classification.status is Status.PASS else Severity.WARNING,
        True,
        classification.message,
    )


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
) -> CheckResult:
    status = result.status
    evidence = "\n".join(part for part in (result.stderr, result.stdout) if part)
    if status is Status.FAIL and MISSING_DEPENDENCY_PATTERN.search(evidence):
        status = Status.BLOCKED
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
    )


def _blocked(
    asset: HarnessAsset, check_id: str, profile: str, message: str
) -> CheckResult:
    return CheckResult(
        asset.asset_id,
        check_id,
        profile,
        Status.BLOCKED,
        Severity.WARNING,
        True,
        message,
    )


def _failed(
    asset: HarnessAsset, check_id: str, profile: str, message: str
) -> CheckResult:
    return CheckResult(
        asset.asset_id,
        check_id,
        profile,
        Status.FAIL,
        Severity.ERROR,
        True,
        message,
    )


def _not_applicable(
    asset: HarnessAsset, check_id: str, profile: str, message: str
) -> CheckResult:
    return CheckResult(
        asset.asset_id,
        check_id,
        profile,
        Status.NOT_APPLICABLE,
        Severity.INFO,
        False,
        message,
    )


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
