import hashlib
import json
import os
import zipfile
from pathlib import Path

import pytest
from packaging.requirements import Requirement

import audit_assets
from auditlib import installed_runtime
from auditlib.artifacts import parse_audit_report
from auditlib.build_backend import (
    BuildBackendLock,
    BuildBackendProvision,
    BuildBackendPurgeResult,
    BuildBackendTreeVerification,
)
from auditlib.discovery import HarnessAsset
from auditlib.execution import ExecutionResult
from auditlib.installed_runtime import (
    InstalledRuntimeError,
    resolve_locked_requirements,
    static_install_requires,
)
from auditlib.models import AuditReport, OutcomeCategory, Status


def _wheel(
    wheelhouse: Path,
    name: str,
    version: str,
    *,
    requires_dist: tuple[str, ...] = (),
) -> tuple[Path, str]:
    filename_name = name.replace("-", "_")
    path = wheelhouse / f"{filename_name}-{version}-py3-none-any.whl"
    metadata = [
        "Metadata-Version: 2.1",
        f"Name: {name}",
        f"Version: {version}",
    ]
    metadata.extend(f"Requires-Dist: {requirement}" for requirement in requires_dist)
    dist_info = f"{filename_name}-{version}.dist-info"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(f"{dist_info}/METADATA", "\n".join(metadata) + "\n")
        archive.writestr(
            f"{dist_info}/WHEEL",
            "Wheel-Version: 1.0\nTag: py3-none-any\n",
        )
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return path, f"{name}=={version} --hash=sha256:{digest}"


def test_static_install_requires_does_not_execute_setup_py(tmp_path: Path) -> None:
    marker = tmp_path / "setup-executed"
    setup_path = tmp_path / "setup.py"
    setup_path.write_text(
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).touch()\n"
        "from setuptools import setup\n"
        "setup(name='demo', install_requires=['click>=8.0', 'rich>=13'])\n",
        encoding="utf-8",
    )

    requirements = static_install_requires(setup_path)

    assert tuple(str(requirement) for requirement in requirements) == (
        "click>=8.0",
        "rich>=13",
    )
    assert not marker.exists()


def test_static_install_requires_blocks_dynamic_setup_kwargs(tmp_path: Path) -> None:
    setup_path = tmp_path / "setup.py"
    setup_path.write_text(
        "from setuptools import setup\n"
        "dependencies = ['click>=8']\n"
        "options = {'name': 'demo', 'install_requires': dependencies}\n"
        "setup(**options)\n",
        encoding="utf-8",
    )

    with pytest.raises(InstalledRuntimeError, match="dynamic setup keyword"):
        static_install_requires(setup_path)


def _aliased_setup_path(tmp_path: Path) -> Path:
    setup_path = tmp_path / "setup.py"
    setup_path.write_text(
        "from setuptools import setup as build_package\n"
        "DECOY = 'pip=pip._internal.cli.main:main'\n"
        "build_package(\n"
        "    name='demo',\n"
        "    install_requires=['click>=8'],\n"
        "    entry_points={'console_scripts': ['demo=demo.cli:main']},\n"
        ")\n",
        encoding="utf-8",
    )
    return setup_path


def test_static_install_requires_supports_explicit_import_alias(
    tmp_path: Path,
) -> None:
    setup_path = _aliased_setup_path(tmp_path)

    requirements = static_install_requires(setup_path)

    assert tuple(str(requirement) for requirement in requirements) == ("click>=8",)


def test_static_console_command_supports_explicit_import_alias(
    tmp_path: Path,
) -> None:
    setup_path = _aliased_setup_path(tmp_path)

    command = installed_runtime.static_console_command(setup_path)

    assert command == "demo"


@pytest.mark.parametrize(
    "source",
    (
        "DECOY = 'pip=pip._internal.cli.main:main'\n",
        (
            "def setup(**kwargs):\n"
            "    return kwargs\n"
            "setup(name='demo', install_requires=[])\n"
        ),
        (
            "from setuptools import setup\n"
            "setup(name='first', install_requires=[])\n"
            "setup(name='second', install_requires=[])\n"
        ),
        (
            "from setuptools import setup\n"
            "dependencies = ['click>=8']\n"
            "setup(name='demo', install_requires=dependencies)\n"
        ),
        (
            "from setuptools import setup as build_package\n"
            "del build_package\n"
            "build_package(name='demo', install_requires=[])\n"
        ),
    ),
)
def test_static_install_requires_rejects_untrusted_or_ambiguous_setup_metadata(
    tmp_path: Path,
    source: str,
) -> None:
    setup_path = tmp_path / "setup.py"
    setup_path.write_text(source, encoding="utf-8")

    with pytest.raises(InstalledRuntimeError):
        static_install_requires(setup_path)


@pytest.mark.parametrize(
    "install_requires",
    ("", ", install_requires=[]"),
)
def test_unique_setup_call_may_explicitly_declare_no_dependencies(
    tmp_path: Path,
    install_requires: str,
) -> None:
    setup_path = tmp_path / "setup.py"
    setup_path.write_text(
        "from setuptools import setup\n"
        f"setup(name='demo'{install_requires})\n",
        encoding="utf-8",
    )

    assert static_install_requires(setup_path) == ()


def test_static_console_command_ignores_decoy_strings_outside_entry_points(
    tmp_path: Path,
) -> None:
    setup_path = tmp_path / "setup.py"
    setup_path.write_text(
        "from setuptools import setup\n"
        "DECOY = 'pip=pip._internal.cli.main:main'\n"
        "setup(name='demo', install_requires=[])\n",
        encoding="utf-8",
    )

    with pytest.raises(InstalledRuntimeError, match="console_scripts"):
        installed_runtime.static_console_command(setup_path)


@pytest.mark.parametrize(
    "entry_points",
    (
        "ENTRIES",
        (
            "{'console_scripts': ["
            "'demo=demo.cli:main', 'other=demo.cli:other']}"
        ),
    ),
)
def test_static_console_command_rejects_dynamic_or_multiple_entries(
    tmp_path: Path,
    entry_points: str,
) -> None:
    setup_path = tmp_path / "setup.py"
    setup_path.write_text(
        "from setuptools import setup\n"
        "ENTRIES = {'console_scripts': ['demo=demo.cli:main']}\n"
        f"setup(name='demo', install_requires=[], entry_points={entry_points})\n",
        encoding="utf-8",
    )

    with pytest.raises(InstalledRuntimeError):
        installed_runtime.static_console_command(setup_path)


def test_resolve_locked_requirements_selects_only_roots_and_transitive_closure(
    tmp_path: Path,
) -> None:
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    lines = [
        _wheel(wheelhouse, "click", "8.4.2")[1],
        _wheel(
            wheelhouse,
            "prompt-toolkit",
            "3.0.52",
            requires_dist=("wcwidth",),
        )[1],
        _wheel(wheelhouse, "wcwidth", "0.8.2")[1],
        _wheel(wheelhouse, "rich", "15.0.0")[1],
    ]
    lock_path = tmp_path / "requirements-runtime.txt"
    lock_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    plan = resolve_locked_requirements(
        (Requirement("click>=8"), Requirement("prompt-toolkit>=3")),
        wheelhouse,
        lock_path,
    )

    assert plan.names == ("click", "prompt-toolkit", "wcwidth")
    assert all("rich" not in line for line in plan.requirement_lines)


def test_uncovered_declared_requirement_blocks(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    lock_path = tmp_path / "requirements-runtime.txt"
    lock_path.write_text("", encoding="utf-8")

    with pytest.raises(InstalledRuntimeError, match="not covered"):
        resolve_locked_requirements(
            (Requirement("requests>=2.28"),),
            wheelhouse,
            lock_path,
        )


def test_uncovered_transitive_requirement_blocks(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    prompt_line = _wheel(
        wheelhouse,
        "prompt-toolkit",
        "3.0.52",
        requires_dist=("wcwidth",),
    )[1]
    lock_path = tmp_path / "requirements-runtime.txt"
    lock_path.write_text(prompt_line + "\n", encoding="utf-8")

    with pytest.raises(InstalledRuntimeError, match="not covered.*wcwidth"):
        resolve_locked_requirements(
            (Requirement("prompt-toolkit>=3"),),
            wheelhouse,
            lock_path,
        )


def test_corrupted_locked_wheel_blocks(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    _, line = _wheel(wheelhouse, "click", "8.4.2")
    lock_path = tmp_path / "requirements-runtime.txt"
    lock_path.write_text(line.replace(line[-64:], "0" * 64) + "\n", encoding="utf-8")

    with pytest.raises(InstalledRuntimeError, match="sha256 mismatch"):
        resolve_locked_requirements(
            (Requirement("click>=8"),),
            wheelhouse,
            lock_path,
        )


def test_missing_locked_wheel_blocks(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    lock_path = tmp_path / "requirements-runtime.txt"
    lock_path.write_text(
        f"click==8.4.2 --hash=sha256:{'0' * 64}\n",
        encoding="utf-8",
    )

    with pytest.raises(InstalledRuntimeError, match="locked wheel is missing"):
        resolve_locked_requirements(
            (Requirement("click>=8"),),
            wheelhouse,
            lock_path,
        )


def test_symlinked_locked_wheel_blocks(tmp_path: Path) -> None:
    source_wheelhouse = tmp_path / "source-wheelhouse"
    source_wheelhouse.mkdir()
    source, line = _wheel(source_wheelhouse, "click", "8.4.2")
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    (wheelhouse / source.name).symlink_to(source)
    lock_path = tmp_path / "requirements-runtime.txt"
    lock_path.write_text(line + "\n", encoding="utf-8")

    with pytest.raises(InstalledRuntimeError, match="regular file"):
        resolve_locked_requirements(
            (Requirement("click>=8"),),
            wheelhouse,
            lock_path,
        )


def test_wheelhouse_rejects_unexpected_source_file(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    _, line = _wheel(wheelhouse, "click", "8.4.2")
    (wheelhouse / "click-8.4.2.tar.gz").write_bytes(b"unexpected source")
    lock_path = tmp_path / "requirements-runtime.txt"
    lock_path.write_text(line + "\n", encoding="utf-8")

    with pytest.raises(InstalledRuntimeError, match="unexpected"):
        resolve_locked_requirements(
            (Requirement("click>=8"),),
            wheelhouse,
            lock_path,
        )


def test_wheelhouse_rejects_unexpected_wheel_version(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    _, line = _wheel(wheelhouse, "click", "8.4.2")
    _wheel(wheelhouse, "click", "8.4.1")
    lock_path = tmp_path / "requirements-runtime.txt"
    lock_path.write_text(line + "\n", encoding="utf-8")

    with pytest.raises(InstalledRuntimeError, match="version"):
        resolve_locked_requirements(
            (Requirement("click>=8"),),
            wheelhouse,
            lock_path,
        )


def test_wheelhouse_rejects_malformed_wheel_filename(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    _, line = _wheel(wheelhouse, "click", "8.4.2")
    (wheelhouse / "malformed.whl").write_bytes(b"not a wheel")
    lock_path = tmp_path / "requirements-runtime.txt"
    lock_path.write_text(line + "\n", encoding="utf-8")

    with pytest.raises(InstalledRuntimeError, match="malformed"):
        resolve_locked_requirements(
            (Requirement("click>=8"),),
            wheelhouse,
            lock_path,
        )


def test_wheelhouse_rejects_hard_linked_wheel(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    wheel, line = _wheel(wheelhouse, "click", "8.4.2")
    os.link(wheel, tmp_path / "outside-wheel-hardlink")
    lock_path = tmp_path / "requirements-runtime.txt"
    lock_path.write_text(line + "\n", encoding="utf-8")

    with pytest.raises(InstalledRuntimeError, match="hard-linked"):
        resolve_locked_requirements(
            (Requirement("click>=8"),),
            wheelhouse,
            lock_path,
        )


def test_wheelhouse_accepts_exact_union_and_normalizes_duplicate_lock(
    tmp_path: Path,
) -> None:
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    click_line = _wheel(wheelhouse, "click", "8.4.2")[1]
    pygments_line = _wheel(wheelhouse, "pygments", "2.20.0")[1]
    pytest_line = _wheel(wheelhouse, "pytest", "9.1.1")[1]
    runtime_lock = tmp_path / "requirements-runtime.txt"
    runtime_lock.write_text(
        click_line + "\n" + pygments_line + "\n",
        encoding="utf-8",
    )
    test_lock = tmp_path / "requirements-tests.txt"
    test_lock.write_text(
        pygments_line + "\n" + pytest_line + "\n",
        encoding="utf-8",
    )

    catalog = installed_runtime.validate_locked_wheelhouse(
        wheelhouse,
        (runtime_lock, test_lock),
    )

    assert catalog.names == ("click", "pygments", "pytest")


def test_selected_requirements_file_is_deterministic_and_hash_locked(
    tmp_path: Path,
) -> None:
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    click_line = _wheel(wheelhouse, "click", "8.4.2")[1]
    prompt_line = _wheel(wheelhouse, "prompt-toolkit", "3.0.52")[1]
    lock_path = tmp_path / "requirements-runtime.txt"
    lock_path.write_text(prompt_line + "\n" + click_line + "\n", encoding="utf-8")
    plan = resolve_locked_requirements(
        (Requirement("prompt-toolkit>=3"), Requirement("click>=8")),
        wheelhouse,
        lock_path,
    )
    selected_path = tmp_path / "selected.lock"

    installed_runtime.write_selected_requirements(plan, selected_path)

    assert selected_path.read_text(encoding="utf-8") == (
        click_line + "\n" + prompt_line + "\n"
    )


def test_installed_stages_cleanup_and_runtime_before_help_then_test_tooling(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = tmp_path / "demo" / "agent-harness"
    setup_path = harness / "setup.py"
    setup_path.parent.mkdir(parents=True)
    setup_path.write_text(
        "from setuptools import setup\n"
        "setup(name='cli-anything-demo', install_requires=['click>=8'], "
        "entry_points={'console_scripts': "
        "['cli-anything-demo=cli_anything.demo.demo_cli:main']})\n",
        encoding="utf-8",
    )
    test_path = harness / "cli_anything" / "demo" / "tests" / "test_core.py"
    test_path.parent.mkdir(parents=True)
    test_path.write_text("def test_core():\n    assert True\n", encoding="utf-8")
    asset = HarnessAsset(
        "harness:demo",
        "harness",
        str(harness),
        "repository",
        package_name="demo",
        setup_path=str(setup_path),
    )

    wheelhouse = tmp_path / "installed-wheelhouse"
    wheelhouse.mkdir()
    click_line = _wheel(wheelhouse, "click", "8.4.2")[1]
    pytest_line = _wheel(
        wheelhouse,
        "pytest",
        "9.1.1",
        requires_dist=(
            "iniconfig>=1",
            "packaging>=22",
            "pluggy>=1.5,<2",
            "pygments>=2.7.2",
        ),
    )[1]
    test_lines = [
        _wheel(wheelhouse, "iniconfig", "2.3.0")[1],
        _wheel(wheelhouse, "packaging", "26.2")[1],
        _wheel(wheelhouse, "pluggy", "1.6.0")[1],
        _wheel(wheelhouse, "pygments", "2.20.0")[1],
        pytest_line,
    ]
    runtime_lock = tmp_path / "requirements-runtime.txt"
    runtime_lock.write_text(click_line + "\n", encoding="utf-8")
    test_lock = tmp_path / "requirements-tests.txt"
    test_lock.write_text("\n".join(test_lines) + "\n", encoding="utf-8")
    monkeypatch.setattr(audit_assets, "RUNTIME_LOCK_PATH", runtime_lock, raising=False)
    monkeypatch.setattr(
        audit_assets,
        "TEST_TOOLCHAIN_LOCK_PATH",
        test_lock,
        raising=False,
    )

    backend_lock = BuildBackendLock(
        "setuptools",
        "83.0.0",
        "0" * 64,
        "setuptools-83.0.0-py3-none-any.whl",
        tmp_path / "requirements-build-backend.txt",
    )
    backend = BuildBackendProvision(
        backend_lock,
        tmp_path / "backend-wheelhouse",
        tmp_path / "backend-wheelhouse" / backend_lock.filename,
    )
    calls: list[str] = []

    def pass_probe(asset, probe_id, command, timeout, environment, **kwargs):
        calls.append(probe_id)
        return ExecutionResult(
            tuple(str(part) for part in command),
            Status.PASS,
            0,
            0.01,
            "ok",
            "",
            "command completed successfully",
            "unisolated/user-trusted",
            True,
        )

    def pass_purge(*args, **kwargs):
        calls.append("purge-backend")
        return BuildBackendPurgeResult(True, "backend traces absent")

    monkeypatch.setattr(audit_assets, "_run_declared_probe", pass_probe)
    monkeypatch.setattr(audit_assets, "purge_build_backend_install_target", pass_purge)
    monkeypatch.setattr(
        audit_assets,
        "verify_installed_build_backend",
        lambda *args, **kwargs: BuildBackendTreeVerification(True, "locked tree"),
    )

    checks = audit_assets._installed_checks(
        (asset,),
        5.0,
        {"unsafe_actions": []},
        allow_unisolated=True,
        build_backend_provision=backend,
        installed_wheelhouse=wheelhouse,
    )

    assert calls == [
        "installed-environment",
        "purge-backend",
        "installed-build-backend",
        "editable-install",
        "purge-backend",
        "installed-build-backend-cleanup",
        "installed-runtime-dependencies",
        "installed-console-command",
        "installed-test-toolchain",
        "installed-tests",
    ]
    by_id = {check.check_id: check for check in checks}
    assert by_id["installed-build-backend-cleanup"].tier == 2
    assert by_id["installed-runtime-dependencies"].tier == 2
    assert by_id["installed-tests"].tier == 3


@pytest.mark.parametrize(
    ("wrapper", "argument"),
    (
        (installed_runtime._with_execution_status, Status.BLOCKED),
        (installed_runtime._with_execution_message, "additional evidence"),
    ),
)
def test_execution_result_wrappers_preserve_structured_outcome(
    wrapper,
    argument,
) -> None:
    result = ExecutionResult(
        ("demo",),
        Status.FAIL,
        1,
        0.1,
        "",
        "",
        "descendant process cleanup failed",
        "unisolated/user-trusted",
        True,
        outcome=OutcomeCategory.DESCENDANT_PROCESS_LEAK,
    )

    wrapped = wrapper(result, argument)

    assert wrapped.outcome is OutcomeCategory.DESCENDANT_PROCESS_LEAK


@pytest.mark.parametrize(
    ("message", "result_outcome", "expected_outcome"),
    (
        ("command timed out after 0.100s", None, OutcomeCategory.TIMEOUT),
        (
            "descendant process cleanup failed",
            OutcomeCategory.DESCENDANT_PROCESS_LEAK,
            OutcomeCategory.DESCENDANT_PROCESS_LEAK,
        ),
    ),
)
def test_cleanup_failure_keeps_classified_outcome_and_policy_blocks_followups(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    message: str,
    result_outcome: OutcomeCategory | None,
    expected_outcome: OutcomeCategory,
) -> None:
    harness = tmp_path / "demo" / "agent-harness"
    setup_path = harness / "setup.py"
    setup_path.parent.mkdir(parents=True)
    setup_path.write_text(
        "from setuptools import setup\n"
        "setup(name='cli-anything-demo', install_requires=[], "
        "entry_points={'console_scripts': "
        "['cli-anything-demo=cli_anything.demo.demo_cli:main']})\n",
        encoding="utf-8",
    )
    asset = HarnessAsset(
        "harness:demo",
        "harness",
        str(harness),
        "repository",
        package_name="demo",
        setup_path=str(setup_path),
    )
    backend_lock = BuildBackendLock(
        "setuptools",
        "83.0.0",
        "0" * 64,
        "setuptools-83.0.0-py3-none-any.whl",
        tmp_path / "requirements-build-backend.txt",
    )
    backend = BuildBackendProvision(
        backend_lock,
        tmp_path / "backend-wheelhouse",
        tmp_path / "backend-wheelhouse" / backend_lock.filename,
    )

    def probe(asset, probe_id, command, timeout, environment, **kwargs):
        if probe_id == "installed-build-backend-cleanup":
            return ExecutionResult(
                tuple(str(part) for part in command),
                Status.FAIL,
                1,
                0.1,
                "",
                "",
                message,
                "unisolated/user-trusted",
                True,
                outcome=result_outcome,
            )
        return ExecutionResult(
            tuple(str(part) for part in command),
            Status.PASS,
            0,
            0.01,
            "",
            "",
            "command completed successfully",
            "unisolated/user-trusted",
            True,
        )

    monkeypatch.setattr(audit_assets, "_run_declared_probe", probe)
    monkeypatch.setattr(
        audit_assets,
        "purge_build_backend_install_target",
        lambda *args, **kwargs: BuildBackendPurgeResult(
            True, "backend traces absent"
        ),
    )
    monkeypatch.setattr(
        audit_assets,
        "verify_installed_build_backend",
        lambda *args, **kwargs: BuildBackendTreeVerification(True, "locked tree"),
    )

    checks = audit_assets._installed_checks(
        (asset,),
        5.0,
        {"unsafe_actions": []},
        allow_unisolated=True,
        build_backend_provision=backend,
        installed_wheelhouse=None,
    )

    by_id = {check.check_id: check for check in checks}
    cleanup = by_id["installed-build-backend-cleanup"]
    assert cleanup.status is Status.FAIL
    assert cleanup.outcome is expected_outcome
    for check_id in (
        "installed-console-command",
        "installed-runtime-dependencies",
        "installed-tests",
    ):
        followup = by_id[check_id]
        assert followup.status is Status.BLOCKED
        assert followup.outcome is OutcomeCategory.POLICY_BLOCKED
    parse_audit_report(
        AuditReport((asset,), checks).to_dict(),
        source="cleanup-failure.json",
    )


def test_uncovered_runtime_requirement_is_structured_blocked_without_pip_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = tmp_path / "demo" / "agent-harness"
    harness.mkdir(parents=True)
    setup_path = harness / "setup.py"
    setup_path.write_text(
        "from setuptools import setup\n"
        "setup(name='cli-anything-demo', install_requires=['requests>=2.28'], "
        "entry_points={'console_scripts': "
        "['cli-anything-demo=cli_anything.demo.demo_cli:main']})\n",
        encoding="utf-8",
    )
    asset = HarnessAsset(
        "harness:demo",
        "harness",
        str(harness),
        "repository",
        package_name="demo",
        setup_path=str(setup_path),
    )
    wheelhouse = tmp_path / "installed-wheelhouse"
    wheelhouse.mkdir()
    runtime_lock = tmp_path / "requirements-runtime.txt"
    runtime_lock.write_text(
        _wheel(wheelhouse, "click", "8.4.2")[1] + "\n",
        encoding="utf-8",
    )
    test_lock = tmp_path / "requirements-tests.txt"
    test_lock.write_text("", encoding="utf-8")
    monkeypatch.setattr(audit_assets, "RUNTIME_LOCK_PATH", runtime_lock)
    monkeypatch.setattr(audit_assets, "TEST_TOOLCHAIN_LOCK_PATH", test_lock)
    backend_lock = BuildBackendLock(
        "setuptools",
        "83.0.0",
        "0" * 64,
        "setuptools-83.0.0-py3-none-any.whl",
        tmp_path / "requirements-build-backend.txt",
    )
    backend = BuildBackendProvision(
        backend_lock,
        tmp_path / "backend-wheelhouse",
        tmp_path / "backend-wheelhouse" / backend_lock.filename,
    )
    calls: list[str] = []

    def pass_probe(asset, probe_id, command, timeout, environment, **kwargs):
        calls.append(probe_id)
        return ExecutionResult(
            tuple(str(part) for part in command),
            Status.PASS,
            0,
            0.01,
            "ok",
            "",
            "command completed successfully",
            "unisolated/user-trusted",
            True,
        )

    monkeypatch.setattr(audit_assets, "_run_declared_probe", pass_probe)
    monkeypatch.setattr(
        audit_assets,
        "purge_build_backend_install_target",
        lambda *args, **kwargs: BuildBackendPurgeResult(True, "backend traces absent"),
    )
    monkeypatch.setattr(
        audit_assets,
        "verify_installed_build_backend",
        lambda *args, **kwargs: BuildBackendTreeVerification(True, "locked tree"),
    )

    checks = audit_assets._installed_checks(
        (asset,),
        5.0,
        {"unsafe_actions": []},
        allow_unisolated=True,
        build_backend_provision=backend,
        installed_wheelhouse=wheelhouse,
    )

    by_id = {check.check_id: check for check in checks}
    assert by_id["installed-runtime-dependencies"].status is Status.BLOCKED
    assert by_id["installed-runtime-dependencies"].outcome is (
        audit_assets.OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY
    )
    assert "requests>=2.28" in by_id["installed-runtime-dependencies"].message
    assert by_id["installed-console-command"].status is Status.BLOCKED
    assert by_id["installed-tests"].status is Status.BLOCKED
    assert "installed-runtime-dependencies" not in calls
    assert "installed-console-command" not in calls


def test_real_click_harness_reaches_help_and_forced_installed_tests(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend_wheelhouse = os.environ.get("AUDIT_TEST_BUILD_BACKEND_WHEELHOUSE")
    installed_wheelhouse = os.environ.get("AUDIT_TEST_INSTALLED_WHEELHOUSE")
    if not backend_wheelhouse or not installed_wheelhouse:
        pytest.skip("real locked audit wheelhouses are not configured")

    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    codex_home.mkdir()
    harness = repo_root / "demo" / "agent-harness"
    package = harness / "cli_anything" / "demo"
    tests = package / "tests"
    tests.mkdir(parents=True)
    marker = tmp_path / "forced-installed-observed"
    (harness / "setup.py").write_text(
        "from setuptools import setup\n"
        "setup(\n"
        "    name='cli-anything-demo',\n"
        "    version='0.1.0',\n"
        "    python_requires='>=3.10',\n"
        "    packages=['cli_anything', 'cli_anything.demo'],\n"
        "    install_requires=['click>=8.0'],\n"
        "    entry_points={'console_scripts': [\n"
        "        'cli-anything-demo=cli_anything.demo.demo_cli:main',\n"
        "    ]},\n"
        ")\n",
        encoding="utf-8",
    )
    (harness / "cli_anything" / "__init__.py").write_text("", encoding="utf-8")
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "demo_cli.py").write_text(
        "import importlib.util\n"
        "import click\n\n"
        "if importlib.util.find_spec('setuptools') is not None:\n"
        "    raise RuntimeError('build backend leaked into runtime')\n\n"
        "@click.command()\n"
        "def main():\n"
        "    click.echo('installed click fixture')\n",
        encoding="utf-8",
    )
    (package / "resolver.py").write_text(
        "import os\n"
        "import shutil\n"
        "from pathlib import Path\n\n"
        "def resolve_installed():\n"
        "    assert os.environ.get('CLI_ANYTHING_FORCE_INSTALLED') == '1'\n"
        "    candidate = shutil.which('cli-anything-demo')\n"
        "    if candidate is None:\n"
        "        raise RuntimeError('installed console resolver missing')\n"
        "    return Path(candidate).resolve()\n",
        encoding="utf-8",
    )
    (tests / "test_core.py").write_text(
        "import importlib.metadata\n"
        "import importlib.util\n"
        "import os\n"
        "import sys\n"
        "from pathlib import Path\n\n"
        "import click\n"
        "import pytest\n"
        "from cli_anything.demo.resolver import resolve_installed\n\n"
        "def test_forced_installed_environment():\n"
        "    assert importlib.metadata.version('click') == '8.4.2'\n"
        "    assert os.environ['CLI_ANYTHING_FORCE_INSTALLED'] == '1'\n"
        "    assert os.environ['PYTEST_DISABLE_PLUGIN_AUTOLOAD'] == '1'\n"
        "    assert 'PYTHONPATH' not in os.environ\n"
        "    assert importlib.util.find_spec('audit_controller_only') is None\n"
        "    assert importlib.util.find_spec('setuptools') is None\n"
        "    with pytest.raises(importlib.metadata.PackageNotFoundError):\n"
        "        importlib.metadata.distribution('setuptools')\n"
        "    distribution = importlib.metadata.distribution('cli-anything-demo')\n"
        "    assert Path(distribution._path).is_relative_to(Path(sys.prefix))\n"
        "    resolver = resolve_installed()\n"
        "    assert resolver.parent == Path(sys.executable).parent.resolve()\n"
        f"    Path({str(marker)!r}).write_text(str(resolver), encoding='utf-8')\n",
        encoding="utf-8",
    )
    skill = (
        "---\n"
        "name: cli-anything-demo\n"
        "description: Use when exercising the installed click audit fixture.\n"
        "---\n"
    )
    (package / "skills").mkdir()
    (package / "skills" / "SKILL.md").write_text(skill, encoding="utf-8")
    canonical = repo_root / "skills" / "cli-anything-demo" / "SKILL.md"
    canonical.parent.mkdir(parents=True)
    canonical.write_text(skill, encoding="utf-8")
    controller_only = tmp_path / "controller-only"
    controller_only.mkdir()
    (controller_only / "audit_controller_only.py").write_text(
        "VISIBLE = True\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PYTHONPATH", str(controller_only))
    monkeypatch.setenv("PIP_INDEX_URL", "https://127.0.0.1:1/must-not-connect")
    json_out = tmp_path / "audit.json"

    audit_assets.main(
        [
            "--repo-root",
            str(repo_root),
            "--codex-home",
            str(codex_home),
            "--mode",
            "installed",
            "--select",
            "harness:demo",
            "--allow-unisolated-execution",
            "--build-backend-wheelhouse",
            backend_wheelhouse,
            "--installed-wheelhouse",
            installed_wheelhouse,
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(tmp_path / "audit.md"),
        ]
    )

    report_text = json_out.read_text(encoding="utf-8")
    installed = {
        check["check_id"]: check
        for check in json.loads(report_text)["checks"]
        if check["profile"] == "installed"
    }
    for check_id in (
        "installed-build-backend-cleanup",
        "installed-runtime-dependencies",
        "installed-console-command",
        "installed-test-toolchain",
        "installed-tests",
    ):
        assert installed[check_id]["status"] == "PASS", installed[check_id]["message"]
    assert installed["installed-build-backend-cleanup"]["tier"] == 2
    assert installed["installed-tests"]["tier"] == 3
    assert "--require-hashes" in installed["installed-runtime-dependencies"]["command"]
    assert "--only-binary=:all:" in installed["installed-test-toolchain"]["command"]
    assert "-I" in installed["installed-tests"]["command"]
    assert marker.exists()
    assert "audit-assets-installed-" in marker.read_text(encoding="utf-8")
    assert "127.0.0.1:1" not in report_text


def test_decoy_pip_constant_cannot_become_installed_console_command(
    tmp_path: Path,
) -> None:
    backend_wheelhouse = os.environ.get("AUDIT_TEST_BUILD_BACKEND_WHEELHOUSE")
    if not backend_wheelhouse:
        pytest.skip("real locked build-backend wheelhouse is not configured")

    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    codex_home.mkdir()
    harness = repo_root / "demo" / "agent-harness"
    package = harness / "cli_anything" / "demo"
    package.mkdir(parents=True)
    (harness / "setup.py").write_text(
        "from setuptools import setup\n"
        "DECOY = 'pip=pip._internal.cli.main:main'\n"
        "setup(name='cli-anything-demo', version='0.1.0', "
        "packages=['cli_anything', 'cli_anything.demo'])\n",
        encoding="utf-8",
    )
    (harness / "cli_anything" / "__init__.py").write_text("", encoding="utf-8")
    (package / "__init__.py").write_text("", encoding="utf-8")
    skill = (
        "---\n"
        "name: cli-anything-demo\n"
        "description: Use when proving console metadata stays fail closed.\n"
        "---\n"
    )
    (package / "skills").mkdir()
    (package / "skills" / "SKILL.md").write_text(skill, encoding="utf-8")
    canonical = repo_root / "skills" / "cli-anything-demo" / "SKILL.md"
    canonical.parent.mkdir(parents=True)
    canonical.write_text(skill, encoding="utf-8")
    json_out = tmp_path / "audit.json"

    audit_assets.main(
        [
            "--repo-root",
            str(repo_root),
            "--codex-home",
            str(codex_home),
            "--mode",
            "installed",
            "--select",
            "harness:demo",
            "--allow-unisolated-execution",
            "--build-backend-wheelhouse",
            backend_wheelhouse,
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(tmp_path / "audit.md"),
        ]
    )

    payload = json.loads(json_out.read_text(encoding="utf-8"))
    parse_audit_report(payload, source="decoy-console-metadata.json")
    installed = {
        check["check_id"]: check
        for check in payload["checks"]
        if check["profile"] == "installed"
    }
    assert installed["installed-console-command"]["status"] == "FAIL"
    assert installed["installed-console-command"]["command"] == []
    assert installed["installed-tests"]["status"] == "BLOCKED"
    assert installed["installed-tests"]["outcome"] == "policy-blocked"


def test_undeclared_setuptools_import_is_blocked_after_cleanup(
    tmp_path: Path,
) -> None:
    backend_wheelhouse = os.environ.get("AUDIT_TEST_BUILD_BACKEND_WHEELHOUSE")
    if not backend_wheelhouse:
        pytest.skip("real locked build-backend wheelhouse is not configured")
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    codex_home.mkdir()
    harness = repo_root / "demo" / "agent-harness"
    package = harness / "cli_anything" / "demo"
    package.mkdir(parents=True)
    (harness / "setup.py").write_text(
        "from setuptools import setup\n"
        "setup(name='cli-anything-demo', version='0.1.0', "
        "packages=['cli_anything', 'cli_anything.demo'], "
        "entry_points={'console_scripts': "
        "['cli-anything-demo=cli_anything.demo.demo_cli:main']})\n",
        encoding="utf-8",
    )
    (harness / "cli_anything" / "__init__.py").write_text("", encoding="utf-8")
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "demo_cli.py").write_text(
        "import setuptools\n\n"
        "def main():\n"
        "    print('must not reach help with retained backend')\n",
        encoding="utf-8",
    )
    skill = (
        "---\n"
        "name: cli-anything-demo\n"
        "description: Use when proving backend cleanup isolation.\n"
        "---\n"
    )
    (package / "skills").mkdir()
    (package / "skills" / "SKILL.md").write_text(skill, encoding="utf-8")
    canonical = repo_root / "skills" / "cli-anything-demo" / "SKILL.md"
    canonical.parent.mkdir(parents=True)
    canonical.write_text(skill, encoding="utf-8")
    json_out = tmp_path / "audit.json"

    audit_assets.main(
        [
            "--repo-root",
            str(repo_root),
            "--codex-home",
            str(codex_home),
            "--mode",
            "installed",
            "--select",
            "harness:demo",
            "--allow-unisolated-execution",
            "--build-backend-wheelhouse",
            backend_wheelhouse,
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(tmp_path / "audit.md"),
        ]
    )

    installed = {
        check["check_id"]: check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    }
    assert installed["installed-build-backend-cleanup"]["status"] == "PASS"
    assert installed["installed-runtime-dependencies"]["status"] == "PASS"
    assert installed["installed-console-command"]["status"] == "BLOCKED"
    assert installed["installed-console-command"]["outcome"] == (
        "missing-runtime-python-dependency"
    )
    assert "No module named 'setuptools'" in installed["installed-console-command"][
        "message"
    ]
    assert installed["installed-tests"]["status"] == "BLOCKED"


def test_uncovered_requirement_blocks_before_setup_py_executes(
    tmp_path: Path,
) -> None:
    backend_wheelhouse = os.environ.get("AUDIT_TEST_BUILD_BACKEND_WHEELHOUSE")
    installed_wheelhouse = os.environ.get("AUDIT_TEST_INSTALLED_WHEELHOUSE")
    if not backend_wheelhouse or not installed_wheelhouse:
        pytest.skip("real locked audit wheelhouses are not configured")
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    codex_home.mkdir()
    harness = repo_root / "demo" / "agent-harness"
    package = harness / "cli_anything" / "demo"
    package.mkdir(parents=True)
    setup_marker = tmp_path / "setup-executed"
    (harness / "setup.py").write_text(
        "from pathlib import Path\n"
        f"Path({str(setup_marker)!r}).touch()\n"
        "from setuptools import setup\n"
        "setup(name='cli-anything-demo', version='0.1.0', "
        "packages=['cli_anything', 'cli_anything.demo'], "
        "install_requires=['requests>=2.28'], "
        "entry_points={'console_scripts': "
        "['cli-anything-demo=cli_anything.demo.demo_cli:main']})\n",
        encoding="utf-8",
    )
    (harness / "cli_anything" / "__init__.py").write_text("", encoding="utf-8")
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "demo_cli.py").write_text(
        "def main():\n    print('unreachable')\n",
        encoding="utf-8",
    )
    skill = (
        "---\n"
        "name: cli-anything-demo\n"
        "description: Use when proving dependency preflight isolation.\n"
        "---\n"
    )
    (package / "skills").mkdir()
    (package / "skills" / "SKILL.md").write_text(skill, encoding="utf-8")
    canonical = repo_root / "skills" / "cli-anything-demo" / "SKILL.md"
    canonical.parent.mkdir(parents=True)
    canonical.write_text(skill, encoding="utf-8")
    json_out = tmp_path / "audit.json"

    audit_assets.main(
        [
            "--repo-root",
            str(repo_root),
            "--codex-home",
            str(codex_home),
            "--mode",
            "installed",
            "--select",
            "harness:demo",
            "--allow-unisolated-execution",
            "--build-backend-wheelhouse",
            backend_wheelhouse,
            "--installed-wheelhouse",
            installed_wheelhouse,
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(tmp_path / "audit.md"),
        ]
    )

    installed = {
        check["check_id"]: check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    }
    assert installed["installed-runtime-dependencies"]["status"] == "BLOCKED"
    assert installed["editable-install"]["status"] == "BLOCKED"
    assert installed["installed-tests"]["status"] == "BLOCKED"
    assert not setup_marker.exists()


@pytest.mark.parametrize(
    ("stderr", "expected_status", "expected_outcome"),
    (
        (
            "ModuleNotFoundError: No module named 'hypothesis'",
            Status.BLOCKED,
            "missing-runtime-python-dependency",
        ),
        (
            "AssertionError: expected 2, got 3",
            Status.FAIL,
            "execution-failure",
        ),
    ),
)
def test_installed_tests_block_missing_extras_but_fail_real_assertions(
    tmp_path: Path,
    stderr: str,
    expected_status: Status,
    expected_outcome: str,
) -> None:
    harness = tmp_path / "agent-harness"
    asset = HarnessAsset(
        "harness:demo",
        "harness",
        str(harness),
        "repository",
        package_name="demo",
        setup_path=str(harness / "setup.py"),
    )
    result = ExecutionResult(
        ("venv/bin/python", "-m", "pytest"),
        Status.FAIL,
        1,
        0.1,
        "",
        stderr,
        "command exited with code 1",
        "unisolated/user-trusted",
        True,
    )

    check = installed_runtime.render_installed_execution_check(
        audit_assets._classify_installed_outcome,
        audit_assets._execution_check,
        asset,
        "installed-tests",
        result,
        stage="installed-tests",
        tier=3,
    )

    assert check.status is expected_status
    assert check.outcome is not None
    assert check.outcome.value == expected_outcome
