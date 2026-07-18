import csv
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

import audit_assets
from audit_assets import main as audit_main
from auditlib import build_backend
from auditlib.artifacts import parse_audit_report
from auditlib.execution import ExecutionResult
from auditlib.models import OutcomeCategory, Status


SETUPTOOLS_VERSION = "83.0.0"


def _write(path: Path, content: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _minimal_harness(repo_root: Path) -> Path:
    harness = repo_root / "demo" / "agent-harness"
    package = harness / "cli_anything" / "demo"
    _write(
        harness / "setup.py",
        "from setuptools import setup\n"
        "setup(\n"
        "    name='cli-anything-demo',\n"
        "    version='0.1.0',\n"
        "    python_requires='>=3.10',\n"
        "    packages=['cli_anything', 'cli_anything.demo'],\n"
        "    entry_points={'console_scripts': [\n"
        "        'cli-anything-demo=cli_anything.demo.demo_cli:main',\n"
        "    ]},\n"
        ")\n",
    )
    _write(harness / "cli_anything" / "__init__.py")
    _write(package / "__init__.py")
    _write(
        package / "demo_cli.py",
        "import importlib.util\n"
        "import sys\n\n"
        "def main():\n"
        "    if importlib.util.find_spec('audit_controller_only') is not None:\n"
        "        raise SystemExit(41)\n"
        "    if '--help' in sys.argv:\n"
        "        print('isolated fixture help')\n"
        "        return\n"
        "    raise SystemExit(2)\n",
    )
    skill = (
        "---\n"
        "name: cli-anything-demo\n"
        "description: Use when exercising the installed audit fixture.\n"
        "---\n"
    )
    _write(package / "skills" / "SKILL.md", skill)
    _write(repo_root / "skills" / "cli-anything-demo" / "SKILL.md", skill)
    return harness


def _cli_args(
    repo_root: Path,
    codex_home: Path,
    json_out: Path,
    markdown_out: Path,
) -> list[str]:
    return [
        "--repo-root",
        str(repo_root),
        "--codex-home",
        str(codex_home),
        "--mode",
        "installed",
        "--select",
        "harness:demo",
        "--allow-unisolated-execution",
        "--json-out",
        str(json_out),
        "--markdown-out",
        str(markdown_out),
    ]


def _local_setuptools_root() -> Path:
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    candidates = (
        Path(sys.prefix) / "lib" / version / "site-packages",
        Path(sys.base_prefix) / "lib" / version / "site-packages",
    )
    for candidate in candidates:
        if (candidate / "setuptools").is_dir() and (
            candidate / f"setuptools-{SETUPTOOLS_VERSION}.dist-info"
        ).is_dir():
            return candidate
    raise RuntimeError("test requires a local setuptools 83.0.0 installation")


def _repack_local_setuptools(wheelhouse: Path) -> Path:
    wheelhouse.mkdir(parents=True)
    source_root = _local_setuptools_root()
    dist_info_name = f"setuptools-{SETUPTOOLS_VERSION}.dist-info"
    wheel = wheelhouse / f"setuptools-{SETUPTOOLS_VERSION}-py3-none-any.whl"
    members: list[str] = []
    roots = (
        source_root / "setuptools",
        source_root / "_distutils_hack",
        source_root / "distutils-precedence.pth",
        source_root / dist_info_name,
    )
    with zipfile.ZipFile(wheel, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for root in roots:
            paths = [root] if root.is_file() else sorted(root.rglob("*"))
            for path in paths:
                if not path.is_file():
                    continue
                if "__pycache__" in path.parts or path.suffix == ".pyc":
                    continue
                relative = path.relative_to(source_root).as_posix()
                if relative == f"{dist_info_name}/RECORD":
                    continue
                archive.write(path, relative)
                members.append(relative)
        record_buffer = io.StringIO()
        writer = csv.writer(record_buffer, lineterminator="\n")
        for member in sorted(members):
            writer.writerow((member, "", ""))
        writer.writerow((f"{dist_info_name}/RECORD", "", ""))
        archive.writestr(
            f"{dist_info_name}/RECORD",
            record_buffer.getvalue(),
        )
    return wheel


def _wheelhouse_and_lock(tmp_path: Path) -> tuple[Path, Path]:
    configured = os.environ.get("AUDIT_TEST_BUILD_BACKEND_WHEELHOUSE")
    if configured:
        source_wheelhouse = Path(configured)
        wheelhouse = tmp_path / "wheelhouse"
        wheelhouse.mkdir()
        wheel = wheelhouse / f"setuptools-{SETUPTOOLS_VERSION}-py3-none-any.whl"
        shutil.copyfile(source_wheelhouse / wheel.name, wheel)
    else:
        wheelhouse = tmp_path / "wheelhouse"
        wheel = _repack_local_setuptools(wheelhouse)
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    lock = tmp_path / "requirements-build-backend.txt"
    lock.write_text(
        f"setuptools=={SETUPTOOLS_VERSION} --hash=sha256:{digest}\n",
        encoding="utf-8",
    )
    return wheelhouse, lock


def _preinstall_setuptools_fixture(
    python: Path,
    wheel: Path,
    *,
    tracked_marker: bool = False,
    untracked_marker: bool = False,
) -> None:
    fixture_environment = audit_assets._execution_environment(
        {
            "PIP_CONFIG_FILE": os.devnull,
            "PIP_NO_INDEX": "1",
            "PYTHONNOUSERSITE": "1",
        }
    )
    installed = subprocess.run(
        [
            str(python),
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--no-index",
            "--no-deps",
            str(wheel),
        ],
        check=False,
        capture_output=True,
        env=fixture_environment,
        text=True,
    )
    assert installed.returncode == 0, installed.stderr
    mutations: list[str] = []
    if tracked_marker:
        mutations.append(
            "p.write_text(p.read_text() + "
            "'\\nAUDIT_PREEXISTING_MARKER = True\\n')"
        )
    if untracked_marker:
        mutations.append(
            "(p.parent / '_audit_marker.py').write_text('UNTRACKED = True\\n')"
        )
    if not mutations:
        return
    tampered = subprocess.run(
        [
            str(python),
            "-c",
            (
                "from pathlib import Path; import setuptools; "
                "p=Path(setuptools.__file__); "
                + "; ".join(mutations)
            ),
        ],
        check=False,
        capture_output=True,
        env=fixture_environment,
        text=True,
    )
    assert tampered.returncode == 0, tampered.stderr


def _test_site_packages(environment_root: Path) -> Path:
    if os.name == "nt":
        return environment_root / "Lib" / "site-packages"
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    return environment_root / "lib" / version / "site-packages"


def _audit_after_backend_mutation(
    tmp_path: Path,
    monkeypatch,
    mutation,
) -> tuple[dict[str, dict[str, object]], Path]:
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _minimal_harness(repo_root)
    setup_marker = tmp_path / "target-setup-ran"
    setup_path = harness / "setup.py"
    setup_path.write_text(
        "from pathlib import Path\n"
        f"Path({str(setup_marker)!r}).touch()\n"
        + setup_path.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    codex_home.mkdir()
    wheelhouse, lock = _wheelhouse_and_lock(tmp_path)
    monkeypatch.setattr(audit_assets, "BUILD_BACKEND_LOCK_PATH", lock)
    original_probe = audit_assets._run_declared_probe

    def mutate_after_backend(
        asset,
        probe_id,
        command,
        timeout,
        environment,
        **kwargs,
    ):
        result = original_probe(
            asset,
            probe_id,
            command,
            timeout,
            environment,
            **kwargs,
        )
        if probe_id == "installed-build-backend" and result.status is Status.PASS:
            environment_root = Path(command[0]).parent.parent
            mutation(environment_root, _test_site_packages(environment_root))
        return result

    monkeypatch.setattr(
        audit_assets,
        "_run_declared_probe",
        mutate_after_backend,
    )
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    audit_main(args)

    installed = {
        check["check_id"]: check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    }
    return installed, setup_marker


def test_missing_wheelhouse_keeps_global_and_target_blockers_without_installed_run(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _minimal_harness(repo_root)
    codex_home.mkdir()
    spawn_marker = tmp_path / "spawned"

    def unexpected_installed_checks(*args, **kwargs):
        spawn_marker.touch()
        raise AssertionError("installed checks must not run")

    monkeypatch.setattr(audit_assets, "_installed_checks", unexpected_installed_checks)
    json_out = tmp_path / "audit.json"

    audit_main(
        _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    )

    installed = [
        check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    ]
    assert len(installed) == 5
    assert {check["status"] for check in installed} == {"BLOCKED"}
    assert {check["outcome"] for check in installed} == {"missing-build-backend"}
    assert any(
        check["check_id"] == "installed-build-backend-preflight"
        and "--build-backend-wheelhouse" in check["message"]
        for check in installed
    )
    assert not spawn_marker.exists()


def test_installed_preflight_failure_keeps_offline_and_target_blocker_rows(
    tmp_path,
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _minimal_harness(repo_root)
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"

    audit_main(_cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md"))

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    offline = {
        check["check_id"]: check
        for check in checks
        if check["asset_id"] == "harness:demo" and check["profile"] == "offline"
    }
    installed = {
        check["check_id"]: check
        for check in checks
        if check["asset_id"] == "harness:demo" and check["profile"] == "installed"
    }
    preflight = next(
        check
        for check in checks
        if check["asset_id"] == "audit:installed-tier"
        and check["check_id"] == "installed-build-backend-preflight"
    )

    assert set(offline) == {
        "offline-compile",
        "offline-tests",
        "source-integrity",
    }
    assert offline["offline-compile"]["status"] == "PASS"
    assert offline["source-integrity"]["status"] == "PASS"
    assert offline["source-integrity"]["outcome"] == "success"
    assert set(installed) == {
        "installed-environment",
        "installed-build-backend",
        "editable-install",
        "installed-console-command",
    }
    assert all(check["status"] == "BLOCKED" for check in installed.values())
    assert all(check["tier"] == 2 for check in installed.values())
    assert all(
        check["outcome"] == "missing-build-backend"
        for check in installed.values()
    )
    assert preflight["status"] == "BLOCKED"
    assert preflight["owner"] == "audit"
    assert preflight["tier"] == 2


def test_installed_tier_rejects_wrong_wheel_hash_before_spawn(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _minimal_harness(repo_root)
    codex_home.mkdir()
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    (wheelhouse / f"setuptools-{SETUPTOOLS_VERSION}-py3-none-any.whl").write_bytes(
        b"not the locked wheel"
    )
    lock = tmp_path / "requirements-build-backend.txt"
    lock.write_text(
        f"setuptools=={SETUPTOOLS_VERSION} --hash=sha256:{'0' * 64}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        audit_assets,
        "BUILD_BACKEND_LOCK_PATH",
        lock,
        raising=False,
    )
    spawn_marker = tmp_path / "spawned"

    def unexpected_installed_checks(*args, **kwargs):
        spawn_marker.touch()
        raise AssertionError("installed checks must not run")

    monkeypatch.setattr(audit_assets, "_installed_checks", unexpected_installed_checks)
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    audit_main(args)

    installed = [
        check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    ]
    assert len(installed) == 5
    assert {check["outcome"] for check in installed} == {"missing-build-backend"}
    assert any("sha256 mismatch" in check["message"] for check in installed)
    assert not spawn_marker.exists()


def test_installed_tier_rejects_missing_secure_dir_fd_before_spawn(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _minimal_harness(repo_root)
    codex_home.mkdir()
    wheelhouse, lock = _wheelhouse_and_lock(tmp_path)
    monkeypatch.setattr(audit_assets, "BUILD_BACKEND_LOCK_PATH", lock)

    def unsupported_platform() -> None:
        raise build_backend.BuildBackendError(
            "platform lacks required secure directory operations"
        )

    monkeypatch.setattr(
        audit_assets,
        "validate_build_backend_purge_platform",
        unsupported_platform,
        raising=False,
    )
    spawn_marker = tmp_path / "spawned"

    def unexpected_installed_checks(*args, **kwargs):
        spawn_marker.touch()
        raise AssertionError("installed checks must not run")

    monkeypatch.setattr(audit_assets, "_installed_checks", unexpected_installed_checks)
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    audit_main(args)

    installed = [
        check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    ]
    assert len(installed) == 5
    assert any(
        check["check_id"] == "installed-build-backend-preflight"
        and "secure directory operations" in check["message"]
        for check in installed
    )
    assert not spawn_marker.exists()


def test_installed_tier_uses_hash_locked_wheelhouse_and_reaches_real_help(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _minimal_harness(repo_root)
    codex_home.mkdir()
    controller_only = tmp_path / "controller-only"
    _write(controller_only / "audit_controller_only.py", "VISIBLE = True\n")
    monkeypatch.setenv("PYTHONPATH", str(controller_only))
    monkeypatch.setenv("PIP_INDEX_URL", "https://127.0.0.1:1/must-not-connect")
    wheelhouse, lock = _wheelhouse_and_lock(tmp_path)
    monkeypatch.setattr(
        audit_assets,
        "BUILD_BACKEND_LOCK_PATH",
        lock,
        raising=False,
    )
    original_probe = audit_assets._run_declared_probe
    no_bytecode: dict[str, bool] = {}

    def observe_no_bytecode_policy(
        asset,
        probe_id,
        command,
        timeout,
        environment,
        **kwargs,
    ):
        if probe_id in {
            "installed-environment",
            "installed-build-backend",
            "editable-install",
            "installed-console-command",
        }:
            no_bytecode[probe_id] = (
                environment.get("PYTHONDONTWRITEBYTECODE") == "1"
            )
        return original_probe(
            asset,
            probe_id,
            command,
            timeout,
            environment,
            **kwargs,
        )

    monkeypatch.setattr(
        audit_assets,
        "_run_declared_probe",
        observe_no_bytecode_policy,
    )
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    audit_main(args)

    report_text = json_out.read_text(encoding="utf-8")
    installed = {
        check["check_id"]: check
        for check in json.loads(report_text)["checks"]
        if check["profile"] == "installed"
    }
    assert installed["installed-build-backend-preflight"]["status"] == "PASS"
    assert installed["installed-build-backend"]["status"] == "PASS"
    assert installed["editable-install"]["status"] == "PASS"
    assert installed["installed-console-command"]["status"] == "PASS"
    assert "isolated fixture help" in installed["installed-console-command"]["message"]
    assert "--no-index" in installed["installed-build-backend"]["command"]
    assert "--no-compile" in installed["installed-build-backend"]["command"]
    assert "--require-hashes" in installed["installed-build-backend"]["command"]
    assert "--no-index" in installed["editable-install"]["command"]
    assert "--no-deps" in installed["editable-install"]["command"]
    assert "--no-compile" in installed["editable-install"]["command"]
    assert "--no-build-isolation" in installed["editable-install"]["command"]
    assert no_bytecode == {
        "installed-environment": True,
        "installed-build-backend": True,
        "editable-install": True,
        "installed-console-command": True,
    }
    assert all(check["outcome"] == "success" for check in installed.values())
    assert installed["installed-tests"]["tier"] == 3
    assert all(
        check["tier"] == 2
        for check_id, check in installed.items()
        if check_id != "installed-tests"
    )
    missing_duration = sorted(
        check_id
        for check_id, check in installed.items()
        if check["duration_seconds"] is None
    )
    assert missing_duration == []
    assert "127.0.0.1:1" not in report_text


def test_inert_known_pth_is_absent_before_backend_probe(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _minimal_harness(repo_root)
    codex_home.mkdir()
    wheelhouse, lock = _wheelhouse_and_lock(tmp_path)
    monkeypatch.setattr(audit_assets, "BUILD_BACKEND_LOCK_PATH", lock)
    original_probe = audit_assets._run_declared_probe
    call_order: list[str] = []

    class BackendProbeIntercepted(RuntimeError):
        pass

    def plant_inert_pth(
        asset,
        probe_id,
        command,
        timeout,
        environment,
        **kwargs,
    ):
        if probe_id == "installed-build-backend":
            environment_root = Path(command[0]).parent.parent
            assert not os.path.lexists(
                _test_site_packages(environment_root)
                / "distutils-precedence.pth"
            )
            call_order.append("backend-probe-after-purge")
            raise BackendProbeIntercepted
        result = original_probe(
            asset,
            probe_id,
            command,
            timeout,
            environment,
            **kwargs,
        )
        if probe_id == "installed-environment" and result.status is Status.PASS:
            environment_root = Path(command[-1])
            inherited_pth = (
                _test_site_packages(environment_root)
                / "distutils-precedence.pth"
            )
            inherited_pth.write_text(
                "INERT_PTH_PLACEHOLDER\n",
                encoding="utf-8",
            )
            call_order.append("inert-pth-planted")
        return result

    monkeypatch.setattr(
        audit_assets,
        "_run_declared_probe",
        plant_inert_pth,
    )
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    with pytest.raises(BackendProbeIntercepted):
        audit_main(args)

    assert call_order == ["inert-pth-planted", "backend-probe-after-purge"]


def test_unknown_inert_pth_blocks_before_backend_probe_without_deletion(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _minimal_harness(repo_root)
    codex_home.mkdir()
    wheelhouse, lock = _wheelhouse_and_lock(tmp_path)
    monkeypatch.setattr(audit_assets, "BUILD_BACKEND_LOCK_PATH", lock)
    original_probe = audit_assets._run_declared_probe
    original_purge = audit_assets.purge_build_backend_install_target
    child_probe_called = False
    unknown_present_after_purge = False

    def observe_unknown_after_purge(provision, environment_root, temporary_root):
        nonlocal unknown_present_after_purge
        result = original_purge(provision, environment_root, temporary_root)
        unknown_present_after_purge = os.path.lexists(
            _test_site_packages(environment_root) / "unknown-audit.pth"
        )
        return result

    def plant_unknown_pth(
        asset,
        probe_id,
        command,
        timeout,
        environment,
        **kwargs,
    ):
        nonlocal child_probe_called
        if probe_id == "installed-build-backend":
            child_probe_called = True
            return ExecutionResult(
                tuple(command),
                Status.FAIL,
                None,
                0.0,
                "",
                "",
                "mocked backend probe must not be called",
                "unisolated/user-trusted",
                False,
            )
        result = original_probe(
            asset,
            probe_id,
            command,
            timeout,
            environment,
            **kwargs,
        )
        if probe_id == "installed-environment" and result.status is Status.PASS:
            environment_root = Path(command[-1])
            (_test_site_packages(environment_root) / "unknown-audit.pth").write_text(
                "INERT_UNKNOWN_PTH_PLACEHOLDER\n",
                encoding="utf-8",
            )
        return result

    monkeypatch.setattr(
        audit_assets,
        "purge_build_backend_install_target",
        observe_unknown_after_purge,
    )
    monkeypatch.setattr(
        audit_assets,
        "_run_declared_probe",
        plant_unknown_pth,
    )
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    audit_main(args)

    installed = {
        check["check_id"]: check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    }
    assert unknown_present_after_purge is True
    assert child_probe_called is False
    assert installed["installed-build-backend"]["status"] == "FAIL"
    assert "unknown-audit.pth" in installed["installed-build-backend"]["message"]
    assert installed["editable-install"]["status"] == "BLOCKED"


def test_parent_symlink_race_cannot_escape_anchor_or_reach_backend_probe(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _minimal_harness(repo_root)
    codex_home.mkdir()
    wheelhouse, lock = _wheelhouse_and_lock(tmp_path)
    monkeypatch.setattr(audit_assets, "BUILD_BACKEND_LOCK_PATH", lock)
    original_probe = audit_assets._run_declared_probe
    original_open_directory = build_backend._open_directory_no_follow
    outside_environment = tmp_path / "outside-venv"
    state: dict[str, object] = {"swapped": False}
    child_probe_called = False

    def swap_environment_to_symlink() -> None:
        environment_root = state["environment_root"]
        assert isinstance(environment_root, Path)
        environment_root.rename(outside_environment)
        environment_root.symlink_to(
            outside_environment,
            target_is_directory=True,
        )
        state["swapped"] = True

    def racing_open_directory(path: Path, *, dir_fd: int | None = None) -> int:
        candidate = Path(path)
        if state.get("armed") and not state["swapped"] and dir_fd is None:
            audit_root = state["audit_root"]
            canonical_site = state["canonical_site"]
            assert isinstance(audit_root, Path)
            assert isinstance(canonical_site, Path)
            if candidate == audit_root:
                descriptor = original_open_directory(path, dir_fd=dir_fd)
                swap_environment_to_symlink()
                return descriptor
            if candidate == canonical_site:
                swap_environment_to_symlink()
        return original_open_directory(path, dir_fd=dir_fd)

    def arm_parent_race(
        asset,
        probe_id,
        command,
        timeout,
        environment,
        **kwargs,
    ):
        nonlocal child_probe_called
        if probe_id == "installed-build-backend":
            child_probe_called = True
            return ExecutionResult(
                tuple(command),
                Status.FAIL,
                None,
                0.0,
                "",
                "",
                "mocked backend probe must not be called",
                "unisolated/user-trusted",
                False,
            )
        result = original_probe(
            asset,
            probe_id,
            command,
            timeout,
            environment,
            **kwargs,
        )
        if probe_id == "installed-environment" and result.status is Status.PASS:
            environment_root = Path(command[-1])
            requested_audit = environment_root.parent.absolute()
            audit_root = requested_audit.resolve(strict=True)
            relative_environment = environment_root.absolute().relative_to(
                requested_audit
            )
            canonical_environment = audit_root.joinpath(*relative_environment.parts)
            canonical_site = _test_site_packages(canonical_environment)
            inherited_pth = (
                _test_site_packages(environment_root)
                / "distutils-precedence.pth"
            )
            inherited_pth.write_text(
                "INERT_RACE_PTH_PLACEHOLDER\n", encoding="utf-8"
            )
            state.update(
                {
                    "armed": True,
                    "environment_root": environment_root,
                    "audit_root": audit_root,
                    "canonical_site": canonical_site,
                }
            )
        return result

    monkeypatch.setattr(
        build_backend,
        "_open_directory_no_follow",
        racing_open_directory,
    )
    monkeypatch.setattr(
        audit_assets,
        "_run_declared_probe",
        arm_parent_race,
    )
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    audit_main(args)

    outside_trace = (
        _test_site_packages(outside_environment) / "distutils-precedence.pth"
    )
    installed = {
        check["check_id"]: check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    }
    assert state["swapped"] is True
    assert outside_trace.read_text(encoding="utf-8") == (
        "INERT_RACE_PTH_PLACEHOLDER\n"
    )
    assert child_probe_called is False
    assert installed["installed-build-backend"]["status"] == "FAIL"
    assert installed["editable-install"]["status"] == "BLOCKED"


def test_nested_links_are_purged_without_touching_outside_before_backend(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _minimal_harness(repo_root)
    codex_home.mkdir()
    wheelhouse, lock = _wheelhouse_and_lock(tmp_path)
    monkeypatch.setattr(audit_assets, "BUILD_BACKEND_LOCK_PATH", lock)
    outside_directory = tmp_path / "outside-directory"
    outside_directory.mkdir()
    outside_nested = outside_directory / "keep.txt"
    outside_nested.write_text("outside directory sentinel\n", encoding="utf-8")
    outside_hardlink = tmp_path / "outside-hardlink.py"
    outside_hardlink.write_text("outside hardlink sentinel\n", encoding="utf-8")
    nested_original = outside_nested.read_bytes()
    hardlink_original = outside_hardlink.read_bytes()
    original_probe = audit_assets._run_declared_probe
    backend_started = False
    traces_absent_before_backend = False

    def plant_nested_links(
        asset,
        probe_id,
        command,
        timeout,
        environment,
        **kwargs,
    ):
        nonlocal backend_started, traces_absent_before_backend
        if probe_id == "installed-build-backend":
            backend_started = True
            environment_root = Path(command[0]).parent.parent
            site_packages = _test_site_packages(environment_root)
            traces_absent_before_backend = not any(
                os.path.lexists(site_packages / name)
                for name in (
                    "setuptools",
                    "_distutils_hack",
                    "setuptools-0.0.dist-info",
                    "easy-install.pth",
                )
            )
        result = original_probe(
            asset,
            probe_id,
            command,
            timeout,
            environment,
            **kwargs,
        )
        if probe_id == "installed-environment" and result.status is Status.PASS:
            environment_root = Path(command[-1])
            site_packages = _test_site_packages(environment_root)
            nested = site_packages / "setuptools" / "nested"
            nested.mkdir(parents=True)
            (nested / "outside-directory").symlink_to(
                outside_directory,
                target_is_directory=True,
            )
            os.link(outside_hardlink, nested / "outside-hardlink.py")
            (site_packages / "_distutils_hack").symlink_to(
                outside_directory,
                target_is_directory=True,
            )
            dist_info = site_packages / "setuptools-0.0.dist-info"
            dist_info.mkdir()
            (dist_info / "outside-file").symlink_to(outside_nested)
            (site_packages / "easy-install.pth").write_text(
                "benign local trace\n",
                encoding="utf-8",
            )
        return result

    monkeypatch.setattr(
        audit_assets,
        "_run_declared_probe",
        plant_nested_links,
    )
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    audit_main(args)

    installed = {
        check["check_id"]: check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    }
    assert backend_started is True
    assert traces_absent_before_backend is True
    assert installed["installed-build-backend"]["status"] == "PASS"
    assert outside_nested.read_bytes() == nested_original
    assert outside_hardlink.read_bytes() == hardlink_original


def test_build_backend_purges_same_version_before_locked_install(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _minimal_harness(repo_root)
    codex_home.mkdir()
    wheelhouse, lock = _wheelhouse_and_lock(tmp_path)
    wheel = wheelhouse / f"setuptools-{SETUPTOOLS_VERSION}-py3-none-any.whl"
    monkeypatch.setattr(audit_assets, "BUILD_BACKEND_LOCK_PATH", lock)
    original_probe = audit_assets._run_declared_probe
    observation: dict[str, object] = {}

    def instrumented_probe(
        asset,
        probe_id,
        command,
        timeout,
        environment,
        **kwargs,
    ):
        if probe_id == "installed-build-backend":
            environment_root = Path(command[0]).parent.parent
            site_packages = _test_site_packages(environment_root)
            observation["trace_absent_before_backend"] = not any(
                os.path.lexists(site_packages / name)
                for name in (
                    "setuptools",
                    "_distutils_hack",
                    f"setuptools-{SETUPTOOLS_VERSION}.dist-info",
                    "distutils-precedence.pth",
                )
            )
        result = original_probe(
            asset,
            probe_id,
            command,
            timeout,
            environment,
            **kwargs,
        )
        if probe_id == "installed-environment" and result.status is Status.PASS:
            environment_root = Path(command[-1])
            python = audit_assets._environment_executable(environment_root, "python")
            _preinstall_setuptools_fixture(
                python,
                wheel,
                tracked_marker=True,
            )
        if probe_id == "installed-build-backend" and result.status is Status.PASS:
            inspected = subprocess.run(
                [
                    str(command[0]),
                    "-c",
                    (
                        "from pathlib import Path; import setuptools; "
                        "print('AUDIT_PREEXISTING_MARKER' in "
                        "Path(setuptools.__file__).read_text())"
                    ),
                ],
                check=False,
                capture_output=True,
                env=environment,
                text=True,
            )
            assert inspected.returncode == 0, inspected.stderr
            observation["marker_removed"] = inspected.stdout.strip() == "False"
            observation["command"] = tuple(command)
        return result

    monkeypatch.setattr(audit_assets, "_run_declared_probe", instrumented_probe)
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    audit_main(args)

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    backend = next(
        check for check in checks if check["check_id"] == "installed-build-backend"
    )
    assert backend["status"] == "PASS"
    assert "--force-reinstall" not in backend["command"]
    assert observation["trace_absent_before_backend"] is True
    assert observation["marker_removed"] is True
    assert "--require-hashes" in observation["command"]
    assert "--no-index" in observation["command"]


def test_preexisting_untracked_setuptools_file_is_purged_before_target_setup(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _minimal_harness(repo_root)
    setup_marker = tmp_path / "target-setup-ran"
    setup_path = harness / "setup.py"
    setup_path.write_text(
        "from pathlib import Path\n"
        f"Path({str(setup_marker)!r}).touch()\n"
        + setup_path.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    codex_home.mkdir()
    wheelhouse, lock = _wheelhouse_and_lock(tmp_path)
    wheel = wheelhouse / f"setuptools-{SETUPTOOLS_VERSION}-py3-none-any.whl"
    monkeypatch.setattr(audit_assets, "BUILD_BACKEND_LOCK_PATH", lock)
    original_probe = audit_assets._run_declared_probe

    def install_untracked_marker(
        asset,
        probe_id,
        command,
        timeout,
        environment,
        **kwargs,
    ):
        result = original_probe(
            asset,
            probe_id,
            command,
            timeout,
            environment,
            **kwargs,
        )
        if probe_id == "installed-environment" and result.status is Status.PASS:
            environment_root = Path(command[-1])
            python = audit_assets._environment_executable(environment_root, "python")
            _preinstall_setuptools_fixture(
                python,
                wheel,
                untracked_marker=True,
            )
        return result

    monkeypatch.setattr(
        audit_assets,
        "_run_declared_probe",
        install_untracked_marker,
    )
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    audit_main(args)

    installed = {
        check["check_id"]: check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    }
    backend = installed["installed-build-backend"]
    assert backend["status"] == "PASS"
    assert backend["outcome"] == "success"
    assert installed["editable-install"]["status"] == "PASS"
    assert installed["installed-console-command"]["status"] == "PASS"
    assert setup_marker.exists()


def test_mutated_setuptools_metadata_fails_closed_before_target_setup(
    tmp_path, monkeypatch
):
    def mutate_metadata(_environment_root: Path, site_packages: Path) -> None:
        metadata = (
            site_packages
            / f"setuptools-{SETUPTOOLS_VERSION}.dist-info"
            / "METADATA"
        )
        metadata.write_text(
            metadata.read_text(encoding="utf-8") + "\nAudit-Marker: changed\n",
            encoding="utf-8",
        )

    installed, setup_marker = _audit_after_backend_mutation(
        tmp_path,
        monkeypatch,
        mutate_metadata,
    )

    backend = installed["installed-build-backend"]
    assert backend["status"] == "FAIL"
    assert "METADATA" in backend["message"]
    assert installed["editable-install"]["status"] == "BLOCKED"
    assert not setup_marker.exists()


def test_python_marker_in_backend_pycache_fails_closed_before_target_setup(
    tmp_path, monkeypatch
):
    def add_python_marker(_environment_root: Path, site_packages: Path) -> None:
        cache = site_packages / "setuptools" / "__pycache__"
        cache.mkdir(exist_ok=True)
        (cache / "_audit_marker.py").write_text(
            "UNTRACKED = True\n",
            encoding="utf-8",
        )

    installed, setup_marker = _audit_after_backend_mutation(
        tmp_path,
        monkeypatch,
        add_python_marker,
    )

    backend = installed["installed-build-backend"]
    assert backend["status"] == "FAIL"
    assert "_audit_marker.py" in backend["message"]
    assert installed["editable-install"]["status"] == "BLOCKED"
    assert not setup_marker.exists()


def test_untracked_backend_bytecode_fails_closed_before_target_setup(
    tmp_path, monkeypatch
):
    def add_untracked_bytecode(
        _environment_root: Path,
        site_packages: Path,
    ) -> None:
        cache = site_packages / "setuptools" / "__pycache__"
        cache.mkdir(exist_ok=True)
        (cache / "untracked.cpython-312.pyc").write_bytes(b"not trusted bytecode")

    installed, setup_marker = _audit_after_backend_mutation(
        tmp_path,
        monkeypatch,
        add_untracked_bytecode,
    )

    backend = installed["installed-build-backend"]
    assert backend["status"] == "FAIL"
    assert "bytecode" in backend["message"]
    assert installed["editable-install"]["status"] == "BLOCKED"
    assert not setup_marker.exists()


def test_source_corresponding_arbitrary_bytecode_fails_closed(
    tmp_path, monkeypatch
):
    def replace_expected_bytecode(
        _environment_root: Path,
        site_packages: Path,
    ) -> None:
        cache = site_packages / "setuptools" / "__pycache__"
        cache.mkdir(exist_ok=True)
        bytecode = cache / f"__init__.{sys.implementation.cache_tag}.pyc"
        bytecode.write_bytes(b"arbitrary source-corresponding bytecode")

    installed, setup_marker = _audit_after_backend_mutation(
        tmp_path,
        monkeypatch,
        replace_expected_bytecode,
    )

    backend = installed["installed-build-backend"]
    assert backend["status"] == "FAIL"
    assert "bytecode" in backend["message"]
    assert installed["editable-install"]["status"] == "BLOCKED"
    assert not setup_marker.exists()


def test_source_corresponding_bytecode_hardlink_fails_without_touching_outside(
    tmp_path, monkeypatch
):
    outside = tmp_path / "outside-bytecode.pyc"
    outside.write_bytes(b"outside bytecode hardlink sentinel")
    original = outside.read_bytes()

    def hardlink_expected_bytecode(
        _environment_root: Path,
        site_packages: Path,
    ) -> None:
        cache = site_packages / "setuptools" / "__pycache__"
        cache.mkdir(exist_ok=True)
        bytecode = cache / f"__init__.{sys.implementation.cache_tag}.pyc"
        bytecode.unlink(missing_ok=True)
        os.link(outside, bytecode)

    installed, setup_marker = _audit_after_backend_mutation(
        tmp_path,
        monkeypatch,
        hardlink_expected_bytecode,
    )

    backend = installed["installed-build-backend"]
    assert backend["status"] == "FAIL"
    assert "bytecode" in backend["message"]
    assert installed["editable-install"]["status"] == "BLOCKED"
    assert not setup_marker.exists()
    assert outside.read_bytes() == original


def test_legacy_setuptools_python_file_fails_closed_before_target_setup(
    tmp_path, monkeypatch
):
    def add_legacy_package(_environment_root: Path, site_packages: Path) -> None:
        legacy = site_packages / "pkg_resources"
        legacy.mkdir()
        (legacy / "_audit_marker.py").write_text(
            "UNTRACKED = True\n",
            encoding="utf-8",
        )

    installed, setup_marker = _audit_after_backend_mutation(
        tmp_path,
        monkeypatch,
        add_legacy_package,
    )

    backend = installed["installed-build-backend"]
    assert backend["status"] == "FAIL"
    assert "pkg_resources/_audit_marker.py" in backend["message"]
    assert installed["editable-install"]["status"] == "BLOCKED"
    assert not setup_marker.exists()


def test_legacy_easy_install_pth_fails_closed_before_target_setup(
    tmp_path, monkeypatch
):
    def add_legacy_pth(_environment_root: Path, site_packages: Path) -> None:
        (site_packages / "easy-install.pth").write_text(
            "benign unexpected legacy trace\n",
            encoding="utf-8",
        )

    installed, setup_marker = _audit_after_backend_mutation(
        tmp_path,
        monkeypatch,
        add_legacy_pth,
    )

    backend = installed["installed-build-backend"]
    assert backend["status"] == "FAIL"
    assert "easy-install.pth" in backend["message"]
    assert installed["editable-install"]["status"] == "BLOCKED"
    assert not setup_marker.exists()


def test_symlink_in_backend_pycache_fails_closed_without_touching_outside(
    tmp_path, monkeypatch
):
    outside = tmp_path / "outside.py"
    outside.write_text("DO_NOT_TOUCH = True\n", encoding="utf-8")
    original = outside.read_bytes()

    def add_symlink(_environment_root: Path, site_packages: Path) -> None:
        cache = site_packages / "setuptools" / "__pycache__"
        cache.mkdir(exist_ok=True)
        (cache / "escape.pyc").symlink_to(outside)

    installed, setup_marker = _audit_after_backend_mutation(
        tmp_path,
        monkeypatch,
        add_symlink,
    )

    backend = installed["installed-build-backend"]
    assert backend["status"] == "FAIL"
    assert "symbolic link" in backend["message"]
    assert installed["editable-install"]["status"] == "BLOCKED"
    assert not setup_marker.exists()
    assert outside.read_bytes() == original


def test_symlinked_venv_path_is_rejected_before_target_setup(
    tmp_path, monkeypatch
):
    def replace_venv_with_symlink(
        environment_root: Path,
        _site_packages: Path,
    ) -> None:
        actual_environment = environment_root.with_name(
            environment_root.name + "-actual"
        )
        environment_root.rename(actual_environment)
        environment_root.symlink_to(actual_environment.name, target_is_directory=True)

    installed, setup_marker = _audit_after_backend_mutation(
        tmp_path,
        monkeypatch,
        replace_venv_with_symlink,
    )

    backend = installed["installed-build-backend"]
    assert backend["status"] == "FAIL"
    assert "symbolic link" in backend["message"]
    assert installed["editable-install"]["status"] == "BLOCKED"
    assert not setup_marker.exists()


def test_preexisting_backend_symlink_is_purged_without_touching_outside(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _minimal_harness(repo_root)
    setup_marker = tmp_path / "target-setup-ran"
    setup_path = harness / "setup.py"
    setup_path.write_text(
        "from pathlib import Path\n"
        f"Path({str(setup_marker)!r}).touch()\n"
        + setup_path.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    codex_home.mkdir()
    wheelhouse, lock = _wheelhouse_and_lock(tmp_path)
    wheel = wheelhouse / f"setuptools-{SETUPTOOLS_VERSION}-py3-none-any.whl"
    monkeypatch.setattr(audit_assets, "BUILD_BACKEND_LOCK_PATH", lock)
    original_probe = audit_assets._run_declared_probe
    outside_package = tmp_path / "outside-setuptools"
    original_init: bytes | None = None
    backend_spawned = False

    def plant_preexisting_symlink(
        asset,
        probe_id,
        command,
        timeout,
        environment,
        **kwargs,
    ):
        nonlocal backend_spawned, original_init
        if probe_id == "installed-build-backend":
            backend_spawned = True
        result = original_probe(
            asset,
            probe_id,
            command,
            timeout,
            environment,
            **kwargs,
        )
        if probe_id == "installed-environment" and result.status is Status.PASS:
            environment_root = Path(command[-1])
            python = audit_assets._environment_executable(environment_root, "python")
            _preinstall_setuptools_fixture(python, wheel)
            package = _test_site_packages(environment_root) / "setuptools"
            package.rename(outside_package)
            original_init = (outside_package / "__init__.py").read_bytes()
            package.symlink_to(outside_package, target_is_directory=True)
        return result

    monkeypatch.setattr(
        audit_assets,
        "_run_declared_probe",
        plant_preexisting_symlink,
    )
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    audit_main(args)

    installed = {
        check["check_id"]: check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    }
    backend = installed["installed-build-backend"]
    assert backend["status"] == "PASS"
    assert installed["editable-install"]["status"] == "PASS"
    assert installed["installed-console-command"]["status"] == "PASS"
    assert backend_spawned is True
    assert setup_marker.exists()
    assert original_init is not None
    assert (outside_package / "__init__.py").read_bytes() == original_init


def test_build_backend_hash_replacement_after_preflight_fails_closed(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _minimal_harness(repo_root)
    codex_home.mkdir()
    wheelhouse, lock = _wheelhouse_and_lock(tmp_path)
    wheel = wheelhouse / f"setuptools-{SETUPTOOLS_VERSION}-py3-none-any.whl"
    monkeypatch.setattr(audit_assets, "BUILD_BACKEND_LOCK_PATH", lock)
    original_probe = audit_assets._run_declared_probe

    def replace_after_preflight(
        asset,
        probe_id,
        command,
        timeout,
        environment,
        **kwargs,
    ):
        result = original_probe(
            asset,
            probe_id,
            command,
            timeout,
            environment,
            **kwargs,
        )
        if probe_id == "installed-environment" and result.status is Status.PASS:
            wheel.write_bytes(b"replacement after successful preflight")
        return result

    monkeypatch.setattr(
        audit_assets,
        "_run_declared_probe",
        replace_after_preflight,
    )
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    audit_main(args)

    installed = {
        check["check_id"]: check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    }
    assert installed["installed-build-backend"]["status"] == "FAIL"
    assert installed["installed-build-backend"]["outcome"] == (
        "execution-failure"
    )
    assert "hash" in installed["installed-build-backend"]["message"].lower()
    assert installed["editable-install"]["status"] == "BLOCKED"
    assert installed["installed-console-command"]["status"] == "BLOCKED"


def test_installed_tier_classifies_unsafe_setup_without_installing_it(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _minimal_harness(repo_root)
    setup_path = harness / "setup.py"
    setup_path.write_text(
        "def publish():\n    raise RuntimeError('must never run')\n\n"
        + setup_path.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    codex_home.mkdir()
    wheelhouse, lock = _wheelhouse_and_lock(tmp_path)
    monkeypatch.setattr(audit_assets, "BUILD_BACKEND_LOCK_PATH", lock)
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    audit_main(args)

    payload = json.loads(json_out.read_text(encoding="utf-8"))
    parse_audit_report(payload, source="unsafe-installed-setup.json")
    unsafe = [
        check
        for check in payload["checks"]
        if check["profile"] == "installed"
        and check["check_id"] in {"editable-install", "installed-console-command"}
    ]
    assert len(unsafe) == 2
    by_check = {check["check_id"]: check for check in unsafe}
    assert by_check["editable-install"]["status"] == "FAIL"
    assert by_check["editable-install"]["outcome"] == "unsafe-source"
    assert by_check["installed-console-command"]["status"] == "BLOCKED"
    assert by_check["installed-console-command"]["outcome"] == "policy-blocked"
    assert all(
        "publish" in check["message"] or "not safely" in check["message"]
        for check in unsafe
    )


def test_default_installed_source_scan_does_not_follow_setup_symlink(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _minimal_harness(repo_root)
    setup_path = harness / "setup.py"
    outside = tmp_path / "outside-setup.py"
    original = setup_path.read_bytes()
    outside.write_bytes(original)
    setup_path.unlink()
    setup_path.symlink_to(outside)
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.remove("--allow-unisolated-execution")

    audit_main(args)

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    runtime = next(
        check
        for check in checks
        if check["asset_id"] == "harness:demo"
        and check["check_id"] == "installed-runtime-dependencies"
    )
    assert runtime["status"] == "BLOCKED"
    assert "cannot statically read setup.py" in runtime["message"]
    assert outside.read_bytes() == original


@pytest.mark.parametrize(
    ("result", "stage", "expected"),
    (
        (
            ExecutionResult(
                ("demo",),
                Status.FAIL,
                1,
                0.1,
                "",
                "ModuleNotFoundError: No module named 'click'",
                "command exited with code 1",
                "unisolated/user-trusted",
                True,
            ),
            "installed-console-command",
            OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY,
        ),
        (
            ExecutionResult(
                ("demo",),
                Status.FAIL,
                1,
                0.1,
                "",
                "ImportError: cannot import name 'removed_symbol' from 'demo'",
                "command exited with code 1",
                "unisolated/user-trusted",
                True,
            ),
            "installed-console-command",
            OutcomeCategory.EXECUTION_FAILURE,
        ),
        (
            ExecutionResult(
                ("demo",),
                Status.FAIL,
                1,
                0.1,
                "",
                (
                    "See subprocess.py documentation for details\n"
                    "FileNotFoundError: [Errno 2] No such file or directory: "
                    "'LICENSE'"
                ),
                "command exited with code 1",
                "unisolated/user-trusted",
                True,
            ),
            "installed-console-command",
            OutcomeCategory.EXECUTION_FAILURE,
        ),
        (
            ExecutionResult(
                ("python", "-m", "pip"),
                Status.FAIL,
                1,
                0.1,
                "",
                "ModuleNotFoundError: No module named 'setuptools'",
                "command exited with code 1",
                "unisolated/user-trusted",
                True,
            ),
            "installed-build-backend",
            OutcomeCategory.MISSING_BUILD_BACKEND,
        ),
        (
            ExecutionResult(
                ("demo",),
                Status.FAIL,
                1,
                0.1,
                "",
                "ffmpeg executable not found",
                "command exited with code 1",
                "unisolated/user-trusted",
                True,
            ),
            "installed-console-command",
            OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE,
        ),
        (
            ExecutionResult(
                ("demo",),
                Status.FAIL,
                1,
                0.1,
                "",
                (
                    "Traceback (most recent call last):\n"
                    "  File '/usr/lib/python3.12/subprocess.py', line 1955, "
                    "in _execute_child\n"
                    "FileNotFoundError: [Errno 2] No such file or directory: "
                    "'ffmpeg'"
                ),
                "command exited with code 1",
                "unisolated/user-trusted",
                True,
            ),
            "backend-availability",
            OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE,
        ),
        (
            ExecutionResult(
                ("demo",),
                Status.FAIL,
                1,
                0.1,
                "",
                "FileNotFoundError: [Errno 2] No such file or directory: 'LICENSE'",
                "command exited with code 1",
                "unisolated/user-trusted",
                True,
            ),
            "installed-console-command",
            OutcomeCategory.EXECUTION_FAILURE,
        ),
        (
            ExecutionResult(
                ("demo",),
                Status.FAIL,
                1,
                0.1,
                "",
                (
                    "FileNotFoundError: [Errno 2] No such file or directory: "
                    "'python3.12'"
                ),
                "command exited with code 1",
                "unisolated/user-trusted",
                True,
            ),
            "installed-console-command",
            OutcomeCategory.EXECUTION_FAILURE,
        ),
        (
            ExecutionResult(
                ("demo",),
                Status.FAIL,
                1,
                0.1,
                "",
                (
                    "Traceback (most recent call last):\n"
                    "  File '/usr/lib/python3.12/subprocess.py', line 1955, "
                    "in _execute_child\n"
                    "FileNotFoundError: [Errno 2] No such file or directory: "
                    "'ffmpeg'"
                ),
                "command exited with code 1",
                "unisolated/user-trusted",
                True,
            ),
            "installed-console-command",
            OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE,
        ),
        (
            ExecutionResult(
                ("demo",),
                Status.FAIL,
                1,
                0.1,
                "",
                (
                    "Traceback (most recent call last):\n"
                    "  File '/usr/lib/python3.12/subprocess.py', line 1844, "
                    "in _execute_child\n"
                    "  self.pid = os.posix_spawn(executable, args, env)\n"
                    "FileNotFoundError: [Errno 2] No such file or directory: "
                    "'python3.12'"
                ),
                "command exited with code 1",
                "unisolated/user-trusted",
                True,
            ),
            "installed-console-command",
            OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE,
        ),
        (
            ExecutionResult(
                ("ffmpeg", "--version"),
                Status.BLOCKED,
                None,
                0.0,
                "",
                "",
                "probe blocked; executables not available: ffmpeg",
                "unisolated/user-trusted",
                False,
            ),
            "installed-console-command",
            OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE,
        ),
        (
            ExecutionResult(
                ("demo",),
                Status.FAIL,
                1,
                0.1,
                "",
                "FileNotFoundError: [Errno 2] No such file or directory: 'ffmpeg'",
                "command exited with code 1",
                "unisolated/user-trusted",
                True,
            ),
            "installed-console-command",
            OutcomeCategory.EXECUTION_FAILURE,
        ),
        (
            ExecutionResult(
                ("demo",),
                Status.FAIL,
                1,
                0.1,
                "",
                (
                    "FileNotFoundError: [Errno 2] No such file or directory: "
                    "'/tmp/config.json'"
                ),
                "command exited with code 1",
                "unisolated/user-trusted",
                True,
            ),
            "installed-console-command",
            OutcomeCategory.EXECUTION_FAILURE,
        ),
        (
            ExecutionResult(
                ("demo",),
                Status.FAIL,
                None,
                1.0,
                "",
                "",
                "command timed out after 1 seconds",
                "unisolated/user-trusted",
                True,
            ),
            "editable-install",
            OutcomeCategory.TIMEOUT,
        ),
        (
            ExecutionResult(
                ("demo",),
                Status.FAIL,
                2,
                0.1,
                "",
                "metadata generation failed",
                "command exited with code 2",
                "unisolated/user-trusted",
                True,
            ),
            "editable-install",
            OutcomeCategory.EXECUTION_FAILURE,
        ),
        (
            ExecutionResult(
                ("python",),
                Status.BLOCKED,
                None,
                0.0,
                "",
                "",
                "no verified execution backend is available",
                "blocked/no-verified-sandbox",
                False,
            ),
            "installed-environment",
            OutcomeCategory.POLICY_BLOCKED,
        ),
    ),
)
def test_installed_execution_outcomes_are_machine_classified(
    result, stage, expected
):
    assert audit_assets._classify_installed_outcome(result, stage=stage) is expected


@pytest.mark.parametrize(
    ("stderr", "stage", "expected_status", "expected_outcome"),
    (
        (
            "ModuleNotFoundError: No module named 'click'",
            "installed-console-command",
            Status.BLOCKED,
            OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY,
        ),
        (
            "ffmpeg executable not found",
            "installed-console-command",
            Status.BLOCKED,
            OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE,
        ),
        (
            "ModuleNotFoundError: No module named 'setuptools'",
            "installed-build-backend",
            Status.BLOCKED,
            OutcomeCategory.MISSING_BUILD_BACKEND,
        ),
        (
            "metadata generation failed",
            "editable-install",
            Status.FAIL,
            OutcomeCategory.EXECUTION_FAILURE,
        ),
    ),
)
def test_dependency_inability_is_blocked_but_command_failure_stays_failed(
    stderr, stage, expected_status, expected_outcome
):
    asset = audit_assets.HarnessAsset(
        "harness:demo", "harness", "/repo/demo", "repository", "demo"
    )
    result = ExecutionResult(
        ("demo",),
        Status.FAIL,
        1,
        0.1,
        "",
        stderr,
        "command exited with code 1",
        "unisolated/user-trusted",
        True,
    )

    check = audit_assets._execution_check(asset, stage, "installed", result)

    assert check.status is expected_status
    assert check.outcome is expected_outcome
    assert check.severity is (
        audit_assets.Severity.WARNING
        if expected_status is Status.BLOCKED
        else audit_assets.Severity.ERROR
    )
    assert check.tier == 2
    assert check.duration_seconds == 0.1
