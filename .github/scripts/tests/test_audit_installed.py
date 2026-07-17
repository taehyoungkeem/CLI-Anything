import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

import audit_assets
from audit_assets import main as audit_main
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
        wheelhouse = Path(configured)
        wheel = wheelhouse / f"setuptools-{SETUPTOOLS_VERSION}-py3-none-any.whl"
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


def test_installed_tier_fails_closed_once_when_wheelhouse_is_missing(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _minimal_harness(repo_root)
    codex_home.mkdir()
    spawn_marker = tmp_path / "spawned"

    def unexpected_spawn(*args, **kwargs):
        spawn_marker.touch()
        raise OSError("must not spawn")

    monkeypatch.setattr("auditlib.execution.subprocess.Popen", unexpected_spawn)
    json_out = tmp_path / "audit.json"

    audit_main(
        _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    )

    installed = [
        check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    ]
    assert len(installed) == 1
    assert installed[0]["check_id"] == "installed-build-backend-preflight"
    assert installed[0]["status"] == "BLOCKED"
    assert installed[0]["outcome"] == "missing-build-backend"
    assert "--build-backend-wheelhouse" in installed[0]["message"]
    assert not spawn_marker.exists()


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

    def unexpected_spawn(*args, **kwargs):
        spawn_marker.touch()
        raise OSError("must not spawn")

    monkeypatch.setattr("auditlib.execution.subprocess.Popen", unexpected_spawn)
    json_out = tmp_path / "audit.json"
    args = _cli_args(repo_root, codex_home, json_out, tmp_path / "audit.md")
    args.extend(["--build-backend-wheelhouse", str(wheelhouse)])

    audit_main(args)

    installed = [
        check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
    ]
    assert len(installed) == 1
    assert installed[0]["outcome"] == "missing-build-backend"
    assert "sha256 mismatch" in installed[0]["message"]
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
    assert "--require-hashes" in installed["installed-build-backend"]["command"]
    assert "--no-index" in installed["editable-install"]["command"]
    assert "--no-deps" in installed["editable-install"]["command"]
    assert "--no-build-isolation" in installed["editable-install"]["command"]
    assert all(check["outcome"] == "success" for check in installed.values())
    assert "127.0.0.1:1" not in report_text


def test_build_backend_force_reinstalls_locked_wheel_over_same_version(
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
            tampered = subprocess.run(
                [
                    str(python),
                    "-c",
                    (
                        "from pathlib import Path; import setuptools; "
                        "p=Path(setuptools.__file__); "
                        "p.write_text(p.read_text() + "
                        "'\\nAUDIT_PREEXISTING_MARKER = True\\n')"
                    ),
                ],
                check=False,
                capture_output=True,
                env=fixture_environment,
                text=True,
            )
            assert tampered.returncode == 0, tampered.stderr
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
    assert "--force-reinstall" in backend["command"]
    assert observation["marker_removed"] is True
    assert "--require-hashes" in observation["command"]
    assert "--no-index" in observation["command"]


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
        "missing-build-backend"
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

    unsafe = [
        check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
        if check["profile"] == "installed"
        and check["check_id"] in {"editable-install", "installed-console-command"}
    ]
    assert len(unsafe) == 2
    assert all(check["status"] == "BLOCKED" for check in unsafe)
    assert all(check["outcome"] == "unsafe-source" for check in unsafe)
    assert all(
        "publish" in check["message"] or "not safely" in check["message"]
        for check in unsafe
    )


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
