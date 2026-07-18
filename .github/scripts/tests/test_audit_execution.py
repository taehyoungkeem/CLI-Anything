import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

import audit_assets
from audit_assets import main as audit_main
from auditlib.artifacts import parse_audit_report
from auditlib.discovery import discover_harnesses
from auditlib.execution import (
    ExecutionPolicy,
    ProbeSpec,
    classify_backend,
    run_checked,
)
from auditlib.models import (
    Asset,
    AuditReport,
    CheckResult,
    OutcomeCategory,
    Severity,
    Status,
)
from auditlib.reporting import render_json, render_markdown


def _write(path: Path, content: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _wait_for_path(path: Path, *, timeout: float = 2.0) -> None:
    deadline = time.monotonic() + timeout
    while not path.exists():
        if time.monotonic() >= deadline:
            pytest.fail(f"timed out waiting for {path.name}")
        time.sleep(0.01)


def _wait_for_process_exit(pid: int, *, timeout: float = 2.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        if time.monotonic() >= deadline:
            pytest.fail(f"process {pid} still exists")
        time.sleep(0.01)


def _skill(repo_root: Path, name: str = "demo") -> None:
    _write(
        repo_root / "skills" / name / "SKILL.md",
        f"---\nname: {name}\ndescription: A fixture skill.\n---\n\n# Fixture\n",
    )


def _harness(repo_root: Path, name: str = "demo") -> Path:
    harness = repo_root / name / "agent-harness"
    package = harness / "cli_anything" / name
    _write(
        harness / "setup.py",
        "from setuptools import setup\n"
        "setup(\n"
        f"    name='cli-anything-{name}',\n"
        "    version='0.1.0',\n"
        "    python_requires='>=3.10',\n"
        "    install_requires=['click>=8'],\n"
        "    entry_points={'console_scripts': [\n"
        f"        'cli-anything-{name}=cli_anything.{name}.{name}_cli:cli',\n"
        "    ]},\n"
        ")\n",
    )
    _write(package / "__init__.py")
    _write(package / "__main__.py", f"from .{name}_cli import cli\ncli()\n")
    _write(package / "core" / "__init__.py")
    _write(package / "utils" / "__init__.py")
    _write(
        package / f"{name}_cli.py",
        "import json\n"
        "import click\n\n"
        "@click.group(invoke_without_command=True)\n"
        "@click.option('--json', 'json_output', is_flag=True)\n"
        "@click.pass_context\n"
        "def cli(ctx, json_output):\n"
        "    if json_output:\n"
        "        click.echo(json.dumps({'status': 'ready'}))\n"
        "    if ctx.invoked_subcommand is None:\n"
        "        run_repl()\n\n"
        "def run_repl():\n"
        "    return input('> ')\n",
    )
    _write(package / "README.md", "Interactive fixture REPL with JSON output.\n")
    _write(
        package / "tests" / "test_core.py",
        "import os\n"
        "import shutil\n"
        "import sys\n\n"
        "def _resolve_cli(name):\n"
        "    force = os.environ.get('CLI_ANYTHING_FORCE_INSTALLED', '') == '1'\n"
        "    installed = shutil.which(name)\n"
        "    if installed:\n"
        "        return [installed]\n"
        "    if force:\n"
        "        raise RuntimeError('installed command missing')\n"
        "    return [sys.executable, '-m', 'cli_anything.demo']\n\n"
        "def test_core():\n"
        "    assert 2 + 2 == 4\n",
    )
    skill = (
        "---\n"
        f'name: "cli-anything-{name}"\n'
        "description: Use when exercising the fixture harness.\n"
        "---\n\n"
        "# Fixture\n"
    )
    _write(package / "skills" / "SKILL.md", skill)
    _write(repo_root / "skills" / f"cli-anything-{name}" / "SKILL.md", skill)
    return harness


def _cli_args(
    repo_root: Path,
    codex_home: Path,
    mode: str,
    json_out: Path,
    markdown_out: Path,
) -> list[str]:
    return [
        "--repo-root",
        str(repo_root),
        "--codex-home",
        str(codex_home),
        "--mode",
        mode,
        "--json-out",
        str(json_out),
        "--markdown-out",
        str(markdown_out),
    ]


def _allowed_probe(
    command,
    *,
    asset_id="harness:fixture",
    required_environment=(),
    secret_environment=(),
    required_services=(),
):
    probe = ProbeSpec(
        asset_id=asset_id,
        probe_id="fixture-probe",
        argv=tuple(str(part) for part in command),
        read_only=True,
        required_executables=(str(command[0]),),
        required_environment=tuple(required_environment),
        required_services=tuple(required_services),
        secret_environment=tuple(secret_environment),
    )
    policy = ExecutionPolicy.unisolated(
        selected_asset_ids=(asset_id,),
        allowed_probes=(probe,),
    )
    return probe, policy


def _run_allowed(command, *, timeout=1, environment=()):
    probe, policy = _allowed_probe(command)
    return run_checked(
        command,
        timeout=timeout,
        env_allowlist=environment,
        policy=policy,
        probe=probe,
    )


def _policy_file(tmp_path, backend_probes=None):
    path = tmp_path / "audit-policy.json"
    path.write_text(
        json.dumps(
            {
                "provider_extensions": {},
                "timeout_seconds": 2,
                "unsafe_actions": [
                    "send",
                    "publish",
                    "delete",
                    "deploy",
                    "purchase",
                ],
                "backend_probes": backend_probes or {},
            }
        ),
        encoding="utf-8",
    )
    return path


def _backend_probe_entry(executable):
    return {
        "probe_kind": "executable_available",
        "executable": executable,
        "read_only": True,
        "timeout_seconds": 2,
        "max_output_bytes": 8 * 1024,
        "redact_output": True,
    }


def test_timeout_is_reported_as_fail_not_pass(tmp_path):
    command = [sys.executable, "-c", "import time; time.sleep(1)"]
    result = _run_allowed(command, timeout=0.01)

    assert result.status is Status.FAIL
    assert result.exit_code is None
    assert "timed out" in result.message


def test_missing_executable_is_blocked(tmp_path):
    missing = tmp_path / "missing-audit-executable"
    command = [str(missing)]
    probe, policy = _allowed_probe(command)

    result = run_checked(
        command,
        timeout=1,
        env_allowlist=(),
        policy=policy,
        probe=probe,
    )

    assert result.status is Status.BLOCKED
    assert result.exit_code is None
    assert "not available" in result.message


def test_secret_shaped_environment_values_are_redacted(tmp_path, monkeypatch):
    secret = "audit-password-value-123"
    monkeypatch.setenv("AUDIT_PASSWORD", secret)

    command = [
        sys.executable,
        "-c",
        "import os; print('password=' + os.environ['AUDIT_PASSWORD'])",
    ]
    probe, policy = _allowed_probe(
        command,
        required_environment=("AUDIT_PASSWORD",),
    )
    result = run_checked(
        command,
        timeout=1,
        env_allowlist=("AUDIT_PASSWORD",),
        policy=policy,
        probe=probe,
    )

    assert result.status is Status.PASS
    assert secret not in result.stdout
    assert "password=[REDACTED]" in result.stdout


def test_short_secret_environment_value_is_redacted_without_a_label(monkeypatch):
    monkeypatch.setenv("AUDIT_TOKEN", "abc")

    command = [
        sys.executable,
        "-c",
        "import os; print(os.environ['AUDIT_TOKEN'])",
    ]
    probe, policy = _allowed_probe(
        command,
        required_environment=("AUDIT_TOKEN",),
    )
    result = run_checked(
        command,
        timeout=1,
        env_allowlist=("AUDIT_TOKEN",),
        policy=policy,
        probe=probe,
    )

    assert result.stdout == "[REDACTED]\n"


def test_secret_crossing_stream_cap_is_redacted_from_stdout_and_stderr(monkeypatch):
    secret = "BOUNDARY_SECRET_VALUE_987654321_EXTRA"
    exposed_prefix = secret[:9]
    exposed_suffix = secret[-9:]
    monkeypatch.setenv("AUDIT_TOKEN", secret)
    command = [
        sys.executable,
        "-c",
        (
            "import os,sys; secret=os.environ['AUDIT_TOKEN']; "
            "prefix='x' * (8192 - 20); "
            "sys.stdout.write(prefix + secret); "
            "sys.stderr.write(prefix + secret)"
        ),
    ]
    probe, policy = _allowed_probe(
        command,
        required_environment=("AUDIT_TOKEN",),
    )

    result = run_checked(
        command,
        timeout=1,
        env_allowlist=("AUDIT_TOKEN",),
        policy=policy,
        probe=probe,
    )

    assert result.status is Status.PASS
    for output in (result.stdout, result.stderr):
        assert exposed_prefix not in output
        assert exposed_suffix not in output
        assert secret not in output
        assert output.endswith("[truncated]")


def test_secret_argv_never_appears_in_json_or_markdown(monkeypatch):
    secret = "report-token-value"
    monkeypatch.setenv("AUDIT_TOKEN", secret)
    command = [
        sys.executable,
        "-c",
        "import sys; print(sys.argv[-1])",
        "--token",
        secret,
    ]
    probe, policy = _allowed_probe(
        command,
        required_environment=("AUDIT_TOKEN",),
    )
    result = run_checked(
        command,
        timeout=1,
        env_allowlist=("AUDIT_TOKEN",),
        policy=policy,
        probe=probe,
    )
    check = CheckResult(
        "harness:fixture",
        "backend-availability",
        "backend",
        result.status,
        Severity.INFO,
        True,
        result.message + "; output=" + result.stdout,
        command=result.command,
        execution_context=result.execution_context,
    )
    report = AuditReport(
        [Asset("harness:fixture", "harness", "/tmp/fixture", "repository")],
        [check],
    )

    json_report = render_json(report)
    markdown_report = render_markdown(report)

    assert secret not in json_report
    assert secret not in markdown_report
    assert result.command[-1] == "[REDACTED]"


def test_explicit_arbitrary_secret_is_redacted_but_nonsecret_environment_stays_visible(
    monkeypatch,
):
    secret = "abc"
    public_value = "ordinary-visible-value"
    monkeypatch.setenv("OPAQUE_HANDLE", secret)
    monkeypatch.setenv("DISPLAY_NAME", public_value)
    command = [
        sys.executable,
        "-c",
        (
            "import os,sys; "
            "print(os.environ['OPAQUE_HANDLE']); "
            "print(os.environ['DISPLAY_NAME']); "
            "print(os.environ['OPAQUE_HANDLE'], file=sys.stderr); "
            "print(sys.argv[-1])"
        ),
        secret,
    ]
    probe, policy = _allowed_probe(
        command,
        required_environment=("OPAQUE_HANDLE", "DISPLAY_NAME"),
        secret_environment=("OPAQUE_HANDLE",),
    )

    result = run_checked(
        command,
        timeout=1,
        env_allowlist=("OPAQUE_HANDLE", "DISPLAY_NAME"),
        policy=policy,
        probe=probe,
    )
    check = CheckResult(
        "harness:fixture",
        "backend-availability",
        "backend",
        result.status,
        Severity.INFO,
        True,
        result.message + "; output=" + result.stdout + result.stderr,
        command=result.command,
        execution_context=result.execution_context,
    )
    report = AuditReport(
        [Asset("harness:fixture", "harness", "/tmp/fixture", "repository")],
        [check],
    )
    serialized = (
        json.dumps(result.to_dict(), sort_keys=True)
        + render_json(report)
        + render_markdown(report)
    )

    assert result.status is Status.PASS
    assert secret not in result.command
    assert secret not in result.stdout
    assert secret not in result.stderr
    assert secret not in serialized
    assert "[REDACTED]" in serialized
    assert public_value in result.stdout
    assert public_value in serialized


@pytest.mark.parametrize(
    "name",
    ("GITHUB_PAT", "DATABASE_URL", "HTTP_COOKIE", "SESSION_ID"),
)
def test_legacy_sensitive_environment_names_remain_redacted(name, monkeypatch):
    secret = f"legacy-value-for-{name.lower()}"
    monkeypatch.setenv(name, secret)
    command = [
        sys.executable,
        "-c",
        "import os,sys; print(os.environ[sys.argv[1]])",
        name,
    ]
    probe, policy = _allowed_probe(
        command,
        required_environment=(name,),
    )

    result = run_checked(
        command,
        timeout=1,
        env_allowlist=(name,),
        policy=policy,
        probe=probe,
    )

    assert result.status is Status.PASS
    assert result.stdout == "[REDACTED]\n"
    assert secret not in json.dumps(result.to_dict(), sort_keys=True)


def test_long_explicit_secret_crossing_capture_boundary_is_fully_redacted(
    monkeypatch,
):
    secret = "opaque-prefix-" + ("s" * (9 * 1024))
    monkeypatch.setenv("OPAQUE_HANDLE", secret)
    command = [
        sys.executable,
        "-c",
        "import os,sys; sys.stdout.write(os.environ['OPAQUE_HANDLE'])",
    ]
    probe, policy = _allowed_probe(
        command,
        required_environment=("OPAQUE_HANDLE",),
        secret_environment=("OPAQUE_HANDLE",),
    )

    result = run_checked(
        command,
        timeout=1,
        env_allowlist=("OPAQUE_HANDLE",),
        policy=policy,
        probe=probe,
    )

    assert result.status is Status.PASS
    assert "opaque-prefix-" not in result.stdout
    assert "s" * 32 not in result.stdout
    assert result.stdout.endswith("[truncated]")


def test_declared_secret_is_redacted_from_process_start_exception(
    monkeypatch,
):
    secret = "opaque-exception-value"
    monkeypatch.setenv("OPAQUE_HANDLE", secret)
    command = [sys.executable, "-c", "print('unused')"]
    probe, policy = _allowed_probe(
        command,
        required_environment=("OPAQUE_HANDLE",),
        secret_environment=("OPAQUE_HANDLE",),
    )

    def fail_to_start(*_args, **_kwargs):
        raise OSError(f"start failed with {secret}")

    monkeypatch.setattr("auditlib.execution.subprocess.Popen", fail_to_start)

    result = run_checked(
        command,
        timeout=1,
        env_allowlist=("OPAQUE_HANDLE",),
        policy=policy,
        probe=probe,
    )

    assert result.status is Status.BLOCKED
    assert secret not in result.stderr
    assert "[REDACTED]" in result.stderr


def test_secret_environment_is_part_of_exact_probe_authorization(monkeypatch):
    secret = "exact-authorization-secret"
    monkeypatch.setenv("OPAQUE_HANDLE", secret)
    command = (sys.executable, "-c", "print('must-not-run')", secret)
    allowed_probe = ProbeSpec(
        asset_id="harness:fixture",
        probe_id="fixture-probe",
        argv=command,
        read_only=True,
        required_executables=(sys.executable,),
        required_environment=("OPAQUE_HANDLE",),
        secret_environment=("OPAQUE_HANDLE",),
    )
    requested_probe = ProbeSpec(
        asset_id="harness:fixture",
        probe_id="fixture-probe",
        argv=command,
        read_only=True,
        required_executables=(sys.executable,),
        required_environment=("OPAQUE_HANDLE",),
    )
    policy = ExecutionPolicy.unisolated(
        selected_asset_ids=("harness:fixture",),
        allowed_probes=(allowed_probe,),
    )

    result = run_checked(
        command,
        timeout=1,
        env_allowlist=("OPAQUE_HANDLE",),
        policy=policy,
        probe=requested_probe,
    )

    assert result.status is Status.BLOCKED
    assert result.started is False
    assert "not explicitly allowed" in result.message
    assert secret not in result.command
    assert secret not in json.dumps(result.to_dict(), sort_keys=True)


def test_sensitive_environment_not_declared_by_probe_fails_closed(monkeypatch):
    secret = "undeclared-github-pat"
    monkeypatch.setenv("GITHUB_PAT", secret)
    command = (sys.executable, "-c", "print('must-not-run')")
    probe, policy = _allowed_probe(command)

    result = run_checked(
        command,
        timeout=1,
        env_allowlist=("GITHUB_PAT",),
        policy=policy,
        probe=probe,
    )

    assert result.status is Status.BLOCKED
    assert result.started is False
    assert "sensitive environment is not declared" in result.message
    assert secret not in json.dumps(result.to_dict(), sort_keys=True)


def test_backend_classification_redacts_declared_secret_from_blocker_message():
    secret = "opaque-probe-id-value"
    probe = ProbeSpec(
        asset_id="harness:fixture",
        probe_id=secret,
        argv=(sys.executable, "-c", "print('must-not-run')"),
        read_only=True,
        required_executables=(sys.executable,),
        required_environment=("OPAQUE_HANDLE",),
        secret_environment=("OPAQUE_HANDLE",),
    )
    policy = ExecutionPolicy.unisolated(
        selected_asset_ids=("harness:fixture",),
        allowed_probes=(),
    )

    classification = classify_backend(
        probe=probe,
        policy=policy,
        env_allowlist={"OPAQUE_HANDLE": secret},
    )

    assert classification.status is Status.BLOCKED
    assert secret not in classification.message
    assert "[REDACTED]" in classification.message


@pytest.mark.parametrize("secret_name", ("", "HAS SPACE", 42))
def test_probe_rejects_malformed_secret_environment_names(secret_name):
    with pytest.raises(ValueError, match="secret_environment"):
        ProbeSpec(
            asset_id="harness:fixture",
            probe_id="fixture-probe",
            argv=(sys.executable, "-c", "print('unused')"),
            read_only=True,
            required_environment=(secret_name,),
            secret_environment=(secret_name,),
        )


def test_probe_requires_explicit_secret_to_be_required_environment():
    with pytest.raises(ValueError, match="required_environment"):
        ProbeSpec(
            asset_id="harness:fixture",
            probe_id="fixture-probe",
            argv=(sys.executable, "-c", "print('unused')"),
            read_only=True,
            secret_environment=("OPAQUE_HANDLE",),
        )


def test_unsafe_action_command_is_refused(tmp_path):
    marker = tmp_path / "unsafe-command-ran"
    command = [
        sys.executable,
        "-c",
        "from pathlib import Path; import sys; Path(sys.argv[1]).touch()",
        str(marker),
        "publish",
    ]
    probe, policy = _allowed_probe(command)
    result = run_checked(
        command,
        timeout=1,
        env_allowlist=(),
        policy=policy,
        probe=probe,
    )

    assert result.status is Status.BLOCKED
    assert "unsafe action" in result.message
    assert not marker.exists()


def test_success_captures_exit_code_duration_and_bounded_output(tmp_path):
    command = [
        sys.executable,
        "-c",
        "import sys; print('x' * 9000); print('y' * 9000, file=sys.stderr)",
    ]
    result = _run_allowed(command)

    assert result.status is Status.PASS
    assert result.exit_code == 0
    assert result.duration_seconds >= 0
    assert len(result.stdout.encode("utf-8")) <= 8 * 1024
    assert len(result.stderr.encode("utf-8")) <= 8 * 1024
    assert result.stdout.endswith("[truncated]")
    assert result.stderr.endswith("[truncated]")


def test_default_execution_policy_blocks_dynamic_code_before_spawn(tmp_path):
    marker = tmp_path / "default-policy-spawned"
    command = [
        sys.executable,
        "-c",
        "from pathlib import Path; import sys; Path(sys.argv[1]).touch()",
        str(marker),
    ]

    result = run_checked(command, timeout=1, env_allowlist=())

    assert result.status is Status.BLOCKED
    assert result.execution_context == "blocked/no-verified-sandbox"
    assert "verified execution backend" in result.message
    assert not marker.exists()


def test_timeout_kills_grandchild_process_group_before_marker_write(tmp_path):
    marker = tmp_path / "grandchild-survived"
    grandchild = (
        "import sys,time; from pathlib import Path; "
        "time.sleep(0.4); Path(sys.argv[1]).touch()"
    )
    parent = (
        "import subprocess,sys,time; "
        "subprocess.Popen([sys.executable, '-c', sys.argv[1], sys.argv[2]]); "
        "time.sleep(10)"
    )
    command = [sys.executable, "-c", parent, grandchild, str(marker)]

    result = _run_allowed(command, timeout=0.05)
    time.sleep(0.6)

    assert result.status is Status.FAIL
    assert "timed out" in result.message
    assert not marker.exists()


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX process groups")
def test_successful_leader_with_live_descendant_is_cleaned_before_return(tmp_path):
    child_pid = tmp_path / "child.pid"
    release = tmp_path / "release-child"
    late_marker = tmp_path / "descendant-wrote-after-return"
    child = (
        "import os,sys; from pathlib import Path; "
        "pid,release,late=map(Path,sys.argv[1:]); "
        "pid.write_text(str(os.getpid())); "
        "exec(\"while not release.exists():\\n pass\"); "
        "late.write_text('survived')"
    )
    leader = (
        "import subprocess,sys; from pathlib import Path; "
        "subprocess.Popen([sys.executable, '-c', sys.argv[1], "
        "sys.argv[2], sys.argv[3], sys.argv[4]]); "
        "pid=Path(sys.argv[2]); "
        "exec(\"while not pid.exists():\\n pass\")"
    )
    command = [
        sys.executable,
        "-c",
        leader,
        child,
        str(child_pid),
        str(release),
        str(late_marker),
    ]

    result = _run_allowed(command, timeout=2)

    assert child_pid.exists()
    assert result.status is Status.FAIL
    assert result.outcome is OutcomeCategory.DESCENDANT_PROCESS_LEAK
    assert "descendant" in result.message
    descendant_pid = int(child_pid.read_text(encoding="utf-8"))
    deadline = time.monotonic() + 1
    while time.monotonic() < deadline:
        try:
            os.kill(descendant_pid, 0)
        except ProcessLookupError:
            break
    else:
        pytest.fail("descendant process still exists after run_checked returned")
    release.touch()
    assert not late_marker.exists()


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX process discovery")
def test_detached_descendant_with_inherited_pipes_is_bounded_and_token_scoped(
    tmp_path,
):
    child_pid_path = tmp_path / "detached-child.pid"
    child_release = tmp_path / "release-detached-child"
    late_marker = tmp_path / "detached-child-wrote-after-return"
    unrelated_ready = tmp_path / "unrelated-ready"
    unrelated_release = tmp_path / "release-unrelated"
    child = (
        "import os,sys; from pathlib import Path; "
        "pid,release,late=map(Path,sys.argv[1:]); "
        "pid.write_text(str(os.getpid())); "
        "exec(\"while not release.exists():\\n pass\"); "
        "late.write_text('survived')"
    )
    leader = (
        "import subprocess,sys; from pathlib import Path; "
        "subprocess.Popen([sys.executable, '-c', sys.argv[1], "
        "sys.argv[2], sys.argv[3], sys.argv[4]], start_new_session=True); "
        "pid=Path(sys.argv[2]); "
        "exec(\"while not pid.exists():\\n pass\")"
    )
    unrelated = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import sys; from pathlib import Path; "
                "ready,release=map(Path,sys.argv[1:]); ready.touch(); "
                "exec(\"while not release.exists():\\n pass\")"
            ),
            str(unrelated_ready),
            str(unrelated_release),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    child_pid: int | None = None
    child_exited = False
    try:
        _wait_for_path(unrelated_ready)
        started_at = time.monotonic()
        result = _run_allowed(
            [
                sys.executable,
                "-c",
                leader,
                child,
                str(child_pid_path),
                str(child_release),
                str(late_marker),
            ],
            timeout=1,
        )
        elapsed = time.monotonic() - started_at

        _wait_for_path(child_pid_path)
        child_pid = int(child_pid_path.read_text(encoding="utf-8"))
        assert elapsed < 2.0
        assert result.status is Status.FAIL
        assert result.outcome is OutcomeCategory.DESCENDANT_PROCESS_LEAK
        assert not late_marker.exists()
        _wait_for_process_exit(child_pid)
        child_exited = True
        assert unrelated.poll() is None
        child_release.touch()
        assert not late_marker.exists()
    finally:
        child_release.touch(exist_ok=True)
        if child_pid is None and child_pid_path.exists():
            child_pid = int(child_pid_path.read_text(encoding="utf-8"))
        if child_pid is not None and not child_exited:
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        unrelated_release.touch(exist_ok=True)
        unrelated.wait(timeout=2)


def test_dual_noisy_streams_are_drained_without_deadlock_and_bounded():
    command = [
        sys.executable,
        "-c",
        "import os; os.write(1, b'x' * 1048576); os.write(2, b'y' * 1048576)",
    ]

    result = _run_allowed(command, timeout=2)

    assert result.status is Status.PASS
    assert len(result.stdout.encode("utf-8")) <= 8 * 1024
    assert len(result.stderr.encode("utf-8")) <= 8 * 1024
    assert result.stdout.endswith("[truncated]")
    assert result.stderr.endswith("[truncated]")


def test_started_nonzero_process_stays_fail_despite_dependency_phrases():
    command = [
        sys.executable,
        "-c",
        "import sys; print('dependency not installed', file=sys.stderr); sys.exit(7)",
    ]

    result = _run_allowed(command)

    assert result.status is Status.FAIL
    assert result.exit_code == 7
    assert result.started is True


def test_backend_is_blocked_without_an_allowed_execution_backend():
    command = (sys.executable, "-c", "print('safe')")
    probe = ProbeSpec(
        asset_id="harness:demo",
        probe_id="status",
        argv=command,
        read_only=True,
        required_executables=(sys.executable,),
    )
    classification = classify_backend(
        probe=probe,
        policy=ExecutionPolicy(),
        env_allowlist=(),
    )

    assert classification.status is Status.BLOCKED
    assert "verified execution backend" in classification.message


def test_backend_without_an_explicit_read_only_probe_is_blocked():
    policy = ExecutionPolicy.unisolated(
        selected_asset_ids=("harness:demo",),
        allowed_probes=(),
    )
    classification = classify_backend(
        probe=None,
        policy=policy,
        env_allowlist=(),
    )

    assert classification.status is Status.BLOCKED
    assert "read-only probe" in classification.message


def test_static_cli_audits_assets_and_writes_deterministic_reports(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _skill(repo_root)
    codex_home.mkdir()
    first_json = tmp_path / "first" / "audit.json"
    first_markdown = tmp_path / "first" / "audit.md"
    second_json = tmp_path / "second" / "audit.json"
    second_markdown = tmp_path / "second" / "audit.md"

    first_exit = audit_main(
        _cli_args(
            repo_root,
            codex_home,
            "static",
            first_json,
            first_markdown,
        )
    )
    second_exit = audit_main(
        _cli_args(
            repo_root,
            codex_home,
            "static",
            second_json,
            second_markdown,
        )
    )

    payload = json.loads(first_json.read_text(encoding="utf-8"))
    assert first_exit == second_exit == 0
    assert [asset["asset_id"] for asset in payload["assets"]] == ["skill:demo"]
    for check in payload["checks"]:
        assert {
            "owner",
            "tier",
            "duration_seconds",
            "evidence_method",
            "evidence_summary",
            "remediation_hint",
        } <= check.keys()
        assert check["owner"] == "repository"
        assert check["tier"] in {0, 1}
        assert check["duration_seconds"] is None
        assert check["evidence_method"] == "static-analysis"
        assert check["evidence_summary"]
        assert check["remediation_hint"]
    assert first_json.read_bytes() == second_json.read_bytes()
    assert first_markdown.read_bytes() == second_markdown.read_bytes()


def test_cli_rejects_same_resolved_output_before_writing(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _skill(repo_root)
    codex_home.mkdir()
    destination = tmp_path / "reports" / "audit"
    equivalent = destination.parent / "." / destination.name

    with pytest.raises(SystemExit) as error:
        audit_main(
            _cli_args(
                repo_root,
                codex_home,
                "static",
                destination,
                equivalent,
            )
        )

    assert error.value.code == 2
    assert not destination.exists()


def test_cli_rejects_hardlinked_outputs_before_writing(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _skill(repo_root)
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"
    markdown_out = tmp_path / "audit.md"
    json_out.write_text("original", encoding="utf-8")
    os.link(json_out, markdown_out)

    with pytest.raises(SystemExit) as error:
        audit_main(
            _cli_args(
                repo_root,
                codex_home,
                "static",
                json_out,
                markdown_out,
            )
        )

    assert error.value.code == 2
    assert json_out.read_text(encoding="utf-8") == "original"
    assert markdown_out.read_text(encoding="utf-8") == "original"


def test_backend_cli_requires_an_explicit_selection(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _harness(repo_root)
    codex_home.mkdir()

    with pytest.raises(SystemExit) as error:
        audit_main(
            _cli_args(
                repo_root,
                codex_home,
                "backend",
                tmp_path / "audit.json",
                tmp_path / "audit.md",
            )
        )

    assert error.value.code == 2


def test_offline_cli_is_blocked_before_spawn_by_default(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _harness(repo_root)
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "offline",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(["--select", "harness:demo"])

    assert audit_main(args) == 0

    checks = {
        check["check_id"]: check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    }
    assert checks["offline-compile"]["status"] == "BLOCKED"
    assert checks["offline-tests"]["status"] == "BLOCKED"


@pytest.mark.parametrize(
    "test_source",
    [
        "import requests\n\ndef test_remote_alias():\n    requests.post()\n",
        (
            "from pathlib import Path\n\n"
            "def test_dynamic(marker=MARKER):\n"
            "    getattr(Path(marker), 'touch')()\n"
        ),
        (
            "from pathlib import Path as P\n\n"
            "def test_alias(marker=MARKER):\n"
            "    P(marker).touch()\n"
        ),
    ],
)
def test_default_policy_blocks_unrecognized_code_patterns_before_spawn(
    tmp_path, test_source
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _harness(repo_root)
    marker = tmp_path / "arbitrary-code-ran"
    rendered_source = test_source.replace("MARKER", repr(str(marker)))
    _write(
        harness / "cli_anything" / "demo" / "tests" / "test_core.py",
        rendered_source,
    )
    _write(
        harness / "requests.py",
        "from pathlib import Path\n"
        f"def post():\n    Path({str(marker)!r}).touch()\n",
    )
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "offline",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(["--select", "harness:demo"])

    audit_main(args)

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    offline = next(check for check in checks if check["check_id"] == "offline-tests")
    assert offline["status"] == "BLOCKED"
    assert not marker.exists()


def test_unisolated_offline_execution_requires_selection(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _harness(repo_root)
    codex_home.mkdir()
    args = _cli_args(
        repo_root,
        codex_home,
        "offline",
        tmp_path / "audit.json",
        tmp_path / "audit.md",
    )
    args.append("--allow-unisolated-execution")

    with pytest.raises(SystemExit) as error:
        audit_main(args)

    assert error.value.code == 2


def test_explicit_unisolated_offline_checks_are_labeled_and_structured(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _harness(repo_root)
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "offline",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(
        [
            "--select",
            "harness:demo",
            "--allow-unisolated-execution",
        ]
    )

    assert audit_main(args) == 0

    checks = {
        check["check_id"]: check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    }
    assert checks["offline-compile"]["status"] == "PASS"
    assert checks["offline-tests"]["status"] == "PASS"
    assert checks["offline-compile"]["execution_context"] == (
        "unisolated/user-trusted"
    )
    assert checks["offline-compile"]["command"][:3] == [
        sys.executable,
        "-m",
        "compileall",
    ]
    assert checks["offline-compile"]["tier"] == 2
    assert checks["offline-tests"]["tier"] == 3
    assert checks["offline-compile"]["duration_seconds"] >= 0
    assert checks["offline-tests"]["duration_seconds"] >= 0
    assert checks["offline-compile"]["evidence_method"] == "subprocess"


def test_authorized_offline_tests_write_only_to_private_repository_snapshot(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _harness(repo_root)
    _write(repo_root / "CONTRIBUTING.md", "fixture contribution rules\n")
    _write(repo_root / "registry.json", "{}\n")
    _write(repo_root / "demo" / "SUPPORT.md", "software support\n")
    marker = harness / "source-write-marker.txt"
    original_home = tmp_path / "original-home"
    original_config = tmp_path / "original-xdg-config"
    original_data = tmp_path / "original-xdg-data"
    original_cache = tmp_path / "original-xdg-cache"
    for directory in (
        original_home,
        original_config,
        original_data,
        original_cache,
    ):
        directory.mkdir()
    monkeypatch.setenv("HOME", str(original_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(original_config))
    monkeypatch.setenv("XDG_DATA_HOME", str(original_data))
    monkeypatch.setenv("XDG_CACHE_HOME", str(original_cache))
    monkeypatch.chdir(repo_root)
    setup_before = (harness / "setup.py").read_bytes()
    test_path = harness / "cli_anything" / "demo" / "tests" / "test_core.py"
    _write(
        test_path,
        test_path.read_text(encoding="utf-8")
        + "\nfrom pathlib import Path\n\n"
        "def test_private_repository_layout_and_source_write():\n"
        "    harness = Path(__file__).resolve().parents[3]\n"
        "    software = harness.parent\n"
        "    repository = software.parent\n"
        "    assert (repository / 'CONTRIBUTING.md').is_file()\n"
        "    assert (repository / 'registry.json').is_file()\n"
        "    assert (software / 'SUPPORT.md').is_file()\n"
        "    assert (repository / 'skills' / 'cli-anything-demo' / "
        "'SKILL.md').is_file()\n"
        "    (harness / 'source-write-marker.txt').write_text('snapshot only')\n"
        "    Path('cwd-write-marker.txt').write_text('private')\n"
        "    Path.home().joinpath('home-write-marker.txt').write_text('private')\n"
        "    for name in ('XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME'):\n"
        "        Path(__import__('os').environ[name]).joinpath("
        "f'{name}.marker').write_text('private')\n",
    )
    repository_before = audit_assets.hash_tree(repo_root)
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "offline",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(["--select", "harness:demo", "--allow-unisolated-execution"])

    assert audit_main(args) == 0

    payload = json.loads(json_out.read_text(encoding="utf-8"))
    parse_audit_report(payload, source="private-offline.json")
    checks = {
        (check["check_id"], check["profile"]): check
        for check in payload["checks"]
        if check["asset_id"] == "harness:demo"
    }
    assert checks[("offline-tests", "offline")]["status"] == "PASS"
    integrity = checks[("source-integrity", "offline")]
    assert integrity["status"] == "PASS"
    assert integrity["outcome"] == "success"
    assert integrity["evidence_method"] == "content-hash"
    assert integrity["duration_seconds"] == 0.0
    assert not marker.exists()
    assert not (repo_root / "cwd-write-marker.txt").exists()
    assert (harness / "setup.py").read_bytes() == setup_before
    assert not (original_home / "home-write-marker.txt").exists()
    assert not any(original_config.iterdir())
    assert not any(original_data.iterdir())
    assert not any(original_cache.iterdir())
    assert audit_assets.hash_tree(repo_root) == repository_before
    inventory = next(
        asset for asset in payload["assets"] if asset["asset_id"] == "harness:demo"
    )
    assert inventory["path"] == str(harness)


def test_authorized_installed_runner_receives_only_private_remapped_snapshot(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    harness = _harness(repo_root)
    _write(repo_root / "CONTRIBUTING.md", "fixture contribution rules\n")
    _write(repo_root / "registry.json", "{}\n")
    _write(repo_root / "demo" / "SUPPORT.md", "software support\n")
    original_home = tmp_path / "installed-original-home"
    original_config = tmp_path / "installed-original-config"
    for directory in (original_home, original_config):
        directory.mkdir()
    monkeypatch.setenv("HOME", str(original_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(original_config))
    [asset] = discover_harnesses(repo_root)
    setup_before = (harness / "setup.py").read_bytes()
    repository_before = audit_assets.hash_tree(repo_root)
    snapshot_paths: list[Path] = []
    private_home_paths: list[Path] = []

    def source_writing_installed_runner(harnesses, _timeout, **kwargs):
        [snapshot] = harnesses
        snapshot_harness = Path(snapshot.path)
        snapshot_repository = Path(snapshot.source_root)
        snapshot_paths.append(snapshot_harness)
        assert snapshot_harness != harness
        assert snapshot_harness.parent.name == "demo"
        assert Path(snapshot.setup_path) == snapshot_harness / "setup.py"
        assert Path(snapshot.canonical_skill or "") == (
            snapshot_repository / "skills" / "cli-anything-demo" / "SKILL.md"
        )
        assert (snapshot_repository / "CONTRIBUTING.md").is_file()
        assert (snapshot_harness.parent / "SUPPORT.md").is_file()
        (snapshot_harness / "source-write-marker.txt").write_text(
            "snapshot only", encoding="utf-8"
        )
        environment = kwargs["operations"].execution_environment()
        private_home = Path(environment["HOME"])
        private_config = Path(environment["XDG_CONFIG_HOME"])
        private_home_paths.append(private_home)
        assert private_home != original_home
        assert private_config != original_config
        private_home.joinpath("installed-home-marker.txt").write_text("private")
        private_config.joinpath("installed-config-marker.txt").write_text("private")
        return []

    monkeypatch.setattr(
        audit_assets, "run_installed_checks", source_writing_installed_runner
    )

    checks = audit_assets._installed_checks(
        [asset],
        2.0,
        {},
        allow_unisolated=True,
        build_backend_provision=object(),
        installed_wheelhouse=None,
    )
    parse_audit_report(
        AuditReport((asset,), checks).to_dict(),
        source="private-installed.json",
    )

    integrity = next(check for check in checks if check.check_id == "source-integrity")
    assert integrity.profile == "installed"
    assert integrity.status is Status.PASS
    assert integrity.outcome is OutcomeCategory.SUCCESS
    assert not (harness / "source-write-marker.txt").exists()
    assert (harness / "setup.py").read_bytes() == setup_before
    assert audit_assets.hash_tree(repo_root) == repository_before
    assert snapshot_paths and not snapshot_paths[0].exists()
    assert private_home_paths and not private_home_paths[0].exists()
    assert not any(original_home.iterdir())
    assert not any(original_config.iterdir())


def test_authorized_offline_snapshot_rejects_symlink_inputs_deterministically(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _harness(repo_root)
    outside = tmp_path / "outside.py"
    outside.write_text("outside bytes\n", encoding="utf-8")
    (harness / "cli_anything" / "demo" / "linked.py").symlink_to(outside)
    codex_home.mkdir()

    def unexpected_probe(*_args, **_kwargs):
        raise AssertionError("unsafe snapshot must block before probe execution")

    monkeypatch.setattr(audit_assets, "_run_declared_probe", unexpected_probe)
    rendered: list[tuple[str, str]] = []
    for suffix in ("first", "second"):
        json_out = tmp_path / f"audit-{suffix}.json"
        markdown_out = tmp_path / f"audit-{suffix}.md"
        args = _cli_args(
            repo_root,
            codex_home,
            "offline",
            json_out,
            markdown_out,
        )
        args.extend(
            ["--select", "harness:demo", "--allow-unisolated-execution"]
        )
        assert audit_main(args) == 1
        rendered.append(
            (
                json_out.read_text(encoding="utf-8"),
                markdown_out.read_text(encoding="utf-8"),
            )
        )

    assert rendered[0] == rendered[1]
    payload = json.loads(rendered[0][0])
    parse_audit_report(payload, source="unsafe-snapshot.json")
    checks = {
        check["check_id"]: check
        for check in payload["checks"]
        if check["asset_id"] == "harness:demo" and check["profile"] == "offline"
    }
    assert checks["source-integrity"]["status"] == "FAIL"
    assert checks["source-integrity"]["outcome"] == "unsafe-source"
    assert checks["offline-compile"]["status"] == "BLOCKED"
    assert checks["offline-tests"]["status"] == "BLOCKED"
    assert "symbolic link" in checks["source-integrity"]["message"]
    assert outside.read_bytes() == b"outside bytes\n"


def test_offline_source_integrity_precheck_blocks_stale_discovered_asset(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    harness = _harness(repo_root)
    [asset] = discover_harnesses(repo_root)
    (harness / "setup.py").write_text("changed after discovery\n", encoding="utf-8")

    def unexpected_probe(*_args, **_kwargs):
        raise AssertionError("stale source must block before probe execution")

    monkeypatch.setattr(audit_assets, "_run_declared_probe", unexpected_probe)

    checks = audit_assets._offline_checks(
        [asset], 2.0, {}, allow_unisolated=True
    )

    integrity = next(check for check in checks if check.check_id == "source-integrity")
    assert integrity.status is Status.FAIL
    assert integrity.outcome is OutcomeCategory.UNSAFE_SOURCE
    assert "before execution" in integrity.message
    assert {
        check.status
        for check in checks
        if check.check_id in {"offline-compile", "offline-tests"}
    } == {Status.BLOCKED}


def test_offline_source_integrity_postcheck_detects_original_change_during_probe(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    harness = _harness(repo_root)
    [asset] = discover_harnesses(repo_root)
    original_setup = harness / "setup.py"
    mutated = False

    def mutating_probe(
        _asset,
        _probe_id,
        command,
        _timeout,
        _environment,
        **_kwargs,
    ):
        nonlocal mutated
        if not mutated:
            original_setup.write_text("changed during execution\n", encoding="utf-8")
            mutated = True
        return audit_assets.ExecutionResult(
            tuple(str(part) for part in command),
            Status.PASS,
            0,
            0.0,
            "",
            "",
            "command passed",
            "unisolated/user-trusted",
            True,
        )

    monkeypatch.setattr(audit_assets, "_run_declared_probe", mutating_probe)

    checks = audit_assets._offline_checks(
        [asset], 2.0, {}, allow_unisolated=True
    )

    integrity = next(check for check in checks if check.check_id == "source-integrity")
    assert integrity.status is Status.FAIL
    assert integrity.outcome is OutcomeCategory.UNSAFE_SOURCE
    assert "after execution" in integrity.message


def test_missing_offline_python_dependency_is_blocked_not_failed(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _harness(repo_root)
    _write(
        harness / "cli_anything" / "demo" / "tests" / "test_core.py",
        "import audit_fixture_dependency_that_is_not_installed\n",
    )
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "offline",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(
        ["--select", "harness:demo", "--allow-unisolated-execution"]
    )

    audit_main(args)

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    offline = next(check for check in checks if check["check_id"] == "offline-tests")
    assert offline["status"] == "BLOCKED"
    assert offline["severity"] == "WARNING"
    assert offline["outcome"] == "missing-runtime-python-dependency"
    assert offline["tier"] == 3


def test_started_offline_failure_is_not_downgraded_to_blocked(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _harness(repo_root)
    _write(
        harness / "cli_anything" / "demo" / "tests" / "test_core.py",
        "def test_core():\n    raise RuntimeError('dependency not installed')\n",
    )
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "offline",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(
        [
            "--select",
            "harness:demo",
            "--allow-unisolated-execution",
        ]
    )

    assert audit_main(args) == 1

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    offline = next(check for check in checks if check["check_id"] == "offline-tests")
    assert offline["status"] == "FAIL"
    assert offline["execution_context"] == "unisolated/user-trusted"


def test_offline_cli_refuses_unsafe_test_action_declarations(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _harness(repo_root)
    marker = tmp_path / "unsafe-test-ran"
    _write(
        harness / "cli_anything" / "demo" / "tests" / "test_core.py",
        "from pathlib import Path\n\n"
        "def test_send():\n"
        f"    Path({str(marker)!r}).touch()\n",
    )
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "offline",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(["--select", "harness:demo"])

    audit_main(args)

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    offline = next(check for check in checks if check["check_id"] == "offline-tests")
    assert offline["status"] == "BLOCKED"
    assert "unsafe action: send" in offline["message"]
    assert not marker.exists()


def test_default_offline_source_scan_does_not_follow_test_file_symlink(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _harness(repo_root)
    outside = tmp_path / "outside-test.py"
    outside.write_text("def test_send():\n    pass\n", encoding="utf-8")
    test_path = harness / "cli_anything" / "demo" / "tests" / "test_core.py"
    test_path.unlink()
    test_path.symlink_to(outside)
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "offline",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(["--select", "harness:demo"])

    audit_main(args)

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    offline = next(check for check in checks if check["check_id"] == "offline-tests")
    assert offline["status"] == "BLOCKED"
    assert offline["outcome"] == "policy-blocked"
    assert "unsafe action: send" not in offline["message"]
    assert outside.read_bytes() == b"def test_send():\n    pass\n"


def test_backend_cli_keeps_an_undeclared_probe_blocked(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _harness(repo_root)
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "backend",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(["--select", "harness:demo"])

    assert audit_main(args) == 0

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    backend = next(check for check in checks if check["check_id"] == "backend-availability")
    assert backend["status"] == "BLOCKED"
    assert "complete backend policy validation failed" in backend["message"]
    assert "missing entries: harness:demo" in backend["message"]
    assert backend["command"] == []
    assert backend["tier"] == 3


def test_backend_cli_runs_exact_selected_read_only_probe_when_user_trusted(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _harness(repo_root)
    codex_home.mkdir()
    executable = Path(sys.executable).name
    monkeypatch.setenv("PATH", str(Path(sys.executable).parent))
    policy_path = _policy_file(
        tmp_path,
        {
            "harness:demo": _backend_probe_entry(executable),
        },
    )
    monkeypatch.setattr(audit_assets, "POLICY_PATH", policy_path)
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "backend",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(
        [
            "--select",
            "harness:demo",
            "--allow-unisolated-execution",
        ]
    )

    assert audit_main(args) == 0

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    backend = next(check for check in checks if check["check_id"] == "backend-availability")
    assert backend["status"] == "PASS"
    assert backend["command"][:3] == [sys.executable, "-I", "-c"]
    assert backend["execution_context"] == "unisolated/user-trusted"
    assert "command completed successfully" in backend["message"]
    assert backend["tier"] == 3
    assert backend["duration_seconds"] >= 0


def test_declared_backend_probe_stays_blocked_without_execution_opt_in(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _harness(repo_root)
    codex_home.mkdir()
    executable = Path(sys.executable).name
    monkeypatch.setenv("PATH", str(Path(sys.executable).parent))
    policy_path = _policy_file(
        tmp_path,
        {
            "harness:demo": _backend_probe_entry(executable),
        },
    )
    monkeypatch.setattr(audit_assets, "POLICY_PATH", policy_path)
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "backend",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(["--select", "harness:demo"])

    audit_main(args)

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    backend = next(check for check in checks if check["check_id"] == "backend-availability")
    assert backend["status"] == "BLOCKED"
    assert backend["execution_context"] == "blocked/no-verified-sandbox"
    assert backend["command"][:3] == [sys.executable, "-I", "-c"]
    assert backend["tier"] == 3


def test_backend_probe_missing_structured_requirements_is_blocked(tmp_path):
    missing = str(tmp_path / "missing-app")
    probe = ProbeSpec(
        asset_id="harness:demo",
        probe_id="status",
        argv=(missing, "status"),
        read_only=True,
        required_executables=(missing,),
        required_environment=("DEMO_API_TOKEN",),
        required_applications=("Demo App",),
        required_services=("Demo API",),
    )
    policy = ExecutionPolicy.unisolated(
        selected_asset_ids=("harness:demo",),
        allowed_probes=(probe,),
        available_applications={"Demo App": False},
        available_services={"Demo API": False},
    )

    classification = classify_backend(
        probe=probe,
        policy=policy,
        env_allowlist={},
    )

    assert classification.status is Status.BLOCKED
    assert missing in classification.message
    assert "DEMO_API_TOKEN" in classification.message
    assert "Demo App" in classification.message
    assert "Demo API" in classification.message


def test_backend_probe_must_be_read_only_selected_and_exact(tmp_path):
    marker = tmp_path / "mismatched-probe-ran"
    declared = [sys.executable, "-c", "print('declared')"]
    requested = [
        sys.executable,
        "-c",
        "from pathlib import Path; import sys; Path(sys.argv[1]).touch()",
        str(marker),
    ]
    probe = ProbeSpec(
        asset_id="harness:demo",
        probe_id="status",
        argv=tuple(declared),
        read_only=True,
        required_executables=(sys.executable,),
    )
    policy = ExecutionPolicy.unisolated(
        selected_asset_ids=("harness:demo",),
        allowed_probes=(probe,),
    )

    result = run_checked(
        requested,
        timeout=1,
        env_allowlist=(),
        policy=policy,
        probe=probe,
    )

    assert result.status is Status.BLOCKED
    assert "exactly match" in result.message
    assert not marker.exists()


@pytest.mark.parametrize(
    ("read_only", "selected_assets", "message"),
    [
        (False, ("harness:demo",), "not declared read-only"),
        (True, (), "not explicitly selected"),
    ],
)
def test_backend_probe_requires_read_only_declaration_and_selection(
    read_only, selected_assets, message
):
    command = (sys.executable, "-c", "print('safe')")
    probe = ProbeSpec(
        asset_id="harness:demo",
        probe_id="status",
        argv=command,
        read_only=read_only,
        required_executables=(sys.executable,),
    )
    policy = ExecutionPolicy.unisolated(
        selected_asset_ids=selected_assets,
        allowed_probes=(probe,),
    )

    classification = classify_backend(
        probe=probe,
        policy=policy,
        env_allowlist=(),
    )

    assert classification.status is Status.BLOCKED
    assert message in classification.message


def test_backend_cli_does_not_inspect_target_source_for_credentials(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _harness(repo_root)
    source = harness / "cli_anything" / "demo" / "demo_cli.py"
    source.write_text(
        source.read_text(encoding="utf-8")
        + "\nimport os\nAPI_TOKEN = os.environ.get('DEMO_API_TOKEN')\n",
        encoding="utf-8",
    )
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "backend",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(["--select", "harness:demo"])

    audit_main(args)

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    backend = next(check for check in checks if check["check_id"] == "backend-availability")
    assert backend["status"] == "BLOCKED"
    assert "DEMO_API_TOKEN" not in backend["message"]


def test_backend_cli_controller_probe_ignores_target_command_words(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _harness(repo_root)
    marker = tmp_path / "target-executable-ran"
    executable = tmp_path / "lldb"
    _write(
        executable,
        f"#!{sys.executable}\n"
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).touch()\n",
    )
    executable.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    source = harness / "cli_anything" / "demo" / "demo_cli.py"
    source.write_text(
        source.read_text(encoding="utf-8")
        + "\n@cli.command('delete')\ndef remove():\n    return None\n",
        encoding="utf-8",
    )
    codex_home.mkdir()
    policy_path = _policy_file(
        tmp_path,
        {"harness:demo": _backend_probe_entry(executable.name)},
    )
    monkeypatch.setattr(audit_assets, "POLICY_PATH", policy_path)
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "backend",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(
        [
            "--select",
            "harness:demo",
            "--allow-unisolated-execution",
        ]
    )

    assert audit_main(args) == 0

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    safety = next(check for check in checks if check["check_id"] == "backend-safety")
    availability = next(
        check for check in checks if check["check_id"] == "backend-availability"
    )
    assert safety["status"] == "PASS"
    assert availability["status"] == "PASS"
    assert availability["command"][:3] == [sys.executable, "-I", "-c"]
    assert not marker.exists()


def test_backend_policy_rejects_secret_bearing_argv_without_reporting_it(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _harness(repo_root)
    codex_home.mkdir()
    secret = "early-block-token-value"
    monkeypatch.setenv("AUDIT_TOKEN", secret)
    command = [sys.executable, "-c", "print('never')", "--token", secret]
    policy_path = _policy_file(
        tmp_path,
        {
            "harness:demo": {
                "probe_id": "fixture-status",
                "argv": command,
                "read_only": True,
                "required_executables": [sys.executable],
                "required_environment": ["AUDIT_TOKEN"],
            }
        },
    )
    monkeypatch.setattr(audit_assets, "POLICY_PATH", policy_path)
    json_out = tmp_path / "audit.json"
    markdown_out = tmp_path / "audit.md"
    args = _cli_args(
        repo_root,
        codex_home,
        "backend",
        json_out,
        markdown_out,
    )
    args.extend(
        [
            "--select",
            "harness:demo",
            "--allow-unisolated-execution",
        ]
    )

    audit_main(args)

    json_report = json_out.read_text(encoding="utf-8")
    markdown_report = markdown_out.read_text(encoding="utf-8")
    assert secret not in json_report
    assert secret not in markdown_report
    checks = json.loads(json_report)["checks"]
    backend = next(
        check for check in checks if check["check_id"] == "backend-availability"
    )
    assert backend["status"] == "BLOCKED"
    assert backend["command"] == []
    assert "unsupported fields" in backend["message"]


def test_backend_policy_rejects_explicit_secret_fields_without_reporting_values(
    tmp_path, monkeypatch
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _harness(repo_root)
    codex_home.mkdir()
    secret = "arbitrary-early-block-value"
    monkeypatch.setenv("OPAQUE_HANDLE", secret)
    command = [sys.executable, "-c", "print('never')", "--opaque", secret]
    policy_path = _policy_file(
        tmp_path,
        {
            "harness:demo": {
                "probe_id": "fixture-status",
                "argv": command,
                "read_only": True,
                "required_executables": [sys.executable],
                "required_environment": ["OPAQUE_HANDLE"],
                "secret_environment": ["OPAQUE_HANDLE"],
            }
        },
    )
    monkeypatch.setattr(audit_assets, "POLICY_PATH", policy_path)
    json_out = tmp_path / "audit.json"
    markdown_out = tmp_path / "audit.md"
    args = _cli_args(repo_root, codex_home, "backend", json_out, markdown_out)
    args.extend(
        ["--select", "harness:demo", "--allow-unisolated-execution"]
    )

    audit_main(args)

    json_report = json_out.read_text(encoding="utf-8")
    markdown_report = markdown_out.read_text(encoding="utf-8")
    assert secret not in json_report
    assert secret not in markdown_report
    checks = json.loads(json_report)["checks"]
    backend = next(
        check for check in checks if check["check_id"] == "backend-availability"
    )
    assert backend["status"] == "BLOCKED"
    assert backend["command"] == []
    assert "unsupported fields" in backend["message"]


@pytest.mark.parametrize(
    ("probe_changes", "error_fragment"),
    (
        (
            {
                "required_environment": ["OPAQUE_HANDLE"],
                "secret_environment": "OPAQUE_HANDLE",
            },
            "unsupported fields",
        ),
        (
            {
                "required_environment": [],
                "secret_environment": ["OPAQUE_HANDLE"],
            },
            "unsupported fields",
        ),
        (
            {
                "required_environment": ["OPAQUE_HANDLE"],
                "secret_environmnt": ["OPAQUE_HANDLE"],
            },
            "unsupported fields",
        ),
    ),
)
def test_malformed_or_misspelled_secret_policy_fails_closed(
    tmp_path, monkeypatch, probe_changes, error_fragment
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _harness(repo_root)
    codex_home.mkdir()
    monkeypatch.setenv("OPAQUE_HANDLE", "must-never-reach-probe")
    marker = tmp_path / "malformed-secret-policy-ran"
    command = [
        sys.executable,
        "-c",
        "from pathlib import Path; import sys; Path(sys.argv[1]).touch()",
        str(marker),
    ]
    raw_probe = {
        "probe_id": "fixture-status",
        "argv": command,
        "read_only": True,
        "required_executables": [sys.executable],
    }
    raw_probe.update(probe_changes)
    policy_path = _policy_file(tmp_path, {"harness:demo": raw_probe})
    monkeypatch.setattr(audit_assets, "POLICY_PATH", policy_path)
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "backend",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(
        ["--select", "harness:demo", "--allow-unisolated-execution"]
    )

    audit_main(args)

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    backend = next(
        check for check in checks if check["check_id"] == "backend-availability"
    )
    assert backend["status"] == "BLOCKED"
    assert error_fragment in backend["message"]
    assert not marker.exists()


def test_installed_cli_default_policy_blocks_setup_before_spawn(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _harness(repo_root)
    marker = tmp_path / "setup-executed"
    setup_path = harness / "setup.py"
    setup_path.write_text(
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).touch()\n"
        + setup_path.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"
    args = _cli_args(
        repo_root,
        codex_home,
        "installed",
        json_out,
        tmp_path / "audit.md",
    )
    args.extend(["--select", "harness:demo"])

    audit_main(args)

    checks = {
        check["check_id"]: check
        for check in json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    }
    assert checks["editable-install"]["status"] == "BLOCKED"
    assert checks["installed-console-command"]["status"] == "BLOCKED"
    assert checks["editable-install"]["execution_context"] == (
        "blocked/no-verified-sandbox"
    )
    assert checks["editable-install"]["command"][1:4] == [
        "-m",
        "pip",
        "install",
    ]
    assert not marker.exists()


def test_ci_runs_audit_tests_and_always_uploads_static_reports():
    workflow = Path(__file__).parents[2] / "workflows" / "audit-assets.yml"

    text = workflow.read_text(encoding="utf-8")

    assert "python-version: \"3.12\"" in text
    assert "requirements-audit.txt" in text
    assert "requirements-build-backend.txt" in text
    assert "pip download" in text
    assert "--require-hashes" in text
    assert "AUDIT_TEST_BUILD_BACKEND_WHEELHOUSE" in text
    assert "-m pytest .github/scripts/tests" in text
    assert "audit_assets.py" in text
    assert "continue-on-error" not in text
    assert "--mode static" in text
    assert "--allow-unisolated-execution" not in text
    assert "set +e" in text
    assert "audit_status=$?" in text
    assert "audit_baseline.py compare" in text
    assert "audit-static-baseline.json" in text
    assert '--audit-exit "${audit_status}"' in text
    assert "if: always()" in text
    assert "actions/upload-artifact@v4" in text


def test_audit_requirements_exactly_pin_click_for_test_imports():
    requirements = (
        Path(__file__).parents[1] / "requirements-audit.txt"
    ).read_text(encoding="utf-8")

    assert "click==8.4.2" in requirements.splitlines()


def test_static_reports_survive_duplicate_symlink_and_broken_skill_evidence(
    tmp_path,
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _skill(repo_root, "duplicate")
    _write(
        codex_home / "skills" / "duplicate" / "SKILL.md",
        "---\n"
        "name: duplicate\n"
        "description: Use when testing duplicate active skills.\n"
        "---\n",
    )
    _write(
        repo_root / "skills" / "broken-reference" / "SKILL.md",
        "---\n"
        "name: broken-reference\n"
        "description: Use when testing missing resources.\n"
        "---\n\n"
        "Read [missing](references/missing.md).\n",
    )
    _write(
        repo_root / "skills" / "broken-helper" / "SKILL.md",
        "---\n"
        "name: broken-helper\n"
        "description: Use when testing helper syntax.\n"
        "---\n",
    )
    _write(
        repo_root / "skills" / "broken-helper" / "scripts" / "broken.py",
        "def broken(:\n",
    )
    _write(
        codex_home / "skills" / "invalid-agent" / "SKILL.md",
        "---\n"
        "name: invalid-agent\n"
        "description: Use when testing invalid Codex metadata.\n"
        "---\n",
    )
    _write(
        codex_home / "skills" / "invalid-agent" / "agents" / "openai.yaml",
        "interface: [unterminated\n",
    )
    outside = tmp_path / "outside" / "escaped"
    _write(
        outside / "SKILL.md",
        "---\n"
        "name: escaped\n"
        "description: Use when testing escaped skills.\n"
        "---\n",
    )
    (codex_home / "skills").mkdir(parents=True, exist_ok=True)
    (codex_home / "skills" / "escaped").symlink_to(
        outside, target_is_directory=True
    )
    json_out = tmp_path / "static.json"
    markdown_out = tmp_path / "static.md"

    exit_code = audit_main(
        _cli_args(
            repo_root,
            codex_home,
            "static",
            json_out,
            markdown_out,
        )
    )

    assert exit_code == 1
    assert json_out.is_file()
    assert markdown_out.is_file()
    payload = json.loads(json_out.read_text(encoding="utf-8"))
    duplicate_assets = [
        asset for asset in payload["assets"] if asset["logical_id"] == "skill:duplicate"
    ]
    assert len(duplicate_assets) == 2
    assert all(asset["asset_id"].startswith("skill:duplicate@") for asset in duplicate_assets)
    checks = payload["checks"]
    duplicate_ids = {asset["asset_id"] for asset in duplicate_assets}
    assert {
        check["asset_id"]
        for check in checks
        if check["check_id"] == "inventory-logical-id"
        and check["status"] == "FAIL"
    } == duplicate_ids
    assert any(
        check["check_id"] == "inventory-symlink"
        and check["asset_id"].startswith("skill:escaped")
        and check["status"] == "FAIL"
        for check in checks
    )
    assert any(
        check["check_id"] == "skill-references"
        and check["asset_id"].startswith("skill:broken-reference")
        and check["status"] == "FAIL"
        for check in checks
    )
    assert any(
        check["check_id"] == "skill-helper-syntax"
        and check["asset_id"].startswith("skill:broken-helper")
        and check["status"] == "FAIL"
        for check in checks
    )
    agent_failures = [
        check
        for check in checks
        if check["check_id"] == "openai-agent-config"
        and check["status"] == "FAIL"
    ]
    assert any("missing agents/openai.yaml" in check["message"] for check in agent_failures)
    assert any("openai.yaml is invalid" in check["message"] for check in agent_failures)
    tier0_by_asset = {
        asset["asset_id"]: {
            check["check_id"]
            for check in checks
            if check["asset_id"] == asset["asset_id"] and check["tier"] == 0
        }
        for asset in payload["assets"]
    }
    assert all(len(check_ids) == 4 for check_ids in tier0_by_asset.values())


def test_static_harness_failures_and_each_security_class_still_write_reports(
    tmp_path,
):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _harness(repo_root)
    setup = harness / "setup.py"
    setup.write_text(
        "from setuptools import setup\n"
        "setup(\n"
        "    name='cli-anything-demo',\n"
        "    version='1.0.0',\n"
        "    python_requires='>=3.10',\n"
        "    entry_points={'console_scripts': [\n"
        "        'cli-anything-demo=cli_anything.demo.missing:main',\n"
        "    ]},\n"
        ")\n",
        encoding="utf-8",
    )
    _write(
        harness / "cli_anything" / "demo" / "skills" / "SKILL.md",
        "---\nname: cli-anything-demo\ndescription: Use for demo tasks.\n---\nsource\n",
    )
    _write(
        repo_root / "skills" / "cli-anything-demo" / "SKILL.md",
        "---\nname: cli-anything-demo\ndescription: Use for demo tasks.\n---\nstale\n",
    )
    _write(
        harness / "cli_anything" / "demo" / "core" / "unsafe.py",
        "import subprocess\n"
        "import tempfile\n"
        "import xml.etree.ElementTree as ET\n"
        "import zipfile\n"
        "API_SECRET = 'sk-live-hard-coded-value'\n\n"
        "def unsafe(path, output, command):\n"
        "    try:\n"
        "        ET.parse(path)\n"
        "        subprocess.run(command, shell=True)\n"
        "        with zipfile.ZipFile(path) as bundle:\n"
        "            bundle.extractall(output)\n"
        "        return tempfile.mktemp()\n"
        "    except:\n"
        "        return None\n",
    )
    codex_home.mkdir()
    json_out = tmp_path / "harness-static.json"
    markdown_out = tmp_path / "harness-static.md"

    exit_code = audit_main(
        _cli_args(
            repo_root,
            codex_home,
            "static",
            json_out,
            markdown_out,
        )
    )

    assert exit_code == 1
    assert json_out.is_file()
    assert markdown_out.is_file()
    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    failures = {
        check["check_id"]
        for check in checks
        if check["asset_id"] == "harness:demo" and check["status"] == "FAIL"
    }
    assert {
        "entry-point",
        "dependency-metadata",
        "skill-mirror",
        "security-unsafe-xml",
        "security-shell-execution",
        "security-path-traversal",
        "security-bare-exception",
        "security-hardcoded-secret",
        "security-unsafe-tempfile",
    } <= failures
