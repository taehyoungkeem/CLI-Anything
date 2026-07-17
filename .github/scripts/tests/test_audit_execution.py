import json
import sys
from pathlib import Path

import pytest

from audit_assets import main as audit_main
from auditlib.execution import classify_backend, run_checked
from auditlib.models import Status


def _write(path: Path, content: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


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
        "    entry_points={'console_scripts': [\n"
        f"        'cli-anything-{name}=cli_anything.{name}.{name}_cli:cli',\n"
        "    ]},\n"
        ")\n",
    )
    _write(package / "__init__.py")
    _write(
        package / f"{name}_cli.py",
        "import click\n\n"
        "@click.group(invoke_without_command=True)\n"
        "@click.option('--json', 'json_output', is_flag=True)\n"
        "@click.pass_context\n"
        "def cli(ctx, json_output):\n"
        "    if ctx.invoked_subcommand is None:\n"
        "        run_repl()\n\n"
        "def run_repl():\n"
        "    return input('> ')\n",
    )
    _write(package / "README.md", "Interactive fixture REPL with JSON output.\n")
    _write(package / "tests" / "test_core.py", "def test_core():\n    assert 2 + 2 == 4\n")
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


def test_timeout_is_reported_as_fail_not_pass(tmp_path):
    result = run_checked(
        [sys.executable, "-c", "import time; time.sleep(1)"],
        timeout=0.01,
        env_allowlist=(),
    )

    assert result.status is Status.FAIL
    assert result.exit_code is None
    assert "timed out" in result.message


def test_missing_executable_is_blocked(tmp_path):
    missing = tmp_path / "missing-audit-executable"

    result = run_checked([str(missing)], timeout=1, env_allowlist=())

    assert result.status is Status.BLOCKED
    assert result.exit_code is None
    assert "not available" in result.message


def test_secret_shaped_environment_values_are_redacted(tmp_path, monkeypatch):
    secret = "audit-password-value-123"
    monkeypatch.setenv("AUDIT_PASSWORD", secret)

    result = run_checked(
        [
            sys.executable,
            "-c",
            "import os; print('password=' + os.environ['AUDIT_PASSWORD'])",
        ],
        timeout=1,
        env_allowlist=("AUDIT_PASSWORD",),
    )

    assert result.status is Status.PASS
    assert secret not in result.stdout
    assert "password=[REDACTED]" in result.stdout


def test_short_secret_environment_value_is_redacted_without_a_label(monkeypatch):
    monkeypatch.setenv("AUDIT_TOKEN", "abc")

    result = run_checked(
        [
            sys.executable,
            "-c",
            "import os; print(os.environ['AUDIT_TOKEN'])",
        ],
        timeout=1,
        env_allowlist=("AUDIT_TOKEN",),
    )

    assert result.stdout == "[REDACTED]\n"


def test_unsafe_action_command_is_refused(tmp_path):
    marker = tmp_path / "unsafe-command-ran"
    result = run_checked(
        [
            sys.executable,
            "-c",
            "from pathlib import Path; import sys; Path(sys.argv[1]).touch()",
            str(marker),
            "publish",
        ],
        timeout=1,
        env_allowlist=(),
    )

    assert result.status is Status.BLOCKED
    assert "unsafe action" in result.message
    assert not marker.exists()


def test_success_captures_exit_code_duration_and_bounded_output(tmp_path):
    result = run_checked(
        [
            sys.executable,
            "-c",
            "import sys; print('x' * 9000); print('y' * 9000, file=sys.stderr)",
        ],
        timeout=1,
        env_allowlist=(),
    )

    assert result.status is Status.PASS
    assert result.exit_code == 0
    assert result.duration_seconds >= 0
    assert len(result.stdout.encode("utf-8")) <= 8 * 1024
    assert len(result.stderr.encode("utf-8")) <= 8 * 1024
    assert result.stdout.endswith("[truncated]")
    assert result.stderr.endswith("[truncated]")


def test_missing_backend_requirements_are_blocked_without_secret_values():
    classification = classify_backend(
        applications={"Demo App": False},
        services={"Demo API": False},
        credentials=("DEMO_API_TOKEN",),
        environ={"DEMO_API_TOKEN": ""},
        probe_available=True,
    )

    assert classification.status is Status.BLOCKED
    assert "Demo App" in classification.message
    assert "Demo API" in classification.message
    assert "DEMO_API_TOKEN" in classification.message


def test_backend_without_an_explicit_read_only_probe_is_blocked():
    classification = classify_backend(
        applications={"Demo App": True},
        services={"Demo API": True},
        credentials=(),
        probe_available=False,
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
    assert first_json.read_bytes() == second_json.read_bytes()
    assert first_markdown.read_bytes() == second_markdown.read_bytes()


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


def test_offline_cli_adds_compilation_and_offline_test_checks(tmp_path):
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
    assert checks["offline-compile"]["status"] == "PASS"
    assert checks["offline-tests"]["status"] == "PASS"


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
    assert "read-only probe" in backend["message"]


def test_backend_cli_names_missing_environ_get_credentials(tmp_path):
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
    assert "DEMO_API_TOKEN" in backend["message"]


def test_backend_cli_blocks_unsafe_click_action_declarations(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    harness = _harness(repo_root)
    source = harness / "cli_anything" / "demo" / "demo_cli.py"
    source.write_text(
        source.read_text(encoding="utf-8")
        + "\n@cli.command('publish')\ndef release():\n    return None\n",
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
    safety = next(check for check in checks if check["check_id"] == "backend-safety")
    assert safety["status"] == "BLOCKED"
    assert "unsafe action publish" in safety["message"]


def test_installed_cli_records_install_and_forced_command_checks(tmp_path):
    repo_root = tmp_path / "repo"
    codex_home = tmp_path / "codex"
    _harness(repo_root)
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
    assert "editable-install" in checks
    assert "installed-console-command" in checks
    if checks["editable-install"]["status"] == "BLOCKED":
        assert checks["installed-console-command"]["status"] == "BLOCKED"


def test_ci_runs_audit_tests_and_always_uploads_static_reports():
    workflow = Path(__file__).parents[2] / "workflows" / "audit-assets.yml"

    text = workflow.read_text(encoding="utf-8")

    assert "python-version: \"3.12\"" in text
    assert "requirements-audit.txt" in text
    assert "-m pytest .github/scripts/tests" in text
    assert "audit_assets.py" in text
    assert "continue-on-error: true" in text
    assert "if: always()" in text
    assert "actions/upload-artifact@v4" in text
