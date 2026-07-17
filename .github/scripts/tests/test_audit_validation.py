from pathlib import Path

from auditlib.discovery import HarnessAsset, SkillAsset, hash_tree
from auditlib.models import Severity, Status
from auditlib.validation import (
    infer_harness_capabilities,
    validate_harness,
    validate_skill,
)


POLICY = {
    "provider_extensions": {
        "figma": ["disable-model-invocation"],
        "vito-agent-plugins": ["argument-hint"],
    },
    "unsafe_actions": ["send", "publish", "delete", "deploy", "purchase"],
    "timeout_seconds": 120,
}


def _write(path: Path, content: str = "") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _skill(
    tmp_path: Path,
    frontmatter: str,
    *,
    directory: str = "fixture-skill",
    owner: str = "repository",
    required_profile: str = "agent-skills-standard",
    prefix: Path | None = None,
    body: str = "# Fixture\n",
) -> SkillAsset:
    root = prefix or (tmp_path / "skills")
    skill_path = root / directory
    _write(skill_path / "SKILL.md", f"---\n{frontmatter}---\n\n{body}")
    return SkillAsset(
        asset_id=f"skill:{directory}",
        kind="skill",
        path=str(skill_path),
        owner=owner,
        required_profile=required_profile,
        resolved_path=str(skill_path.resolve()),
        source_root=str(root),
        is_symlink=False,
        broken_symlink=False,
        content_hash=hash_tree(skill_path),
    )


def _standard_result(results):
    return next(
        result
        for result in results
        if result.check_id == "skill-frontmatter"
        and result.profile == "agent-skills-standard"
    )


def _runtime_result(results):
    return next(result for result in results if result.check_id == "skill-runtime")


def _harness(
    tmp_path: Path,
    cli_source: str,
    *,
    readme: str = "",
    python_requires: str = ">=3.10",
) -> tuple[HarnessAsset, Path]:
    harness = tmp_path / "demo" / "agent-harness"
    package = harness / "cli_anything" / "demo"
    _write(
        harness / "setup.py",
        "from setuptools import setup\n"
        f"setup(name='cli-anything-demo', python_requires='{python_requires}')\n",
    )
    _write(package / "demo_cli.py", cli_source)
    _write(package / "README.md", readme)
    asset = HarnessAsset(
        asset_id="harness:demo",
        kind="harness",
        path=str(harness),
        owner="repository",
        package_name="demo",
        resolved_path=str(harness.resolve()),
        setup_path=str(harness / "setup.py"),
        content_hash=hash_tree(harness),
    )
    return asset, package


VALID_CLI = """\
import click

@click.group(invoke_without_command=True)
@click.option("--json", "use_json", is_flag=True)
@click.pass_context
def cli(ctx, use_json):
    if ctx.invoked_subcommand is None:
        run_repl()

def run_repl():
    pass
"""

VALID_README = (
    "Running without a subcommand starts the interactive REPL. "
    "Use --json for structured output.\n"
)


def test_standard_allows_compatibility_and_string_metadata(tmp_path):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: A portable fixture.\n"
        "compatibility: Requires Python 3.10 or newer.\n"
        "metadata:\n"
        "  author: example\n"
        "  version: '1.0'\n",
    )

    result = _standard_result(validate_skill(asset, POLICY))

    assert result.status is Status.PASS


def test_standard_rejects_top_level_version(tmp_path):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: A fixture.\n"
        "version: 1.0\n",
    )

    result = _standard_result(validate_skill(asset, POLICY))

    assert result.status is Status.FAIL
    assert "version" in result.message


def test_provider_extension_is_runtime_pass_and_portability_advisory(tmp_path):
    provider_root = tmp_path / "cache" / "figma" / "2.0.0" / "skills"
    asset = _skill(
        tmp_path,
        "name: figma-use\n"
        "description: A provider-managed fixture.\n"
        "disable-model-invocation: true\n",
        directory="figma-use",
        owner="plugin-managed",
        required_profile="provider-extension",
        prefix=provider_root,
    )

    results = validate_skill(asset, POLICY)
    standard = _standard_result(results)
    runtime = _runtime_result(results)

    assert standard.status is Status.FAIL
    assert standard.severity is Severity.WARNING
    assert standard.required is False
    assert runtime.profile == "provider-extension"
    assert runtime.status is Status.PASS
    assert runtime.required is True


def test_name_must_match_root_skill_directory(tmp_path):
    asset = _skill(
        tmp_path,
        "name: different-name\n"
        "description: A mismatched fixture.\n",
        directory="fixture-skill",
    )

    result = _standard_result(validate_skill(asset, POLICY))

    assert result.status is Status.FAIL
    assert "fixture-skill" in result.message


def test_packaged_mirror_uses_expected_canonical_name_instead_of_skills_directory(
    tmp_path,
):
    package_root = tmp_path / "demo" / "agent-harness" / "cli_anything" / "demo_app"
    asset = _skill(
        tmp_path,
        "name: cli-anything-demo-app\n"
        "description: A packaged fixture.\n",
        directory="skills",
        prefix=package_root,
    )

    result = _standard_result(validate_skill(asset, POLICY))

    assert result.status is Status.PASS


def test_more_than_500_lines_is_a_progressive_disclosure_warning(tmp_path):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: A long fixture.\n",
        body="\n".join(f"line {index}" for index in range(501)),
    )

    result = next(
        result
        for result in validate_skill(asset, POLICY)
        if result.check_id == "progressive-disclosure"
    )

    assert result.status is Status.FAIL
    assert result.severity is Severity.WARNING
    assert result.required is False


def test_api_harness_without_export_module_is_not_applicable(tmp_path):
    source = VALID_CLI + """\

def export_payload_for_api_response():
    return {}
"""
    asset, _ = _harness(tmp_path, source, readme=VALID_README)
    capabilities = infer_harness_capabilities(asset)

    results = validate_harness(asset, capabilities)

    assert "render_export" not in capabilities
    assert next(
        result
        for result in results
        if result.check_id == "render-export-behavior"
    ).status is Status.NOT_APPLICABLE
    assert next(
        result for result in results if result.check_id == "render-backend"
    ).status is Status.NOT_APPLICABLE


def test_project_flag_requires_project_behavior_evidence(tmp_path):
    source = VALID_CLI.replace(
        '@click.option("--json", "use_json", is_flag=True)',
        '@click.option("--json", "use_json", is_flag=True)\n'
        '@click.option("--project", type=str)',
    ).replace("def cli(ctx, use_json):", "def cli(ctx, use_json, project):")
    asset, _ = _harness(tmp_path, source, readme=VALID_README + "Supports --project.\n")
    capabilities = infer_harness_capabilities(asset)

    result = next(
        result
        for result in validate_harness(asset, capabilities)
        if result.check_id == "project-behavior"
    )

    assert "project" in capabilities
    assert result.status is Status.FAIL


def test_project_behavior_evidence_may_live_in_another_focused_module(tmp_path):
    source = VALID_CLI.replace(
        '@click.option("--json", "use_json", is_flag=True)',
        '@click.option("--json", "use_json", is_flag=True)\n'
        '@click.option("--project", type=str)',
    ).replace("def cli(ctx, use_json):", "def cli(ctx, use_json, project):")
    asset, package = _harness(tmp_path, source, readme=VALID_README)
    _write(
        package / "core" / "workspace.py",
        "def load_project(path):\n    return path\n\n"
        "def save_project(project, path):\n    return path\n",
    )

    result = next(
        result
        for result in validate_harness(asset, infer_harness_capabilities(asset))
        if result.check_id == "project-behavior"
    )

    assert result.status is Status.PASS


def test_undo_command_requires_session_behavior_evidence(tmp_path):
    source = VALID_CLI + """\

@cli.command(name="undo")
def revert_last_change():
    pass
"""
    asset, _ = _harness(tmp_path, source, readme=VALID_README + "Supports undo.\n")
    capabilities = infer_harness_capabilities(asset)

    result = next(
        result
        for result in validate_harness(asset, capabilities)
        if result.check_id == "session-behavior"
    )

    assert "session" in capabilities
    assert result.status is Status.FAIL


def test_render_command_requires_backend_and_output_test_evidence(tmp_path):
    source = VALID_CLI + """\

@cli.command("render")
@click.option("--output", type=str)
def render(output):
    pass
"""
    asset, package = _harness(
        tmp_path, source, readme=VALID_README + "Render to an output file.\n"
    )
    _write(
        package / "utils" / "missing_backend.py",
        "def connect():\n"
        "    \"\"\"Backend TODO.\"\"\"\n"
        "    pass\n",
    )
    _write(
        package / "tests" / "test_render.py",
        "# TODO: assert render output file evidence.\n",
    )
    capabilities = infer_harness_capabilities(asset)
    results = validate_harness(asset, capabilities)

    assert "render_export" in capabilities
    assert next(
        result
        for result in results
        if result.check_id == "render-export-behavior"
    ).status is Status.FAIL
    assert next(
        result for result in results if result.check_id == "render-backend"
    ).status is Status.BLOCKED
    assert next(
        result for result in results if result.check_id == "render-output-test"
    ).status is Status.FAIL


def test_render_evidence_can_be_split_across_focused_modules_and_tests(tmp_path):
    source = VALID_CLI + """\

@cli.command("render")
@click.option("--output", type=str)
def render(output):
    pass
"""
    asset, package = _harness(tmp_path, source, readme=VALID_README)
    _write(package / "core" / "pipeline.py", "def render_output(path):\n    return path\n")
    _write(
        package / "utils" / "demo_backend.py",
        "class DemoBackend:\n"
        "    def render(self, output):\n"
        "        return output\n",
    )
    _write(
        package / "tests" / "test_render.py",
        "def test_render_writes_output(tmp_path):\n"
        "    output = tmp_path / 'result.png'\n"
        "    assert output.suffix == '.png'\n",
    )

    by_id = {
        result.check_id: result
        for result in validate_harness(asset, infer_harness_capabilities(asset))
    }

    assert by_id["render-export-behavior"].status is Status.PASS
    assert by_id["render-backend"].status is Status.PASS
    assert by_id["render-output-test"].status is Status.PASS


def test_namespace_init_is_always_a_pep420_failure(tmp_path):
    asset, _ = _harness(tmp_path, VALID_CLI, readme=VALID_README)
    _write(Path(asset.path) / "cli_anything" / "__init__.py")

    result = next(
        result
        for result in validate_harness(asset, infer_harness_capabilities(asset))
        if result.check_id == "pep420-namespace"
    )

    assert result.status is Status.FAIL


def test_python_floor_below_310_is_a_failure(tmp_path):
    asset, _ = _harness(
        tmp_path,
        VALID_CLI,
        readme=VALID_README,
        python_requires=">=3.8",
    )

    result = next(
        result
        for result in validate_harness(asset, infer_harness_capabilities(asset))
        if result.check_id == "python-floor"
    )

    assert result.status is Status.FAIL
    assert ">=3.10" in result.message


def test_json_and_default_repl_are_portable_cli_requirements(tmp_path):
    asset, _ = _harness(
        tmp_path,
        """\
import click

@click.group()
def cli():
    pass
""",
        readme="A command-line API client.\n",
    )

    by_id = {
        result.check_id: result
        for result in validate_harness(asset, infer_harness_capabilities(asset))
    }

    assert by_id["json-output"].status is Status.FAIL
    assert by_id["default-repl"].status is Status.FAIL
