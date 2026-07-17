from pathlib import Path

import pytest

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

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]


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


def _repository_harness(harness_root: Path) -> HarnessAsset:
    package_name = harness_root.parent.name
    return HarnessAsset(
        asset_id=f"harness:{package_name}",
        kind="harness",
        path=str(harness_root),
        owner="repository",
        package_name=package_name,
        resolved_path=str(harness_root.resolve()),
        setup_path=str(harness_root / "setup.py"),
        content_hash="not-used-by-validation",
    )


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
    asset, package = _harness(
        tmp_path,
        source,
        readme=VALID_README + "Render image artifacts with the editor backend.\n",
    )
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
        "    output = render_output(tmp_path / 'result.png')\n"
        "    assert output.exists()\n",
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


@pytest.mark.parametrize(
    "namespace_path",
    [
        "chromadb/agent-harness/cli_anything/__init__.py",
        "comfyui/agent-harness/cli_anything/__init__.py",
        "godot/agent-harness/cli_anything/__init__.py",
        "intelwatch/agent-harness/cli_anything/__init__.py",
        "obsidian/agent-harness/cli_anything/__init__.py",
        "pm2/agent-harness/cli_anything/__init__.py",
        "seaclip/agent-harness/cli_anything/__init__.py",
        "videocaptioner/agent-harness/cli_anything/__init__.py",
    ],
)
def test_repository_namespace_is_pep420(namespace_path):
    namespace_init = REPOSITORY_ROOT / namespace_path
    asset = _repository_harness(namespace_init.parents[1])
    result = next(
        result
        for result in validate_harness(asset, ())
        if result.check_id == "pep420-namespace"
    )

    assert not namespace_init.exists(), result.message
    assert result.status is Status.PASS


@pytest.mark.parametrize(
    "setup_path",
    [
        "intelwatch/agent-harness/setup.py",
        "mubu/agent-harness/setup.py",
    ],
)
def test_repository_python_floor_is_at_least_310(setup_path):
    setup_file = REPOSITORY_ROOT / setup_path
    asset = _repository_harness(setup_file.parent)
    result = next(
        result
        for result in validate_harness(asset, ())
        if result.check_id == "python-floor"
    )

    assert result.status is Status.PASS, result.message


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


@pytest.mark.parametrize(
    "backend_source",
    [
        "def connect():\n    raise NotImplementedError\n",
        "def connect():\n    return NotImplemented\n",
        "def connect():\n    return None\n",
    ],
)
def test_placeholder_backend_bodies_are_blocked(tmp_path, backend_source):
    source = VALID_CLI + """\

@cli.command("render")
def render():
    pass
"""
    asset, package = _harness(
        tmp_path,
        source,
        readme=VALID_README + "Render image artifacts with the editor backend.\n",
    )
    _write(package / "core" / "render.py", "def render_output(path):\n    return path\n")
    _write(
        package / "utils" / "editor_backend.py",
        backend_source + "\ndef format_message():\n    return 'ready'\n",
    )

    result = next(
        result
        for result in validate_harness(asset, infer_harness_capabilities(asset))
        if result.check_id == "render-backend"
    )

    assert result.status is Status.BLOCKED


def test_nested_placeholder_backend_is_not_rescued_by_generic_helpers(tmp_path):
    source = VALID_CLI + """\

@cli.command("render")
def render():
    pass
"""
    asset, package = _harness(
        tmp_path,
        source,
        readme=VALID_README + "Render image artifacts with the editor backend.\n",
    )
    _write(package / "core" / "render.py", "def render_output(path):\n    return path\n")
    _write(
        package / "utils" / "editor_backend.py",
        "def connect():\n"
        "    if True:\n"
        "        raise NotImplementedError\n\n"
        "def load_config():\n"
        "    return {'quality': 'preview'}\n\n"
        "def request_status():\n"
        "    return 'ready'\n",
    )

    result = next(
        result
        for result in validate_harness(asset, infer_harness_capabilities(asset))
        if result.check_id == "render-backend"
    )

    assert result.status is Status.BLOCKED


@pytest.mark.parametrize(
    ("capability", "module_path", "module_source", "check_id"),
    [
        (
            "project",
            "core/project.py",
            "def load_project(path):\n    pass\n\n"
            "def format_message():\n    return 'ready'\n",
            "project-behavior",
        ),
        (
            "session",
            "core/session.py",
            "def undo():\n    pass\n\n"
            "def format_message():\n    return 'ready'\n",
            "session-behavior",
        ),
        (
            "render_export",
            "core/export.py",
            "def render_output(path):\n    pass\n\n"
            "def format_message():\n    return 'ready'\n\n"
            "class Renderer:\n"
            "    def describe(self):\n"
            "        return 'ready'\n",
            "render-export-behavior",
        ),
    ],
)
def test_placeholder_capability_modules_are_not_behavior_evidence(
    tmp_path, capability, module_path, module_source, check_id
):
    if capability == "project":
        source = VALID_CLI.replace(
            '@click.option("--json", "use_json", is_flag=True)',
            '@click.option("--json", "use_json", is_flag=True)\n'
            '@click.option("--project", type=str)',
        ).replace("def cli(ctx, use_json):", "def cli(ctx, use_json, project):")
        readme = VALID_README + "The editor persists a project file.\n"
    elif capability == "session":
        source = VALID_CLI + """\

@cli.command("undo")
def undo():
    pass
"""
        readme = VALID_README + "The editor supports session undo.\n"
    else:
        source = VALID_CLI + """\

@cli.command("render")
def render():
    pass
"""
        readme = VALID_README + "Render an image artifact with the editor.\n"
    asset, package = _harness(tmp_path, source, readme=readme)
    _write(package / module_path, module_source)

    result = next(
        result
        for result in validate_harness(asset, infer_harness_capabilities(asset))
        if result.check_id == check_id
    )

    assert result.status is Status.FAIL


def test_render_capability_requires_contextual_behavior_not_generate_helper(
    tmp_path,
):
    source = VALID_CLI + """\

@cli.command("render")
def render():
    pass
"""
    asset, package = _harness(
        tmp_path,
        source,
        readme=VALID_README + "Render an image artifact with the editor.\n",
    )
    _write(
        package / "core" / "render.py",
        "def render_output(path):\n"
        "    pass\n\n"
        "def generate_id():\n"
        "    return 'asset-1'\n",
    )

    result = next(
        result
        for result in validate_harness(asset, infer_harness_capabilities(asset))
        if result.check_id == "render-export-behavior"
    )

    assert result.status is Status.FAIL


def test_output_test_requires_render_invocation_and_asserted_result(tmp_path):
    source = VALID_CLI + """\

@cli.command("render")
def render():
    pass
"""
    asset, package = _harness(
        tmp_path,
        source,
        readme=VALID_README + "Render image artifacts with the editor backend.\n",
    )
    _write(package / "core" / "render.py", "def render_output(path):\n    return path\n")
    _write(package / "utils" / "editor_backend.py", "def connect():\n    return 'ready'\n")
    _write(
        package / "tests" / "test_render_output.py",
        "def test_render_output_name_only():\n"
        "    output = 'artifact.png'\n"
        "    assert output.endswith('.png')\n",
    )

    result = next(
        result
        for result in validate_harness(asset, infer_harness_capabilities(asset))
        if result.check_id == "render-output-test"
    )

    assert result.status is Status.FAIL


@pytest.mark.parametrize("result_name", ["image", "scene", "document"])
def test_output_test_accepts_any_directly_linked_render_result(
    tmp_path, result_name
):
    source = VALID_CLI + """\

@cli.command("render")
def render():
    pass
"""
    asset, package = _harness(
        tmp_path,
        source,
        readme=VALID_README + "Render image artifacts with the editor backend.\n",
    )
    _write(package / "core" / "render.py", "def render_output(path):\n    return path\n")
    _write(package / "utils" / "editor_backend.py", "def connect():\n    return 'ready'\n")
    _write(
        package / "tests" / "test_render_output.py",
        "def test_render_output(tmp_path):\n"
        f"    {result_name} = render_output(tmp_path / 'artifact.png')\n"
        f"    assert {result_name}.exists()\n",
    )

    result = next(
        result
        for result in validate_harness(asset, infer_harness_capabilities(asset))
        if result.check_id == "render-output-test"
    )

    assert result.status is Status.PASS


def test_api_data_export_command_is_not_an_editor_export_capability(tmp_path):
    source = VALID_CLI + """\

@cli.command("export-users")
def export_users():
    return {"users": []}
"""
    asset, _ = _harness(
        tmp_path,
        source,
        readme=VALID_README + "Export API user records as JSON data for backup.\n",
    )
    capabilities = infer_harness_capabilities(asset)
    by_id = {
        result.check_id: result
        for result in validate_harness(asset, capabilities)
    }

    assert "render_export" not in capabilities
    assert by_id["render-export-behavior"].status is Status.NOT_APPLICABLE
    assert by_id["render-backend"].status is Status.NOT_APPLICABLE
    assert by_id["render-output-test"].status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("record_type", ["media", "document"])
def test_api_record_exports_with_editor_nouns_are_not_editor_capabilities(
    tmp_path, record_type
):
    source = VALID_CLI + f"""\

@cli.command("export-{record_type}")
def export_records():
    return {{"{record_type}": []}}
"""
    asset, _ = _harness(
        tmp_path,
        source,
        readme=(
            VALID_README
            + f"Export {record_type} JSON records from the API data service.\n"
        ),
    )
    capabilities = infer_harness_capabilities(asset)
    by_id = {
        result.check_id: result
        for result in validate_harness(asset, capabilities)
    }

    assert "render_export" not in capabilities
    assert by_id["render-export-behavior"].status is Status.NOT_APPLICABLE
    assert by_id["render-backend"].status is Status.NOT_APPLICABLE
    assert by_id["render-output-test"].status is Status.NOT_APPLICABLE


@pytest.mark.parametrize(
    "source",
    [
        VALID_CLI,
        """\
import click

@click.group(invoke_without_command=True)
@click.option("--json", is_flag=True)
@click.pass_context
def cli(ctx, json):
    if ctx.invoked_subcommand is None:
        show_help()

def show_help():
    return "help"

def run_repl():
    return input("> ")

def diagnostic_probe():
    return run_repl()
""",
    ],
)
def test_default_repl_rejects_placeholder_or_unrelated_repl_functions(
    tmp_path, source
):
    asset, _ = _harness(tmp_path, source, readme=VALID_README)

    capabilities = infer_harness_capabilities(asset)

    assert "repl" not in capabilities


def test_default_repl_accepts_tied_non_placeholder_repl_call(tmp_path):
    source = """\
import click

@click.group(invoke_without_command=True)
@click.option("--json", is_flag=True)
@click.pass_context
def cli(ctx, json):
    if ctx.invoked_subcommand is None:
        run_repl()

def run_repl():
    while True:
        line = input("> ")
        if line == "quit":
            return
"""
    asset, _ = _harness(tmp_path, source, readme=VALID_README)

    capabilities = infer_harness_capabilities(asset)

    assert "repl" in capabilities


def test_default_repl_rejects_inverted_no_subcommand_condition(tmp_path):
    source = """\
import click

@click.group(invoke_without_command=True)
@click.option("--json", is_flag=True)
@click.pass_context
def cli(ctx, json):
    if not (ctx.invoked_subcommand is None):
        run_repl()

def run_repl():
    return input("> ")
"""
    asset, _ = _harness(tmp_path, source, readme=VALID_README)

    capabilities = infer_harness_capabilities(asset)

    assert "repl" not in capabilities


def test_default_repl_resolves_relative_imported_definition_without_importing(
    tmp_path,
):
    source = """\
import click
from .repl import run_repl

@click.group(invoke_without_command=True)
@click.option("--json", is_flag=True)
@click.pass_context
def cli(ctx, json):
    if ctx.invoked_subcommand is None:
        run_repl()
"""
    asset, package = _harness(tmp_path, source, readme=VALID_README)
    _write(
        package / "repl.py",
        "def run_repl():\n"
        "    return input('> ')\n",
    )

    capabilities = infer_harness_capabilities(asset)

    assert "repl" in capabilities


@pytest.mark.parametrize(
    "source",
    [
        """\
from click import group, option

@group()
@option("--json", is_flag=True)
@option("--project", type=str)
def cli(json, project):
    pass
""",
        """\
import click as c

@c.group()
@c.option("--json", is_flag=True)
@c.option("--project", type=str)
def cli(json, project):
    pass
""",
    ],
)
def test_click_import_aliases_resolve_group_and_option_decorators(tmp_path, source):
    asset, _ = _harness(tmp_path, source, readme="Project-oriented CLI with JSON output.\n")

    capabilities = infer_harness_capabilities(asset)

    assert {"json", "project"} <= capabilities


def test_unrelated_command_and_option_decorators_are_ignored(tmp_path):
    source = """\
class FakeFramework:
    pass

fake = FakeFramework()

@fake.group(invoke_without_command=True)
@fake.option("--json", is_flag=True)
def cli(json):
    if context.invoked_subcommand is None:
        run_repl()

@fake.command("render")
def render():
    pass

def run_repl():
    return input("> ")
"""
    asset, _ = _harness(
        tmp_path,
        source,
        readme="Interactive editor REPL that renders image artifacts.\n",
    )

    capabilities = infer_harness_capabilities(asset)

    assert "json" not in capabilities
    assert "render_export" not in capabilities
    assert "repl" not in capabilities
