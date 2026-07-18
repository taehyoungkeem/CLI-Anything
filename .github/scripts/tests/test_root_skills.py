from __future__ import annotations

import ast
import importlib
import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import click
from click.testing import CliRunner

from auditlib.discovery import SkillAsset, hash_tree
from auditlib.models import Status
from auditlib.validation import (
    _relative_markdown_targets as _scan_markdown_targets,
    validate_skill,
)


REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPOSITORY_ROOT / ".github" / "scripts"
ROOT_SKILLS_DIR = REPOSITORY_ROOT / "skills"
POLICY = {"provider_extensions": {}}
# These pre-existing UniMol and Mubu docs live outside their portable root-skill
# packages. Migrating those unrelated skills is outside Task 8; keep this list closed.
NONBUNDLED_LINK_EXCEPTIONS = frozenset(
    {
        ("cli-anything-unimol-tools", "../UNIMOL_TOOLS.md"),
        ("cli-anything-unimol-tools", "../docs/guides/02-QUICK-START.md"),
        ("cli-anything-unimol-tools", "../docs/README.md"),
        ("cli-anything-mubu", "README.md"),
        ("cli-anything-mubu", "TEST.md"),
    }
)


def _load_script(name: str) -> ModuleType:
    path = SCRIPTS_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"test_{name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _tree_snapshot(root: Path) -> dict[str, tuple[str, bytes | None]]:
    if not root.exists():
        return {}
    snapshot: dict[str, tuple[str, bytes | None]] = {}
    for path in sorted(root.rglob("*")):
        relative = str(path.relative_to(root))
        if path.is_symlink():
            snapshot[relative] = ("symlink", str(path.readlink()).encode())
        elif path.is_dir():
            snapshot[relative] = ("directory", None)
        else:
            snapshot[relative] = ("file", path.read_bytes())
    return snapshot


def _root_skill_asset(skill_dir: Path) -> SkillAsset:
    return SkillAsset(
        asset_id=f"skill:{skill_dir.name}",
        kind="skill",
        path=str(skill_dir),
        owner="repository",
        required_profile="agent-skills-standard",
        resolved_path=str(skill_dir.resolve()),
        source_root=str(ROOT_SKILLS_DIR),
        is_symlink=False,
        broken_symlink=False,
        content_hash=hash_tree(skill_dir),
    )


def _standard_failure(skill_dir: Path) -> str | None:
    result = next(
        result
        for result in validate_skill(_root_skill_asset(skill_dir), POLICY)
        if result.check_id == "skill-frontmatter"
        and result.profile == "agent-skills-standard"
    )
    if result.status is Status.PASS:
        return None
    return f"{skill_dir.name}: {result.message}"


def _relative_markdown_targets(skill_file: Path) -> list[Path]:
    content = skill_file.read_text(encoding="utf-8")
    targets: list[Path] = []
    seen: set[Path] = set()
    for target in _scan_markdown_targets(content):
        exception = (skill_file.parent.name, target)
        if exception in NONBUNDLED_LINK_EXCEPTIONS:
            continue
        resolved_target = skill_file.parent / target
        if resolved_target not in seen:
            targets.append(resolved_target)
            seen.add(resolved_target)
    return targets


def _fixture_source(repo_root: Path) -> Path:
    skill_dir = (
        repo_root
        / "demo"
        / "agent-harness"
        / "cli_anything"
        / "demo"
        / "skills"
    )
    _write(
        skill_dir / "SKILL.md",
        "---\n"
        "name: demo\n"
        "description: Use when planning safe demo commands.\n"
        "---\n\n"
        "# Demo\n\n"
        "Read [the command reference](references/commands.md).\n",
    )
    _write(skill_dir / "references" / "commands.md", "# Commands\n\nSource v1.\n")
    _write(skill_dir / "scripts" / "inspect.py", "print('inspect')\n")
    (skill_dir / "assets").mkdir(parents=True)
    (skill_dir / "assets" / "fixture.bin").write_bytes(b"\x00source-v1\xff")
    _write(skill_dir / "notes.md", "not a packaged resource\n")
    return skill_dir


def _configure_sync(module: ModuleType, repo_root: Path) -> None:
    module.REPO_ROOT = repo_root
    module.ROOT_SKILLS_DIR = repo_root / "skills"


def _configure_validation(module: ModuleType, repo_root: Path) -> None:
    module.REPO_ROOT = repo_root
    fixture_script = repo_root / ".github" / "scripts" / "sync_root_skills.py"
    _write(
        fixture_script,
        (SCRIPTS_DIR / "sync_root_skills.py").read_text(encoding="utf-8"),
    )


def _load_jumpserver_click_root() -> click.Group:
    requests_module = ModuleType("requests")
    requests_module.Response = type("Response", (), {})
    requests_module.Session = type("Session", (), {})
    adapters_module = ModuleType("requests.adapters")
    adapters_module.HTTPAdapter = type("HTTPAdapter", (), {})
    requests_module.adapters = adapters_module

    urllib3_module = ModuleType("urllib3")
    urllib3_util_module = ModuleType("urllib3.util")
    retry_module = ModuleType("urllib3.util.retry")
    retry_module.Retry = type("Retry", (), {})
    urllib3_util_module.retry = retry_module
    urllib3_module.util = urllib3_util_module

    stubs = {
        "requests": requests_module,
        "requests.adapters": adapters_module,
        "urllib3": urllib3_module,
        "urllib3.util": urllib3_util_module,
        "urllib3.util.retry": retry_module,
    }
    harness_root = REPOSITORY_ROOT / "jumpserver" / "agent-harness"
    with patch.dict(sys.modules, stubs):
        sys.path.insert(0, str(harness_root))
        try:
            module = importlib.import_module(
                "cli_anything.jumpserver.jumpserver_cli"
            )
        finally:
            sys.path.remove(str(harness_root))
    return module.main


def _jumpserver_click_help_catalog() -> dict[str, str]:
    root = _load_jumpserver_click_root()
    runner = CliRunner()
    catalog: dict[str, str] = {}

    def visit(group: click.Group, prefix: tuple[str, ...] = ()) -> None:
        for name, command in group.commands.items():
            path = (*prefix, name)
            if isinstance(command, click.Group):
                visit(command, path)
                continue
            result = runner.invoke(
                root,
                [*path, "--help"],
                prog_name="cli-anything-jumpserver",
                terminal_width=100,
                color=False,
            )
            assert result.exit_code == 0, (" ".join(path), result.output)
            catalog[" ".join(path)] = result.output.rstrip()

    visit(root)
    return catalog


def _parse_jumpserver_help_reference(reference: Path) -> dict[str, str]:
    lines = reference.read_text(encoding="utf-8").splitlines()
    catalog: dict[str, str] = {}
    index = 0
    while index < len(lines):
        heading = re.fullmatch(r"## `([^`]+)`", lines[index])
        if heading is None:
            index += 1
            continue
        command_path = heading.group(1)
        index += 1
        while index < len(lines) and not lines[index]:
            index += 1
        assert lines[index] == "```text", command_path
        index += 1
        help_lines = []
        while index < len(lines) and lines[index] != "```":
            help_lines.append(lines[index])
            index += 1
        assert index < len(lines), command_path
        catalog[command_path] = "\n".join(help_lines)
        index += 1
    return catalog


def test_all_root_skills_pass_agent_skills_standard():
    failures = [
        failure
        for skill_dir in sorted(ROOT_SKILLS_DIR.iterdir())
        if skill_dir.is_dir()
        for failure in [_standard_failure(skill_dir)]
        if failure is not None
    ]

    assert failures == [], "\n" + "\n".join(failures)


def test_all_root_skills_meet_progressive_disclosure_limit():
    oversized = []
    for skill_file in sorted(ROOT_SKILLS_DIR.glob("*/SKILL.md")):
        line_count = len(skill_file.read_text(encoding="utf-8").splitlines())
        if line_count > 500:
            oversized.append(f"{skill_file.parent.name}: {line_count} lines")

    assert oversized == [], "\n" + "\n".join(oversized)


def test_all_root_skill_markdown_resource_references_exist():
    missing = [
        f"{skill_file.relative_to(REPOSITORY_ROOT)}"
        f" -> {target.relative_to(REPOSITORY_ROOT)}"
        for skill_file in sorted(ROOT_SKILLS_DIR.glob("*/SKILL.md"))
        for target in _relative_markdown_targets(skill_file)
        if not target.exists()
    ]

    assert missing == [], "\n" + "\n".join(missing)


def test_resource_reference_extractor_catches_local_resource_code_spans(tmp_path):
    skill_file = _write(
        tmp_path / "fixture" / "SKILL.md",
        "Read `references/missing.md`, `resources/tools.json`, and `HARNESS.md`.\n",
    )

    assert _relative_markdown_targets(skill_file) == [
        skill_file.parent / "references" / "missing.md",
        skill_file.parent / "resources" / "tools.json",
        skill_file.parent / "HARNESS.md",
    ]


def test_resource_reference_extractor_catches_other_relative_markdown_links(tmp_path):
    skill_file = _write(
        tmp_path / "fixture" / "SKILL.md",
        "Read [the guide](guides/missing.md).\n",
    )

    assert _relative_markdown_targets(skill_file) == [
        skill_file.parent / "guides" / "missing.md"
    ]


def test_root_reference_extractor_ignores_code_examples_and_generated_outputs(
    tmp_path,
):
    skill_file = _write(
        tmp_path / "fixture" / "SKILL.md",
        "```markdown\n"
        "[fenced](references/missing.md)\n"
        "```\n"
        "Excel: [Red]($0.00). `session.json` and `output/report.json`.\n",
    )

    assert _relative_markdown_targets(skill_file) == []


def test_nonbundled_relative_link_exceptions_are_explicitly_locked():
    assert NONBUNDLED_LINK_EXCEPTIONS == frozenset(
        {
            ("cli-anything-unimol-tools", "../UNIMOL_TOOLS.md"),
            ("cli-anything-unimol-tools", "../docs/guides/02-QUICK-START.md"),
            ("cli-anything-unimol-tools", "../docs/README.md"),
            ("cli-anything-mubu", "README.md"),
            ("cli-anything-mubu", "TEST.md"),
        }
    )


def test_jumpserver_command_reference_matches_click_declarations():
    source_reference = (
        REPOSITORY_ROOT
        / "jumpserver"
        / "agent-harness"
        / "cli_anything"
        / "jumpserver"
        / "skills"
        / "references"
        / "command-reference.md"
    )
    reference = (
        ROOT_SKILLS_DIR
        / "cli-anything-jumpserver"
        / "references"
        / "command-reference.md"
    )
    expected = _jumpserver_click_help_catalog()
    actual = _parse_jumpserver_help_reference(reference)

    assert reference.read_bytes() == source_reference.read_bytes()
    assert len(expected) == 66
    assert sorted(actual) == sorted(expected)
    mismatched = [path for path in expected if actual[path] != expected[path]]
    assert mismatched == []

    # Preserve the essential descriptions that existed in the 6c8dae0 catalog.
    essential_descriptions = {
        "user create": "Create a new user.",
        "perm create": "Create a new asset permission.",
        "session list": "List terminal sessions.",
        "session command list": "List command records.",
    }
    for path, description in essential_descriptions.items():
        assert description in actual[path]


def test_iterm2_resource_alias_is_explicit_and_byte_identical():
    sync = _load_script("sync_root_skills")
    assert sync.RESOURCE_TARGET_ALIASES == {
        "cli-anything-iterm2-ctl": ("cli-anything-iterm2",)
    }

    source_dir = (
        REPOSITORY_ROOT
        / "iterm2"
        / "agent-harness"
        / "cli_anything"
        / "iterm2_ctl"
        / "skills"
        / "references"
    )
    mirror_dir = ROOT_SKILLS_DIR / "cli-anything-iterm2" / "references"
    for source in sorted(source_dir.glob("*.md")):
        assert (mirror_dir / source.name).read_bytes() == source.read_bytes()


def test_safari_skill_script_matches_authoritative_harness_script():
    authoritative = (
        REPOSITORY_ROOT
        / "safari"
        / "agent-harness"
        / "scripts"
        / "extract_tools.py"
    )
    packaged = (
        REPOSITORY_ROOT
        / "safari"
        / "agent-harness"
        / "cli_anything"
        / "safari"
        / "skills"
        / "scripts"
        / "extract_tools.py"
    )
    mirrored = ROOT_SKILLS_DIR / "cli-anything-safari" / "scripts" / "extract_tools.py"

    assert packaged.read_bytes() == authoritative.read_bytes()
    assert mirrored.read_bytes() == authoritative.read_bytes()


def test_safari_portable_references_match_authoritative_sources():
    safari_harness = REPOSITORY_ROOT / "safari" / "agent-harness"
    cases = {
        "tools.json": safari_harness
        / "cli_anything"
        / "safari"
        / "resources"
        / "tools.json",
        "harness.md": safari_harness / "HARNESS.md",
        "test.md": safari_harness
        / "cli_anything"
        / "safari"
        / "tests"
        / "TEST.md",
        "readme.md": safari_harness / "cli_anything" / "safari" / "README.md",
        "architecture.md": safari_harness / "SAFARI.md",
    }
    packaged = safari_harness / "cli_anything" / "safari" / "skills" / "references"
    mirrored = ROOT_SKILLS_DIR / "cli-anything-safari" / "references"

    for name, authoritative in cases.items():
        expected = authoritative.read_bytes()
        assert (packaged / name).read_bytes() == expected
        assert (mirrored / name).read_bytes() == expected


def test_progressive_disclosure_references_are_packaged():
    cases = (
        (
            REPOSITORY_ROOT / "firefly-iii" / "agent-harness" / "setup.py",
            "cli_anything.firefly_iii",
            "skills/references/*.md",
        ),
        (
            REPOSITORY_ROOT / "cloudcompare" / "agent-harness" / "setup.py",
            "cli_anything.cloudcompare",
            "skills/references/*.md",
        ),
        (
            REPOSITORY_ROOT / "jumpserver" / "agent-harness" / "setup.py",
            "cli_anything.jumpserver",
            "skills/references/*.md",
        ),
        (
            REPOSITORY_ROOT / "safari" / "agent-harness" / "setup.py",
            "cli_anything.safari",
            "skills/scripts/*.py",
        ),
        (
            REPOSITORY_ROOT / "safari" / "agent-harness" / "setup.py",
            "cli_anything.safari",
            "skills/references/*.md",
        ),
        (
            REPOSITORY_ROOT / "safari" / "agent-harness" / "setup.py",
            "cli_anything.safari",
            "skills/references/*.json",
        ),
    )
    missing = []
    for setup_path, package_name, resource_pattern in cases:
        tree = ast.parse(setup_path.read_text(encoding="utf-8"))
        setup_call = next(
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "setup"
        )
        package_data_node = next(
            (
                keyword.value
                for keyword in setup_call.keywords
                if keyword.arg == "package_data"
            ),
            None,
        )
        package_data = ast.literal_eval(package_data_node) if package_data_node else {}
        if resource_pattern not in package_data.get(package_name, []):
            missing.append(
                f"{setup_path.relative_to(REPOSITORY_ROOT)}: "
                f"{package_name} missing {resource_pattern}"
            )

    assert missing == [], "\n" + "\n".join(missing)


def test_root_skill_sync_mirrors_only_packaged_resource_directories(tmp_path, capsys):
    source_dir = _fixture_source(tmp_path)
    (source_dir / "scripts" / "inspect.py").chmod(0o751)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)
    sync.RESOURCE_TARGET_ALIASES = {
        "cli-anything-demo": ("cli-anything-demo-alias",)
    }

    assert sync.main() == 0

    mirror = tmp_path / "skills" / "cli-anything-demo"
    assert (mirror / "references" / "commands.md").read_bytes() == (
        source_dir / "references" / "commands.md"
    ).read_bytes()
    assert (mirror / "scripts" / "inspect.py").read_bytes() == (
        source_dir / "scripts" / "inspect.py"
    ).read_bytes()
    assert (mirror / "assets" / "fixture.bin").read_bytes() == b"\x00source-v1\xff"
    assert (mirror / "scripts" / "inspect.py").stat().st_mode & 0o777 == 0o751
    alias = tmp_path / "skills" / "cli-anything-demo-alias"
    assert (alias / "references" / "commands.md").read_bytes() == (
        source_dir / "references" / "commands.md"
    ).read_bytes()
    assert (alias / "assets" / "fixture.bin").read_bytes() == b"\x00source-v1\xff"
    assert not (mirror / "notes.md").exists()
    output = capsys.readouterr().out
    assert "create: skills/cli-anything-demo/SKILL.md" in output
    assert "create: skills/cli-anything-demo/references/commands.md" in output

    root_only = _write(mirror / "references" / "root-only.md", "preserve me\n")
    (mirror / "assets" / "fixture.bin").chmod(0o600)
    (source_dir / "assets" / "fixture.bin").write_bytes(b"\x00source-v2\xff")

    assert sync.main() == 0

    assert (mirror / "assets" / "fixture.bin").read_bytes() == b"\x00source-v2\xff"
    assert (mirror / "assets" / "fixture.bin").stat().st_mode & 0o777 == 0o600
    assert (alias / "assets" / "fixture.bin").read_bytes() == b"\x00source-v2\xff"
    assert root_only.read_text(encoding="utf-8") == "preserve me\n"
    assert (
        "overwrite: skills/cli-anything-demo/assets/fixture.bin"
        in capsys.readouterr().out
    )


def test_root_skill_sync_rejects_destination_file_symlink_before_any_write(
    tmp_path, capsys
):
    _fixture_source(tmp_path)
    mirror = tmp_path / "skills" / "cli-anything-demo"
    (mirror / "references").mkdir(parents=True)
    outside = _write(tmp_path / "outside" / "commands.md", "outside sentinel\n")
    (mirror / "references" / "commands.md").symlink_to(outside)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)

    assert sync.main() == 1

    assert outside.read_text(encoding="utf-8") == "outside sentinel\n"
    assert not (mirror / "SKILL.md").exists()
    assert "symlink" in capsys.readouterr().err.lower()


def test_root_skill_sync_rejects_destination_parent_symlink_before_any_write(
    tmp_path, capsys
):
    _fixture_source(tmp_path)
    mirror = tmp_path / "skills" / "cli-anything-demo"
    mirror.mkdir(parents=True)
    outside_dir = tmp_path / "outside-references"
    outside_dir.mkdir()
    outside = _write(outside_dir / "commands.md", "outside sentinel\n")
    (mirror / "references").symlink_to(outside_dir, target_is_directory=True)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)

    assert sync.main() == 1

    assert outside.read_text(encoding="utf-8") == "outside sentinel\n"
    assert not (mirror / "SKILL.md").exists()
    assert "symlink" in capsys.readouterr().err.lower()


def test_root_skill_sync_rejects_root_skills_directory_symlink(tmp_path, capsys):
    _fixture_source(tmp_path)
    outside = tmp_path / "outside-root"
    outside.mkdir()
    (tmp_path / "skills").symlink_to(outside, target_is_directory=True)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)

    assert sync.main() == 1

    assert list(outside.iterdir()) == []
    assert "symlink" in capsys.readouterr().err.lower()


def test_root_skill_sync_rejects_source_skill_symlink_before_any_write(
    tmp_path, capsys
):
    source_dir = _fixture_source(tmp_path)
    outside = _write(tmp_path / "outside-skill.md", "outside source\n")
    (source_dir / "SKILL.md").unlink()
    (source_dir / "SKILL.md").symlink_to(outside)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)

    assert sync.main() == 1

    assert not (tmp_path / "skills").exists()
    assert outside.read_text(encoding="utf-8") == "outside source\n"
    assert "symlink" in capsys.readouterr().err.lower()


def test_root_skill_sync_rejects_source_resource_symlink_before_any_write(
    tmp_path, capsys
):
    source_dir = _fixture_source(tmp_path)
    outside = _write(tmp_path / "outside-resource.md", "outside source\n")
    resource = source_dir / "references" / "commands.md"
    resource.unlink()
    resource.symlink_to(outside)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)

    assert sync.main() == 1

    assert not (tmp_path / "skills").exists()
    assert outside.read_text(encoding="utf-8") == "outside source\n"
    assert "symlink" in capsys.readouterr().err.lower()


def test_root_skill_sync_rejects_source_resource_parent_symlink_before_any_write(
    tmp_path, capsys
):
    source_dir = _fixture_source(tmp_path)
    resource = source_dir / "references" / "commands.md"
    resource.unlink()
    resource.parent.rmdir()
    outside_dir = tmp_path / "outside-references"
    outside = _write(outside_dir / "commands.md", "outside source\n")
    (source_dir / "references").symlink_to(outside_dir, target_is_directory=True)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)

    assert sync.main() == 1

    assert not (tmp_path / "skills").exists()
    assert outside.read_text(encoding="utf-8") == "outside source\n"
    assert "symlink" in capsys.readouterr().err.lower()


def test_root_skill_sync_rejects_source_path_component_symlink_before_any_write(
    tmp_path, capsys
):
    real_repo = tmp_path / "repo"
    _fixture_source(real_repo)
    software_dir = real_repo / "demo"
    outside = tmp_path / "outside-software"
    software_dir.rename(outside)
    software_dir.symlink_to(outside, target_is_directory=True)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, real_repo)

    assert sync.main() == 1

    assert not (real_repo / "skills").exists()
    assert "symlink" in capsys.readouterr().err.lower()


def test_root_skill_sync_rejects_destination_outside_repository_before_mutation(
    tmp_path, capsys
):
    repo = tmp_path / "repo"
    _fixture_source(repo)
    outside = tmp_path / "outside-root"
    sync = _load_script("sync_root_skills")
    sync.REPO_ROOT = repo
    sync.ROOT_SKILLS_DIR = outside

    assert sync.main() == 1

    assert not outside.exists()
    assert "outside repository" in capsys.readouterr().err.lower()


def test_root_skill_sync_replaces_target_swapped_to_symlink_after_preflight(
    tmp_path, capsys
):
    source_dir = _fixture_source(tmp_path)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)
    assert sync.main() == 0
    capsys.readouterr()
    source = source_dir / "references" / "commands.md"
    _write(source, "# Commands\n\nSource v2.\n")
    target = (
        tmp_path
        / "skills"
        / "cli-anything-demo"
        / "references"
        / "commands.md"
    )
    outside = _write(tmp_path / "outside" / "commands.md", "outside sentinel\n")
    build_plan = sync._build_sync_plan

    def swap_after_preflight(anchor):
        plan = build_plan(anchor)
        target.unlink()
        target.symlink_to(outside)
        return plan

    with patch.object(sync, "_build_sync_plan", side_effect=swap_after_preflight):
        assert sync.main() == 0

    assert not target.is_symlink()
    assert target.read_bytes() == source.read_bytes()
    assert outside.read_text(encoding="utf-8") == "outside sentinel\n"


def test_root_skill_sync_atomic_replace_failure_preserves_original_and_cleans_temp(
    tmp_path, capsys
):
    source_dir = _fixture_source(tmp_path)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)
    assert sync.main() == 0
    capsys.readouterr()
    source = source_dir / "references" / "commands.md"
    target = (
        tmp_path
        / "skills"
        / "cli-anything-demo"
        / "references"
        / "commands.md"
    )
    original = target.read_bytes()
    _write(source, "# Commands\n\nSource v2.\n")

    def fail_replace(_source, _target, *, src_dir_fd=None, dst_dir_fd=None):
        raise OSError("simulated replace failure")

    with patch("os.replace", new=fail_replace):
        assert sync.main() == 1

    assert target.read_bytes() == original
    assert not any(
        child.name.startswith(".root-skill-sync-") for child in target.parent.iterdir()
    )
    assert "simulated replace failure" in capsys.readouterr().err


def test_root_skill_sync_fails_before_mutation_without_secure_posix_capabilities(
    tmp_path, capsys
):
    _fixture_source(tmp_path)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)

    with patch.object(sync.os, "O_NOFOLLOW", None):
        assert sync.main() == 1

    assert not (tmp_path / "skills").exists()
    assert "secure posix dir-fd" in capsys.readouterr().err.lower()


def test_root_skill_sync_rejects_unsafe_alias_segments_before_any_mutation(
    tmp_path, capsys
):
    cases = (
        ("absolute", None),
        ("empty", ""),
        ("dot", "."),
        ("dot-dot", ".."),
        ("posix-root", "/"),
        ("parent", "../escape"),
        ("nested-posix", "nested/escape"),
        ("nested-windows", "nested\\escape"),
        ("windows-drive", "C:\\escape"),
        ("windows-drive-relative", "C:escape"),
        ("windows-root", "\\escape"),
    )
    for index, (label, configured_alias) in enumerate(cases):
        repo = tmp_path / f"repo-{index}"
        _fixture_source(repo)
        outside = tmp_path / f"outside-{index}"
        sentinel = _write(outside / "sentinel.txt", f"{label} sentinel\n")
        unsafe_alias = (
            str(outside / "absolute-target")
            if configured_alias is None
            else configured_alias
        )
        before = _tree_snapshot(outside)
        sync = _load_script("sync_root_skills")
        _configure_sync(sync, repo)
        sync.RESOURCE_TARGET_ALIASES = {
            "cli-anything-demo": (unsafe_alias,)
        }

        assert sync.main() == 1, label

        assert not (repo / "skills").exists(), label
        assert _tree_snapshot(outside) == before, label
        assert sentinel.read_text(encoding="utf-8") == f"{label} sentinel\n"
        assert "invalid" in capsys.readouterr().err.lower(), label


def test_root_skill_sync_rejects_nonstandard_canonical_skill_id_before_write(
    tmp_path, capsys
):
    source_dir = _fixture_source(tmp_path)
    source_dir.parent.rename(source_dir.parent.with_name("Bad"))
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)

    assert sync.main() == 1

    assert not (tmp_path / "skills").exists()
    assert "agent skills" in capsys.readouterr().err.lower()


def test_root_skill_sync_rejects_file_prefix_target_collision_before_write(
    tmp_path, capsys
):
    _fixture_source(tmp_path)
    other_skill = (
        tmp_path
        / "other"
        / "agent-harness"
        / "cli_anything"
        / "other"
        / "skills"
    )
    _write(
        other_skill / "SKILL.md",
        "---\n"
        "name: other\n"
        "description: Use when planning safe other commands.\n"
        "---\n\n"
        "# Other\n",
    )
    _write(
        other_skill / "scripts" / "inspect.py" / "child.py",
        "print('child')\n",
    )
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)
    assert sync.main() == 0
    capsys.readouterr()
    mirror_before = _tree_snapshot(tmp_path / "skills")
    sync.RESOURCE_TARGET_ALIASES = {
        "cli-anything-demo": ("cli-anything-collision",),
        "cli-anything-other": ("cli-anything-collision",),
    }

    assert sync.main() == 1

    assert not (tmp_path / "skills" / "cli-anything-collision").exists()
    assert _tree_snapshot(tmp_path / "skills") == mirror_before
    assert "prefix" in capsys.readouterr().err.lower()


def test_root_skill_validation_reports_source_newer_resource_drift(tmp_path, capsys):
    source_dir = _fixture_source(tmp_path)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)
    assert sync.main() == 0
    capsys.readouterr()

    _write(
        source_dir / "references" / "commands.md",
        "# Commands\n\nSource v1.\n\nSource-added detail.\n",
    )
    validation = _load_script("validate_root_skills")
    _configure_validation(validation, tmp_path)

    assert validation.main() == 1

    error = capsys.readouterr().err
    assert "stale" in error.lower()
    assert "skills/cli-anything-demo/references/commands.md" in error


def test_root_skill_validation_passes_safe_synced_fixture(tmp_path, capsys):
    _fixture_source(tmp_path)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)
    assert sync.main() == 0
    capsys.readouterr()
    validation = _load_script("validate_root_skills")
    _configure_validation(validation, tmp_path)

    assert validation.main() == 0

    assert "passed" in capsys.readouterr().out.lower()


def test_root_skill_validation_rejects_equal_destination_file_symlink(
    tmp_path, capsys
):
    _fixture_source(tmp_path)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)
    assert sync.main() == 0
    capsys.readouterr()
    target = tmp_path / "skills" / "cli-anything-demo" / "SKILL.md"
    expected = target.read_bytes()
    outside = tmp_path / "outside" / "SKILL.md"
    outside.parent.mkdir()
    outside.write_bytes(expected)
    target.unlink()
    target.symlink_to(outside)
    validation = _load_script("validate_root_skills")
    _configure_validation(validation, tmp_path)

    assert validation.main() == 1

    assert outside.read_bytes() == expected
    assert "symlink" in capsys.readouterr().err.lower()


def test_root_skill_validation_rejects_source_resource_symlink(
    tmp_path, capsys
):
    source = _fixture_source(tmp_path)
    resource = source / "references" / "commands.md"
    expected = resource.read_bytes()
    outside = tmp_path / "outside" / "commands.md"
    outside.parent.mkdir()
    outside.write_bytes(expected)
    resource.unlink()
    resource.symlink_to(outside)
    validation = _load_script("validate_root_skills")
    _configure_validation(validation, tmp_path)

    assert validation.main() == 1

    assert outside.read_bytes() == expected
    assert "symlink" in capsys.readouterr().err.lower()


def test_root_skill_validation_refuses_mirror_only_resource_content(tmp_path, capsys):
    _fixture_source(tmp_path)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)
    assert sync.main() == 0
    capsys.readouterr()

    mirror_reference = (
        tmp_path / "skills" / "cli-anything-demo" / "references" / "commands.md"
    )
    _write(mirror_reference, "# Commands\n\nSource v1.\n\nMirror-only detail.\n")
    validation = _load_script("validate_root_skills")
    _configure_validation(validation, tmp_path)

    assert validation.main() == 1

    error = capsys.readouterr().err
    assert "GENERATED file" in error
    assert "Mirror-only detail." in error
    assert "skills/cli-anything-demo/references/commands.md" in error


def test_root_skill_validation_refuses_mirror_only_blank_line(tmp_path, capsys):
    _fixture_source(tmp_path)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)
    assert sync.main() == 0
    capsys.readouterr()

    mirror_reference = (
        tmp_path / "skills" / "cli-anything-demo" / "references" / "commands.md"
    )
    mirror_reference.write_bytes(mirror_reference.read_bytes() + b"\n")
    validation = _load_script("validate_root_skills")
    _configure_validation(validation, tmp_path)

    assert validation.main() == 1

    error = capsys.readouterr().err
    assert "<blank line>" in error
    assert "skills/cli-anything-demo/references/commands.md" in error


def test_root_skill_validation_preserves_eof_newline_direction():
    validation = _load_script("validate_root_skills")

    assert validation._mirror_only_content(b"alpha\n", b"alpha") == []
    assert validation._mirror_only_content(b"alpha", b"alpha\n") != []


def test_empty_binary_mirror_is_source_newer_not_clobber():
    validation = _load_script("validate_root_skills")

    assert validation._mirror_only_content(b"\x00source\xff", b"") == []


def test_root_skill_validation_refuses_ambiguous_binary_resource_drift(
    tmp_path, capsys
):
    _fixture_source(tmp_path)
    sync = _load_script("sync_root_skills")
    _configure_sync(sync, tmp_path)
    assert sync.main() == 0
    capsys.readouterr()

    mirror_asset = tmp_path / "skills" / "cli-anything-demo" / "assets" / "fixture.bin"
    mirror_asset.write_bytes(b"\x00mirror-v2\xff")
    validation = _load_script("validate_root_skills")
    _configure_validation(validation, tmp_path)

    assert validation.main() == 1

    error = capsys.readouterr().err
    assert "direction is ambiguous" in error
    assert "skills/cli-anything-demo/assets/fixture.bin" in error
