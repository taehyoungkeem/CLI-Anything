from pathlib import Path

from auditlib.discovery import SkillRoot, discover_harnesses, discover_skills, hash_tree


def _write(path: Path, content: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_discovers_skill_and_records_owner(tmp_path):
    root = tmp_path / "personal-skills"
    skill = root / "folder-name"
    _write(
        skill / "SKILL.md",
        "---\nname: fixture-skill\ndescription: A fixture skill.\n---\n\n# Fixture\n",
    )

    assets = discover_skills(
        [SkillRoot(root, owner="personal", required_profile="openai-codex")]
    )

    assert len(assets) == 1
    assert assets[0].asset_id == "skill:fixture-skill"
    assert assets[0].owner == "personal"
    assert assets[0].required_profile == "openai-codex"
    assert assets[0].path == str(skill)
    assert assets[0].resolved_path == str(skill.resolve(strict=False))


def test_detects_broken_skill_directory_symlink(tmp_path):
    root = tmp_path / "skills"
    root.mkdir()
    missing_target = tmp_path / "missing-skill"
    skill_link = root / "broken-skill"
    skill_link.symlink_to(missing_target, target_is_directory=True)

    assets = discover_skills(
        [SkillRoot(root, owner="system-managed", required_profile="openai-codex")]
    )

    assert len(assets) == 1
    assert assets[0].asset_id == "skill:broken-skill"
    assert assets[0].is_symlink is True
    assert assets[0].broken_symlink is True
    assert assets[0].resolved_path == str(missing_target.resolve(strict=False))


def test_discovers_harness_from_agent_harness_setup(tmp_path):
    harness = tmp_path / "demo-app" / "agent-harness"
    _write(harness / "setup.py", "# setup fixture\n")
    _write(harness / "cli_anything" / "demo_app" / "demo_app_cli.py")

    assets = discover_harnesses(tmp_path)

    assert len(assets) == 1
    assert assets[0].asset_id == "harness:demo-app"
    assert assets[0].kind == "harness"
    assert assets[0].owner == "repository"
    assert assets[0].path == str(harness)


def test_harness_package_name_comes_from_cli_anything_subpackage(tmp_path):
    harness = tmp_path / "friendly-name" / "agent-harness"
    _write(harness / "setup.py", "# setup fixture\n")
    _write(harness / "cli_anything" / "actual_package" / "__init__.py")

    asset = discover_harnesses(tmp_path)[0]

    assert asset.asset_id == "harness:friendly-name"
    assert asset.package_name == "actual_package"


def test_tree_hash_changes_when_resource_changes(tmp_path):
    skill = tmp_path / "skill"
    _write(skill / "SKILL.md", "---\nname: fixture\n---\n")
    resource = skill / "references" / "guide.md"
    _write(resource, "before\n")
    before = hash_tree(skill)

    resource.write_text("after\n", encoding="utf-8")

    assert hash_tree(skill) != before


def test_discovery_does_not_import_target_python(tmp_path):
    harness = tmp_path / "dangerous" / "agent-harness"
    _write(harness / "setup.py", "raise RuntimeError('setup imported')\n")
    _write(
        harness / "cli_anything" / "dangerous_pkg" / "__init__.py",
        "raise RuntimeError('package imported')\n",
    )

    asset = discover_harnesses(tmp_path)[0]

    assert asset.package_name == "dangerous_pkg"
