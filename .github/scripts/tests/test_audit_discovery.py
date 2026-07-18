from pathlib import Path

import pytest

import auditlib.discovery as discovery
from auditlib.discovery import (
    HarnessAsset,
    SkillRoot,
    _read_regular_bytes_no_follow,
    discover_harnesses,
    discover_skills,
    hash_tree,
    read_python_source_no_follow,
)
from auditlib.models import AuditReport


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


def test_existing_skill_root_symlink_does_not_read_target_frontmatter(tmp_path):
    root = tmp_path / "skills"
    target = tmp_path / "outside" / "target-skill"
    _write(target / "SKILL.md", "---\nname: outside-secret\n---\n")
    root.mkdir()
    link = root / "linked-skill"
    link.symlink_to(target, target_is_directory=True)

    asset = discover_skills(
        [SkillRoot(root, owner="personal", required_profile="openai-codex")]
    )[0]

    assert asset.asset_id == "skill:linked-skill"
    assert asset.is_symlink is True
    assert asset.symlink_paths == (".",)


def test_cyclic_skill_directory_symlink_is_recorded_and_discovery_continues(tmp_path):
    root = tmp_path / "skills"
    root.mkdir()
    cyclic_link = root / "cyclic-skill"
    cyclic_link.symlink_to(cyclic_link, target_is_directory=True)
    _write(root / "valid-skill" / "SKILL.md", "---\nname: valid-skill\n---\n")

    assets = discover_skills(
        [SkillRoot(root, owner="personal", required_profile="openai-codex")]
    )

    by_id = {asset.asset_id: asset for asset in assets}
    assert set(by_id) == {"skill:cyclic-skill", "skill:valid-skill"}
    assert by_id["skill:cyclic-skill"].broken_symlink is True
    assert by_id["skill:cyclic-skill"].resolved_path == str(cyclic_link.absolute())
    assert by_id["skill:cyclic-skill"].content_hash is None


def test_frontmatter_name_allows_yaml_comments(tmp_path):
    root = tmp_path / "skills"
    _write(
        root / "folder-name" / "SKILL.md",
        "---\nname: actual-name # an ordinary YAML comment\n---\n",
    )

    asset = discover_skills(
        [SkillRoot(root, owner="personal", required_profile="openai-codex")]
    )[0]

    assert asset.asset_id == "skill:actual-name"


def test_frontmatter_name_decodes_yaml_quoted_escapes(tmp_path):
    root = tmp_path / "skills"
    _write(
        root / "folder-name" / "SKILL.md",
        '---\nname: "actual\\x2Dname"\n---\n',
    )

    asset = discover_skills(
        [SkillRoot(root, owner="personal", required_profile="openai-codex")]
    )[0]

    assert asset.asset_id == "skill:actual-name"


def test_skill_inventory_serializes_all_source_classifications(tmp_path):
    personal_root = tmp_path / "active" / "personal"
    system_root = tmp_path / "active" / "system"
    provider_root = tmp_path / "active" / "provider"
    repository_root = tmp_path / "repo" / "skills"
    harness_root = (
        tmp_path
        / "repo"
        / "demo"
        / "agent-harness"
        / "cli_anything"
        / "demo"
        / "skills"
    )
    fixtures = [
        (personal_root / "personal-skill", "personal-skill"),
        (system_root / "system-skill", "system-skill"),
        (provider_root / "provider-skill", "provider-skill"),
        (repository_root / "repository-skill", "repository-skill"),
        (harness_root, "harness-local-skill"),
    ]
    for skill_path, name in fixtures:
        _write(skill_path / "SKILL.md", f"---\nname: {name}\n---\n")

    assets = discover_skills(
        [
            SkillRoot(personal_root, "personal", "openai-codex"),
            SkillRoot(system_root, "system-managed", "openai-codex"),
            SkillRoot(provider_root, "plugin-managed", "provider-extension"),
            SkillRoot(repository_root, "repository", "agent-skills-standard"),
            SkillRoot(harness_root, "repository", "agent-skills-standard"),
        ]
    )

    records = {
        record["asset_id"]: record
        for record in AuditReport(assets, []).to_dict()["assets"]
    }
    expected = {
        "skill:personal-skill": ("personal", "openai-codex", personal_root),
        "skill:system-skill": ("system-managed", "openai-codex", system_root),
        "skill:provider-skill": (
            "plugin-managed",
            "provider-extension",
            provider_root,
        ),
        "skill:repository-skill": (
            "repository",
            "agent-skills-standard",
            repository_root,
        ),
        "skill:harness-local-skill": (
            "repository",
            "agent-skills-standard",
            harness_root,
        ),
    }
    skill_specific_fields = {
        "required_profile",
        "resolved_path",
        "source_root",
        "is_symlink",
        "broken_symlink",
        "content_hash",
        "symlink_paths",
    }
    for asset_id, (owner, profile, source_root) in expected.items():
        assert records[asset_id]["owner"] == owner
        assert records[asset_id]["required_profile"] == profile
        assert records[asset_id]["source_root"] == str(source_root)
        assert skill_specific_fields <= records[asset_id].keys()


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


def test_harness_discovery_populates_and_round_trips_static_metadata(tmp_path):
    harness = tmp_path / "demo-app" / "agent-harness"
    package = harness / "cli_anything" / "demo_app"
    _write(
        harness / "setup.py",
        "from setuptools import setup\n"
        "VERSION = '2.3.4'\n"
        "setup(\n"
        "    name='cli-anything-demo-app',\n"
        "    version=VERSION,\n"
        "    python_requires='>=3.10',\n"
        "    install_requires=['click>=8', 'PyYAML>=6'],\n"
        "    entry_points={'console_scripts': [\n"
        "        'cli-anything-demo-app=cli_anything.demo_app.demo_app_cli:main',\n"
        "    ]},\n"
        ")\n",
    )
    _write(package / "demo_app_cli.py", "def main():\n    return 0\n")
    _write(package / "tests" / "test_core.py", "def test_core():\n    assert True\n")
    packaged_skill = package / "skills" / "SKILL.md"
    _write(
        packaged_skill,
        "---\nname: cli-anything-demo-app\ndescription: Use for demo tasks.\n---\n",
    )
    canonical_skill = tmp_path / "skills" / "cli-anything-demo-app" / "SKILL.md"
    _write(
        canonical_skill,
        packaged_skill.read_text(encoding="utf-8"),
    )
    _write(
        harness / "e2e.backend.json",
        '{"backend_type": "local-http-server"}\n',
    )

    asset = discover_harnesses(tmp_path)[0]
    record = asset.to_dict()

    assert asset.declared_version == "2.3.4"
    assert asset.python_requires == ">=3.10"
    assert asset.entry_point == (
        "cli-anything-demo-app=cli_anything.demo_app.demo_app_cli:main"
    )
    assert asset.dependencies == ("click>=8", "PyYAML>=6")
    assert asset.test_files == (str(package / "tests" / "test_core.py"),)
    assert asset.canonical_skill == str(canonical_skill)
    assert asset.packaged_skill == str(packaged_skill)
    assert asset.backend_type == "local-http-server"
    assert record["resolved_root"] == str(harness.resolve())
    assert record["resolved_path"] == record["resolved_root"]
    assert {
        "package_name",
        "resolved_root",
        "setup_path",
        "content_hash",
        "declared_version",
        "python_requires",
        "entry_point",
        "dependencies",
        "test_files",
        "canonical_skill",
        "packaged_skill",
        "backend_type",
    } <= record.keys()
    assert HarnessAsset.from_dict(record) == asset


def test_harness_asset_constructor_accepts_legacy_resolved_path(tmp_path):
    harness = tmp_path / "demo" / "agent-harness"
    resolved = str(harness.resolve())

    asset = HarnessAsset(
        asset_id="harness:demo",
        kind="harness",
        path=str(harness),
        owner="repository",
        package_name="demo",
        resolved_path=resolved,
        setup_path=str(harness / "setup.py"),
        content_hash="fixture-hash",
    )

    assert asset.resolved_root == resolved
    assert asset.resolved_path == resolved
    assert asset.source_root == str(tmp_path)


def test_harness_asset_preserves_historical_positional_field_order(tmp_path):
    harness = tmp_path / "positional-demo" / "agent-harness"
    resolved_sentinel = str(harness.resolve())
    setup_sentinel = str(harness / "sentinel-setup.py")

    asset = HarnessAsset(
        "harness:positional-sentinel",
        "harness",
        str(harness),
        "repository",
        "package-sentinel",
        resolved_sentinel,
        setup_sentinel,
        "content-hash-sentinel",
    )
    record = asset.to_dict()

    assert asset.package_name == "package-sentinel"
    assert asset.resolved_path == resolved_sentinel
    assert asset.resolved_root == resolved_sentinel
    assert asset.setup_path == setup_sentinel
    assert asset.content_hash == "content-hash-sentinel"
    assert asset.source_root == str(tmp_path)
    assert HarnessAsset.from_dict(record) == asset


def test_legacy_harness_record_round_trips_into_deterministic_new_schema(tmp_path):
    harness = tmp_path / "demo" / "agent-harness"
    legacy = {
        "asset_id": "harness:demo",
        "kind": "harness",
        "path": str(harness),
        "owner": "repository",
        "package_name": "demo",
        "resolved_path": str(harness.resolve()),
        "setup_path": str(harness / "setup.py"),
        "content_hash": "fixture-hash",
    }

    asset = HarnessAsset.from_dict(legacy)
    record = asset.to_dict()

    assert asset.resolved_root == legacy["resolved_path"]
    assert asset.source_root == str(tmp_path)
    assert record["resolved_path"] == legacy["resolved_path"]
    assert record["resolved_root"] == legacy["resolved_path"]
    assert tuple(record) == (
        "asset_id",
        "kind",
        "logical_id",
        "owner",
        "path",
        "editable",
        "package_name",
        "resolved_root",
        "resolved_path",
        "source_root",
        "setup_path",
        "content_hash",
        "distribution_name",
        "declared_version",
        "python_requires",
        "entry_point",
        "dependencies",
        "test_files",
        "canonical_skill",
        "packaged_skill",
        "backend_type",
        "package_candidates",
        "setup_errors",
        "is_symlink",
        "broken_symlink",
        "symlink_paths",
    )
    assert HarnessAsset.from_dict(record) == asset


def test_tree_hash_changes_when_resource_changes(tmp_path):
    skill = tmp_path / "skill"
    _write(skill / "SKILL.md", "---\nname: fixture\n---\n")
    resource = skill / "references" / "guide.md"
    _write(resource, "before\n")
    before = hash_tree(skill)

    resource.write_text("after\n", encoding="utf-8")

    assert hash_tree(skill) != before


def test_skill_discovery_records_nested_symlinks_without_hashing_target_bytes(
    tmp_path,
):
    root = tmp_path / "skills"
    skill = root / "fixture"
    _write(skill / "SKILL.md", "---\nname: fixture\n---\n")
    outside = tmp_path / "outside" / "guide.md"
    _write(outside, "outside-v1\n")
    linked_file = skill / "references" / "outside.md"
    linked_file.parent.mkdir()
    linked_file.symlink_to(outside)
    broken_dir = skill / "assets" / "broken"
    broken_dir.parent.mkdir()
    broken_dir.symlink_to(tmp_path / "missing", target_is_directory=True)
    cyclic_dir = skill / "scripts" / "cycle"
    cyclic_dir.parent.mkdir()
    cyclic_dir.symlink_to(cyclic_dir, target_is_directory=True)

    first = discover_skills(
        [SkillRoot(root, owner="personal", required_profile="openai-codex")]
    )[0]
    outside.write_text("outside-v2\n", encoding="utf-8")
    second = discover_skills(
        [SkillRoot(root, owner="personal", required_profile="openai-codex")]
    )[0]

    assert first.symlink_paths == (
        "assets/broken",
        "references/outside.md",
        "scripts/cycle",
    )
    assert first.content_hash == second.content_hash
    assert first.to_dict()["symlink_paths"] == list(first.symlink_paths)


def test_harness_discovery_round_trips_nested_symlink_evidence_without_target_reads(
    tmp_path,
):
    harness = tmp_path / "demo" / "agent-harness"
    _write(
        harness / "setup.py",
        "from setuptools import setup\n"
        "setup(name='cli-anything-demo', python_requires='>=3.10')\n",
    )
    _write(harness / "cli_anything" / "demo" / "__init__.py")
    outside = tmp_path / "outside.py"
    _write(outside, "VALUE = 'before'\n")
    linked = harness / "cli_anything" / "demo" / "linked.py"
    linked.symlink_to(outside)

    first = discover_harnesses(tmp_path)[0]
    outside.write_text("VALUE = 'after'\n", encoding="utf-8")
    second = discover_harnesses(tmp_path)[0]

    assert first.symlink_paths == ("cli_anything/demo/linked.py",)
    assert first.content_hash == second.content_hash
    assert HarnessAsset.from_dict(first.to_dict()) == first


def test_harness_root_symlink_is_inventoried_without_reading_target_metadata(
    tmp_path,
):
    outside = tmp_path / "outside-harness"
    _write(
        outside / "setup.py",
        "from setuptools import setup\n"
        "setup(name='outside-secret', python_requires='>=9')\n",
    )
    software = tmp_path / "demo"
    software.mkdir()
    harness_link = software / "agent-harness"
    harness_link.symlink_to(outside, target_is_directory=True)

    first = discover_harnesses(tmp_path)[0]
    (outside / "setup.py").write_text(
        "from setuptools import setup\n"
        "setup(name='changed-secret', python_requires='>=8')\n",
        encoding="utf-8",
    )
    second = discover_harnesses(tmp_path)[0]

    assert first.is_symlink is True
    assert first.symlink_paths == (".",)
    assert first.distribution_name is None
    assert first.python_requires is None
    assert first.content_hash == second.content_hash


@pytest.mark.parametrize(
    "reader",
    [_read_regular_bytes_no_follow, read_python_source_no_follow],
)
def test_no_follow_file_readers_reject_a_symlinked_parent(tmp_path, monkeypatch, reader):
    outside = tmp_path / "outside"
    target = outside / "secret.py"
    _write(target, "SECRET = 'must-not-be-read'\n")
    linked_parent = tmp_path / "asset" / "linked-parent"
    linked_parent.parent.mkdir()
    linked_parent.symlink_to(outside, target_is_directory=True)

    opened: list[object] = []
    real_open = discovery.os.open

    def record_open(path, *args, **kwargs):
        opened.append(path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(discovery.os, "open", record_open)

    with pytest.raises(OSError, match="symlink parent"):
        reader(linked_parent / "secret.py")

    assert opened == []


def test_skill_discovery_records_a_symlinked_parent_without_target_reads(
    tmp_path, monkeypatch
):
    outside_parent = tmp_path / "outside-parent"
    skill = outside_parent / "skills" / "fixture"
    _write(
        skill / "SKILL.md",
        "---\nname: target-secret\ndescription: outside\n---\nfirst\n",
    )
    linked_parent = tmp_path / "linked-parent"
    linked_parent.symlink_to(outside_parent, target_is_directory=True)
    declared_root = linked_parent / "skills"

    opened: list[object] = []
    real_open = discovery.os.open

    def record_open(path, *args, **kwargs):
        opened.append(path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(discovery.os, "open", record_open)
    first = discover_skills(
        [SkillRoot(declared_root, owner="personal", required_profile="openai-codex")]
    )[0]
    with open(skill / "SKILL.md", "w", encoding="utf-8") as stream:
        stream.write(
            "---\nname: changed-secret\ndescription: outside\n---\nchanged\n"
        )
    second = discover_skills(
        [SkillRoot(declared_root, owner="personal", required_profile="openai-codex")]
    )[0]

    assert first.asset_id == "skill:fixture"
    assert first.symlink_paths == (".",)
    assert first.content_hash == second.content_hash
    assert opened == []


def test_discovery_does_not_import_target_python(tmp_path):
    harness = tmp_path / "dangerous" / "agent-harness"
    _write(harness / "setup.py", "raise RuntimeError('setup imported')\n")
    _write(
        harness / "cli_anything" / "dangerous_pkg" / "__init__.py",
        "raise RuntimeError('package imported')\n",
    )

    asset = discover_harnesses(tmp_path)[0]

    assert asset.package_name == "dangerous_pkg"
