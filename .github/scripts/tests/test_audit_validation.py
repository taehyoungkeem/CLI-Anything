import os
from pathlib import Path

import pytest
import auditlib.validation as validation

from auditlib.discovery import (
    HarnessAsset,
    SkillAsset,
    SkillRoot,
    discover_skills,
    hash_tree,
)
from auditlib.models import (
    CheckResult,
    Severity,
    Status,
    qualify_duplicate_asset_ids,
)
from auditlib.validation import (
    infer_harness_capabilities,
    validate_inventory,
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


def _check(results, check_id):
    return next(result for result in results if result.check_id == check_id)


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
        resolved_root=str(harness.resolve()),
        source_root=str(tmp_path),
        setup_path=str(harness / "setup.py"),
        content_hash=hash_tree(harness),
    )
    return asset, package


def _forbid_tier1_asset_access(monkeypatch, *guarded_paths: Path):
    attempts: list[str] = []

    guarded = tuple(
        Path(path).absolute().as_posix().rstrip("/") for path in guarded_paths
    )

    def is_guarded(path) -> bool:
        try:
            candidate = Path(path).absolute().as_posix().rstrip("/")
        except (TypeError, ValueError):
            return False
        return any(
            candidate == root or candidate.startswith(root + "/") for root in guarded
        )

    def guarded_method(label, original):
        def call(path, *args, **kwargs):
            if is_guarded(path):
                attempts.append(label)
                raise AssertionError(f"Tier 1 touched symlinked asset via {label}")
            return original(path, *args, **kwargs)

        return call

    for method_name in (
        "exists",
        "glob",
        "is_dir",
        "is_file",
        "open",
        "read_bytes",
        "read_text",
        "rglob",
    ):
        original = getattr(Path, method_name)
        monkeypatch.setattr(
            Path,
            method_name,
            guarded_method(f"Path.{method_name}", original),
        )

    def forbidden(label):
        def fail(*_args, **_kwargs):
            attempts.append(label)
            raise AssertionError(f"Tier 1 touched symlinked asset via {label}")

        return fail

    for helper_name in (
        "_harness_setup_metadata",
        "_load_openai_quick_validator",
        "_load_skill_frontmatter",
        "_read_regular_bytes_no_follow",
        "_read_text",
        "read_python_source_no_follow",
    ):
        monkeypatch.setattr(validation, helper_name, forbidden(helper_name))
    original_os_open = validation.os.open
    monkeypatch.setattr(
        validation.os,
        "open",
        guarded_method("os.open", original_os_open),
    )
    monkeypatch.setattr(validation.subprocess, "run", forbidden("subprocess.run"))
    return attempts


def _assert_fail_closed_matrix(results, expected_check_ids):
    assert [result.check_id for result in results] == expected_check_ids
    assert {result.tier for result in results} == {1}
    assert {result.status for result in results} == {Status.BLOCKED}


def test_skill_tier1_fresh_nested_symlinks_block_every_check_without_asset_access(
    tmp_path, monkeypatch
):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when testing symlink fail-closed behavior.\n",
        owner="personal",
        required_profile="openai-codex",
    )
    expected_check_ids = [
        result.check_id for result in validate_skill(asset, POLICY)
    ]
    outside = tmp_path / "outside.py"
    _write(outside, "VALUE = 'first'\n")
    scripts = Path(asset.path) / "scripts"
    scripts.mkdir()
    for index in range(12):
        (scripts / f"outside-{index:02d}.py").symlink_to(outside)
    assert asset.symlink_paths == ()

    attempts = _forbid_tier1_asset_access(
        monkeypatch, Path(asset.path), outside
    )
    first = validate_skill(asset, POLICY)
    with open(outside, "w", encoding="utf-8") as stream:
        stream.write("VALUE = 'changed'\n")
    second = validate_skill(asset, POLICY)

    _assert_fail_closed_matrix(first, expected_check_ids)
    assert second == first
    assert attempts == []
    assert "scripts/outside-00.py" in first[0].message
    assert "scripts/outside-09.py" in first[0].message
    assert "scripts/outside-10.py" not in first[0].message
    assert "2 more" in first[0].message


def test_skill_tier1_root_symlink_is_never_followed(tmp_path, monkeypatch):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when testing root symlink behavior.\n",
        owner="personal",
        required_profile="openai-codex",
    )
    expected_check_ids = [
        result.check_id for result in validate_skill(asset, POLICY)
    ]
    skill_root = Path(asset.path)
    outside = tmp_path / "outside-skill"
    skill_root.rename(outside)
    skill_root.symlink_to(outside, target_is_directory=True)
    assert asset.symlink_paths == ()

    attempts = _forbid_tier1_asset_access(
        monkeypatch, Path(asset.path), outside
    )
    first = validate_skill(asset, POLICY)
    with open(outside / "SKILL.md", "w", encoding="utf-8") as stream:
        stream.write("outside content changed\n")
    second = validate_skill(asset, POLICY)

    _assert_fail_closed_matrix(first, expected_check_ids)
    assert second == first
    assert attempts == []
    assert "symbolic link(s): ." in first[0].message


def test_harness_tier1_fresh_nested_symlink_blocks_inference_and_full_matrix(
    tmp_path, monkeypatch
):
    asset, package = _harness(tmp_path, VALID_CLI, readme=VALID_README)
    capabilities = infer_harness_capabilities(asset)
    expected_check_ids = [
        result.check_id for result in validate_harness(asset, capabilities)
    ]
    outside = tmp_path / "outside.py"
    _write(outside, "VALUE = 'first'\n")
    (package / "outside.py").symlink_to(outside)
    assert asset.symlink_paths == ()

    attempts = _forbid_tier1_asset_access(
        monkeypatch, Path(asset.path), outside
    )
    inferred = infer_harness_capabilities(asset)
    first = validate_harness(asset, capabilities)
    with open(outside, "w", encoding="utf-8") as stream:
        stream.write("VALUE = 'changed'\n")
    second = validate_harness(asset, capabilities)

    assert inferred == frozenset()
    _assert_fail_closed_matrix(first, expected_check_ids)
    assert second == first
    assert attempts == []
    assert "cli_anything/demo/outside.py" in first[0].message


def test_harness_tier1_root_symlink_is_never_followed(tmp_path, monkeypatch):
    asset, _ = _harness(tmp_path, VALID_CLI, readme=VALID_README)
    capabilities = infer_harness_capabilities(asset)
    expected_check_ids = [
        result.check_id for result in validate_harness(asset, capabilities)
    ]
    harness_root = Path(asset.path)
    outside = tmp_path / "outside-harness"
    harness_root.rename(outside)
    harness_root.symlink_to(outside, target_is_directory=True)
    assert asset.symlink_paths == ()

    attempts = _forbid_tier1_asset_access(
        monkeypatch, Path(asset.path), outside
    )
    first = validate_harness(asset, capabilities)
    second = validate_harness(asset, capabilities)

    _assert_fail_closed_matrix(first, expected_check_ids)
    assert second == first
    assert attempts == []
    assert "symbolic link(s): ." in first[0].message


def test_skill_tier1_root_swap_after_scan_uses_only_pinned_snapshot(
    tmp_path, monkeypatch
):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when testing snapshot race safety.\n",
        owner="personal",
        required_profile="openai-codex",
    )
    safe_root = Path(asset.path)
    _write(safe_root / "scripts" / "safe.sh", "#!/bin/sh\nexit 0\n")
    outside = tmp_path / "outside-skill"
    _write(
        outside / "SKILL.md",
        "---\nname: outside\ndescription: external payload\n---\n",
    )
    _write(outside / "scripts" / "payload.sh", "#!/bin/sh\necho payload\n")
    parked = tmp_path / "parked-safe-skill"

    injected = False

    def inject_after_root_fd(_asset):
        nonlocal injected
        if not injected:
            safe_root.rename(parked)
            safe_root.symlink_to(outside, target_is_directory=True)
            injected = True
        return ()

    helper_commands: list[tuple[str, ...]] = []

    def record_subprocess(command, **_kwargs):
        helper_commands.append(tuple(str(part) for part in command))
        return validation.subprocess.CompletedProcess(command, 0, "", "")

    quick_paths: list[Path] = []

    def quick_validator(path):
        quick_paths.append(Path(path))
        return []

    external_reads: list[Path] = []
    real_read_text = Path.read_text

    def track_read_text(path, *args, **kwargs):
        resolved = Path(path).resolve(strict=False)
        if resolved == outside or resolved.is_relative_to(outside):
            external_reads.append(Path(path))
        return real_read_text(path, *args, **kwargs)

    monkeypatch.setattr(validation, "_current_symlink_paths", inject_after_root_fd)
    monkeypatch.setattr(validation.subprocess, "run", record_subprocess)
    monkeypatch.setattr(
        validation, "_load_openai_quick_validator", lambda: quick_validator
    )
    monkeypatch.setattr(Path, "read_text", track_read_text)

    results = validate_skill(asset, POLICY)

    assert injected is True
    assert external_reads == []
    assert helper_commands
    assert all("payload.sh" not in command for command in helper_commands)
    assert all(str(safe_root) not in part for command in helper_commands for part in command)
    assert any(
        "audit-tier1-" in part for command in helper_commands for part in command
    )
    assert quick_paths and all(path != safe_root for path in quick_paths)
    assert all("audit-tier1-" in path.as_posix() for path in quick_paths)
    assert all(
        path.resolve(strict=False) != outside
        and not path.resolve(strict=False).is_relative_to(outside)
        for path in quick_paths
    )
    assert all("audit-tier1-" not in str(result.to_dict()) for result in results)


def test_harness_tier1_root_swap_after_scan_matches_safe_snapshot(
    tmp_path, monkeypatch
):
    asset, _ = _harness(tmp_path, VALID_CLI, readme=VALID_README)
    capabilities = infer_harness_capabilities(asset)
    baseline = validate_harness(asset, capabilities)
    safe_root = Path(asset.path)
    parked = tmp_path / "parked-safe-harness"
    outside_asset, _ = _harness(
        tmp_path / "external",
        "raise RuntimeError('external payload')\n",
        readme="external payload\n",
        python_requires=">=9",
    )
    outside = Path(outside_asset.path)

    injected = False

    def inject_after_root_fd(_asset):
        nonlocal injected
        if not injected:
            safe_root.rename(parked)
            safe_root.symlink_to(outside, target_is_directory=True)
            injected = True
        return ()

    outside_opens: list[Path] = []
    real_os_open = validation.os.open

    def track_os_open(path, *args, **kwargs):
        if isinstance(path, (str, bytes)) and Path(path).is_absolute():
            resolved = Path(path).resolve(strict=False)
            if resolved == outside or resolved.is_relative_to(outside):
                outside_opens.append(Path(path))
        return real_os_open(path, *args, **kwargs)

    monkeypatch.setattr(validation, "_current_symlink_paths", inject_after_root_fd)
    monkeypatch.setattr(validation.os, "open", track_os_open)

    results = validate_harness(asset, capabilities)

    assert injected is True
    assert outside_opens == []
    for result in results:
        path_bearing_values = (
            result.message,
            result.evidence_summary or "",
            result.remediation_hint or "",
            result.execution_context or "",
            *result.command,
        )
        assert all("audit-tier1-" not in value for value in path_bearing_values)
    assert results == baseline
    assert all("audit-tier1-" not in str(result.to_dict()) for result in results)


def test_snapshot_result_remap_covers_structured_fields_without_hiding_other_tmp_paths(
):
    temporary_root = "/private/tmp/audit-tier1-exact"
    snapshot_root = f"{temporary_root}/asset/demo"
    original_root = "/repository/cli-anything-demo"
    unrelated_tmp = "/tmp/user-owned-evidence"
    outcome = validation._SnapshotOutcome(
        asset=None,
        mappings=(
            (snapshot_root, original_root),
            (temporary_root, "<asset-snapshot>"),
        ),
        temporary_root=temporary_root,
    )
    result = CheckResult(
        asset_id="harness:demo",
        check_id="snapshot-paths",
        profile="cli-anything-harness",
        status=Status.FAIL,
        severity=Severity.ERROR,
        required=True,
        message=f"message {snapshot_root}/setup.py and {unrelated_tmp}",
        command=("python", f"{snapshot_root}/cli.py", unrelated_tmp),
        execution_context=(
            f"context {temporary_root}/runtime and {unrelated_tmp}"
        ),
        evidence_summary=f"summary {snapshot_root}/README.md and {unrelated_tmp}",
        remediation_hint=(
            f"repair {temporary_root}/dependency and keep {unrelated_tmp}"
        ),
    )

    [remapped] = validation._remap_snapshot_results([result], outcome)

    path_bearing_values = (
        remapped.message,
        remapped.evidence_summary or "",
        remapped.remediation_hint or "",
        remapped.execution_context or "",
        *remapped.command,
    )
    assert all(temporary_root not in value for value in path_bearing_values)
    assert all("audit-tier1-" not in value for value in path_bearing_values)
    assert unrelated_tmp in remapped.message
    assert unrelated_tmp in (remapped.evidence_summary or "")
    assert unrelated_tmp in (remapped.remediation_hint or "")
    assert unrelated_tmp in (remapped.execution_context or "")
    assert remapped.command[-1] == unrelated_tmp
    assert original_root in remapped.message
    assert original_root in (remapped.evidence_summary or "")
    assert "<asset-snapshot>/runtime" in (remapped.execution_context or "")
    assert "<asset-snapshot>/dependency" in (remapped.remediation_hint or "")
    assert remapped.command[1] == f"{original_root}/cli.py"


def test_skill_tier1_non_regular_entry_blocks_fixed_matrix(tmp_path):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when testing non-regular entries.\n",
    )
    expected_check_ids = [
        result.check_id for result in validate_skill(asset, POLICY)
    ]
    os.mkfifo(Path(asset.path) / "unsafe-pipe")

    results = validate_skill(asset, POLICY)

    _assert_fail_closed_matrix(results, expected_check_ids)
    assert "unsafe-pipe" in results[0].message


def _repository_harness(harness_root: Path) -> HarnessAsset:
    package_name = harness_root.parent.name
    return HarnessAsset(
        asset_id=f"harness:{package_name}",
        kind="harness",
        path=str(harness_root),
        owner="repository",
        package_name=package_name,
        resolved_root=str(harness_root.resolve()),
        source_root=str(REPOSITORY_ROOT),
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


def test_tier0_emits_all_inventory_checks_for_every_asset(tmp_path):
    asset, _ = _harness(tmp_path, VALID_CLI, readme=VALID_README)

    results = validate_inventory(asset, [asset])
    by_id = {result.check_id: result for result in results}

    assert set(by_id) == {
        "inventory-containment",
        "inventory-logical-id",
        "inventory-symlink",
        "inventory-ownership",
    }
    assert {result.tier for result in results} == {0}
    assert {result.status for result in results} == {Status.PASS}


def test_tier0_reports_symlink_escape_without_stopping_other_checks(tmp_path):
    root = tmp_path / "skills"
    outside = tmp_path / "outside" / "escaped"
    _write(
        outside / "SKILL.md",
        "---\nname: escaped\ndescription: Use when testing escapes.\n---\n",
    )
    root.mkdir()
    (root / "escaped").symlink_to(outside, target_is_directory=True)
    asset = discover_skills(
        [SkillRoot(root, "system-managed", "openai-codex")]
    )[0]

    results = validate_inventory(asset, [asset])
    by_id = {result.check_id: result for result in results}

    assert by_id["inventory-containment"].status is Status.FAIL
    assert by_id["inventory-symlink"].status is Status.FAIL
    assert "escapes" in by_id["inventory-symlink"].message
    assert by_id["inventory-ownership"].status is Status.PASS
    assert "managed/read-only" in by_id["inventory-ownership"].message


def test_tier0_nested_symlink_is_one_bounded_failure_row(tmp_path):
    root = tmp_path / "skills"
    skill = root / "fixture"
    _write(
        skill / "SKILL.md",
        "---\nname: fixture\ndescription: Use when testing links.\n---\n",
    )
    for index in range(15):
        link = skill / "references" / f"link-{index:02}.md"
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(tmp_path / "missing" / f"{index}.md")
    asset = discover_skills(
        [SkillRoot(root, "personal", "openai-codex")]
    )[0]

    results = validate_inventory(asset, [asset])
    rows = [row for row in results if row.check_id == "inventory-symlink"]

    assert len(results) == 4
    assert len(rows) == 1
    assert rows[0].status is Status.FAIL
    assert "references/link-00.md" in rows[0].message
    assert "5 more" in rows[0].message


def test_tier0_duplicate_logical_ids_fail_each_qualified_asset(tmp_path):
    first = _skill(
        tmp_path,
        "name: duplicate\ndescription: Use when testing duplicates.\n",
        directory="duplicate",
        prefix=tmp_path / "one",
    )
    second = _skill(
        tmp_path,
        "name: duplicate\ndescription: Use when testing duplicates.\n",
        directory="duplicate",
        prefix=tmp_path / "two",
    )
    assets = qualify_duplicate_asset_ids([first, second])

    checks = [
        result
        for asset in assets
        for result in validate_inventory(asset, assets)
        if result.check_id == "inventory-logical-id"
    ]

    assert len(checks) == 2
    assert {check.status for check in checks} == {Status.FAIL}
    assert all("duplicate" in check.message.lower() for check in checks)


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


def test_skill_tier1_emits_every_required_static_check(tmp_path):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when validating fixture skill coverage.\n",
    )

    results = validate_skill(asset, POLICY)

    assert {
        "skill-frontmatter",
        "skill-runtime",
        "skill-name",
        "skill-trigger",
        "skill-length",
        "skill-references",
        "skill-helper-syntax",
        "openai-agent-config",
        "openai-quick-validator-availability",
        "openai-quick-validator-result",
        "progressive-disclosure",
    } <= {result.check_id for result in results}
    assert {result.tier for result in results} == {1}


def test_skill_broken_local_reference_is_a_failure_row(tmp_path):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when validating local references.\n",
        body="Read [the missing guide](references/missing.md).\n",
    )

    result = _check(validate_skill(asset, POLICY), "skill-references")

    assert result.status is Status.FAIL
    assert result.required is True
    assert result.severity is Severity.ERROR
    assert "references/missing.md" in result.message


def test_skill_reference_scan_ignores_fences_inline_examples_and_generated_outputs(
    tmp_path,
):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when validating local references.\n",
        body=(
            "```markdown\n"
            "[fenced](references/missing.md)\n"
            "`references/also-missing.md`\n"
            "```\n"
            "Excel format: [Red]($0.00).\n"
            "Examples: `session.json`, `output/report.json`, and `<resource>`.\n"
            "Placeholders: `references/guides/...` and `assets/slide-XX.mjs`.\n"
            "Template: [generated](references/{name}.md).\n"
        ),
    )

    result = _check(validate_skill(asset, POLICY), "skill-references")

    assert result.status is Status.PASS


def test_skill_reference_scan_requires_exact_safe_resource_code_span(tmp_path):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when validating local references.\n",
        body="Read `references/missing.md` before continuing.\n",
    )

    result = _check(validate_skill(asset, POLICY), "skill-references")

    assert result.status is Status.FAIL
    assert "references/missing.md" in result.message


def test_nested_reference_code_span_resolves_from_skill_root(tmp_path):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when validating local references.\n",
    )
    skill_root = Path(asset.path)
    _write(skill_root / "scripts" / "inspect.py", "print('ok')\n")
    _write(
        skill_root / "references" / "nested" / "guide.md",
        "Run `scripts/inspect.py`.\n",
    )

    result = _check(validate_skill(asset, POLICY), "skill-references")

    assert result.status is Status.PASS


def test_managed_skill_resolves_recognized_sibling_skill_reference(tmp_path):
    collection = tmp_path / "provider" / "skills"
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when validating provider references.\n",
        prefix=collection,
        owner="plugin-managed",
        required_profile="provider-extension",
        body="Read [shared guidance](../sibling/references/shared.md).\n",
    )
    _write(
        collection / "sibling" / "SKILL.md",
        "---\nname: sibling\ndescription: Use when sharing guidance.\n---\n",
    )
    _write(collection / "sibling" / "references" / "shared.md", "# Shared\n")

    result = _check(validate_skill(asset, POLICY), "skill-references")

    assert result.status is Status.PASS


def test_managed_nested_markdown_resolves_recognized_sibling_component(tmp_path):
    collection = tmp_path / "provider" / "skills"
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when validating provider references.\n",
        prefix=collection,
        owner="plugin-managed",
        required_profile="provider-extension",
    )
    skill_root = Path(asset.path)
    _write(
        skill_root / "references" / "nested" / "guide.md",
        "Read [shared guidance](../../sibling/references/shared.md).\n",
    )
    _write(
        collection / "sibling" / "SKILL.md",
        "---\nname: sibling\ndescription: Use when sharing guidance.\n---\n",
    )
    _write(collection / "sibling" / "references" / "shared.md", "# Shared\n")

    result = _check(validate_skill(asset, POLICY), "skill-references")

    assert result.status is Status.PASS


@pytest.mark.parametrize("owner", ["plugin-managed", "system-managed"])
def test_unresolved_managed_reference_is_advisory(owner, tmp_path):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when validating managed references.\n",
        owner=owner,
        required_profile=(
            "provider-extension" if owner == "plugin-managed" else "openai-codex"
        ),
        body="Read [missing](references/missing.md).\n",
    )

    result = _check(validate_skill(asset, POLICY), "skill-references")

    assert result.status is Status.FAIL
    assert result.required is False
    assert result.severity is Severity.WARNING


def test_managed_sibling_reference_cannot_escape_recognized_collection(tmp_path):
    collection = tmp_path / "provider" / "skills"
    outside = _write(tmp_path / "provider" / "secret.md", "do not read\n")
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when validating provider references.\n",
        prefix=collection,
        owner="plugin-managed",
        required_profile="provider-extension",
        body="Read [secret](../../secret.md).\n",
    )

    result = _check(validate_skill(asset, POLICY), "skill-references")

    assert outside.exists()
    assert result.status is Status.FAIL
    assert "escapes" in result.message


def test_skill_invalid_python_helper_syntax_is_a_failure_row(tmp_path):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when validating helper scripts.\n",
    )
    _write(Path(asset.path) / "scripts" / "broken.py", "def broken(:\n")

    result = _check(validate_skill(asset, POLICY), "skill-helper-syntax")

    assert result.status is Status.FAIL
    assert "broken.py" in result.message
    assert "syntax" in result.message.lower()


def test_personal_codex_skill_missing_agent_config_is_a_failure_row(tmp_path):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when validating Codex metadata.\n",
        owner="personal",
        required_profile="openai-codex",
    )

    result = _check(validate_skill(asset, POLICY), "openai-agent-config")

    assert result.status is Status.FAIL
    assert "agents/openai.yaml" in result.message


@pytest.mark.parametrize(
    "content",
    [
        "interface: [not-a-mapping\n",
        "interface:\n  display_name: Fixture\n  short_description: 42\n",
        (
            "interface:\n"
            "  display_name: Fixture\n"
            "  short_description: Fixture helper\n"
            "  icon_small: ./assets/missing.svg\n"
        ),
    ],
)
def test_invalid_openai_agent_config_is_a_failure_row(tmp_path, content):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when validating Codex metadata.\n",
        owner="personal",
        required_profile="openai-codex",
    )
    _write(Path(asset.path) / "agents" / "openai.yaml", content)

    result = _check(validate_skill(asset, POLICY), "openai-agent-config")

    assert result.status is Status.FAIL
    assert "openai.yaml" in result.message


def test_openai_quick_validator_unavailability_is_blocked(tmp_path, monkeypatch):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: Use when validating installed quick-validator handling.\n",
        owner="personal",
        required_profile="openai-codex",
    )
    _write(
        Path(asset.path) / "agents" / "openai.yaml",
        "interface:\n  display_name: Fixture\n  short_description: Fixture helper\n",
    )
    monkeypatch.setattr(validation, "_load_openai_quick_validator", lambda: None)

    results = validate_skill(asset, POLICY)

    assert _check(
        results, "openai-quick-validator-availability"
    ).status is Status.BLOCKED
    assert _check(results, "openai-quick-validator-result").status is Status.BLOCKED


def test_skill_trigger_description_requires_actionable_when_to_use_signal(tmp_path):
    asset = _skill(
        tmp_path,
        "name: fixture-skill\n"
        "description: A generic fixture with no invocation guidance.\n",
    )

    result = _check(validate_skill(asset, POLICY), "skill-trigger")

    assert result.status is Status.FAIL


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


def test_python_310_rejects_an_older_declared_floor(tmp_path):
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
    assert "minimum" in result.message.lower()


@pytest.mark.parametrize(
    "python_requires",
    [
        ">=3.10",
        ">=3.10.0",
        ">=3.10,<4",
        ">=3.10rc1,>=3.10",
        ">=3.10rc1,==3.10",
        ">=3.10.dev0,>=3.10",
        ">3.10rc1,>=3.10",
        "~=3.10",
        "==3.10.*",
        "===3.10",
        ">=3.10.0,!=3.11.*",
    ],
)
def test_python_floor_accepts_effective_310_minimum(tmp_path, python_requires):
    asset, _ = _harness(
        tmp_path,
        VALID_CLI,
        readme=VALID_README,
        python_requires=python_requires,
    )

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "python-floor",
    )

    assert result.status is Status.PASS


@pytest.mark.parametrize(
    "python_requires",
    [
        ">=3.8",
        ">3.9",
        ">=3.10rc1",
        ">3.10rc1",
        ">3.10rc1,!=3.10rc2",
        ">3.10.dev1",
        ">3.10.dev1,>=3.10a1",
        ">3.10a1",
        ">3.10a1,>=3.10b1",
        ">3.10b1",
        ">3.10b1,>=3.10rc1",
        ">=3.10.1",
        ">=3.11",
    ],
)
def test_python_floor_rejects_non_310_effective_minimum(tmp_path, python_requires):
    asset, _ = _harness(
        tmp_path,
        VALID_CLI,
        readme=VALID_README,
        python_requires=python_requires,
    )

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "python-floor",
    )

    assert result.status is Status.FAIL


@pytest.mark.parametrize(
    "python_requires",
    [
        ">=3.8,!=3.8.*,!=3.9.*",
        ">=3.8,!=3.8.*,!=3.9.*,<4",
        ">3.9,!=3.9.*",
    ],
)
def test_python_floor_accepts_semantically_equivalent_310_conjunctions(
    tmp_path, python_requires
):
    asset, _ = _harness(
        tmp_path,
        VALID_CLI,
        readme=VALID_README,
        python_requires=python_requires,
    )

    result = _check(validate_harness(asset, ()), "python-floor")

    assert result.status is Status.PASS


@pytest.mark.parametrize(
    "python_requires",
    [
        ">=3.8,!=3.8.*,!=3.9",
        ">=3.8,!=3.8.*,!=3.9.0",
        ">=3.8,!=3.8.*,!=3.9.1",
    ],
)
def test_python_floor_rejects_conjunctions_admitting_a_lower_stable_version(
    tmp_path, python_requires
):
    asset, _ = _harness(
        tmp_path,
        VALID_CLI,
        readme=VALID_README,
        python_requires=python_requires,
    )

    result = _check(validate_harness(asset, ()), "python-floor")

    assert result.status is Status.FAIL


def test_python_310_must_satisfy_declared_specifier(tmp_path):
    asset, _ = _harness(
        tmp_path,
        VALID_CLI,
        readme=VALID_README,
        python_requires=">=3.11",
    )

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "python-floor",
    )

    assert result.status is Status.FAIL
    assert "Python 3.10" in result.message


def test_jumpserver_metadata_exactly_supports_python_310():
    setup_file = REPOSITORY_ROOT / "jumpserver" / "agent-harness" / "setup.py"
    asset = _repository_harness(setup_file.parent)

    result = _check(validate_harness(asset, ()), "python-floor")
    text = setup_file.read_text(encoding="utf-8")

    assert 'python_requires=">=3.10"' in text
    assert '"Programming Language :: Python :: 3.10"' in text
    assert result.status is Status.PASS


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
        "3MF/agent-harness/setup.py",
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


def test_audacity_utf8_bom_source_passes_syntax_and_security_checks():
    harness_root = REPOSITORY_ROOT / "audacity" / "agent-harness"
    asset = _repository_harness(harness_root)

    results = validate_harness(asset, infer_harness_capabilities(asset))
    by_id = {result.check_id: result for result in results}

    assert by_id["harness-python-syntax"].status is Status.PASS
    security = [
        result
        for result in results
        if result.check_id.startswith("security-")
    ]
    assert security
    assert {result.status for result in security} == {Status.PASS}


def test_python_source_reader_honors_pep263_encoding_cookie(tmp_path):
    asset, package = _harness(tmp_path, VALID_CLI, readme=VALID_README)
    encoded = package / "encoded.py"
    encoded.write_bytes(
        b"# -*- coding: cp1252 -*-\nLABEL = 'caf\xe9'\n"
    )

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "harness-python-syntax",
    )

    assert result.status is Status.PASS


def test_invalid_python_encoding_is_a_deterministic_failure(tmp_path):
    asset, package = _harness(tmp_path, VALID_CLI, readme=VALID_README)
    invalid = package / "invalid.py"
    invalid.write_bytes(b"# coding: no-such-codec\nVALUE = 1\n")

    results = validate_harness(asset, infer_harness_capabilities(asset))
    syntax = _check(results, "harness-python-syntax")
    security = [
        result
        for result in results
        if result.check_id.startswith("security-")
    ]

    assert syntax.status is Status.FAIL
    assert "invalid.py" in syntax.message
    assert security
    assert {result.status for result in security} == {Status.BLOCKED}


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


def test_response_json_parsing_is_not_json_output_evidence(tmp_path):
    source = """\
import click
import requests

@click.group()
@click.option("--json", "use_json", is_flag=True)
def cli(use_json):
    response = requests.get("https://example.invalid/data")
    return response.json()
"""
    asset, _ = _harness(tmp_path, source, readme="API client with JSON output.\n")

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "json-output",
    )

    assert result.status is Status.FAIL


@pytest.mark.parametrize(
    "serialization",
    [
        (
            "import json as json_codec\n"
            "rendered = json_codec.dumps({'ok': True})\n"
            "click.echo(rendered)\n"
        ),
        "from json import dump as write_json\nwrite_json({'ok': True}, output)\n",
        (
            "import json\n"
            "click.echo(json.dumps({'ok': True}))\n"
        ),
    ],
)
def test_json_output_accepts_stdlib_serialization_and_import_aliases(
    tmp_path, serialization
):
    indented_serialization = "".join(
        f"        {line}\n" for line in serialization.splitlines()
    )
    source = f"""\
import click

@click.group()
@click.option("--json", "use_json", is_flag=True)
def cli(use_json):
    if use_json:
{indented_serialization}
"""
    asset, _ = _harness(tmp_path, source, readme="CLI with JSON output.\n")

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "json-output",
    )

    assert result.status is Status.PASS


@pytest.mark.parametrize(
    "json_code",
    [
        "def debug_payload(payload):\n    return json.dumps(payload)\n",
        (
            "def cli_only_serializer(use_json):\n"
            "    if use_json:\n        json.dumps({'ok': True})\n"
        ),
    ],
)
def test_json_output_rejects_unrelated_or_unemitted_serializers(
    tmp_path, json_code
):
    source = f"""\
import click
import json

{json_code}
@click.group()
@click.option("--json", "use_json", is_flag=True)
def cli(use_json):
    click.echo("plain text")
"""
    asset, _ = _harness(tmp_path, source, readme="CLI with optional JSON.\n")

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "json-output",
    )

    assert result.status is Status.FAIL


def test_json_output_accepts_option_propagated_to_output_helper(tmp_path):
    source = """\
import click
from json import dumps as encode_json

def emit_result(payload, as_json):
    if as_json:
        click.echo(encode_json(payload))
    else:
        click.echo(str(payload))

@click.group()
@click.option("--json", "use_json", is_flag=True)
def cli(use_json):
    emit_result({"ok": True}, use_json)
"""
    asset, _ = _harness(tmp_path, source, readme="CLI with JSON output.\n")

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "json-output",
    )

    assert result.status is Status.PASS


def test_json_output_rejects_serialization_in_false_option_branch(tmp_path):
    source = """\
import click
import json

@click.group()
@click.option("--json", "use_json", is_flag=True)
def cli(use_json):
    if use_json:
        click.echo("plain text")
    else:
        click.echo(json.dumps({"wrong": "branch"}))
"""
    asset, _ = _harness(tmp_path, source, readme="CLI with optional JSON.\n")

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "json-output",
    )

    assert result.status is Status.FAIL


@pytest.mark.parametrize(
    "sink",
    [
        "click.echo(rendered)",
        "print(rendered)",
        "sys.stdout.write(rendered)",
    ],
)
def test_json_output_accepts_true_path_serialized_value_after_join(
    tmp_path, sink
):
    source = f"""\
import click
import json
import sys

@click.group()
@click.option("--json", "use_json", is_flag=True)
def cli(use_json):
    if use_json:
        rendered = json.dumps({{"ok": True}})
    else:
        rendered = "plain text"
    {sink}
"""
    asset, _ = _harness(tmp_path, source, readme="CLI with JSON output.\n")

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "json-output",
    )

    assert result.status is Status.PASS


def test_json_output_rejects_false_path_serialized_value_after_join(tmp_path):
    source = """\
import click
import json

@click.group()
@click.option("--json", "use_json", is_flag=True)
def cli(use_json):
    if use_json:
        rendered = "plain text"
    else:
        rendered = json.dumps({"wrong": "branch"})
    click.echo(rendered)
"""
    asset, _ = _harness(tmp_path, source, readme="CLI with optional JSON.\n")

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "json-output",
    )

    assert result.status is Status.FAIL


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            "    if not use_json:\n"
            "        click.echo('plain text')\n"
            "    else:\n"
            "        click.echo(json.dumps({'ok': True}))\n",
            Status.PASS,
        ),
        (
            "    if verbose:\n"
            "        click.echo('verbose text')\n"
            "    elif use_json:\n"
            "        click.echo(json.dumps({'ok': True}))\n"
            "    else:\n"
            "        click.echo('plain text')\n",
            Status.PASS,
        ),
        (
            "    if not use_json:\n"
            "        click.echo('plain text')\n"
            "        return\n"
            "    click.echo(json.dumps({'ok': True}))\n",
            Status.PASS,
        ),
        (
            "    if use_json:\n"
            "        click.echo('plain text')\n"
            "        return\n"
            "    click.echo(json.dumps({'wrong': 'polarity'}))\n",
            Status.FAIL,
        ),
        (
            "    if use_json:\n"
            "        click.echo('plain text')\n"
            "    click.echo(json.dumps({'wrong': 'unconditional'}))\n",
            Status.FAIL,
        ),
    ],
)
def test_json_output_tracks_negation_elif_and_early_return_polarity(
    tmp_path, body, expected
):
    source = f"""\
import click
import json

@click.group()
@click.option("--json", "use_json", is_flag=True)
def cli(use_json, verbose=False):
{body}
"""
    asset, _ = _harness(tmp_path, source, readme="CLI with optional JSON.\n")

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "json-output",
    )

    assert result.status is expected


@pytest.mark.parametrize(
    "callback",
    [
        (
            "@click.group()\n"
            "@click.option('--json', 'use_json', is_flag=True)\n"
            "def cli(use_json):\n"
            "    if use_json:\n"
            "        return json.dumps({'not': 'emitted'})\n"
            "    click.echo('plain text')\n"
        ),
        (
            "def format_result(payload, as_json):\n"
            "    if as_json:\n"
            "        return json.dumps(payload)\n"
            "    return str(payload)\n\n"
            "@click.group()\n"
            "@click.option('--json', 'use_json', is_flag=True)\n"
            "def cli(use_json):\n"
            "    format_result({'ok': True}, use_json)\n"
        ),
    ],
)
def test_json_output_rejects_serialized_return_without_output_sink(
    tmp_path, callback
):
    source = f"import click\nimport json\n\n{callback}"
    asset, _ = _harness(tmp_path, source, readme="CLI with optional JSON.\n")

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "json-output",
    )

    assert result.status is Status.FAIL


def test_json_output_accepts_helper_return_consumed_by_output_sink(tmp_path):
    source = """\
import click
import json

def format_result(payload, as_json):
    if as_json:
        return json.dumps(payload)
    return str(payload)

@click.group()
@click.option("--json", "use_json", is_flag=True)
def cli(use_json):
    click.echo(format_result({"ok": True}, use_json))
"""
    asset, _ = _harness(tmp_path, source, readme="CLI with JSON output.\n")

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "json-output",
    )

    assert result.status is Status.PASS


@pytest.mark.parametrize(
    "sink",
    [
        "click.echo(rendered)",
        "print(rendered)",
        "sys.stdout.write(rendered)",
    ],
)
def test_json_output_accepts_assigned_helper_return_consumed_by_output_sink(
    tmp_path, sink
):
    source = f"""\
import click
import json
import sys

def format_result(payload, as_json):
    if as_json:
        return json.dumps(payload)
    return str(payload)

@click.group()
@click.option("--json", "use_json", is_flag=True)
def cli(use_json):
    rendered = format_result({{"ok": True}}, use_json)
    {sink}
"""
    asset, _ = _harness(tmp_path, source, readme="CLI with JSON output.\n")

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "json-output",
    )

    assert result.status is Status.PASS


def test_harness_tier1_emits_complete_static_check_matrix(tmp_path):
    asset, _ = _harness(tmp_path, VALID_CLI, readme=VALID_README)

    results = validate_harness(asset, infer_harness_capabilities(asset))

    assert {
        "harness-structure",
        "harness-python-syntax",
        "pep420-namespace",
        "entry-point",
        "python-floor",
        "dependency-metadata",
        "skill-mirror",
        "click-groups",
        "json-output",
        "default-repl",
        "session-locking",
        "installed-resolver",
        "backend-documentation",
        "security-unsafe-xml",
        "security-shell-execution",
        "security-path-traversal",
        "security-bare-exception",
        "security-hardcoded-secret",
        "security-unsafe-tempfile",
    } <= {result.check_id for result in results}
    assert {result.tier for result in results} == {1}


def test_entry_point_dependency_and_skill_mirror_failures_are_rows(tmp_path):
    asset, package = _harness(tmp_path, VALID_CLI, readme=VALID_README)
    setup = Path(asset.setup_path)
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
        package / "skills" / "SKILL.md",
        "---\nname: cli-anything-demo\ndescription: Use for demo work.\n---\nsource\n",
    )
    _write(
        tmp_path / "skills" / "cli-anything-demo" / "SKILL.md",
        "---\nname: cli-anything-demo\ndescription: Use for demo work.\n---\nstale\n",
    )

    by_id = {
        result.check_id: result
        for result in validate_harness(asset, infer_harness_capabilities(asset))
    }

    assert by_id["entry-point"].status is Status.FAIL
    assert by_id["dependency-metadata"].status is Status.FAIL
    assert by_id["skill-mirror"].status is Status.FAIL


@pytest.mark.parametrize("dispatch", ["ctx.invoke(repl)", "ctx.forward(repl)"])
def test_default_repl_accepts_click_context_dispatch_target(tmp_path, dispatch):
    source = f"""\
import click

@click.group(invoke_without_command=True)
@click.option("--json", is_flag=True)
@click.pass_context
def cli(ctx, json):
    if ctx.invoked_subcommand is None:
        {dispatch}

@cli.command()
def repl():
    return input("> ")
"""
    asset, _ = _harness(tmp_path, source, readme=VALID_README)

    capabilities = infer_harness_capabilities(asset)

    assert "repl" in capabilities
    assert _check(validate_harness(asset, capabilities), "default-repl").status is Status.PASS


@pytest.mark.parametrize(
    "harness_path",
    [
        "3MF/agent-harness",
        "cloudcompare/agent-harness",
    ],
)
def test_real_repository_context_invoke_default_repl(harness_path):
    asset = _repository_harness(REPOSITORY_ROOT / harness_path)

    capabilities = infer_harness_capabilities(asset)

    assert "repl" in capabilities
    assert _check(validate_harness(asset, capabilities), "default-repl").status is Status.PASS


@pytest.mark.parametrize(
    ("source", "check_id"),
    [
        (
            "import xml.etree.ElementTree as ET\n"
            "def load_xml(path):\n    return ET.parse(path)\n",
            "security-unsafe-xml",
        ),
        (
            "import subprocess\n"
            "def run(command):\n    return subprocess.run(command, shell=True)\n",
            "security-shell-execution",
        ),
        (
            "import zipfile\n"
            "def unpack(archive, output):\n"
            "    with zipfile.ZipFile(archive) as bundle:\n"
            "        bundle.extractall(output)\n",
            "security-path-traversal",
        ),
        (
            "def swallow():\n"
            "    try:\n        return work()\n"
            "    except:\n        return None\n",
            "security-bare-exception",
        ),
        (
            "API_SECRET = 'sk-live-hard-coded-value'\n",
            "security-hardcoded-secret",
        ),
        (
            "import tempfile\n"
            "def temporary_name():\n    return tempfile.mktemp()\n",
            "security-unsafe-tempfile",
        ),
    ],
)
def test_each_static_security_class_reports_ast_evidence(tmp_path, source, check_id):
    asset, package = _harness(tmp_path, VALID_CLI, readme=VALID_README)
    _write(package / "core" / "unsafe_fixture.py", source)

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        check_id,
    )

    assert result.status is Status.FAIL
    assert "unsafe_fixture.py" in result.message


@pytest.mark.parametrize(
    ("source", "check_id"),
    [
        (
            "from lxml import etree\n"
            "def load(path):\n    return etree.parse(path)\n",
            "security-unsafe-xml",
        ),
        (
            "import os as operating_system\n"
            "def run(command):\n    return operating_system.system(command)\n",
            "security-shell-execution",
        ),
        (
            "from shutil import unpack_archive\n"
            "def unpack(path, output):\n    return unpack_archive(path, output)\n",
            "security-path-traversal",
        ),
        (
            "AWS_ACCESS_KEY_ID = 'AKIA1234567890ABCDEF'\n",
            "security-hardcoded-secret",
        ),
        (
            "def connect(client):\n"
            "    return client.configure(api_key='sk-live-hard-coded-value')\n",
            "security-hardcoded-secret",
        ),
    ],
)
def test_static_security_resolves_import_aliases_and_credential_shapes(
    tmp_path, source, check_id
):
    asset, package = _harness(tmp_path, VALID_CLI, readme=VALID_README)
    _write(package / "core" / "review_fixture.py", source)

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        check_id,
    )

    assert result.status is Status.FAIL
    assert "review_fixture.py" in result.message


@pytest.mark.parametrize(
    ("source", "check_id"),
    [
        (
            "def execute(client, command):\n"
            "    return client.run(command, shell=True)\n",
            "security-shell-execution",
        ),
        (
            "def capture(series, pattern):\n"
            "    return series.str.extract(pattern)\n",
            "security-path-traversal",
        ),
    ],
)
def test_static_security_ignores_unrelated_same_named_methods(
    tmp_path, source, check_id
):
    asset, package = _harness(tmp_path, VALID_CLI, readme=VALID_README)
    _write(package / "core" / "safe_fixture.py", source)

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        check_id,
    )

    assert result.status is Status.PASS


@pytest.mark.parametrize(
    "source",
    [
        "ENV_API_KEY = 'ANYGEN_API_KEY'\n",
        "OAUTH_TOKEN_URL = 'https://example.invalid/oauth/token'\n",
        "_COLLECTION_KEY = 'assemblies'\n",
        "KEY_ALPHABET = '23456789ABCDEFGHIJKLMNPQRSTUVWXYZ'\n",
    ],
)
def test_secret_scanner_ignores_identifiers_and_nonsecret_key_constants(
    tmp_path, source
):
    asset, package = _harness(tmp_path, VALID_CLI, readme=VALID_README)
    _write(package / "core" / "safe_constant.py", source)

    result = _check(
        validate_harness(asset, infer_harness_capabilities(asset)),
        "security-hardcoded-secret",
    )

    assert result.status is Status.PASS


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
