import json
import re
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

import audit_assets
from generate_audit_remediation import main as remediation_main
from auditlib.backend_policy import (
    AUDIT_CONTROLLER_CODE,
    BackendProbeDefinition,
    validate_backend_policy,
)
from auditlib.discovery import HarnessAsset, SkillAsset
from auditlib.execution import MAX_OUTPUT_BYTES
from auditlib.models import (
    Asset,
    AuditReport,
    CheckResult,
    OutcomeCategory,
    Severity,
    Status,
)
from auditlib.remediation import (
    EVIDENCE_LIMIT,
    RemediationError,
    build_remediation_manifest,
    render_remediation_json,
    render_remediation_markdown,
)
from auditlib.validation import validate_harness


ASSETS = (
    Asset("harness:repo", "harness", "/repo/demo", "repository"),
    Asset("skill:personal", "skill", "/codex/skills/personal", "personal"),
    Asset("skill:plugin", "skill", "/codex/plugins/plugin", "plugin-managed"),
    Asset("skill:system", "skill", "/codex/skills/.system/system", "system-managed"),
)


def _write_regular(path: Path, content: str = "fixture\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _filesystem_harness(tmp_path: Path) -> tuple[HarnessAsset, dict[str, Path]]:
    source_root = tmp_path / "source"
    harness_root = source_root / "demo" / "agent-harness"
    paths = {
        "setup": _write_regular(
            harness_root / "setup.py",
            (
                "from setuptools import setup\n"
                "setup(name='cli-anything-demo', version='0.1.0', "
                "python_requires='>=3.10,<4', install_requires=['click'], "
                "entry_points={'console_scripts': "
                "['cli-anything-demo=cli_anything.demo.cli:cli']})\n"
            ),
        ),
        "cli": _write_regular(
            harness_root / "cli_anything" / "demo" / "cli.py",
            "import click\n@click.group()\ndef cli():\n    pass\n",
        ),
        "state": _write_regular(
            harness_root / "cli_anything" / "demo" / "core" / "state.py",
            "def load_state():\n    return {}\n",
        ),
        "test": _write_regular(
            harness_root
            / "cli_anything"
            / "demo"
            / "tests"
            / "test_core.py",
            "def test_placeholder():\n    assert True\n",
        ),
        "readme": _write_regular(
            harness_root / "README.md",
            "# Demo harness\n",
        ),
        "canonical_skill": _write_regular(
            source_root / "skills" / "cli-anything-demo" / "SKILL.md",
            "---\nname: cli-anything-demo\ndescription: Use for demo work.\n---\n",
        ),
        "packaged_skill": _write_regular(
            harness_root
            / "cli_anything"
            / "demo"
            / "skills"
            / "SKILL.md",
            "---\nname: cli-anything-demo\ndescription: Use for demo work.\n---\n",
        ),
    }
    asset = HarnessAsset(
        "harness:demo",
        "harness",
        str(harness_root),
        "repository",
        package_name="demo",
        source_root=str(source_root),
        setup_path=str(paths["setup"]),
        test_files=(str(paths["test"]),),
        canonical_skill=str(paths["canonical_skill"]),
        packaged_skill=str(paths["packaged_skill"]),
        backend_type="python-module",
    )
    return asset, paths


def _check(
    asset_id: str,
    check_id: str,
    status: Status,
    severity: Severity,
    required: bool,
    *,
    owner: str,
    outcome: OutcomeCategory | None = None,
    evidence: str | None = None,
) -> CheckResult:
    return CheckResult(
        asset_id,
        check_id,
        "fixture-profile",
        status,
        severity,
        required,
        f"{check_id}: {status.value}",
        command=("python", "-m", "pytest", f"tests/{check_id}.py"),
        execution_context="sandboxed",
        tier=3,
        outcome=outcome,
        owner=owner,
        duration_seconds=0.25,
        evidence_method="subprocess",
        evidence_summary=evidence or f"evidence for {check_id}",
        remediation_hint=f"Remediate {check_id} and rerun its proof command.",
    )


def _checks() -> tuple[CheckResult, ...]:
    long_temp_evidence = (
        "/private/var/tmp/audit-assets-installed-random/venv " + "x" * 800
    )
    return (
        _check(
            "harness:repo",
            "offline-tests",
            Status.FAIL,
            Severity.ERROR,
            True,
            owner="repository",
            outcome=OutcomeCategory.EXECUTION_FAILURE,
            evidence=long_temp_evidence,
        ),
        _check(
            "harness:repo",
            "installed-help",
            Status.PASS,
            Severity.INFO,
            True,
            owner="repository",
            outcome=OutcomeCategory.SUCCESS,
        ),
        _check(
            "harness:repo",
            "optional-warning",
            Status.FAIL,
            Severity.WARNING,
            False,
            owner="repository",
            outcome=OutcomeCategory.EXECUTION_FAILURE,
        ),
        _check(
            "skill:personal",
            "backend-probe",
            Status.BLOCKED,
            Severity.WARNING,
            False,
            owner="personal",
            outcome=OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE,
        ),
        _check(
            "skill:plugin",
            "provider-schema",
            Status.FAIL,
            Severity.ERROR,
            True,
            owner="plugin-managed",
            outcome=OutcomeCategory.EXECUTION_FAILURE,
        ),
        _check(
            "skill:system",
            "backend-probe",
            Status.BLOCKED,
            Severity.WARNING,
            True,
            owner="system-managed",
            outcome=OutcomeCategory.POLICY_BLOCKED,
        ),
    )


def _report(*, reverse: bool = False) -> AuditReport:
    assets = list(ASSETS)
    checks = list(_checks())
    if reverse:
        assets.reverse()
        checks.reverse()
    return AuditReport(assets, checks)


def test_manifest_includes_required_failures_and_all_blockers_only():
    manifest = build_remediation_manifest(_report())

    records = manifest["records"]
    assert len(records) == 4
    assert {record["status"] for record in records} == {"FAIL", "BLOCKED"}
    assert {
        (record["asset_id"], record["check_id"])
        for record in records
    } == {
        ("harness:repo", "offline-tests"),
        ("skill:personal", "backend-probe"),
        ("skill:plugin", "provider-schema"),
        ("skill:system", "backend-probe"),
    }
    by_asset = {record["asset_id"]: record for record in records}
    assert by_asset["harness:repo"]["editable"] is True
    assert by_asset["skill:personal"]["editable"] is True
    assert by_asset["skill:plugin"]["editable"] is False
    assert by_asset["skill:system"]["editable"] is False
    assert by_asset["skill:plugin"]["actionability"] == "advisory"
    assert by_asset["skill:system"]["actionability"] == "advisory"
    assert by_asset["harness:repo"]["phase"] == "triage-required"
    assert by_asset["harness:repo"]["actionability"] == "triage"
    assert by_asset["skill:personal"]["phase"] == "blocked-prerequisites"
    assert by_asset["skill:plugin"]["phase"] == "managed-advisories"
    assert by_asset["harness:repo"]["implicated_files"] == []
    dependency = by_asset["skill:personal"]["required_external_dependency"]
    assert dependency["category"] == "missing-external-executable"
    assert dependency["evidence"] == "evidence for backend-probe"
    assert by_asset["harness:repo"]["required_external_dependency"] is None
    assert by_asset["harness:repo"]["proof"]["runnable"] is True
    assert len(by_asset["harness:repo"]["evidence_summary"]) <= EVIDENCE_LIMIT
    assert "<audit-temp>" in by_asset["harness:repo"]["evidence_summary"]
    assert "audit-assets-installed-" not in json.dumps(manifest)
    assert all(
        re.fullmatch(r"rem-[0-9a-f]{64}", record["record_id"])
        for record in records
    )
    assert len({record["record_id"] for record in records}) == len(records)


def test_manifest_and_phase_plans_are_byte_stable_under_input_permutation():
    first_json = render_remediation_json(_report())
    second_json = render_remediation_json(_report(reverse=True))
    first_markdown = render_remediation_markdown(_report())
    second_markdown = render_remediation_markdown(_report(reverse=True))

    assert first_json == second_json
    assert first_markdown == second_markdown
    assert "# Phase 2 Remediation Plans" in first_markdown
    assert "## P1 — Triage required" in first_markdown
    assert "## P1 — Blocked prerequisites" in first_markdown
    assert "## P2 — Managed advisories" in first_markdown
    assert "BLOCKED" in first_markdown
    assert "/repo/demo" in first_markdown
    assert "Required external dependency" in first_markdown
    assert "Proof command" in first_markdown
    assert "Status: PASS" not in first_markdown
    first_ids = [row["record_id"] for row in json.loads(first_json)["records"]]
    second_ids = [row["record_id"] for row in json.loads(second_json)["records"]]
    assert first_ids == second_ids


def test_reserved_global_blocker_is_separate_audit_infrastructure_advisory():
    global_check = CheckResult(
        "audit:installed-tier",
        "installed-build-backend-preflight",
        "installed",
        Status.BLOCKED,
        Severity.WARNING,
        True,
        "shared build-backend preflight blocked",
        tier=2,
        outcome=OutcomeCategory.MISSING_BUILD_BACKEND,
        owner="audit",
        duration_seconds=0.0,
        evidence_method="wheelhouse-preflight",
        evidence_summary="wheelhouse missing",
        remediation_hint="Provide the exact wheelhouse and rerun.",
    )
    report = AuditReport(ASSETS, (*_checks(), global_check))

    manifest = build_remediation_manifest(report)

    record = next(
        row for row in manifest["records"] if row["asset_id"] == "audit:installed-tier"
    )
    assert record["asset_kind"] == "audit-infrastructure"
    assert record["asset_path"] is None
    assert record["owner"] == "audit"
    assert record["editable"] is False
    assert record["actionability"] == "advisory"
    assert record["phase"] == "audit-infrastructure"
    assert record["status"] == "BLOCKED"
    markdown = render_remediation_markdown(report)
    assert "## P1 — Audit infrastructure" in markdown
    assert "installed-build-backend-preflight" in markdown


def test_cli_generates_byte_identical_manifest_and_plans_on_repeat(tmp_path):
    report_path = tmp_path / "aggregate.json"
    report_path.write_text(
        json.dumps(_report().to_dict(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    first_manifest = tmp_path / "first" / "manifest.json"
    first_markdown = tmp_path / "first" / "plans.md"
    second_manifest = tmp_path / "second" / "manifest.json"
    second_markdown = tmp_path / "second" / "plans.md"

    first_exit = remediation_main(
        [
            "--report",
            str(report_path),
            "--manifest-out",
            str(first_manifest),
            "--markdown-out",
            str(first_markdown),
        ]
    )
    second_exit = remediation_main(
        [
            "--report",
            str(report_path),
            "--manifest-out",
            str(second_manifest),
            "--markdown-out",
            str(second_markdown),
        ]
    )

    assert first_exit == second_exit == 0
    assert first_manifest.read_bytes() == second_manifest.read_bytes()
    assert first_markdown.read_bytes() == second_markdown.read_bytes()
    payload = json.loads(first_manifest.read_text(encoding="utf-8"))
    assert payload["summary"]["required_failures"] == 2
    assert payload["summary"]["blocked"] == 2


def test_cli_rejects_orphan_report_without_writing_outputs(tmp_path, capsys):
    report_path = tmp_path / "orphan.json"
    payload = _report().to_dict()
    payload["checks"][0]["asset_id"] = "harness:orphan"
    report_path.write_text(json.dumps(payload), encoding="utf-8")
    manifest_out = tmp_path / "manifest.json"
    markdown_out = tmp_path / "plans.md"

    exit_code = remediation_main(
        [
            "--report",
            str(report_path),
            "--manifest-out",
            str(manifest_out),
            "--markdown-out",
            str(markdown_out),
        ]
    )

    assert exit_code == 2
    assert "unknown asset_id" in capsys.readouterr().err
    assert not manifest_out.exists()
    assert not markdown_out.exists()


def test_manifest_marks_isolated_temp_command_as_template_not_runnable(tmp_path):
    finding = _checks()[0]
    asset_root = tmp_path / "repo" / "demo"
    test_file = _write_regular(asset_root / "tests" / "test_core.py")
    asset = Asset("harness:repo", "harness", str(asset_root), "repository")
    isolated = CheckResult(
        finding.asset_id,
        "installed-tests",
        "installed",
        finding.status,
        finding.severity,
        finding.required,
        finding.message,
        command=(
            "/private/var/tmp/audit-assets-installed-random/venv/bin/python",
            "-m",
            "pytest",
            str(test_file),
        ),
        execution_context=finding.execution_context,
        tier=finding.tier,
        outcome=finding.outcome,
        owner=finding.owner,
        duration_seconds=finding.duration_seconds,
        evidence_method=finding.evidence_method,
        evidence_summary=finding.evidence_summary,
        remediation_hint=finding.remediation_hint,
    )

    report = AuditReport((asset,), (isolated,))
    manifest = build_remediation_manifest(report)
    record = manifest["records"][0]

    assert record["proof"]["runnable"] is False
    assert record["proof"]["command"] is None
    assert record["proof"]["command_template"][0].startswith("<audit-temp>/")
    assert record["implicated_files"] == [str(test_file.resolve())]
    markdown = render_remediation_markdown(report)
    assert "Proof command template" in markdown
    assert "requires a recreated isolated audit environment" in markdown


def test_manifest_maps_static_evidence_locations_to_exact_harness_file(tmp_path):
    asset, _paths = _filesystem_harness(tmp_path)
    parser = _write_regular(
        Path(asset.path) / "cli_anything" / "demo" / "core" / "parser.py"
    )
    evidence = (
        "cli_anything/demo/core/parser.py:261 unsafe XML parser call "
        "xml.etree.ElementTree.fromstring; "
        "cli_anything/demo/core/parser.py:329 unsafe XML parser call "
        "xml.etree.ElementTree.fromstring"
    )
    finding = CheckResult(
        asset.asset_id,
        "security-unsafe-xml",
        "cli-anything-harness",
        Status.FAIL,
        Severity.ERROR,
        True,
        evidence,
        tier=1,
        owner="repository",
        evidence_summary=evidence,
    )

    record = build_remediation_manifest(AuditReport((asset,), (finding,)))[
        "records"
    ][0]

    assert record["implicated_files"] == [
        str(parser.resolve())
    ]
    assert "parser.py:261" in record["evidence_summary"]
    assert "parser.py:329" in record["evidence_summary"]


def test_manifest_rejects_traversal_and_outside_evidence_paths(tmp_path):
    asset_root = tmp_path / "repo" / "demo"
    setup_path = _write_regular(asset_root / "setup.py")
    _write_regular(tmp_path / "repo" / "sibling.py")
    asset = HarnessAsset(
        "harness:repo",
        "harness",
        str(asset_root),
        "repository",
        package_name="demo",
        source_root=str(asset_root),
        setup_path=str(setup_path),
    )
    evidence = (
        f"../outside.py:4 unsafe; {tmp_path / 'repo' / 'sibling.py'}:7 unsafe; "
        f"{asset_root}/../../escape.py:8 unsafe"
    )
    finding = CheckResult(
        asset.asset_id,
        "security-unsafe-xml",
        "cli-anything-harness",
        Status.FAIL,
        Severity.ERROR,
        True,
        evidence,
        command=(str(asset_root / ".." / "sibling.py"),),
        tier=1,
        owner="repository",
        evidence_summary=evidence,
    )

    record = build_remediation_manifest(AuditReport((asset,), (finding,)))[
        "records"
    ][0]

    assert record["implicated_files"] == []
    assert record["actionability"] == "triage"


def test_manifest_does_not_fallback_to_traversing_asset_path():
    asset = Asset(
        "harness:unsafe",
        "harness",
        "/repo/demo/../../outside",
        "repository",
    )
    finding = CheckResult(
        asset.asset_id,
        "unknown-static-check",
        "fixture-profile",
        Status.FAIL,
        Severity.ERROR,
        True,
        "no exact file evidence",
        tier=1,
        owner="repository",
    )

    record = build_remediation_manifest(AuditReport((asset,), (finding,)))[
        "records"
    ][0]

    assert record["implicated_files"] == []


@pytest.mark.parametrize(
    "check_id",
    ("python-floor", "entry-point", "dependency-metadata"),
)
def test_manifest_maps_setup_metadata_checks_to_setup_file(tmp_path, check_id):
    asset, paths = _filesystem_harness(tmp_path)
    finding = CheckResult(
        asset.asset_id,
        check_id,
        "cli-anything-harness",
        Status.FAIL,
        Severity.ERROR,
        True,
        "invalid static package metadata",
        tier=1,
        owner="repository",
    )

    record = build_remediation_manifest(AuditReport((asset,), (finding,)))[
        "records"
    ][0]

    assert record["implicated_files"] == [str(paths["setup"].resolve())]


def test_manifest_maps_skill_mirror_check_to_canonical_and_packaged_files(tmp_path):
    asset, paths = _filesystem_harness(tmp_path)
    finding = CheckResult(
        asset.asset_id,
        "skill-mirror",
        "cli-anything-harness",
        Status.FAIL,
        Severity.ERROR,
        True,
        "canonical skill is stale relative to packaged source",
        tier=1,
        owner="repository",
    )

    record = build_remediation_manifest(AuditReport((asset,), (finding,)))[
        "records"
    ][0]

    assert record["implicated_files"] == [
        str(paths["packaged_skill"].resolve()),
        str(paths["canonical_skill"].resolve()),
    ]


@pytest.mark.parametrize(
    "check_id",
    ("render-output-test", "offline-tests", "installed-tests"),
)
def test_manifest_maps_test_checks_to_discovered_test_files(tmp_path, check_id):
    asset, _paths = _filesystem_harness(tmp_path)
    finding = CheckResult(
        asset.asset_id,
        check_id,
        "offline" if check_id == "offline-tests" else "installed",
        Status.FAIL,
        Severity.ERROR,
        True,
        "test evidence is missing or failed",
        tier=3,
        owner="repository",
    )

    record = build_remediation_manifest(AuditReport((asset,), (finding,)))[
        "records"
    ][0]

    assert record["implicated_files"] == sorted(asset.test_files)


@pytest.mark.parametrize(
    "check_id",
    (
        "skill-frontmatter",
        "skill-runtime",
        "skill-name",
        "skill-trigger",
        "skill-length",
        "progressive-disclosure",
    ),
)
def test_manifest_maps_skill_metadata_checks_to_skill_markdown(tmp_path, check_id):
    source_root = tmp_path / "codex" / "skills"
    skill_file = _write_regular(source_root / "demo" / "SKILL.md")
    asset = SkillAsset(
        "skill:demo",
        "skill",
        str(skill_file.parent),
        "personal",
        required_profile="openai-codex",
        resolved_path=str(skill_file.parent.resolve()),
        source_root=str(source_root),
        is_symlink=False,
        broken_symlink=False,
        content_hash="abc123",
    )
    finding = CheckResult(
        asset.asset_id,
        check_id,
        "openai-codex",
        Status.FAIL,
        Severity.ERROR,
        True,
        "invalid skill metadata",
        tier=1,
        owner="personal",
    )

    record = build_remediation_manifest(AuditReport((asset,), (finding,)))[
        "records"
    ][0]

    assert record["implicated_files"] == [str(skill_file.resolve())]


def test_manifest_uses_exact_test_evidence_before_metadata_fallback(tmp_path):
    asset, paths = _filesystem_harness(tmp_path)
    second_test = _write_regular(
        Path(asset.path)
        / "cli_anything"
        / "demo"
        / "tests"
        / "test_full_e2e.py"
    )
    asset = replace(
        asset, test_files=(str(paths["test"]), str(second_test))
    )
    finding = CheckResult(
        asset.asset_id,
        "installed-tests",
        "installed",
        Status.FAIL,
        Severity.ERROR,
        True,
        "one installed test failed",
        command=(
            "python",
            "-m",
            "pytest",
            str(paths["test"]),
        ),
        tier=3,
        owner="repository",
    )

    record = build_remediation_manifest(AuditReport((asset,), (finding,)))[
        "records"
    ][0]

    assert record["implicated_files"] == [
        str(paths["test"].resolve())
    ]


def test_manifest_maps_skill_reference_source_without_guessing_arrow_target(tmp_path):
    source_root = tmp_path / "codex" / "skills"
    skill_file = _write_regular(source_root / "demo" / "SKILL.md")
    guide = _write_regular(source_root / "demo" / "references" / "guide.md")
    asset = SkillAsset(
        "skill:demo",
        "skill",
        str(skill_file.parent),
        "personal",
        required_profile="openai-codex",
        resolved_path=str(skill_file.parent.resolve()),
        source_root=str(source_root),
        is_symlink=False,
        broken_symlink=False,
        content_hash="abc123",
    )
    evidence = (
        "missing references/guide.md -> scripts/generated.py; "
        "missing SKILL.md -> scripts/tool.py"
    )
    finding = CheckResult(
        asset.asset_id,
        "skill-references",
        "agent-skills-standard",
        Status.FAIL,
        Severity.ERROR,
        True,
        evidence,
        tier=1,
        owner="personal",
        evidence_summary=evidence,
    )

    record = build_remediation_manifest(AuditReport((asset,), (finding,)))[
        "records"
    ][0]

    assert record["implicated_files"] == [
        str(skill_file.resolve()),
        str(guide.resolve()),
    ]


def test_unknown_editable_failure_is_fail_closed_triage(tmp_path):
    asset_root = tmp_path / "source" / "demo"
    asset_root.mkdir(parents=True)
    asset = Asset(
        "harness:demo",
        "harness",
        str(asset_root),
        "repository",
    )
    finding = CheckResult(
        asset.asset_id,
        "unknown-static-check",
        "fixture-profile",
        Status.FAIL,
        Severity.ERROR,
        True,
        "no exact file evidence",
        tier=1,
        owner="repository",
    )

    report = AuditReport((asset,), (finding,))
    record = build_remediation_manifest(report)["records"][0]

    assert record["implicated_files"] == []
    assert record["actionability"] == "triage"
    assert record["phase"] == "triage-required"
    markdown = render_remediation_markdown(report)
    assert "## P1 — Triage required" in markdown
    assert "Implicated files: none — triage required" in markdown
    assert "Implicated files: audit infrastructure" not in markdown


def test_outside_root_asset_symlink_is_not_a_direct_edit_target(tmp_path):
    source_root = tmp_path / "approved"
    outside_root = tmp_path / "outside"
    source_root.mkdir()
    skill_file = _write_regular(outside_root / "demo" / "SKILL.md")
    skill_link = source_root / "demo"
    skill_link.symlink_to(skill_file.parent, target_is_directory=True)
    asset = SkillAsset(
        "skill:demo",
        "skill",
        str(skill_link),
        "personal",
        required_profile="openai-codex",
        resolved_path=str(skill_file.parent.resolve()),
        source_root=str(source_root),
        is_symlink=True,
        broken_symlink=False,
        content_hash="fixture",
        symlink_paths=(str(skill_link),),
    )
    finding = CheckResult(
        asset.asset_id,
        "skill-frontmatter",
        "agent-skills-standard",
        Status.FAIL,
        Severity.ERROR,
        True,
        "invalid frontmatter",
        tier=1,
        owner="personal",
    )

    record = build_remediation_manifest(AuditReport((asset,), (finding,)))[
        "records"
    ][0]

    assert record["implicated_files"] == []
    assert record["actionability"] == "triage"


def test_normal_regular_skill_file_remains_a_direct_edit_target(tmp_path):
    source_root = tmp_path / "approved"
    skill_file = _write_regular(source_root / "demo" / "SKILL.md")
    asset = SkillAsset(
        "skill:demo",
        "skill",
        str(skill_file.parent),
        "personal",
        required_profile="openai-codex",
        resolved_path=str(skill_file.parent.resolve()),
        source_root=str(source_root),
        is_symlink=False,
        broken_symlink=False,
        content_hash="fixture",
    )
    finding = CheckResult(
        asset.asset_id,
        "openai-quick-validator-result",
        "openai-codex",
        Status.FAIL,
        Severity.ERROR,
        True,
        "skill name is invalid",
        tier=1,
        owner="personal",
    )

    record = build_remediation_manifest(AuditReport((asset,), (finding,)))[
        "records"
    ][0]

    assert record["implicated_files"] == [str(skill_file.resolve())]
    assert record["actionability"] == "direct"


@pytest.mark.parametrize(
    ("check_id", "expected_keys"),
    (
        ("json-output", ("cli", "state")),
        ("session-locking", ("cli", "state")),
        ("installed-resolver", ("test",)),
        ("backend-documentation", ("readme",)),
    ),
)
def test_manifest_maps_inspected_static_inputs_to_regular_files(
    tmp_path, check_id, expected_keys
):
    asset, paths = _filesystem_harness(tmp_path)
    finding = CheckResult(
        asset.asset_id,
        check_id,
        "cli-anything-harness",
        Status.FAIL,
        Severity.ERROR,
        True,
        "static inspection found no required evidence",
        tier=1,
        owner="repository",
    )

    record = build_remediation_manifest(AuditReport((asset,), (finding,)))[
        "records"
    ][0]

    expected = sorted(str(paths[key].resolve()) for key in expected_keys)
    assert record["implicated_files"] == expected
    assert all(Path(path).is_file() for path in record["implicated_files"])


def test_static_validation_remediation_emits_only_regular_files(tmp_path):
    asset, _paths = _filesystem_harness(tmp_path)
    checks = validate_harness(
        asset,
        {"json": True, "session": True, "render_export": True},
    )

    manifest = build_remediation_manifest(AuditReport((asset,), checks))
    emitted = [
        Path(path)
        for record in manifest["records"]
        for path in record["implicated_files"]
    ]

    assert emitted
    assert all(path.is_file() for path in emitted)
    assert all(
        record["actionability"] != "direct" or record["implicated_files"]
        for record in manifest["records"]
    )


def test_backend_missing_executable_proof_checks_exact_dependency(
    tmp_path, monkeypatch
):
    executable_name = "missing-remediation-proof-tool"
    asset = HarnessAsset(
        "harness:repo",
        "harness",
        "/repo/demo",
        "repository",
        package_name="demo",
    )
    policy = validate_backend_policy(
        {
            "backend_probes": {
                asset.asset_id: {
                    "probe_kind": "executable_available",
                    "executable": executable_name,
                    "read_only": True,
                    "timeout_seconds": 2,
                    "max_output_bytes": MAX_OUTPUT_BYTES,
                    "redact_output": True,
                }
            }
        },
        (asset.asset_id,),
    )
    definition = policy.entry_for(asset.asset_id)
    assert isinstance(definition, BackendProbeDefinition)
    monkeypatch.setenv("PATH", str(tmp_path))

    checks = audit_assets._backend_checks(
        (asset,), policy, 2, allow_unisolated=True
    )
    finding = next(
        check for check in checks if check.check_id == "backend-availability"
    )
    assert finding.status is Status.BLOCKED
    assert finding.outcome is OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE

    manifest = build_remediation_manifest(AuditReport((asset,), checks))
    proof = manifest["records"][0]["proof"]
    assert proof["runnable"] is True
    command = proof["command"]
    assert command is not None

    missing = subprocess.run(
        command,
        check=False,
        env={"PATH": str(tmp_path)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert missing.returncode != 0

    marker = tmp_path / "target-was-invoked"
    executable = tmp_path / executable_name
    executable.write_text(
        f"#!{sys.executable}\nfrom pathlib import Path\n"
        f"Path({str(marker)!r}).touch()\n",
        encoding="utf-8",
    )
    executable.chmod(0o755)
    available = subprocess.run(
        command,
        check=False,
        env={"PATH": str(tmp_path)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert available.returncode == 0
    assert command == [
        sys.executable,
        "-I",
        "-c",
        AUDIT_CONTROLLER_CODE,
        executable_name,
    ]
    assert not marker.exists()


def test_cli_rejects_same_output_destination(tmp_path, capsys):
    report_path = tmp_path / "aggregate.json"
    report_path.write_text(json.dumps(_report().to_dict()), encoding="utf-8")
    destination = tmp_path / "remediation"

    exit_code = remediation_main(
        [
            "--report",
            str(report_path),
            "--manifest-out",
            str(destination),
            "--markdown-out",
            str(destination),
        ]
    )

    assert exit_code == 2
    assert "same destination" in capsys.readouterr().err
    assert not destination.exists()


def test_cli_write_error_returns_two_without_partial_output(tmp_path, capsys):
    report_path = tmp_path / "aggregate.json"
    report_path.write_text(json.dumps(_report().to_dict()), encoding="utf-8")
    blocked_parent = tmp_path / "not-a-directory"
    blocked_parent.write_text("occupied", encoding="utf-8")
    manifest_out = tmp_path / "manifest.json"

    exit_code = remediation_main(
        [
            "--report",
            str(report_path),
            "--manifest-out",
            str(manifest_out),
            "--markdown-out",
            str(blocked_parent / "plans.md"),
        ]
    )

    assert exit_code == 2
    assert "write" in capsys.readouterr().err
    assert not manifest_out.exists()


def test_manifest_suppresses_identical_duplicate_findings():
    finding = _checks()[0]
    report = AuditReport(ASSETS, [finding, finding])

    manifest = build_remediation_manifest(report)

    assert len(manifest["records"]) == 1


def test_manifest_rejects_conflicting_duplicate_findings():
    finding = _checks()[0]
    conflicting = CheckResult(
        finding.asset_id,
        finding.check_id,
        finding.profile,
        finding.status,
        finding.severity,
        finding.required,
        "conflicting message",
        command=finding.command,
        execution_context=finding.execution_context,
        tier=finding.tier,
        outcome=finding.outcome,
        owner=finding.owner,
        duration_seconds=finding.duration_seconds,
        evidence_method=finding.evidence_method,
        evidence_summary="conflicting evidence",
        remediation_hint=finding.remediation_hint,
    )
    report = AuditReport(ASSETS, [finding, conflicting])

    with pytest.raises(RemediationError, match="conflicting duplicate"):
        build_remediation_manifest(report)
