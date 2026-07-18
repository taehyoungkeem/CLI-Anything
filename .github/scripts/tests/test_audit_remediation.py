import json
import re
import subprocess
import sys

import pytest

import audit_assets
from generate_audit_remediation import main as remediation_main
from auditlib.backend_policy import (
    AUDIT_CONTROLLER_CODE,
    BackendProbeDefinition,
    validate_backend_policy,
)
from auditlib.discovery import HarnessAsset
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


ASSETS = (
    Asset("harness:repo", "harness", "/repo/demo", "repository"),
    Asset("skill:personal", "skill", "/codex/skills/personal", "personal"),
    Asset("skill:plugin", "skill", "/codex/plugins/plugin", "plugin-managed"),
    Asset("skill:system", "skill", "/codex/skills/.system/system", "system-managed"),
)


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
    assert by_asset["harness:repo"]["phase"] == "direct-repairs"
    assert by_asset["skill:personal"]["phase"] == "blocked-prerequisites"
    assert by_asset["skill:plugin"]["phase"] == "managed-advisories"
    assert by_asset["harness:repo"]["implicated_files"] == ["/repo/demo"]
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
    assert "## P0 — Direct repairs" in first_markdown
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


def test_manifest_marks_isolated_temp_command_as_template_not_runnable():
    finding = _checks()[0]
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
            "/repo/demo/tests/test_core.py",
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

    manifest = build_remediation_manifest(AuditReport(ASSETS, [isolated]))
    record = manifest["records"][0]

    assert record["proof"]["runnable"] is False
    assert record["proof"]["command"] is None
    assert record["proof"]["command_template"][0].startswith("<audit-temp>/")
    assert record["implicated_files"] == [
        "/repo/demo",
        "/repo/demo/tests/test_core.py",
    ]
    markdown = render_remediation_markdown(AuditReport(ASSETS, [isolated]))
    assert "Proof command template" in markdown
    assert "requires a recreated isolated audit environment" in markdown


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
