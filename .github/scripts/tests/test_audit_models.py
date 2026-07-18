import pytest

from auditlib.models import (
    Asset,
    AuditReport,
    CheckResult,
    OutcomeCategory,
    Severity,
    Status,
)
from auditlib.reporting import render_json, render_markdown


def test_required_failure_sets_nonzero_exit_code():
    report = AuditReport(
        assets=[Asset("skill:a", "skill", "/tmp/a", "personal")],
        checks=[CheckResult("skill:a", "schema", "agent-skills-standard", Status.FAIL, Severity.ERROR, True, "bad")],
    )
    assert report.exit_code == 1


def test_advisory_portability_failure_does_not_fail_runtime_audit():
    report = AuditReport(
        assets=[Asset("skill:a", "skill", "/tmp/a", "plugin-managed")],
        checks=[CheckResult("skill:a", "schema", "agent-skills-standard", Status.FAIL, Severity.WARNING, False, "provider field")],
    )
    assert report.exit_code == 0


def test_blocked_is_never_rendered_as_pass():
    report = AuditReport(
        assets=[Asset("harness:a", "harness", "/tmp/a", "repository")],
        checks=[CheckResult("harness:a", "backend", "runtime", Status.BLOCKED, Severity.WARNING, True, "backend absent")],
    )
    assert '"status": "BLOCKED"' in render_json(report)
    assert "BLOCKED" in render_markdown(report)


def test_execution_argv_and_context_are_structured_in_both_reports():
    check = CheckResult(
        "harness:a",
        "offline-tests",
        "offline",
        Status.PASS,
        Severity.INFO,
        True,
        "completed",
        command=("python", "-m", "pytest", "[REDACTED]"),
        execution_context="unisolated/user-trusted",
    )
    report = AuditReport(
        assets=[Asset("harness:a", "harness", "/tmp/a", "repository")],
        checks=[check],
    )

    payload = report.to_dict()["checks"][0]
    markdown = render_markdown(report)

    assert payload["command"] == ["python", "-m", "pytest", "[REDACTED]"]
    assert payload["execution_context"] == "unisolated/user-trusted"
    assert '["python", "-m", "pytest", "[REDACTED]"]' in markdown
    assert "unisolated/user-trusted" in markdown


def test_operational_outcome_is_structured_in_both_reports():
    check = CheckResult(
        "harness:a",
        "editable-install",
        "installed",
        Status.BLOCKED,
        Severity.WARNING,
        True,
        "wheelhouse missing",
        outcome=OutcomeCategory.MISSING_BUILD_BACKEND,
    )
    report = AuditReport(
        assets=[Asset("harness:a", "harness", "/tmp/a", "repository")],
        checks=[check],
    )

    payload = report.to_dict()["checks"][0]
    markdown = render_markdown(report)

    assert payload["outcome"] == "missing-build-backend"
    assert "outcome=missing-build-backend" in markdown


def test_legacy_check_result_constructor_keeps_optional_outcome_none():
    check = CheckResult(
        "skill:a",
        "schema",
        "agent-skills-standard",
        Status.PASS,
        Severity.INFO,
        True,
        "ok",
    )

    assert check.outcome is None
    assert check.to_dict()["outcome"] is None


def test_operational_check_schema_round_trips_with_asset_owner_and_evidence():
    check = CheckResult(
        "harness:a",
        "offline-compile",
        "offline",
        Status.PASS,
        Severity.INFO,
        True,
        "compiled successfully",
        command=("python", "-m", "compileall"),
        execution_context="unisolated/user-trusted",
        tier=2,
        duration_seconds=0.125,
        evidence_method="subprocess",
        evidence_summary="exit code 0; package compiled",
        remediation_hint="No remediation required.",
        outcome=OutcomeCategory.SUCCESS,
    )
    report = AuditReport(
        assets=[Asset("harness:a", "harness", "/tmp/a", "repository")],
        checks=[check],
    )

    payload = report.to_dict()["checks"][0]

    assert payload["owner"] == "repository"
    assert payload["tier"] == 2
    assert payload["duration_seconds"] == 0.125
    assert payload["evidence_method"] == "subprocess"
    assert payload["evidence_summary"] == "exit code 0; package compiled"
    assert payload["remediation_hint"] == "No remediation required."
    assert CheckResult.from_dict(payload).to_dict() == payload


def test_legacy_check_rows_receive_structured_defaults_in_a_report():
    report = AuditReport(
        assets=[Asset("skill:a", "skill", "/tmp/a", "personal")],
        checks=[
            CheckResult(
                "skill:a",
                "schema",
                "agent-skills-standard",
                Status.FAIL,
                Severity.ERROR,
                True,
                "frontmatter is invalid",
                tier=1,
            )
        ],
    )

    payload = report.to_dict()["checks"][0]

    assert payload["owner"] == "personal"
    assert payload["duration_seconds"] is None
    assert payload["evidence_method"] == "static-analysis"
    assert payload["evidence_summary"] == "frontmatter is invalid"
    assert payload["remediation_hint"]


def test_markdown_structured_evidence_normalises_ephemeral_audit_paths():
    def rendered(temp_root: str) -> str:
        check = CheckResult(
            "harness:a",
            "offline-tests",
            "offline",
            Status.FAIL,
            Severity.ERROR,
            True,
            f"tests failed in {temp_root}/pycache-0",
            command=("python", "-m", "pytest", f"{temp_root}/tests/test_core.py"),
            tier=3,
            duration_seconds=0.2,
            evidence_method="subprocess",
            evidence_summary=f"pytest failed in {temp_root}/pycache-0",
            remediation_hint="Fix the failing test and rerun the audit.",
        )
        return render_markdown(
            AuditReport(
                [Asset("harness:a", "harness", "/repo/a", "repository")],
                [check],
            )
        )

    first = rendered("/tmp/audit-assets-offline-one")
    second = rendered("/private/var/tmp/audit-assets-offline-two")

    assert first == second
    assert "<audit-temp>" in first
    assert "evidence=subprocess" in first
    assert "remediation=Fix the failing test" in first


def test_json_structured_evidence_normalises_ephemeral_audit_paths():
    def rendered(temp_root: str) -> str:
        check = CheckResult(
            "harness:a",
            "offline-tests",
            "offline",
            Status.FAIL,
            Severity.ERROR,
            True,
            f"tests failed in {temp_root}/pycache-0; token=[REDACTED]",
            command=("python", "-m", "pytest", f"{temp_root}/tests/test_core.py"),
            tier=3,
            duration_seconds=0.2,
            evidence_method="subprocess",
            evidence_summary=f"pytest failed in {temp_root}/pycache-0",
            remediation_hint=f"Inspect {temp_root}/tests/test_core.py and rerun.",
        )
        return render_json(
            AuditReport(
                [Asset("harness:a", "harness", "/repo/a", "repository")],
                [check],
            )
        )

    first = rendered("/tmp/audit-assets-offline-one")
    second = rendered("/private/var/tmp/audit-assets-offline-two")

    assert first == second
    assert "<audit-temp>" in first
    assert "audit-assets-offline-" not in first
    assert "[REDACTED]" in first


def test_json_is_stable_regardless_of_input_order():
    a = Asset("skill:a", "skill", "/tmp/a", "personal")
    b = Asset("skill:b", "skill", "/tmp/b", "personal")
    assert render_json(AuditReport([b, a], [])) == render_json(AuditReport([a, b], []))


@pytest.mark.parametrize("reverse", [False, True])
def test_duplicate_asset_ids_are_path_qualified_and_reported(reverse):
    personal = Asset("skill:a", "skill", "/tmp/personal/a", "personal")
    managed = Asset("skill:a", "skill", "/tmp/managed/a", "plugin-managed")
    assets = [personal, managed]
    if reverse:
        assets.reverse()

    report = AuditReport(assets, [])
    payload = report.to_dict()

    assert [asset["asset_id"] for asset in payload["assets"]] == [
        "skill:a@/tmp/managed/a",
        "skill:a@/tmp/personal/a",
    ]
    assert {asset["logical_id"] for asset in payload["assets"]} == {"skill:a"}
    duplicate_checks = [
        check
        for check in payload["checks"]
        if check["check_id"] == "inventory-logical-id"
    ]
    assert len(duplicate_checks) == 2
    assert {check["status"] for check in duplicate_checks} == {"FAIL"}
    assert {check["tier"] for check in duplicate_checks} == {0}
    assert render_json(report)
    assert "Duplicate logical ID" in render_markdown(report)
