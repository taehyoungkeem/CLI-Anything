import copy
import json

import pytest

from auditlib.artifacts import AuditArtifactError, parse_audit_report
from auditlib.discovery import HarnessAsset, SkillAsset
from auditlib.models import (
    Asset,
    AuditReport,
    CheckResult,
    OutcomeCategory,
    Severity,
    Status,
)
from auditlib.reporting import render_json


def _payload() -> dict[str, object]:
    report = AuditReport(
        [Asset("harness:alpha", "harness", "/repo/alpha", "repository")],
        [
            CheckResult(
                "harness:alpha",
                "python-floor",
                "cli-anything-harness",
                Status.PASS,
                Severity.INFO,
                True,
                "ok",
                tier=1,
                owner="repository",
            )
        ],
    )
    return json.loads(render_json(report))


def _reserved_global_check(*, success: bool = False) -> CheckResult:
    return CheckResult(
        "audit:installed-tier",
        "installed-build-backend-preflight",
        "installed",
        Status.PASS if success else Status.BLOCKED,
        Severity.INFO if success else Severity.WARNING,
        True,
        "build-backend wheelhouse validated"
        if success
        else "shared build-backend preflight blocked",
        execution_context="unisolated/user-trusted",
        tier=2,
        outcome=(
            OutcomeCategory.SUCCESS
            if success
            else OutcomeCategory.MISSING_BUILD_BACKEND
        ),
        owner="audit",
        duration_seconds=0.0,
        evidence_method="wheelhouse-preflight",
        evidence_summary="wheelhouse validated" if success else "wheelhouse missing",
        remediation_hint=(
            "No remediation required."
            if success
            else "Provide the exact wheelhouse and rerun."
        ),
    )


def _report_for_asset(asset: Asset) -> dict[str, object]:
    report = AuditReport(
        [asset],
        [
            CheckResult(
                asset.asset_id,
                "schema-round-trip",
                "inventory-integrity",
                Status.PASS,
                Severity.INFO,
                True,
                "ok",
                tier=1,
                owner=asset.owner,
            )
        ],
    )
    return json.loads(render_json(report))


def test_parse_audit_report_round_trips_the_strict_schema():
    payload = _payload()

    parsed = parse_audit_report(payload, source="fixture.json")

    assert parsed.to_dict() == payload


@pytest.mark.parametrize(
    "asset",
    [
        SkillAsset(
            asset_id="skill:alpha",
            kind="skill",
            path="/repo/skills/alpha",
            owner="repository",
            required_profile="agent-skills-standard",
            resolved_path="/repo/skills/alpha",
            source_root="/repo/skills",
            is_symlink=False,
            broken_symlink=False,
            content_hash="skill-hash",
            symlink_paths=("/repo/skills/alpha/reference",),
        ),
        HarnessAsset(
            asset_id="harness:alpha",
            kind="harness",
            path="/repo/alpha/agent-harness",
            owner="repository",
            package_name="alpha",
            resolved_path="/repo/alpha/agent-harness",
            setup_path="/repo/alpha/agent-harness/setup.py",
            content_hash="harness-hash",
            source_root="/repo",
            distribution_name="cli-anything-alpha",
            declared_version="1.0.0",
            python_requires=">=3.10",
            entry_point="cli-anything-alpha=cli_anything.alpha.cli:main",
            dependencies=("click>=8",),
            test_files=("/repo/alpha/agent-harness/tests/test_core.py",),
            canonical_skill="/repo/skills/cli-anything-alpha/SKILL.md",
            packaged_skill="/repo/alpha/agent-harness/skills/SKILL.md",
            backend_type="python-module",
            package_candidates=("alpha",),
            setup_errors=(),
            is_symlink=False,
            broken_symlink=False,
            symlink_paths=(),
        ),
    ],
)
def test_parse_preserves_discovered_asset_metadata(asset):
    payload = _report_for_asset(asset)

    parsed = parse_audit_report(payload, source="fixture.json")

    assert type(parsed.assets[0]) is type(asset)
    assert parsed.to_dict() == payload


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda payload: payload.update(extra=True), "unexpected field"),
        (lambda payload: payload["assets"][0].pop("owner"), "asset fields"),
        (
            lambda payload: payload["assets"].append(
                copy.deepcopy(payload["assets"][0])
            ),
            "duplicate asset_id",
        ),
        (
            lambda payload: payload["assets"][0].update(editable=False),
            "editable",
        ),
        (
            lambda payload: payload["checks"][0].update(asset_id="harness:orphan"),
            "unknown asset_id",
        ),
        (
            lambda payload: payload["checks"][0].update(owner="personal"),
            "owner mismatch",
        ),
        (
            lambda payload: payload["checks"][0].pop("evidence_summary"),
            "check fields",
        ),
        (lambda payload: payload["checks"][0].update(tier=None), "tier"),
        (lambda payload: payload.update(exit_code=1), "exit_code"),
    ],
)
def test_parse_audit_report_rejects_malformed_or_orphan_rows(mutation, message):
    payload = _payload()
    mutation(payload)

    with pytest.raises(AuditArtifactError, match=message):
        parse_audit_report(payload, source="fixture.json")


def test_parse_allows_the_exact_reserved_installed_tier_global_check():
    payload = _payload()
    payload["checks"].append(_reserved_global_check().to_dict())

    parsed = parse_audit_report(payload, source="fixture.json")

    global_rows = [
        check for check in parsed.checks if check.asset_id == "audit:installed-tier"
    ]
    assert len(global_rows) == 1
    assert global_rows[0].owner == "audit"
    assert global_rows[0].status is Status.BLOCKED


def test_parse_allows_the_reserved_installed_tier_success_row():
    payload = _payload()
    payload["checks"].append(_reserved_global_check(success=True).to_dict())

    parsed = parse_audit_report(payload, source="fixture.json")

    global_row = next(
        check for check in parsed.checks if check.asset_id == "audit:installed-tier"
    )
    assert global_row.status is Status.PASS
    assert global_row.outcome is OutcomeCategory.SUCCESS


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("asset_id", "audit:other"),
        ("owner", "repository"),
        ("check_id", "different-preflight"),
        ("profile", "offline"),
        ("tier", 3),
        ("status", "PASS"),
        ("severity", "ERROR"),
        ("required", False),
        ("outcome", "success"),
    ],
)
def test_parse_rejects_any_non_exact_audit_global_tuple(field, value):
    payload = _payload()
    row = _reserved_global_check().to_dict()
    row[field] = value
    payload["checks"].append(row)

    with pytest.raises(AuditArtifactError, match="reserved audit global"):
        parse_audit_report(payload, source="fixture.json")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("evidence_method", None),
        ("evidence_summary", ""),
        ("remediation_hint", None),
    ],
)
def test_parse_requires_nonempty_structured_evidence_fields(field, value):
    payload = _payload()
    payload["checks"][0][field] = value

    with pytest.raises(AuditArtifactError, match=field):
        parse_audit_report(payload, source="fixture.json")


def test_parse_requires_an_outcome_for_operational_rows():
    payload = _payload()
    payload["checks"][0]["tier"] = 2

    with pytest.raises(AuditArtifactError, match="operational.*outcome"):
        parse_audit_report(payload, source="fixture.json")


def test_parse_rejects_blocked_success_semantics():
    payload = _payload()
    row = payload["checks"][0]
    row.update(
        tier=2,
        status="BLOCKED",
        severity="WARNING",
        outcome="success",
    )

    with pytest.raises(AuditArtifactError, match="BLOCKED.*success"):
        parse_audit_report(payload, source="fixture.json")


_OPERATIONAL_OUTCOMES_BY_STATUS = {
    Status.PASS: (OutcomeCategory.SUCCESS,),
    Status.NOT_APPLICABLE: (OutcomeCategory.NOT_APPLICABLE,),
    Status.FAIL: (
        OutcomeCategory.EXECUTION_FAILURE,
        OutcomeCategory.UNSAFE_SOURCE,
        OutcomeCategory.TIMEOUT,
        OutcomeCategory.DESCENDANT_PROCESS_LEAK,
    ),
    Status.BLOCKED: (
        OutcomeCategory.POLICY_BLOCKED,
        OutcomeCategory.MISSING_BUILD_BACKEND,
        OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY,
        OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE,
    ),
}


@pytest.mark.parametrize(
    ("status", "outcome"),
    [
        (status, outcome)
        for status, allowed in _OPERATIONAL_OUTCOMES_BY_STATUS.items()
        for outcome in OutcomeCategory
        if outcome not in allowed
    ],
)
def test_parse_rejects_invalid_operational_status_outcome_pairs(status, outcome):
    payload = _payload()
    row = payload["checks"][0]
    row.update(
        tier=2,
        status=status.value,
        severity=(
            Severity.ERROR.value
            if status is Status.FAIL
            else Severity.WARNING.value
            if status is Status.BLOCKED
            else Severity.INFO.value
        ),
        outcome=outcome.value,
    )
    payload["exit_code"] = int(status is Status.FAIL)

    with pytest.raises(
        AuditArtifactError,
        match=f"{status.value}.*{outcome.value}",
    ):
        parse_audit_report(payload, source="fixture.json")


@pytest.mark.parametrize(
    ("status", "outcome"),
    [
        (status, outcome)
        for status, allowed in _OPERATIONAL_OUTCOMES_BY_STATUS.items()
        for outcome in allowed
    ],
)
def test_parse_accepts_valid_operational_status_outcome_pairs(status, outcome):
    payload = _payload()
    row = payload["checks"][0]
    row.update(
        tier=3,
        status=status.value,
        severity=(
            Severity.ERROR.value
            if status is Status.FAIL
            else Severity.WARNING.value
            if status is Status.BLOCKED
            else Severity.INFO.value
        ),
        outcome=outcome.value,
    )
    payload["exit_code"] = int(status is Status.FAIL)

    parsed = parse_audit_report(payload, source="fixture.json")

    assert parsed.checks[0].status is status
    assert parsed.checks[0].outcome is outcome


def test_parse_rejects_audit_namespace_inventory_assets():
    payload = _payload()
    payload["assets"][0]["asset_id"] = "audit:installed-tier"
    payload["assets"][0]["logical_id"] = "audit:installed-tier"
    payload["checks"][0]["asset_id"] = "audit:installed-tier"

    with pytest.raises(AuditArtifactError, match="reserved audit namespace"):
        parse_audit_report(payload, source="fixture.json")
