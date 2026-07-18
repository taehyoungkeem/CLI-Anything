import json
from dataclasses import replace

import pytest

from aggregate_audit_reports import main as aggregate_main
from auditlib.aggregation import AggregationError, aggregate_reports
from auditlib.models import (
    Asset,
    AuditReport,
    CheckResult,
    OutcomeCategory,
    Severity,
    Status,
)
from auditlib.reporting import render_json, render_markdown


ASSETS = (
    Asset("harness:alpha", "harness", "/repo/alpha", "repository"),
    Asset("harness:beta", "harness", "/repo/beta", "repository"),
)


def _static_checks() -> tuple[CheckResult, ...]:
    return tuple(
        CheckResult(
            asset.asset_id,
            check_id,
            profile,
            Status.PASS,
            Severity.INFO,
            True,
            "ok",
            tier=tier,
            owner=asset.owner,
        )
        for asset in ASSETS
        for check_id, profile, tier in (
            ("inventory-logical-id", "inventory-integrity", 0),
            ("python-floor", "cli-anything-harness", 1),
        )
    )


def _operational_check(
    asset_id: str,
    check_id: str,
    profile: str,
    tier: int,
    status: Status,
) -> CheckResult:
    severity = Severity.ERROR if status is Status.FAIL else Severity.WARNING
    outcome = (
        OutcomeCategory.EXECUTION_FAILURE
        if status is Status.FAIL
        else OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE
    )
    return CheckResult(
        asset_id,
        check_id,
        profile,
        status,
        severity,
        True,
        f"{check_id} {status.value.lower()}",
        command=("python", "-m", "fixture"),
        execution_context="sandboxed",
        tier=tier,
        outcome=outcome,
        owner="repository",
        duration_seconds=0.125,
        evidence_method="subprocess",
        evidence_summary=f"{check_id} evidence",
        remediation_hint=f"Remediate {check_id}.",
    )


def _report(*extra_checks: CheckResult) -> AuditReport:
    return AuditReport(ASSETS, (*_static_checks(), *extra_checks))


def _subset_report(
    asset: Asset, *extra_checks: CheckResult
) -> AuditReport:
    static_checks = tuple(
        check for check in _static_checks() if check.asset_id == asset.asset_id
    )
    return AuditReport((asset,), (*static_checks, *extra_checks))


def _write_report(path, report: AuditReport, *, temp_root: str | None = None):
    payload = report.to_dict()
    if temp_root is not None:
        operational = next(row for row in payload["checks"] if row["tier"] >= 2)
        operational["message"] = f"failure in {temp_root}/venv"
        operational["command"] = ["python", f"{temp_root}/tests/test_core.py"]
        operational["evidence_summary"] = f"captured {temp_root}/venv"
        operational["remediation_hint"] = f"Inspect {temp_root}/tests/test_core.py."
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def test_aggregate_is_byte_stable_and_suppresses_repeated_rows():
    offline = _report(
        _operational_check(
            "harness:alpha", "offline-tests", "offline", 3, Status.FAIL
        )
    )
    backend = _report(
        _operational_check(
            "harness:beta", "backend-probe", "backend", 3, Status.BLOCKED
        )
    )

    first = aggregate_reports(_report(), [offline, backend, offline])
    second = aggregate_reports(_report(), [backend, offline])

    assert render_json(first) == render_json(second)
    assert render_markdown(first) == render_markdown(second)
    payload = json.loads(render_json(first))
    assert len([row for row in payload["checks"] if row["tier"] <= 1]) == 4
    assert {
        (row["asset_id"], row["check_id"])
        for row in payload["checks"]
        if row["tier"] >= 2
    } == {
        ("harness:alpha", "offline-tests"),
        ("harness:beta", "backend-probe"),
    }
    assert payload["exit_code"] == 1


def test_aggregate_rejects_inventory_drift():
    drifted_assets = (
        Asset("harness:alpha", "harness", "/different/alpha", "repository"),
        ASSETS[1],
    )
    operational = AuditReport(drifted_assets, _static_checks())

    with pytest.raises(AggregationError, match="inventory"):
        aggregate_reports(_report(), [operational])


def test_aggregate_accepts_an_exact_operational_inventory_subset():
    offline = _operational_check(
        "harness:alpha", "offline-tests", "offline", 3, Status.FAIL
    )

    aggregate = aggregate_reports(
        _report(), [_subset_report(ASSETS[0], offline)]
    )

    assert aggregate.assets == ASSETS
    assert any(
        check.asset_id == "harness:alpha"
        and check.check_id == "offline-tests"
        for check in aggregate.checks
    )
    assert len([check for check in aggregate.checks if check.tier <= 1]) == 4


def test_aggregate_rejects_operational_report_without_tier_2_or_3_rows():
    with pytest.raises(AggregationError, match="no Tier 2/3"):
        aggregate_reports(_report(), [_report()])


def test_aggregate_rejects_invalid_tier_in_operational_report_api():
    invalid = _operational_check(
        "harness:alpha", "offline-tests", "offline", 4, Status.FAIL
    )

    with pytest.raises(AggregationError, match="valid tier"):
        aggregate_reports(_report(), [_report(invalid)])


def test_aggregate_rejects_subset_with_incomplete_static_coverage():
    subset = _subset_report(ASSETS[0])
    incomplete = AuditReport(subset.assets, subset.checks[:-1])

    with pytest.raises(AggregationError, match="static"):
        aggregate_reports(_report(), [incomplete])


def test_aggregate_rejects_unknown_operational_inventory_subset():
    unknown = Asset(
        "harness:unknown", "harness", "/repo/unknown", "repository"
    )

    with pytest.raises(AggregationError, match="inventory"):
        aggregate_reports(_report(), [_subset_report(unknown)])


def test_aggregate_rejects_static_check_drift():
    drifted = list(_static_checks())
    original = drifted[0]
    drifted[0] = CheckResult(
        original.asset_id,
        original.check_id,
        original.profile,
        original.status,
        original.severity,
        original.required,
        "changed static evidence",
        tier=original.tier,
        owner=original.owner,
    )

    with pytest.raises(AggregationError, match="static"):
        aggregate_reports(_report(), [AuditReport(ASSETS, drifted)])


def test_aggregate_rejects_conflicting_duplicate_operational_rows():
    first = _operational_check(
        "harness:alpha", "offline-tests", "offline", 3, Status.FAIL
    )
    conflicting = CheckResult(
        first.asset_id,
        first.check_id,
        first.profile,
        Status.PASS,
        Severity.INFO,
        first.required,
        "later run passed",
        command=first.command,
        execution_context=first.execution_context,
        tier=first.tier,
        outcome=OutcomeCategory.SUCCESS,
        owner=first.owner,
        duration_seconds=0.25,
        evidence_method=first.evidence_method,
        evidence_summary="different evidence",
        remediation_hint="No remediation required.",
    )

    with pytest.raises(AggregationError, match="conflicting operational"):
        aggregate_reports(_report(), [_report(first), _report(conflicting)])


def test_aggregate_rejects_operational_rows_in_canonical_static_report():
    operational = _operational_check(
        "harness:alpha", "offline-tests", "offline", 3, Status.FAIL
    )

    with pytest.raises(AggregationError, match="canonical static"):
        aggregate_reports(_report(operational), [])


def test_cli_outputs_are_byte_identical_for_permuted_reports_and_temp_roots(
    tmp_path,
):
    static_path = tmp_path / "static.json"
    offline_one = tmp_path / "offline-one.json"
    offline_two = tmp_path / "offline-two.json"
    backend_path = tmp_path / "backend.json"
    offline = _report(
        _operational_check(
            "harness:alpha", "offline-tests", "offline", 3, Status.FAIL
        )
    )
    backend = _report(
        _operational_check(
            "harness:beta", "backend-probe", "backend", 3, Status.BLOCKED
        )
    )
    _write_report(static_path, _report())
    _write_report(
        offline_one,
        offline,
        temp_root="/tmp/audit-assets-offline-first",
    )
    _write_report(
        offline_two,
        offline,
        temp_root="/private/var/tmp/audit-assets-offline-second",
    )
    _write_report(backend_path, backend)

    first_json = tmp_path / "first" / "aggregate.json"
    first_markdown = tmp_path / "first" / "aggregate.md"
    second_json = tmp_path / "second" / "aggregate.json"
    second_markdown = tmp_path / "second" / "aggregate.md"
    common = ["--static-report", str(static_path)]

    first_exit = aggregate_main(
        [
            *common,
            "--operational-report",
            str(offline_one),
            "--operational-report",
            str(backend_path),
            "--operational-report",
            str(offline_two),
            "--json-out",
            str(first_json),
            "--markdown-out",
            str(first_markdown),
        ]
    )
    second_exit = aggregate_main(
        [
            *common,
            "--operational-report",
            str(offline_two),
            "--operational-report",
            str(offline_one),
            "--operational-report",
            str(backend_path),
            "--json-out",
            str(second_json),
            "--markdown-out",
            str(second_markdown),
        ]
    )

    assert first_exit == second_exit == 1
    assert first_json.read_bytes() == second_json.read_bytes()
    assert first_markdown.read_bytes() == second_markdown.read_bytes()
    assert b"<audit-temp>" in first_json.read_bytes()
    assert b"audit-assets-offline-" not in first_json.read_bytes()
    assert b"audit-assets-offline-" not in first_markdown.read_bytes()


def test_cli_rejects_malformed_input_without_writing_outputs(tmp_path, capsys):
    malformed_path = tmp_path / "malformed.json"
    payload = _report().to_dict()
    payload["checks"][0]["asset_id"] = "harness:orphan"
    malformed_path.write_text(json.dumps(payload), encoding="utf-8")
    json_out = tmp_path / "aggregate.json"
    markdown_out = tmp_path / "aggregate.md"

    exit_code = aggregate_main(
        [
            "--static-report",
            str(malformed_path),
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(markdown_out),
        ]
    )

    assert exit_code == 2
    assert "unknown asset_id" in capsys.readouterr().err
    assert not json_out.exists()
    assert not markdown_out.exists()


def test_aggregate_deduplicates_the_reserved_audit_global_row():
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
    installed = _report(global_check)

    aggregate = aggregate_reports(_report(), [installed, installed])

    assert len(
        [
            check
            for check in aggregate.checks
            if check.asset_id == "audit:installed-tier"
        ]
    ) == 1


def test_aggregate_suppresses_identical_duplicate_static_rows():
    static_rows = _static_checks()
    canonical = AuditReport(ASSETS, (*static_rows, static_rows[0]))

    aggregate = aggregate_reports(canonical, [])

    assert len([check for check in aggregate.checks if check.tier <= 1]) == 4


def test_aggregate_rejects_conflicting_duplicate_static_rows():
    static_rows = _static_checks()
    original = static_rows[0]
    conflicting = CheckResult(
        original.asset_id,
        original.check_id,
        original.profile,
        Status.FAIL,
        Severity.ERROR,
        original.required,
        "conflicting static result",
        tier=original.tier,
        owner=original.owner,
    )
    canonical = AuditReport(ASSETS, (*static_rows, conflicting))

    with pytest.raises(AggregationError, match="conflicting static"):
        aggregate_reports(canonical, [])


def test_aggregate_deduplicates_overlapping_rows_with_volatile_duration():
    first = replace(
        _operational_check(
            "harness:alpha", "offline-tests", "offline", 3, Status.FAIL
        ),
        message="command failed; exit_code=1; duration=0.125s; output=boom",
        duration_seconds=0.125,
        evidence_summary="command failed; output=boom",
    )
    second = replace(
        first,
        message="command failed; exit_code=1; duration=0.250s; output=boom",
        duration_seconds=0.25,
    )

    forward = aggregate_reports(_report(), [_report(first), _report(second)])
    reverse = aggregate_reports(_report(), [_report(second), _report(first)])

    assert render_json(forward) == render_json(reverse)
    rows = [check for check in forward.checks if check.check_id == "offline-tests"]
    assert len(rows) == 1


def test_cli_rejects_hardlinked_output_destinations(tmp_path, capsys):
    static_path = tmp_path / "static.json"
    _write_report(static_path, _report())
    json_out = tmp_path / "aggregate.json"
    markdown_out = tmp_path / "aggregate.md"
    json_out.write_text("unchanged", encoding="utf-8")
    markdown_out.hardlink_to(json_out)

    exit_code = aggregate_main(
        [
            "--static-report",
            str(static_path),
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(markdown_out),
        ]
    )

    assert exit_code == 2
    assert "same destination" in capsys.readouterr().err
    assert json_out.read_text(encoding="utf-8") == "unchanged"
