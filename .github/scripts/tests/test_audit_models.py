import pytest

from auditlib.models import Asset, AuditReport, CheckResult, Severity, Status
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


def test_json_is_stable_regardless_of_input_order():
    a = Asset("skill:a", "skill", "/tmp/a", "personal")
    b = Asset("skill:b", "skill", "/tmp/b", "personal")
    assert render_json(AuditReport([b, a], [])) == render_json(AuditReport([a, b], []))


@pytest.mark.parametrize("reverse", [False, True])
def test_duplicate_asset_ids_are_rejected_regardless_of_input_order(reverse):
    personal = Asset("skill:a", "skill", "/tmp/personal/a", "personal")
    managed = Asset("skill:a", "skill", "/tmp/managed/a", "plugin-managed")
    assets = [personal, managed]
    if reverse:
        assets.reverse()

    with pytest.raises(ValueError, match=r"^duplicate asset IDs: skill:a$"):
        AuditReport(assets, [])
