import json
from pathlib import Path

import pytest

import audit_baseline


def _report(
    repo_root: Path,
    *,
    assets: tuple[str, ...] = ("skill:a",),
    failures: tuple[str, ...] = (),
) -> dict[str, object]:
    asset_rows = [
        {
            "asset_id": asset_id,
            "kind": "skill",
            "logical_id": asset_id,
            "owner": "repository",
            "path": str(repo_root / "skills" / asset_id.removeprefix("skill:")),
            "editable": True,
        }
        for asset_id in assets
    ]
    checks = [
        {
            "asset_id": "skill:a",
            "check_id": check_id,
            "profile": "agent-skills-standard",
            "status": "FAIL",
            "severity": "ERROR",
            "required": True,
            "message": f"failure at {repo_root}",
            "owner": "repository",
            "tier": 1,
        }
        for check_id in failures
    ]
    return {
        "assets": asset_rows,
        "checks": checks,
        "exit_code": int(bool(failures)),
    }


def test_baseline_is_reproducible_and_contains_no_machine_paths(tmp_path):
    first_root = tmp_path / "machine-one" / "repo"
    second_root = tmp_path / "machine-two" / "repo"
    first_report = _report(first_root, failures=("schema",))
    first_report["checks"][0]["message"] = (
        f"{first_root}/src/parser.py:10 unsafe XML parser call"
    )
    second_report = _report(second_root, failures=("schema",))
    second_report["checks"][0]["message"] = (
        f"{second_root}/src/parser.py:999 unsafe XML parser call"
    )

    first = audit_baseline.generate_baseline(
        first_report, first_root
    )
    second = audit_baseline.generate_baseline(
        second_report, second_root
    )

    assert first == second
    assert first["scope"] == "repository"
    assert str(tmp_path) not in json.dumps(first, sort_keys=True)
    assert len(first["inventory"]["fingerprint"]) == 64
    assert len(first["baseline_fingerprint"]) == 64


def test_new_required_failure_fails_the_gate(tmp_path):
    repo_root = tmp_path / "repo"
    baseline = audit_baseline.generate_baseline(
        _report(repo_root, failures=("schema",)), repo_root
    )

    comparison = audit_baseline.compare_baseline(
        baseline,
        _report(repo_root, failures=("schema", "references")),
        repo_root,
        audit_exit=1,
    )

    assert comparison.ok is False
    assert len(comparison.new_required_failures) == 1
    assert comparison.exit_code == 1


def test_new_occurrence_within_existing_failure_fails_the_gate(tmp_path):
    repo_root = tmp_path / "repo"
    baseline_report = _report(repo_root, failures=("security-unsafe-xml",))
    baseline_report["checks"][0]["message"] = (
        f"{repo_root}/parser.py:10 unsafe XML parser call"
    )
    baseline = audit_baseline.generate_baseline(baseline_report, repo_root)
    current = _report(repo_root, failures=("security-unsafe-xml",))
    current["checks"][0]["message"] = (
        f"{repo_root}/parser.py:10 unsafe XML parser call; "
        f"{repo_root}/parser.py:20 unsafe XML parser call"
    )

    comparison = audit_baseline.compare_baseline(
        baseline,
        current,
        repo_root,
        audit_exit=1,
    )

    assert comparison.ok is False
    assert len(comparison.new_required_failures) == 1
    assert comparison.resolved_required_failures == ()
    assert comparison.exit_code == 1


def test_line_only_shift_keeps_the_same_failure_occurrence(tmp_path):
    repo_root = tmp_path / "repo"
    baseline_report = _report(repo_root, failures=("security-unsafe-xml",))
    baseline_report["checks"][0]["message"] = (
        f"{repo_root}/parser.py:10 unsafe XML parser call"
    )
    baseline = audit_baseline.generate_baseline(baseline_report, repo_root)
    current = _report(repo_root, failures=("security-unsafe-xml",))
    current["checks"][0]["message"] = (
        f"{repo_root}/parser.py:11 unsafe XML parser call"
    )

    comparison = audit_baseline.compare_baseline(
        baseline,
        current,
        repo_root,
        audit_exit=1,
    )

    assert comparison.ok is True
    assert comparison.new_required_failures == ()
    assert comparison.resolved_required_failures == ()
    assert comparison.exit_code == 0


def test_removing_one_of_two_occurrences_is_resolved_without_a_regression(
    tmp_path,
):
    repo_root = tmp_path / "repo"
    baseline_report = _report(repo_root, failures=("security-unsafe-xml",))
    baseline_report["checks"][0]["message"] = (
        f"{repo_root}/parser.py:10 unsafe XML parser call; "
        f"{repo_root}/parser.py:20 unsafe XML parser call"
    )
    baseline = audit_baseline.generate_baseline(baseline_report, repo_root)
    current = _report(repo_root, failures=("security-unsafe-xml",))
    current["checks"][0]["message"] = (
        f"{repo_root}/parser.py:20 unsafe XML parser call"
    )

    comparison = audit_baseline.compare_baseline(
        baseline,
        current,
        repo_root,
        audit_exit=1,
    )

    assert comparison.ok is True
    assert comparison.new_required_failures == ()
    assert len(comparison.resolved_required_failures) == 1
    assert comparison.exit_code == 0


@pytest.mark.parametrize(
    "current_evidence",
    [
        "other.py:10 unsafe XML parser call",
        "parser.py:10 unsafe JSON parser call",
    ],
)
def test_different_file_or_semantic_evidence_is_a_new_occurrence(
    tmp_path, current_evidence
):
    repo_root = tmp_path / "repo"
    baseline_report = _report(repo_root, failures=("security-unsafe-xml",))
    baseline_report["checks"][0]["message"] = (
        f"{repo_root}/parser.py:10 unsafe XML parser call"
    )
    baseline = audit_baseline.generate_baseline(baseline_report, repo_root)
    current = _report(repo_root, failures=("security-unsafe-xml",))
    current["checks"][0]["message"] = f"{repo_root}/{current_evidence}"

    comparison = audit_baseline.compare_baseline(
        baseline,
        current,
        repo_root,
        audit_exit=1,
    )

    assert comparison.ok is False
    assert len(comparison.new_required_failures) == 1
    assert len(comparison.resolved_required_failures) == 1
    assert comparison.exit_code == 1


def test_resolved_required_failure_is_allowed(tmp_path):
    repo_root = tmp_path / "repo"
    baseline = audit_baseline.generate_baseline(
        _report(repo_root, failures=("schema",)), repo_root
    )

    comparison = audit_baseline.compare_baseline(
        baseline,
        _report(repo_root),
        repo_root,
        audit_exit=0,
    )

    assert comparison.ok is True
    assert len(comparison.resolved_required_failures) == 1
    assert comparison.exit_code == 0


def test_inventory_drift_and_baseline_tampering_fail_the_gate(tmp_path):
    repo_root = tmp_path / "repo"
    baseline = audit_baseline.generate_baseline(_report(repo_root), repo_root)
    drifted_report = _report(repo_root, assets=("skill:a", "skill:b"))

    inventory_drift = audit_baseline.compare_baseline(
        baseline, drifted_report, repo_root, audit_exit=0
    )
    tampered = json.loads(json.dumps(baseline))
    tampered["required_failures"].append("0" * 64)
    baseline_drift = audit_baseline.compare_baseline(
        tampered, _report(repo_root), repo_root, audit_exit=0
    )

    assert inventory_drift.ok is False
    assert "inventory drift" in " ".join(inventory_drift.errors)
    assert baseline_drift.ok is False
    assert "baseline fingerprint" in " ".join(baseline_drift.errors)


def test_missing_report_is_reported_as_tool_crash(tmp_path, capsys):
    repo_root = tmp_path / "repo"
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(
        json.dumps(audit_baseline.generate_baseline(_report(repo_root), repo_root)),
        encoding="utf-8",
    )

    exit_code = audit_baseline.main(
        [
            "compare",
            "--baseline",
            str(baseline_path),
            "--report",
            str(tmp_path / "missing-audit.json"),
            "--repo-root",
            str(repo_root),
            "--audit-exit",
            "1",
        ]
    )

    assert exit_code == 2
    assert "tool crash" in capsys.readouterr().err.lower()


def test_audit_exit_must_match_the_structured_report(tmp_path):
    repo_root = tmp_path / "repo"
    baseline = audit_baseline.generate_baseline(_report(repo_root), repo_root)

    comparison = audit_baseline.compare_baseline(
        baseline, _report(repo_root), repo_root, audit_exit=1
    )

    assert comparison.ok is False
    assert "audit exit" in " ".join(comparison.errors)


def test_repository_failure_cannot_hide_behind_a_check_owner_override(tmp_path):
    repo_root = tmp_path / "repo"
    baseline = audit_baseline.generate_baseline(_report(repo_root), repo_root)
    current = _report(repo_root, failures=("schema",))
    current["checks"][0]["owner"] = "personal"

    with pytest.raises(audit_baseline.AuditBaselineError, match="owner mismatch"):
        audit_baseline.compare_baseline(
            baseline,
            current,
            repo_root,
            audit_exit=1,
        )


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("orphan", "unknown asset_id"),
        ("duplicate", "duplicate asset_id"),
        ("required", "required must be a boolean"),
        ("severity", "unsupported severity"),
        ("status", "unsupported status"),
    ],
)
def test_malformed_report_invariants_are_rejected(tmp_path, case, message):
    repo_root = tmp_path / "repo"
    report = _report(repo_root, failures=("schema",))
    if case == "orphan":
        report["checks"][0]["asset_id"] = "skill:missing"
    elif case == "duplicate":
        report["assets"].append(dict(report["assets"][0]))
    elif case == "required":
        report["checks"][0]["required"] = "true"
    elif case == "severity":
        report["checks"][0]["severity"] = "error"
    else:
        report["checks"][0]["status"] = "FAILED"

    with pytest.raises(audit_baseline.AuditBaselineError, match=message):
        audit_baseline.generate_baseline(report, repo_root)


def test_structured_report_exit_must_match_required_failure_semantics(tmp_path):
    repo_root = tmp_path / "repo"
    report = _report(repo_root, failures=("schema",))
    report["exit_code"] = 0

    with pytest.raises(
        audit_baseline.AuditBaselineError,
        match="exit_code does not match required failure semantics",
    ):
        audit_baseline.generate_baseline(report, repo_root)
