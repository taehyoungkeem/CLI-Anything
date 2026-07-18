"""Deterministic JSON and Markdown rendering for audit reports."""

from __future__ import annotations

import json
from collections import Counter
from typing import Iterable, Sequence

from .models import (
    AuditReport,
    CheckResult,
    Status,
    normalise_audit_temp_paths,
)


def render_json(report: AuditReport) -> str:
    """Render an audit report as stable, human-readable JSON."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True)


def _cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _stable_cell(value: object) -> str:
    """Remove audit-owned random temporary roots from human-facing evidence."""
    return _cell(normalise_audit_temp_paths(str(value)))


def _table(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> list[str]:
    rendered_rows = list(rows)
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    lines.extend(
        "| " + " | ".join(_cell(value) for value in row) + " |"
        for row in rendered_rows
    )
    if not rendered_rows:
        lines.append("| None | " + " | ".join("0" for _ in headers[1:]) + " |")
    return lines


def _check_sort_key(check: CheckResult) -> tuple[object, ...]:
    return (
        check.asset_id,
        check.check_id,
        check.profile,
        check.status.value,
        check.severity.value,
        check.required,
        normalise_audit_temp_paths(check.message),
        tuple(normalise_audit_temp_paths(part) for part in check.command),
        normalise_audit_temp_paths(check.execution_context or ""),
        check.tier if check.tier is not None else 99,
        check.outcome.value if check.outcome is not None else "",
        check.owner or "",
        check.duration_seconds if check.duration_seconds is not None else -1.0,
        normalise_audit_temp_paths(check.evidence_method or ""),
        normalise_audit_temp_paths(check.evidence_summary or ""),
        normalise_audit_temp_paths(check.remediation_hint or ""),
    )


def _detail_lines(checks: Iterable[CheckResult]) -> list[str]:
    ordered = sorted(checks, key=_check_sort_key)
    if not ordered:
        return ["None."]
    lines: list[str] = []
    for check in ordered:
        details = f"; owner={_stable_cell(check.owner or 'audit')}"
        if check.tier is not None:
            details += f"; tier={check.tier}"
        if check.duration_seconds is not None:
            details += f"; duration={check.duration_seconds:.3f}s"
        if check.command:
            argv = json.dumps(list(check.command), ensure_ascii=False)
            details += f"; argv={_stable_cell(argv)}"
        if check.execution_context:
            details += f"; execution={_stable_cell(check.execution_context)}"
        if check.outcome is not None:
            details += f"; outcome={check.outcome.value}"
        if check.evidence_method:
            details += f"; evidence={_stable_cell(check.evidence_method)}"
        if check.evidence_summary:
            details += f"; summary={_stable_cell(check.evidence_summary)}"
        if check.remediation_hint:
            details += f"; remediation={_stable_cell(check.remediation_hint)}"
        lines.append(
            f"- `{_stable_cell(check.asset_id)}` / `{_stable_cell(check.check_id)}` "
            f"({_stable_cell(check.profile)}, {check.status.value}, "
            f"{check.severity.value}): {_stable_cell(check.message)}{details}"
        )
    return lines


def render_markdown(report: AuditReport) -> str:
    """Render deterministic summary counts, failures, and blockers."""
    inventory_counts = Counter((asset.owner, asset.kind) for asset in report.assets)
    assets_by_id = {asset.asset_id: asset for asset in report.assets}
    check_counts: Counter[tuple[str, str, str, str]] = Counter()
    for check in report.checks:
        asset = assets_by_id.get(check.asset_id)
        owner = asset.owner if asset is not None else "unknown"
        kind = asset.kind if asset is not None else "unknown"
        check_counts[(owner, kind, check.status.value, check.profile)] += 1

    required_failures = (
        check
        for check in report.checks
        if check.required and check.status is Status.FAIL
    )
    blockers = (
        check for check in report.checks if check.status is Status.BLOCKED
    )
    execution_evidence = (
        check
        for check in report.checks
        if check.command or check.execution_context
    )

    lines = [
        "# Audit Report",
        "",
        f"- Exit code: `{report.exit_code}`",
        f"- Assets: `{len(report.assets)}`",
        f"- Checks: `{len(report.checks)}`",
        "",
        "## Inventory counts by owner and kind",
        "",
        *_table(
            ("Owner", "Kind", "Count"),
            (
                (owner, kind, count)
                for (owner, kind), count in sorted(inventory_counts.items())
            ),
        ),
        "",
        "## Check counts by owner, kind, status, and profile",
        "",
        *_table(
            ("Owner", "Kind", "Status", "Profile", "Count"),
            (
                (*group, count)
                for group, count in sorted(check_counts.items())
            ),
        ),
        "",
        "## Execution evidence",
        "",
        *_detail_lines(execution_evidence),
        "",
        "## Required failures",
        "",
        *_detail_lines(required_failures),
        "",
        "## Blockers",
        "",
        *_detail_lines(blockers),
    ]
    return "\n".join(lines) + "\n"
