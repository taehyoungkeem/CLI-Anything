"""Strict parsing helpers for persisted audit report artifacts."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from .discovery import HarnessAsset, SkillAsset
from .models import (
    Asset,
    AuditReport,
    CheckResult,
    OutcomeCategory,
    Severity,
    Status,
)


_REPORT_FIELDS = frozenset({"assets", "checks", "exit_code"})
_BASE_ASSET_FIELDS = frozenset(
    {"asset_id", "kind", "logical_id", "owner", "path", "editable"}
)
_SKILL_ASSET_FIELDS = _BASE_ASSET_FIELDS | frozenset(
    {
        "broken_symlink",
        "content_hash",
        "is_symlink",
        "required_profile",
        "resolved_path",
        "source_root",
        "symlink_paths",
    }
)
_HARNESS_ASSET_FIELDS = _BASE_ASSET_FIELDS | frozenset(
    {
        "backend_type",
        "broken_symlink",
        "canonical_skill",
        "content_hash",
        "declared_version",
        "dependencies",
        "distribution_name",
        "entry_point",
        "is_symlink",
        "package_candidates",
        "package_name",
        "packaged_skill",
        "python_requires",
        "resolved_path",
        "resolved_root",
        "setup_errors",
        "setup_path",
        "source_root",
        "symlink_paths",
        "test_files",
    }
)
_CHECK_FIELDS = frozenset(
    {
        "asset_id",
        "check_id",
        "command",
        "duration_seconds",
        "evidence_method",
        "evidence_summary",
        "execution_context",
        "message",
        "outcome",
        "owner",
        "profile",
        "remediation_hint",
        "required",
        "severity",
        "status",
        "tier",
    }
)
_OPERATIONAL_OUTCOMES_BY_STATUS = {
    Status.PASS: frozenset({OutcomeCategory.SUCCESS}),
    Status.NOT_APPLICABLE: frozenset({OutcomeCategory.NOT_APPLICABLE}),
    Status.FAIL: frozenset(
        {
            OutcomeCategory.EXECUTION_FAILURE,
            OutcomeCategory.UNSAFE_SOURCE,
            OutcomeCategory.TIMEOUT,
            OutcomeCategory.DESCENDANT_PROCESS_LEAK,
        }
    ),
    Status.BLOCKED: frozenset(
        {
            OutcomeCategory.POLICY_BLOCKED,
            OutcomeCategory.MISSING_BUILD_BACKEND,
            OutcomeCategory.MISSING_RUNTIME_PYTHON_DEPENDENCY,
            OutcomeCategory.MISSING_EXTERNAL_EXECUTABLE,
        }
    ),
}


class AuditArtifactError(ValueError):
    """A persisted audit report does not match the committed schema."""


@dataclass(frozen=True)
class AuditGlobalCheckSpec:
    """The one audit-controller row that intentionally has no asset."""

    asset_id: str
    check_id: str
    profile: str
    tier: int
    owner: str
    result_variants: frozenset[
        tuple[Status, Severity, bool, OutcomeCategory | None]
    ]

    def matches(self, check: CheckResult) -> bool:
        return (
            check.asset_id == self.asset_id
            and check.check_id == self.check_id
            and check.profile == self.profile
            and check.tier == self.tier
            and check.owner == self.owner
            and (
                check.status,
                check.severity,
                check.required,
                check.outcome,
            )
            in self.result_variants
        )


INSTALLED_TIER_PREFLIGHT = AuditGlobalCheckSpec(
    asset_id="audit:installed-tier",
    check_id="installed-build-backend-preflight",
    profile="installed",
    tier=2,
    owner="audit",
    result_variants=frozenset(
        {
            (
                Status.PASS,
                Severity.INFO,
                True,
                OutcomeCategory.SUCCESS,
            ),
            (
                Status.BLOCKED,
                Severity.WARNING,
                True,
                OutcomeCategory.MISSING_BUILD_BACKEND,
            ),
        }
    ),
)


def is_reserved_audit_global_check(check: CheckResult) -> bool:
    """Return whether *check* is the exact installed-tier global preflight row."""
    return INSTALLED_TIER_PREFLIGHT.matches(check)


def _error(source: str, message: str) -> AuditArtifactError:
    return AuditArtifactError(f"{source}: {message}")


def _fields(
    row: Mapping[str, object], expected: frozenset[str], label: str, source: str
) -> None:
    actual = frozenset(row)
    if actual == expected:
        return
    missing = sorted(expected - actual)
    unexpected = sorted(actual - expected)
    if label == "report" and unexpected and not missing:
        raise _error(source, f"unexpected field(s): {', '.join(unexpected)}")
    details: list[str] = []
    if missing:
        details.append("missing " + ", ".join(missing))
    if unexpected:
        details.append("unexpected " + ", ".join(unexpected))
    raise _error(source, f"invalid {label} fields ({'; '.join(details)})")


def _nonempty_string(
    row: Mapping[str, object], field: str, label: str, source: str
) -> str:
    value = row.get(field)
    if not isinstance(value, str) or not value:
        raise _error(source, f"{label} has no non-empty {field}")
    return value


def _optional_string(
    row: Mapping[str, object], field: str, label: str, source: str
) -> str | None:
    value = row.get(field)
    if value is not None and not isinstance(value, str):
        raise _error(source, f"{label} {field} must be a string or null")
    return value


def _string_array(
    row: Mapping[str, object],
    field: str,
    label: str,
    source: str,
    *,
    nullable: bool = False,
) -> tuple[str, ...] | None:
    value = row.get(field)
    if value is None and nullable:
        return None
    if not isinstance(value, list) or not all(
        isinstance(item, str) for item in value
    ):
        suffix = " or null" if nullable else ""
        raise _error(
            source,
            f"{label} {field} must be an array of strings{suffix}",
        )
    return tuple(value)


def _boolean(
    row: Mapping[str, object], field: str, label: str, source: str
) -> bool:
    value = row.get(field)
    if not isinstance(value, bool):
        raise _error(source, f"{label} {field} must be a boolean")
    return value


def _parse_asset(
    row: Mapping[str, object], *, label: str, source: str
) -> Asset:
    actual_fields = frozenset(row)
    kind = _nonempty_string(row, "kind", label, source)
    if actual_fields == _BASE_ASSET_FIELDS:
        expected_fields = _BASE_ASSET_FIELDS
        asset_type = Asset
    elif kind == "skill":
        expected_fields = _SKILL_ASSET_FIELDS
        asset_type = SkillAsset
    elif kind == "harness":
        expected_fields = _HARNESS_ASSET_FIELDS
        asset_type = HarnessAsset
    else:
        expected_fields = _BASE_ASSET_FIELDS
        asset_type = Asset
    _fields(row, expected_fields, "asset", source)

    asset_id = _nonempty_string(row, "asset_id", label, source)
    logical_id = _nonempty_string(row, "logical_id", label, source)
    owner = _nonempty_string(row, "owner", label, source)
    path = _nonempty_string(row, "path", label, source)
    editable = row.get("editable")
    expected_editable = owner in {"personal", "repository"}
    if not isinstance(editable, bool) or editable is not expected_editable:
        raise _error(
            source,
            f"asset {asset_id} editable must be {expected_editable} for {owner}",
        )
    if asset_type is Asset:
        return Asset(asset_id, kind, path, owner, logical_id=logical_id)

    values = dict(row)
    values.pop("editable")
    if asset_type is SkillAsset:
        _nonempty_string(row, "required_profile", label, source)
        _nonempty_string(row, "resolved_path", label, source)
        _nonempty_string(row, "source_root", label, source)
        _boolean(row, "is_symlink", label, source)
        _boolean(row, "broken_symlink", label, source)
        _optional_string(row, "content_hash", label, source)
        values["symlink_paths"] = _string_array(
            row, "symlink_paths", label, source
        )
        try:
            return SkillAsset(**values)
        except (TypeError, ValueError) as error:
            raise _error(
                source, f"{label} is not a valid skill asset: {error}"
            ) from error

    for field in ("resolved_path", "resolved_root", "source_root"):
        _nonempty_string(row, field, label, source)
    for field in (
        "setup_path",
        "content_hash",
        "package_name",
        "distribution_name",
        "declared_version",
        "python_requires",
        "entry_point",
        "canonical_skill",
        "packaged_skill",
        "backend_type",
    ):
        value = _optional_string(row, field, label, source)
        if field in {"setup_path", "content_hash"} and value is None:
            raise _error(source, f"{label} {field} must be a string")
    _boolean(row, "is_symlink", label, source)
    _boolean(row, "broken_symlink", label, source)
    _string_array(row, "dependencies", label, source, nullable=True)
    for field in (
        "test_files",
        "package_candidates",
        "setup_errors",
        "symlink_paths",
    ):
        _string_array(row, field, label, source)
    try:
        return HarnessAsset.from_dict(values)
    except (TypeError, ValueError) as error:
        raise _error(
            source, f"{label} is not a valid harness asset: {error}"
        ) from error


def parse_audit_report(
    payload: object, *, source: str = "audit report"
) -> AuditReport:
    """Validate and rebuild one complete audit report without coercion."""
    if not isinstance(payload, Mapping):
        raise _error(source, "JSON root must be an object")
    _fields(payload, _REPORT_FIELDS, "report", source)
    raw_assets = payload.get("assets")
    raw_checks = payload.get("checks")
    if not isinstance(raw_assets, list) or not all(
        isinstance(row, Mapping) for row in raw_assets
    ):
        raise _error(source, "assets must be an array of objects")
    if not isinstance(raw_checks, list) or not all(
        isinstance(row, Mapping) for row in raw_checks
    ):
        raise _error(source, "checks must be an array of objects")

    assets: list[Asset] = []
    owners: dict[str, str] = {}
    for index, row in enumerate(raw_assets):
        label = f"asset[{index}]"
        asset = _parse_asset(row, label=label, source=source)
        asset_id = asset.asset_id
        if asset_id.startswith("audit:"):
            raise _error(
                source,
                f"asset {asset_id} uses the reserved audit namespace",
            )
        if asset_id in owners:
            raise _error(source, f"duplicate asset_id: {asset_id}")
        owners[asset_id] = asset.owner
        assets.append(asset)

    checks: list[CheckResult] = []
    for index, row in enumerate(raw_checks):
        label = f"check[{index}]"
        _fields(row, _CHECK_FIELDS, "check", source)
        asset_id = _nonempty_string(row, "asset_id", label, source)
        owner = _nonempty_string(row, "owner", label, source)
        if asset_id in owners and owner != owners[asset_id]:
            raise _error(
                source,
                f"check owner mismatch for {asset_id}: {owner} != {owners[asset_id]}",
            )
        _nonempty_string(row, "check_id", label, source)
        _nonempty_string(row, "profile", label, source)
        if not isinstance(row.get("message"), str):
            raise _error(source, f"check {asset_id} message must be a string")
        if not isinstance(row.get("required"), bool):
            raise _error(source, f"check {asset_id} required must be a boolean")
        try:
            status = Status(row.get("status"))
        except (TypeError, ValueError) as error:
            raise _error(
                source,
                f"check {asset_id} has unsupported status: {row.get('status')!r}",
            ) from error
        try:
            Severity(row.get("severity"))
        except (TypeError, ValueError) as error:
            raise _error(
                source,
                f"check {asset_id} has unsupported severity: {row.get('severity')!r}",
            ) from error
        tier = row.get("tier")
        if (
            not isinstance(tier, int)
            or isinstance(tier, bool)
            or tier not in {0, 1, 2, 3}
        ):
            raise _error(source, f"check {asset_id} tier must be one of 0, 1, 2, 3")
        command = row.get("command")
        if not isinstance(command, list) or not all(
            isinstance(part, str) for part in command
        ):
            raise _error(
                source, f"check {asset_id} command must be an array of strings"
            )
        duration = row.get("duration_seconds")
        if duration is not None and (
            not isinstance(duration, (int, float))
            or isinstance(duration, bool)
            or not math.isfinite(duration)
            or duration < 0
        ):
            raise _error(
                source,
                f"check {asset_id} duration_seconds must be finite, non-negative, or null",
            )
        for field in (
            "evidence_method",
            "evidence_summary",
            "remediation_hint",
        ):
            _nonempty_string(row, field, f"check {asset_id}", source)
        _optional_string(
            row, "execution_context", f"check {asset_id}", source
        )
        outcome = _optional_string(row, "outcome", f"check {asset_id}", source)
        outcome_category: OutcomeCategory | None = None
        if outcome is not None:
            try:
                outcome_category = OutcomeCategory(outcome)
            except ValueError as error:
                raise _error(
                    source,
                    f"check {asset_id} has unsupported outcome: {outcome!r}",
                ) from error
        check = CheckResult.from_dict(row)
        if asset_id not in owners:
            if is_reserved_audit_global_check(check):
                checks.append(check)
                continue
            if asset_id.startswith("audit:"):
                raise _error(
                    source,
                    f"check does not match the reserved audit global tuple: {asset_id}",
                )
            raise _error(source, f"check references unknown asset_id: {asset_id}")
        if tier in {2, 3} and outcome is None:
            raise _error(
                source,
                f"operational check {asset_id} must have a structured outcome",
            )
        if (
            tier in {2, 3}
            and outcome_category not in _OPERATIONAL_OUTCOMES_BY_STATUS[status]
        ):
            raise _error(
                source,
                f"check {asset_id} cannot pair {status.value} status with "
                f"{outcome} outcome",
            )
        checks.append(check)

    report_exit = payload.get("exit_code")
    if (
        not isinstance(report_exit, int)
        or isinstance(report_exit, bool)
        or report_exit not in {0, 1}
    ):
        raise _error(source, "exit_code must be integer 0 or 1")
    semantic_exit = int(
        any(
            check.required
            and check.severity is Severity.ERROR
            and check.status is Status.FAIL
            for check in checks
        )
    )
    if report_exit != semantic_exit:
        raise _error(
            source,
            f"exit_code {report_exit} does not match required failure semantics {semantic_exit}",
        )
    return AuditReport(assets, checks)


def load_audit_report(path: Path) -> AuditReport:
    """Load one strict JSON report from disk."""

    def reject_constant(value: str) -> object:
        raise AuditArtifactError(f"{path}: invalid JSON constant {value}")

    try:
        payload = json.loads(
            path.read_text(encoding="utf-8"),
            parse_constant=reject_constant,
        )
    except AuditArtifactError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise AuditArtifactError(f"{path}: cannot load JSON: {error}") from error
    return parse_audit_report(payload, source=str(path))
