#!/usr/bin/env python3
"""Generate and compare the repository-only static audit CI baseline."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path


SCHEMA_VERSION = 2
SCOPE = "repository"
_SEVERITIES = frozenset({"INFO", "WARNING", "ERROR"})
_STATUSES = frozenset({"PASS", "FAIL", "BLOCKED", "NOT_APPLICABLE"})
_SOURCE_LOCATION_RE = re.compile(
    r"(?P<path>(?:<repo>/|(?:[A-Za-z]:)?/)?"
    r"(?:[^\s,;:]+/)*[^\s,;:]+\.[A-Za-z][A-Za-z0-9]*):"
    r"[0-9]+(?::[0-9]+)?"
)


class AuditBaselineError(ValueError):
    """The audit artifact or baseline cannot be compared safely."""


@dataclass(frozen=True)
class BaselineComparison:
    """Machine-readable result of one regression comparison."""

    new_required_failures: tuple[str, ...] = ()
    resolved_required_failures: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.new_required_failures and not self.errors

    @property
    def exit_code(self) -> int:
        return int(not self.ok)


def generate_baseline(
    report: Mapping[str, object], repo_root: Path
) -> dict[str, object]:
    """Return a compact, path-independent baseline projection."""
    assets, checks = _report_rows(report)
    root = repo_root.expanduser().resolve(strict=False)
    repository_assets: list[dict[str, object]] = []
    repository_asset_ids: set[str] = set()
    for asset in assets:
        asset_id = _string_field(asset, "asset_id")
        owner = _string_field(asset, "owner")
        if owner != SCOPE:
            continue
        repository_asset_ids.add(asset_id)
        repository_assets.append(
            {
                "asset_id": asset_id,
                "kind": _string_field(asset, "kind"),
                "logical_id": str(asset.get("logical_id") or asset_id),
                "path": _repository_relative_path(asset, root),
            }
        )

    inventory_records = sorted(
        repository_assets,
        key=lambda row: (
            str(row["asset_id"]),
            str(row["kind"]),
            str(row["logical_id"]),
            str(row["path"]),
        ),
    )
    required_failures = sorted(
        {
            fingerprint
            for check in checks
            if _is_repository_required_failure(check, repository_asset_ids)
            for fingerprint in _required_failure_fingerprints(check, root)
        }
    )
    body: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "scope": SCOPE,
        "inventory": {
            "count": len(inventory_records),
            "fingerprint": _fingerprint(inventory_records),
        },
        "required_failures": required_failures,
    }
    return {**body, "baseline_fingerprint": _fingerprint(body)}


def compare_baseline(
    baseline: Mapping[str, object],
    report: Mapping[str, object],
    repo_root: Path,
    *,
    audit_exit: int,
) -> BaselineComparison:
    """Allow resolved findings while rejecting regressions and baseline drift."""
    errors = list(_baseline_errors(baseline))
    current = generate_baseline(report, repo_root)
    report_exit = report.get("exit_code")
    if audit_exit not in {0, 1}:
        errors.append(f"audit exit {audit_exit} is not a supported report exit")
    if not isinstance(report_exit, int) or isinstance(report_exit, bool):
        errors.append("structured report has no integer exit_code")
    elif report_exit != audit_exit:
        errors.append(
            f"audit exit {audit_exit} does not match report exit_code {report_exit}"
        )

    baseline_inventory = baseline.get("inventory")
    current_inventory = current["inventory"]
    if baseline_inventory != current_inventory:
        errors.append("repository inventory drift detected; regenerate intentionally")

    baseline_failures = _fingerprint_set(
        baseline.get("required_failures"), "required_failures"
    )
    current_failures = _fingerprint_set(
        current.get("required_failures"), "current required_failures"
    )
    return BaselineComparison(
        new_required_failures=tuple(sorted(current_failures - baseline_failures)),
        resolved_required_failures=tuple(
            sorted(baseline_failures - current_failures)
        ),
        errors=tuple(dict.fromkeys(errors)),
    )


def _report_rows(
    report: Mapping[str, object],
) -> tuple[list[Mapping[str, object]], list[Mapping[str, object]]]:
    if not isinstance(report, Mapping):
        raise AuditBaselineError("audit report must be a JSON object")
    assets = report.get("assets")
    checks = report.get("checks")
    if not isinstance(assets, list) or not all(
        isinstance(row, Mapping) for row in assets
    ):
        raise AuditBaselineError("audit report assets must be an array of objects")
    if not isinstance(checks, list) or not all(
        isinstance(row, Mapping) for row in checks
    ):
        raise AuditBaselineError("audit report checks must be an array of objects")
    asset_rows = list(assets)
    check_rows = list(checks)
    owners: dict[str, str] = {}
    for asset in asset_rows:
        asset_id = _string_field(asset, "asset_id")
        if asset_id in owners:
            raise AuditBaselineError(
                f"duplicate asset_id in audit report: {asset_id}"
            )
        owners[asset_id] = _string_field(asset, "owner")
        _string_field(asset, "kind")
        _string_field(asset, "path")
        logical_id = asset.get("logical_id")
        if logical_id is not None and (
            not isinstance(logical_id, str) or not logical_id
        ):
            raise AuditBaselineError(
                f"audit asset {asset_id} has invalid logical_id"
            )
        editable = asset.get("editable")
        if editable is not None and not isinstance(editable, bool):
            raise AuditBaselineError(
                f"audit asset {asset_id} editable must be a boolean"
            )

    for check in check_rows:
        _validate_check_row(check, owners)

    report_exit = report.get("exit_code")
    if (
        not isinstance(report_exit, int)
        or isinstance(report_exit, bool)
        or report_exit not in {0, 1}
    ):
        raise AuditBaselineError("structured report has no valid integer exit_code")
    semantic_exit = int(
        any(
            check["required"] is True
            and check["severity"] == "ERROR"
            and check["status"] == "FAIL"
            for check in check_rows
        )
    )
    if report_exit != semantic_exit:
        raise AuditBaselineError(
            "structured report exit_code does not match required failure semantics"
        )
    return asset_rows, check_rows


def _validate_check_row(
    check: Mapping[str, object], owners: Mapping[str, str]
) -> None:
    asset_id = _string_field(check, "asset_id")
    if asset_id not in owners:
        raise AuditBaselineError(
            f"audit check references unknown asset_id: {asset_id}"
        )
    owner = _string_field(check, "owner")
    if owner != owners[asset_id]:
        raise AuditBaselineError(
            f"audit check owner mismatch for {asset_id}: {owner} != {owners[asset_id]}"
        )
    _string_field(check, "check_id")
    _string_field(check, "profile")
    if not isinstance(check.get("message"), str):
        raise AuditBaselineError(f"audit check {asset_id} message must be a string")
    if not isinstance(check.get("required"), bool):
        raise AuditBaselineError(f"audit check {asset_id} required must be a boolean")
    severity = check.get("severity")
    if not isinstance(severity, str) or severity not in _SEVERITIES:
        raise AuditBaselineError(
            f"audit check {asset_id} has unsupported severity: {severity!r}"
        )
    status = check.get("status")
    if not isinstance(status, str) or status not in _STATUSES:
        raise AuditBaselineError(
            f"audit check {asset_id} has unsupported status: {status!r}"
        )
    tier = check.get("tier")
    if tier is not None and (
        not isinstance(tier, int) or isinstance(tier, bool) or tier < 0
    ):
        raise AuditBaselineError(
            f"audit check {asset_id} tier must be a non-negative integer or null"
        )
    command = check.get("command")
    if command is not None and (
        not isinstance(command, list)
        or not all(isinstance(part, str) for part in command)
    ):
        raise AuditBaselineError(
            f"audit check {asset_id} command must be an array of strings"
        )
    duration = check.get("duration_seconds")
    if duration is not None and (
        not isinstance(duration, (int, float))
        or isinstance(duration, bool)
        or duration < 0
    ):
        raise AuditBaselineError(
            f"audit check {asset_id} duration_seconds must be non-negative or null"
        )
    for field in (
        "evidence_method",
        "evidence_summary",
        "execution_context",
        "outcome",
        "remediation_hint",
    ):
        value = check.get(field)
        if value is not None and not isinstance(value, str):
            raise AuditBaselineError(
                f"audit check {asset_id} {field} must be a string or null"
            )


def _repository_relative_path(
    asset: Mapping[str, object], root: Path
) -> str:
    raw_path = _string_field(asset, "path")
    path = Path(raw_path).expanduser().resolve(strict=False)
    try:
        return path.relative_to(root).as_posix()
    except ValueError as error:
        raise AuditBaselineError(
            f"repository asset is outside --repo-root: {asset.get('asset_id')}"
        ) from error


def _is_repository_required_failure(
    check: Mapping[str, object],
    repository_asset_ids: set[str],
) -> bool:
    asset_id = _string_field(check, "asset_id")
    return (
        asset_id in repository_asset_ids
        and check.get("required") is True
        and check.get("severity") == "ERROR"
        and check.get("status") == "FAIL"
    )


def _normalised_failure_evidence(
    check: Mapping[str, object], root: Path
) -> str:
    evidence = check.get("evidence_summary")
    if not isinstance(evidence, str) or not evidence:
        evidence = check.get("message")
    if not isinstance(evidence, str):
        raise AuditBaselineError(
            "required failure has no string evidence_summary or message"
        )
    normalized = evidence.replace("\\", "/")
    root_text = root.as_posix().rstrip("/")
    if root_text:
        normalized = normalized.replace(root_text, "<repo>")
    return normalized


def _required_failure_fingerprints(
    check: Mapping[str, object], root: Path
) -> tuple[str, ...]:
    occurrence_keys = sorted(_failure_occurrence_keys(check, root))
    seen: dict[str, int] = {}
    fingerprints: list[str] = []
    for occurrence_key in occurrence_keys:
        ordinal = seen.get(occurrence_key, 0) + 1
        seen[occurrence_key] = ordinal
        fingerprints.append(
            _fingerprint(
                {
                    "asset_id": _string_field(check, "asset_id"),
                    "check_id": _string_field(check, "check_id"),
                    "profile": _string_field(check, "profile"),
                    "tier": check.get("tier"),
                    "evidence_occurrence": occurrence_key,
                    "occurrence_ordinal": ordinal,
                }
            )
        )
    return tuple(fingerprints)


def _failure_occurrence_keys(
    check: Mapping[str, object], root: Path
) -> tuple[str, ...]:
    evidence = _normalised_failure_evidence(check, root)
    locations = tuple(_SOURCE_LOCATION_RE.finditer(evidence))
    if not locations:
        return (_fingerprint({"evidence": evidence}),)

    global_context = evidence[: locations[0].start()].strip(" \t,;:")
    occurrences: list[str] = []
    for index, location in enumerate(locations):
        next_start = (
            locations[index + 1].start()
            if index + 1 < len(locations)
            else len(evidence)
        )
        local_context = evidence[location.end() : next_start]
        local_context = local_context.strip().rstrip(",;").strip()
        occurrences.append(
            _fingerprint(
                {
                    "path": location.group("path"),
                    "global_context": global_context,
                    "local_context": local_context,
                }
            )
        )
    return tuple(occurrences)


def _baseline_errors(baseline: Mapping[str, object]) -> tuple[str, ...]:
    if not isinstance(baseline, Mapping):
        return ("baseline must be a JSON object",)
    errors: list[str] = []
    if baseline.get("schema_version") != SCHEMA_VERSION:
        errors.append("unsupported baseline schema_version")
    if baseline.get("scope") != SCOPE:
        errors.append("baseline scope must be repository")
    body = {
        "schema_version": baseline.get("schema_version"),
        "scope": baseline.get("scope"),
        "inventory": baseline.get("inventory"),
        "required_failures": baseline.get("required_failures"),
    }
    if baseline.get("baseline_fingerprint") != _fingerprint(body):
        errors.append("baseline fingerprint drift detected")
    try:
        _fingerprint_set(baseline.get("required_failures"), "required_failures")
    except AuditBaselineError as error:
        errors.append(str(error))
    inventory = baseline.get("inventory")
    if not isinstance(inventory, Mapping):
        errors.append("baseline inventory must be an object")
    elif (
        not isinstance(inventory.get("count"), int)
        or isinstance(inventory.get("count"), bool)
        or not _is_fingerprint(inventory.get("fingerprint"))
    ):
        errors.append("baseline inventory count/fingerprint is invalid")
    return tuple(errors)


def _fingerprint_set(value: object, label: str) -> set[str]:
    if not isinstance(value, list) or not all(_is_fingerprint(item) for item in value):
        raise AuditBaselineError(f"{label} must contain SHA-256 fingerprints")
    if value != sorted(set(value)):
        raise AuditBaselineError(f"{label} must be sorted and unique")
    return set(value)


def _is_fingerprint(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _string_field(row: Mapping[str, object], field: str) -> str:
    value = row.get(field)
    if not isinstance(value, str) or not value:
        raise AuditBaselineError(f"audit row has no non-empty {field}")
    return value


def _fingerprint(value: object) -> str:
    canonical = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _load_json(path: Path) -> Mapping[str, object]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, Mapping):
        raise AuditBaselineError(f"JSON root must be an object: {path}")
    return payload


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate")
    generate.add_argument("--report", type=Path, required=True)
    generate.add_argument("--repo-root", type=Path, required=True)
    generate.add_argument("--output", type=Path, required=True)
    compare = commands.add_parser("compare")
    compare.add_argument("--baseline", type=Path, required=True)
    compare.add_argument("--report", type=Path, required=True)
    compare.add_argument("--repo-root", type=Path, required=True)
    compare.add_argument("--audit-exit", type=int, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        report = _load_json(args.report)
        if args.command == "generate":
            baseline = generate_baseline(report, args.repo_root)
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(
                json.dumps(baseline, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            return 0
        baseline = _load_json(args.baseline)
        comparison = compare_baseline(
            baseline,
            report,
            args.repo_root,
            audit_exit=args.audit_exit,
        )
    except Exception as error:  # CI must turn every malformed/crashed tool state red.
        print(
            f"audit baseline tool crash: {type(error).__name__}: {error}",
            file=sys.stderr,
        )
        return 2

    print(
        "audit baseline comparison: "
        f"new={len(comparison.new_required_failures)} "
        f"resolved={len(comparison.resolved_required_failures)} "
        f"errors={len(comparison.errors)}"
    )
    for error in comparison.errors:
        print(f"error: {error}", file=sys.stderr)
    return comparison.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
