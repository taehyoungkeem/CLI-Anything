"""Immutable records used by the asset audit pipeline."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Mapping, Sequence


_AUDIT_TEMP_PATH = re.compile(
    r"(?:[A-Za-z]:)?(?:[/\\][^/\\\s;|,\]\)\"']+)*"
    r"[/\\]audit-assets-(?:offline|installed)-[^/\\\s;|,\]\)\"']+"
)


def normalise_audit_temp_paths(value: str) -> str:
    """Replace audit-owned random temporary roots with one stable marker."""
    return _AUDIT_TEMP_PATH.sub("<audit-temp>", value)


class Status(str, Enum):
    """Outcome of one audit check."""

    PASS = "PASS"
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class Severity(str, Enum):
    """Impact of one audit check result."""

    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


class OutcomeCategory(str, Enum):
    """Machine-readable explanation for an operational check outcome."""

    SUCCESS = "success"
    POLICY_BLOCKED = "policy-blocked"
    MISSING_BUILD_BACKEND = "missing-build-backend"
    MISSING_RUNTIME_PYTHON_DEPENDENCY = "missing-runtime-python-dependency"
    MISSING_EXTERNAL_EXECUTABLE = "missing-external-executable"
    UNSAFE_SOURCE = "unsafe-source"
    TIMEOUT = "timeout"
    DESCENDANT_PROCESS_LEAK = "descendant-process-leak"
    EXECUTION_FAILURE = "execution-failure"
    NOT_APPLICABLE = "not-applicable"


@dataclass(frozen=True)
class Asset:
    """One discoverable skill or harness."""

    asset_id: str
    kind: str
    path: str
    owner: str
    logical_id: str | None = field(default=None, kw_only=True)

    def __post_init__(self) -> None:
        if self.logical_id is None:
            object.__setattr__(self, "logical_id", self.asset_id)

    @property
    def editable(self) -> bool:
        """Whether audit policy permits direct edits to this asset."""
        return self.owner in {"personal", "repository"}

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-ready representation with stable key order."""
        return {
            "asset_id": self.asset_id,
            "kind": self.kind,
            "logical_id": self.logical_id,
            "owner": self.owner,
            "path": self.path,
            "editable": self.editable,
        }


@dataclass(frozen=True)
class CheckResult:
    """Outcome and evidence for one check of one asset."""

    asset_id: str
    check_id: str
    profile: str
    status: Status
    severity: Severity
    required: bool
    message: str
    command: Sequence[str] = ()
    execution_context: str | None = None
    tier: int | None = field(default=None, kw_only=True)
    outcome: OutcomeCategory | None = field(default=None, kw_only=True)
    owner: str | None = field(default=None, kw_only=True)
    duration_seconds: float | None = field(default=None, kw_only=True)
    evidence_method: str | None = field(default=None, kw_only=True)
    evidence_summary: str | None = field(default=None, kw_only=True)
    remediation_hint: str | None = field(default=None, kw_only=True)

    def __post_init__(self) -> None:
        object.__setattr__(self, "command", tuple(str(part) for part in self.command))
        if self.duration_seconds is not None:
            duration = float(self.duration_seconds)
            if duration < 0:
                raise ValueError("duration_seconds must not be negative")
            object.__setattr__(self, "duration_seconds", duration)
        if not self.evidence_method:
            if self.tier in {0, 1}:
                method = "static-analysis"
            elif self.command:
                method = "subprocess"
            elif self.execution_context:
                method = "execution-policy"
            else:
                method = "reported-message"
            object.__setattr__(self, "evidence_method", method)
        if not self.evidence_summary:
            object.__setattr__(self, "evidence_summary", self.message)
        if not self.remediation_hint:
            if self.status in {Status.PASS, Status.NOT_APPLICABLE}:
                remediation = "No remediation required."
            elif self.status is Status.BLOCKED:
                remediation = "Satisfy the reported prerequisite and rerun this check."
            else:
                remediation = "Correct the reported condition and rerun this check."
            object.__setattr__(self, "remediation_hint", remediation)

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-ready representation with stable key order."""
        return {
            "asset_id": self.asset_id,
            "check_id": self.check_id,
            "command": [
                normalise_audit_temp_paths(part) for part in self.command
            ],
            "duration_seconds": self.duration_seconds,
            "evidence_method": (
                None
                if self.evidence_method is None
                else normalise_audit_temp_paths(self.evidence_method)
            ),
            "evidence_summary": (
                None
                if self.evidence_summary is None
                else normalise_audit_temp_paths(self.evidence_summary)
            ),
            "execution_context": (
                None
                if self.execution_context is None
                else normalise_audit_temp_paths(self.execution_context)
            ),
            "message": normalise_audit_temp_paths(self.message),
            "outcome": self.outcome.value if self.outcome is not None else None,
            "owner": self.owner,
            "profile": self.profile,
            "remediation_hint": (
                None
                if self.remediation_hint is None
                else normalise_audit_temp_paths(self.remediation_hint)
            ),
            "required": self.required,
            "severity": self.severity.value,
            "status": self.status.value,
            "tier": self.tier,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> "CheckResult":
        """Rebuild a check row, including legacy rows without new evidence fields."""
        raw_outcome = payload.get("outcome")
        return cls(
            asset_id=str(payload["asset_id"]),
            check_id=str(payload["check_id"]),
            profile=str(payload["profile"]),
            status=Status(str(payload["status"])),
            severity=Severity(str(payload["severity"])),
            required=bool(payload["required"]),
            message=str(payload["message"]),
            command=tuple(str(part) for part in payload.get("command", ())),
            execution_context=(
                None
                if payload.get("execution_context") is None
                else str(payload["execution_context"])
            ),
            tier=(None if payload.get("tier") is None else int(payload["tier"])),
            outcome=(
                None
                if raw_outcome is None
                else OutcomeCategory(str(raw_outcome))
            ),
            owner=(None if payload.get("owner") is None else str(payload["owner"])),
            duration_seconds=(
                None
                if payload.get("duration_seconds") is None
                else float(payload["duration_seconds"])
            ),
            evidence_method=(
                None
                if payload.get("evidence_method") is None
                else str(payload["evidence_method"])
            ),
            evidence_summary=(
                None
                if payload.get("evidence_summary") is None
                else str(payload["evidence_summary"])
            ),
            remediation_hint=(
                None
                if payload.get("remediation_hint") is None
                else str(payload["remediation_hint"])
            ),
        )


def qualify_duplicate_asset_ids(assets: Sequence[Asset]) -> tuple[Asset, ...]:
    """Path-qualify colliding IDs while retaining each logical identity."""
    grouped: dict[str, list[Asset]] = {}
    for asset in assets:
        grouped.setdefault(asset.asset_id, []).append(asset)

    qualified: list[Asset] = []
    for asset_id, group in grouped.items():
        if len(group) == 1:
            asset = group[0]
            if asset.logical_id is None:
                asset = replace(asset, logical_id=asset_id)
            qualified.append(asset)
            continue

        ordered = sorted(
            group,
            key=lambda asset: (asset.path, asset.kind, asset.owner, repr(asset)),
        )
        path_counts: dict[str, int] = {}
        for asset in ordered:
            qualifier = asset.path.replace("\\", "/")
            count = path_counts.get(qualifier, 0) + 1
            path_counts[qualifier] = count
            suffix = "" if count == 1 else f"#{count}"
            qualified.append(
                replace(
                    asset,
                    asset_id=f"{asset_id}@{qualifier}{suffix}",
                    logical_id=asset_id,
                )
            )
    return tuple(qualified)


@dataclass(frozen=True)
class AuditReport:
    """Complete inventory and its check results."""

    assets: Sequence[Asset]
    checks: Sequence[CheckResult]

    def __post_init__(self) -> None:
        original_assets = tuple(self.assets)
        collisions = {
            asset_id
            for asset_id in {asset.asset_id for asset in original_assets}
            if sum(asset.asset_id == asset_id for asset in original_assets) > 1
        }
        assets = qualify_duplicate_asset_ids(original_assets)
        checks: list[CheckResult] = []
        duplicate_targets = {
            logical_id: tuple(
                asset.asset_id
                for asset in assets
                if asset.logical_id == logical_id
            )
            for logical_id in collisions
        }
        owners = {asset.asset_id: asset.owner for asset in assets}
        for check in self.checks:
            targets = duplicate_targets.get(check.asset_id, (check.asset_id,))
            checks.extend(
                replace(
                    check,
                    asset_id=target,
                    owner=check.owner or owners.get(target, "audit"),
                )
                for target in targets
            )

        existing_identity_checks = {
            check.asset_id
            for check in checks
            if check.check_id == "inventory-logical-id"
        }
        for logical_id, target_ids in sorted(duplicate_targets.items()):
            evidence = ", ".join(target_ids)
            for target_id in target_ids:
                if target_id in existing_identity_checks:
                    continue
                checks.append(
                    CheckResult(
                        target_id,
                        "inventory-logical-id",
                        "inventory-integrity",
                        Status.FAIL,
                        Severity.ERROR,
                        True,
                        f"Duplicate logical ID {logical_id!r}: {evidence}",
                        tier=0,
                        owner=owners.get(target_id, "audit"),
                    )
                )

        object.__setattr__(self, "assets", assets)
        object.__setattr__(self, "checks", tuple(checks))

    @property
    def exit_code(self) -> int:
        return int(
            any(
                check.required
                and check.severity is Severity.ERROR
                and check.status is Status.FAIL
                for check in self.checks
            )
        )

    def to_dict(self) -> dict[str, object]:
        """Return a deterministic JSON-ready representation."""
        assets = sorted(
            self.assets,
            key=lambda asset: (
                asset.asset_id,
                asset.kind,
                asset.owner,
                asset.path,
            ),
        )
        checks = sorted(
            self.checks,
            key=lambda check: (
                check.asset_id,
                check.check_id,
                check.profile,
                check.status.value,
                check.severity.value,
                check.required,
                normalise_audit_temp_paths(check.message),
                tuple(
                    normalise_audit_temp_paths(part) for part in check.command
                ),
                normalise_audit_temp_paths(check.execution_context or ""),
                check.tier if check.tier is not None else 99,
                check.outcome.value if check.outcome is not None else "",
                check.owner or "",
                (
                    check.duration_seconds
                    if check.duration_seconds is not None
                    else -1.0
                ),
                normalise_audit_temp_paths(check.evidence_method or ""),
                normalise_audit_temp_paths(check.evidence_summary or ""),
                normalise_audit_temp_paths(check.remediation_hint or ""),
            ),
        )
        return {
            "assets": [asset.to_dict() for asset in assets],
            "checks": [check.to_dict() for check in checks],
            "exit_code": self.exit_code,
        }
