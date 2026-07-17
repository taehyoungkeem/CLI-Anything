"""Immutable records used by the asset audit pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Sequence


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

    def __post_init__(self) -> None:
        object.__setattr__(self, "command", tuple(str(part) for part in self.command))

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-ready representation with stable key order."""
        return {
            "asset_id": self.asset_id,
            "check_id": self.check_id,
            "command": list(self.command),
            "execution_context": self.execution_context,
            "message": self.message,
            "outcome": self.outcome.value if self.outcome is not None else None,
            "profile": self.profile,
            "required": self.required,
            "severity": self.severity.value,
            "status": self.status.value,
            "tier": self.tier,
        }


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
        for check in self.checks:
            targets = duplicate_targets.get(check.asset_id, (check.asset_id,))
            checks.extend(replace(check, asset_id=target) for target in targets)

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
                check.message,
                tuple(check.command),
                check.execution_context or "",
                check.tier if check.tier is not None else 99,
                check.outcome.value if check.outcome is not None else "",
            ),
        )
        return {
            "assets": [asset.to_dict() for asset in assets],
            "checks": [check.to_dict() for check in checks],
            "exit_code": self.exit_code,
        }
