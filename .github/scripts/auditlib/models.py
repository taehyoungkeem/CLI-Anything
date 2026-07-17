"""Immutable records used by the asset audit pipeline."""

from __future__ import annotations

from dataclasses import dataclass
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


@dataclass(frozen=True)
class Asset:
    """One discoverable skill or harness."""

    asset_id: str
    kind: str
    path: str
    owner: str

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-ready representation with stable key order."""
        return {
            "asset_id": self.asset_id,
            "kind": self.kind,
            "owner": self.owner,
            "path": self.path,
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
            "profile": self.profile,
            "required": self.required,
            "severity": self.severity.value,
            "status": self.status.value,
        }


@dataclass(frozen=True)
class AuditReport:
    """Complete inventory and its check results."""

    assets: Sequence[Asset]
    checks: Sequence[CheckResult]

    def __post_init__(self) -> None:
        assets = tuple(self.assets)
        seen: set[str] = set()
        duplicate_ids: set[str] = set()
        for asset in assets:
            if asset.asset_id in seen:
                duplicate_ids.add(asset.asset_id)
            seen.add(asset.asset_id)
        if duplicate_ids:
            duplicates = ", ".join(sorted(duplicate_ids))
            raise ValueError(f"duplicate asset IDs: {duplicates}")

        object.__setattr__(self, "assets", assets)
        object.__setattr__(self, "checks", tuple(self.checks))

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
            ),
        )
        return {
            "assets": [asset.to_dict() for asset in assets],
            "checks": [check.to_dict() for check in checks],
            "exit_code": self.exit_code,
        }
