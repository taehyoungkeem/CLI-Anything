"""Validated, audit-owned policy for safe backend availability probes.

Repository policy chooses only a probe kind and a required executable.  This
module owns the resulting argv so policy data can never smuggle shell syntax,
target-package imports, credentials, or caller-controlled application args into
the backend audit tier.
"""

from __future__ import annotations

import json
import math
import re
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from .execution import MAX_OUTPUT_BYTES, ProbeSpec


AUDIT_CONTROLLER_CODE = "print('audit backend executable prerequisite available')"
MAX_BACKEND_TIMEOUT_SECONDS = 30.0

_PROBE_FIELDS = frozenset(
    {
        "probe_kind",
        "executable",
        "read_only",
        "timeout_seconds",
        "max_output_bytes",
        "redact_output",
    }
)
_PROBE_KINDS = frozenset({"executable_available", "executable_version"})
_UNSUPPORTED_REASON_FIELDS = frozenset({"code", "message", "requirements"})
_UNSUPPORTED_REASON_CODES = frozenset(
    {
        "authenticated-remote-service",
        "interactive-application",
        "local-network-service",
        "no-external-backend",
        "platform-specific-installation",
        "remote-network-service",
        "unsafe-availability-command",
    }
)
_REQUIREMENT_FIELDS = frozenset({"kind", "name"})
_REQUIREMENT_KINDS = frozenset(
    {
        "application",
        "environment",
        "executable",
        "network",
        "path",
        "platform",
        "python-package",
        "service",
    }
)
_EXECUTABLE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
_ENVIRONMENT_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")


class BackendProbePolicyError(ValueError):
    """The audit-owned backend policy is incomplete or unsafe."""


@dataclass(frozen=True)
class BackendRequirement:
    """One exact prerequisite explaining why a backend cannot be probed."""

    kind: str
    name: str


@dataclass(frozen=True)
class BackendUnsupportedReason:
    """Structured evidence for a deliberately non-executable policy entry."""

    code: str
    message: str
    requirements: tuple[BackendRequirement, ...]


@dataclass(frozen=True)
class UnsupportedBackendDefinition:
    """A backend whose only meaningful check violates audit safety policy."""

    asset_id: str
    unsupported_reason: BackendUnsupportedReason

    @property
    def probe(self) -> None:
        return None

    @property
    def blocked_message(self) -> str:
        requirements = ", ".join(
            f"{requirement.kind}:{requirement.name}"
            for requirement in self.unsupported_reason.requirements
        )
        return (
            "backend probe unsupported by audit policy; "
            f"code={self.unsupported_reason.code}; "
            f"{self.unsupported_reason.message}; requirements={requirements}"
        )


@dataclass(frozen=True)
class BackendProbeDefinition:
    """A validated exact probe whose argv is generated only by audit code."""

    asset_id: str
    probe_kind: str
    executable: str
    read_only: bool
    timeout_seconds: float
    max_output_bytes: int
    redact_output: bool

    def to_probe_spec(self, controller_python: str = sys.executable) -> ProbeSpec:
        """Build the exact authorized argv without importing target packages."""
        if self.probe_kind == "executable_available":
            argv = (
                controller_python,
                "-I",
                "-c",
                AUDIT_CONTROLLER_CODE,
            )
            required_executables = (self.executable,)
        elif self.probe_kind == "executable_version":
            argv = (self.executable, "--version")
            required_executables = (self.executable,)
        else:  # pragma: no cover - construction is closed by validation
            raise BackendProbePolicyError(
                f"unsupported probe_kind for {self.asset_id}: {self.probe_kind}"
            )
        return ProbeSpec(
            asset_id=self.asset_id,
            probe_id=f"backend-{self.probe_kind}",
            argv=argv,
            read_only=self.read_only,
            required_executables=required_executables,
        )


BackendDefinition = BackendProbeDefinition | UnsupportedBackendDefinition


@dataclass(frozen=True)
class BackendProbePolicy:
    """Complete one-to-one mapping from discovered harness IDs to definitions."""

    entries: tuple[tuple[str, BackendDefinition], ...]

    @property
    def asset_ids(self) -> tuple[str, ...]:
        return tuple(asset_id for asset_id, _definition in self.entries)

    def entry_for(self, asset_id: str) -> BackendDefinition:
        for candidate, definition in self.entries:
            if candidate == asset_id:
                return definition
        raise BackendProbePolicyError(f"unknown backend policy asset: {asset_id}")


def load_policy_document(path: Path) -> Mapping[str, object]:
    """Load JSON while rejecting duplicate object keys at every nesting level."""

    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise BackendProbePolicyError(
                    f"duplicate JSON object key: {key}"
                )
            result[key] = value
        return result

    try:
        payload = json.loads(
            Path(path).read_text(encoding="utf-8"),
            object_pairs_hook=unique_object,
        )
    except BackendProbePolicyError:
        raise
    except (OSError, json.JSONDecodeError) as error:
        raise BackendProbePolicyError(
            f"cannot load audit policy {path}: {error}"
        ) from error
    if not isinstance(payload, dict):
        raise BackendProbePolicyError(
            f"audit policy must contain an object: {path}"
        )
    return payload


def validate_backend_policy(
    policy: Mapping[str, object],
    harness_ids: Iterable[str],
) -> BackendProbePolicy:
    """Validate schema and exact coverage for the currently discovered harnesses."""
    configured = policy.get("backend_probes")
    if not isinstance(configured, Mapping):
        raise BackendProbePolicyError("audit policy backend_probes must be an object")

    discovered = tuple(str(asset_id) for asset_id in harness_ids)
    duplicate_discovered = _duplicates(discovered)
    if duplicate_discovered:
        raise BackendProbePolicyError(
            "discovered harness IDs are not unique: "
            + ", ".join(duplicate_discovered)
        )
    known = set(discovered)
    configured_ids = set(configured)
    missing = sorted(known - configured_ids)
    unknown = sorted(configured_ids - known)
    coverage_errors: list[str] = []
    if missing:
        coverage_errors.append("missing entries: " + ", ".join(missing))
    if unknown:
        coverage_errors.append("unknown entries: " + ", ".join(unknown))
    if coverage_errors:
        raise BackendProbePolicyError(
            "backend policy coverage mismatch; " + "; ".join(coverage_errors)
        )

    entries = tuple(
        (
            asset_id,
            _validate_entry(asset_id, configured[asset_id]),
        )
        for asset_id in sorted(known)
    )
    return BackendProbePolicy(entries)


def backend_definition_for(
    policy: Mapping[str, object], asset_id: str
) -> BackendDefinition:
    """Validate one selected entry without weakening full coverage validation."""
    configured = policy.get("backend_probes")
    if not isinstance(configured, Mapping):
        raise BackendProbePolicyError("audit policy backend_probes must be an object")
    if asset_id not in configured:
        raise BackendProbePolicyError(
            f"no explicit backend policy entry is available for {asset_id}"
        )
    return _validate_entry(asset_id, configured[asset_id])


def _validate_entry(asset_id: str, raw_entry: object) -> BackendDefinition:
    if not isinstance(raw_entry, Mapping):
        raise BackendProbePolicyError(
            f"backend policy entry for {asset_id} must be an object"
        )
    if "unsupported_reason" in raw_entry:
        unsupported = sorted(
            str(field) for field in raw_entry if field != "unsupported_reason"
        )
        if unsupported:
            raise BackendProbePolicyError(
                f"backend policy entry {asset_id} has unsupported fields: "
                + ", ".join(unsupported)
            )
        return UnsupportedBackendDefinition(
            asset_id=asset_id,
            unsupported_reason=_validate_unsupported_reason(
                asset_id, raw_entry["unsupported_reason"]
            ),
        )
    return _validate_probe(asset_id, raw_entry)


def _validate_probe(
    asset_id: str, raw_probe: Mapping[object, object]
) -> BackendProbeDefinition:
    unsupported = sorted(
        str(field) for field in raw_probe if field not in _PROBE_FIELDS
    )
    if unsupported:
        raise BackendProbePolicyError(
            f"backend probe {asset_id} has unsupported fields: "
            + ", ".join(unsupported)
        )
    missing = sorted(field for field in _PROBE_FIELDS if field not in raw_probe)
    if missing:
        raise BackendProbePolicyError(
            f"backend probe {asset_id} is missing fields: " + ", ".join(missing)
        )

    probe_kind = raw_probe["probe_kind"]
    if not isinstance(probe_kind, str) or probe_kind not in _PROBE_KINDS:
        raise BackendProbePolicyError(
            f"backend probe {asset_id} has unsupported probe_kind: {probe_kind!r}"
        )
    executable = raw_probe["executable"]
    if (
        not isinstance(executable, str)
        or _EXECUTABLE_NAME.fullmatch(executable) is None
    ):
        raise BackendProbePolicyError(
            f"backend probe {asset_id} has invalid executable"
        )
    if raw_probe["read_only"] is not True:
        raise BackendProbePolicyError(
            f"backend probe {asset_id} read_only must be true"
        )

    timeout = raw_probe["timeout_seconds"]
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
        or timeout > MAX_BACKEND_TIMEOUT_SECONDS
    ):
        raise BackendProbePolicyError(
            f"backend probe {asset_id} timeout_seconds must be greater than 0 "
            f"and at most {MAX_BACKEND_TIMEOUT_SECONDS:g}"
        )
    output_limit = raw_probe["max_output_bytes"]
    if isinstance(output_limit, bool) or output_limit != MAX_OUTPUT_BYTES:
        raise BackendProbePolicyError(
            f"backend probe {asset_id} max_output_bytes must equal "
            f"the enforced audit bound {MAX_OUTPUT_BYTES}"
        )
    if raw_probe["redact_output"] is not True:
        raise BackendProbePolicyError(
            f"backend probe {asset_id} redact_output must be true"
        )
    return BackendProbeDefinition(
        asset_id=asset_id,
        probe_kind=probe_kind,
        executable=executable,
        read_only=True,
        timeout_seconds=float(timeout),
        max_output_bytes=MAX_OUTPUT_BYTES,
        redact_output=True,
    )


def _validate_unsupported_reason(
    asset_id: str, raw_reason: object
) -> BackendUnsupportedReason:
    if not isinstance(raw_reason, Mapping):
        raise BackendProbePolicyError(
            f"unsupported_reason for {asset_id} must be an object"
        )
    unsupported = sorted(
        str(field)
        for field in raw_reason
        if field not in _UNSUPPORTED_REASON_FIELDS
    )
    if unsupported:
        raise BackendProbePolicyError(
            f"unsupported_reason {asset_id} has unsupported fields: "
            + ", ".join(unsupported)
        )
    missing = sorted(
        field for field in _UNSUPPORTED_REASON_FIELDS if field not in raw_reason
    )
    if missing:
        raise BackendProbePolicyError(
            f"unsupported_reason {asset_id} is missing fields: "
            + ", ".join(missing)
        )

    code = raw_reason["code"]
    if not isinstance(code, str) or code not in _UNSUPPORTED_REASON_CODES:
        raise BackendProbePolicyError(
            f"unsupported reason code for {asset_id} is not allowlisted: {code!r}"
        )
    message = raw_reason["message"]
    if not _safe_text(message, maximum=500):
        raise BackendProbePolicyError(
            f"unsupported_reason {asset_id} has invalid message"
        )
    raw_requirements = raw_reason["requirements"]
    if not isinstance(raw_requirements, list) or not raw_requirements:
        raise BackendProbePolicyError(
            f"unsupported_reason {asset_id} requirements must not be empty"
        )
    requirements = tuple(
        _validate_requirement(asset_id, raw_requirement)
        for raw_requirement in raw_requirements
    )
    duplicate_requirements = _duplicates(
        f"{requirement.kind}:{requirement.name}" for requirement in requirements
    )
    if duplicate_requirements:
        raise BackendProbePolicyError(
            f"unsupported_reason {asset_id} has duplicate requirements: "
            + ", ".join(duplicate_requirements)
        )
    return BackendUnsupportedReason(
        code=code,
        message=message,
        requirements=requirements,
    )


def _validate_requirement(
    asset_id: str, raw_requirement: object
) -> BackendRequirement:
    if not isinstance(raw_requirement, Mapping):
        raise BackendProbePolicyError(
            f"unsupported_reason {asset_id} requirement must be an object"
        )
    unsupported = sorted(
        str(field)
        for field in raw_requirement
        if field not in _REQUIREMENT_FIELDS
    )
    if unsupported:
        raise BackendProbePolicyError(
            f"unsupported_reason {asset_id} requirement has unsupported fields: "
            + ", ".join(unsupported)
        )
    missing = sorted(
        field for field in _REQUIREMENT_FIELDS if field not in raw_requirement
    )
    if missing:
        raise BackendProbePolicyError(
            f"unsupported_reason {asset_id} requirement is missing fields: "
            + ", ".join(missing)
        )
    kind = raw_requirement["kind"]
    name = raw_requirement["name"]
    if not isinstance(kind, str) or kind not in _REQUIREMENT_KINDS:
        raise BackendProbePolicyError(
            f"unsupported requirement kind for {asset_id} is not allowlisted: "
            f"{kind!r}"
        )
    if not _safe_text(name, maximum=200):
        raise BackendProbePolicyError(
            f"unsupported_reason {asset_id} has invalid requirement name"
        )
    if kind == "environment" and _ENVIRONMENT_NAME.fullmatch(name) is None:
        raise BackendProbePolicyError(
            f"unsupported_reason {asset_id} has invalid environment requirement"
        )
    return BackendRequirement(kind=kind, name=name)


def _safe_text(value: object, *, maximum: int) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= maximum
        and value.strip() == value
        and all(character.isprintable() for character in value)
    )


def _duplicates(values: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    duplicates: set[str] = set()
    for value in values:
        if value in seen:
            duplicates.add(value)
        seen.add(value)
    return tuple(sorted(duplicates))
