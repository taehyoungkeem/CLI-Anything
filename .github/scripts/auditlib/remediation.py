"""Deterministic remediation manifests and Phase 2 plan rendering."""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import stat
from collections import defaultdict
from pathlib import Path

from .artifacts import is_reserved_audit_global_check
from .discovery import HarnessAsset, SkillAsset, _regular_files_no_follow
from .models import (
    Asset,
    AuditReport,
    CheckResult,
    Status,
    normalise_audit_temp_paths,
)


SCHEMA_VERSION = 1
EVIDENCE_LIMIT = 512
HINT_LIMIT = 512

_PHASES = (
    ("direct-repairs", "P0", "Direct repairs"),
    ("triage-required", "P1", "Triage required"),
    ("audit-infrastructure", "P1", "Audit infrastructure"),
    ("blocked-prerequisites", "P1", "Blocked prerequisites"),
    ("managed-advisories", "P2", "Managed advisories"),
)

_FILE_REFERENCE = re.compile(
    r"(?<![A-Za-z0-9_.@+-])"
    r"(?P<path>"
    r"(?:[A-Za-z]:[\\/]|/|\.\.?[\\/])"
    r"(?:[A-Za-z0-9_.@+-]+[\\/])*"
    r"[A-Za-z0-9_.@+-]+\.[A-Za-z0-9]{1,12}"
    r"|(?:[A-Za-z0-9_.@+-]+[\\/])+"
    r"[A-Za-z0-9_.@+-]+\.[A-Za-z0-9]{1,12}"
    r")"
    r"(?::\d+(?::\d+)?)?"
)
_LINE_SUFFIX = re.compile(r":\d+(?::\d+)?$")
_WINDOWS_ABSOLUTE = re.compile(r"^[A-Za-z]:/")
_BARE_EVIDENCE_FILE = re.compile(
    r"(?:^|\s)(?P<path>(?:SKILL|README|TEST)\.md|setup\.py)$"
)
_HARNESS_SETUP_CHECKS = frozenset(
    {"python-floor", "entry-point", "dependency-metadata"}
)
_HARNESS_TEST_CHECKS = frozenset(
    {
        "render-output-test",
        "offline-tests",
        "installed-tests",
        "installed-resolver",
    }
)
_HARNESS_PRODUCTION_SOURCE_CHECKS = frozenset(
    {
        "click-groups",
        "default-repl",
        "json-output",
        "project-behavior",
        "render-backend",
        "render-export-behavior",
        "session-behavior",
        "session-locking",
    }
)
_HARNESS_DOCUMENTATION_CHECKS = frozenset(
    {"backend-documentation", "default-repl"}
)
_SKILL_DOCUMENT_CHECKS = frozenset(
    {
        "skill-frontmatter",
        "skill-runtime",
        "skill-name",
        "skill-trigger",
        "skill-length",
        "progressive-disclosure",
        "skill-references",
        "openai-quick-validator-result",
    }
)


class RemediationError(ValueError):
    """A report cannot be projected into trustworthy remediation records."""


def _fingerprint(value: object) -> str:
    canonical = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _bounded(value: str | None, limit: int) -> str:
    stable = normalise_audit_temp_paths(value or "")
    compact = " ".join(stable.split())
    if len(compact) <= limit:
        return compact
    return compact[: limit - 1].rstrip() + "…"


def _phase(
    check: CheckResult,
    editable: bool,
    *,
    audit_global: bool = False,
    has_direct_target: bool = False,
) -> tuple[str, str, str]:
    if audit_global:
        return ("audit-infrastructure", "P1", "advisory")
    if not editable:
        return ("managed-advisories", "P2", "advisory")
    if check.status is Status.BLOCKED:
        return ("blocked-prerequisites", "P1", "blocked")
    if not has_direct_target:
        return ("triage-required", "P1", "triage")
    return ("direct-repairs", "P0", "direct")


def _normalised_path(value: str) -> str | None:
    stable = normalise_audit_temp_paths(value).replace("\\", "/")
    stable = _LINE_SUFFIX.sub("", stable.strip().strip("'\""))
    if not stable or "<audit-temp>" in stable or "\x00" in stable:
        return None
    if any(part == ".." for part in stable.split("/")):
        return None
    normalised = posixpath.normpath(stable)
    return None if normalised in {"", "."} else normalised


def _is_absolute_path(value: str) -> bool:
    return value.startswith("/") or bool(_WINDOWS_ABSOLUTE.match(value))


def _within_root(path: str, root: str) -> bool:
    windows = bool(_WINDOWS_ABSOLUTE.match(path) or _WINDOWS_ABSOLUTE.match(root))
    candidate_key = path.casefold() if windows else path
    root_key = root.casefold() if windows else root
    return candidate_key == root_key or candidate_key.startswith(
        root_key.rstrip("/") + "/"
    )


def _same_path(first: Path, second: Path) -> bool:
    first_text = str(first)
    second_text = str(second)
    if os.name == "nt":
        return first_text.casefold() == second_text.casefold()
    return first_text == second_text


def _security_boundary(asset: Asset) -> tuple[Path, Path] | None:
    source_root = getattr(asset, "source_root", None)
    value = source_root if isinstance(source_root, str) else asset.path
    lexical_text = _normalised_path(value)
    if lexical_text is None or not _is_absolute_path(lexical_text):
        return None
    if _WINDOWS_ABSOLUTE.match(lexical_text) and os.name != "nt":
        return None
    lexical = Path(lexical_text)
    try:
        resolved = lexical.resolve(strict=True)
    except OSError:
        return None
    try:
        mode = resolved.stat().st_mode
    except OSError:
        return None
    if not stat.S_ISDIR(mode):
        return None
    return lexical, resolved


def _asset_metadata_is_safe(
    asset: Asset, lexical_boundary: Path, resolved_boundary: Path
) -> bool:
    if bool(getattr(asset, "broken_symlink", False)):
        return False
    asset_text = _normalised_path(asset.path)
    if asset_text is None or not _is_absolute_path(asset_text):
        return False
    if not _within_root(asset_text, lexical_boundary.as_posix()):
        return False
    asset_path = Path(asset_text)
    try:
        entry = asset_path.lstat()
        actual_resolved = asset_path.resolve(strict=True)
    except OSError:
        return False
    declared_symlink = bool(getattr(asset, "is_symlink", False))
    if stat.S_ISLNK(entry.st_mode) != declared_symlink:
        return False
    if not _within_root(
        actual_resolved.as_posix(), resolved_boundary.as_posix()
    ):
        return False

    declared_resolved = getattr(asset, "resolved_root", None)
    if not isinstance(declared_resolved, str):
        declared_resolved = getattr(asset, "resolved_path", None)
    if isinstance(declared_resolved, str):
        declared_text = _normalised_path(declared_resolved)
        if declared_text is None or not _is_absolute_path(declared_text):
            return False
        try:
            declared_path = Path(declared_text).resolve(strict=True)
        except OSError:
            return False
        if not _same_path(actual_resolved, declared_path):
            return False
    return True


def _symlink_components_stay_within(
    lexical_boundary: Path,
    resolved_boundary: Path,
    candidate: Path,
) -> bool:
    try:
        relative = candidate.relative_to(lexical_boundary)
    except ValueError:
        return False
    current = lexical_boundary
    for component in relative.parts:
        current = current / component
        try:
            entry = current.lstat()
        except OSError:
            return False
        if not stat.S_ISLNK(entry.st_mode):
            continue
        try:
            target = current.resolve(strict=True)
        except OSError:
            return False
        if not _within_root(target.as_posix(), resolved_boundary.as_posix()):
            return False
    return True


def _declared_symlinks_are_safe(
    asset: Asset,
    candidate: Path,
    lexical_boundary: Path,
    resolved_boundary: Path,
) -> bool:
    for raw_path in getattr(asset, "symlink_paths", ()):
        if not isinstance(raw_path, str):
            return False
        path_text = _normalised_path(raw_path)
        if path_text is None or not _is_absolute_path(path_text):
            return False
        if not _within_root(candidate.as_posix(), path_text):
            continue
        symlink_path = Path(path_text)
        if not _within_root(path_text, lexical_boundary.as_posix()):
            return False
        try:
            entry = symlink_path.lstat()
            target = symlink_path.resolve(strict=True)
        except OSError:
            return False
        if not stat.S_ISLNK(entry.st_mode):
            return False
        if not _within_root(target.as_posix(), resolved_boundary.as_posix()):
            return False
    return True


def _approved_file(asset: Asset, value: str) -> str | None:
    candidate = _normalised_path(value)
    if candidate is None:
        return None
    boundary = _security_boundary(asset)
    if boundary is None:
        return None
    lexical_boundary, resolved_boundary = boundary
    if not _asset_metadata_is_safe(
        asset, lexical_boundary, resolved_boundary
    ):
        return None
    if not _is_absolute_path(candidate):
        asset_root = _normalised_path(asset.path)
        if asset_root is None or not _is_absolute_path(asset_root):
            return None
        candidate = posixpath.normpath(f"{asset_root.rstrip('/')}/{candidate}")
    if not _within_root(candidate, lexical_boundary.as_posix()):
        return None
    candidate_path = Path(candidate)
    if not _symlink_components_stay_within(
        lexical_boundary, resolved_boundary, candidate_path
    ):
        return None
    if not _declared_symlinks_are_safe(
        asset, candidate_path, lexical_boundary, resolved_boundary
    ):
        return None
    try:
        resolved = candidate_path.resolve(strict=True)
        mode = resolved.stat().st_mode
    except OSError:
        return None
    if not stat.S_ISREG(mode):
        return None
    if not _within_root(resolved.as_posix(), resolved_boundary.as_posix()):
        return None
    return resolved.as_posix()


def _harness_package_root(asset: HarnessAsset) -> Path | None:
    namespace_root = Path(asset.path) / "cli_anything"
    if asset.package_name:
        package_root = namespace_root / asset.package_name
        try:
            entry = package_root.lstat()
        except OSError:
            return None
        if stat.S_ISDIR(entry.st_mode) and not stat.S_ISLNK(entry.st_mode):
            return package_root
    try:
        namespace_entry = namespace_root.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(namespace_entry.st_mode) or not stat.S_ISDIR(
        namespace_entry.st_mode
    ):
        return None
    packages = []
    for path in namespace_root.iterdir():
        try:
            entry = path.lstat()
        except OSError:
            continue
        if (
            stat.S_ISDIR(entry.st_mode)
            and not stat.S_ISLNK(entry.st_mode)
            and not path.name.startswith(".")
        ):
            packages.append(path)
    return packages[0] if len(packages) == 1 else None


def _is_test_path(path: Path, package_root: Path) -> bool:
    try:
        relative = path.relative_to(package_root)
    except ValueError:
        return False
    return any(
        part == "tests" or part.startswith("test_")
        for part in relative.parts
    )


def _production_source_files(asset: HarnessAsset) -> tuple[str, ...]:
    package_root = _harness_package_root(asset)
    if package_root is None:
        return ()
    return tuple(
        str(path)
        for path in _regular_files_no_follow(package_root)
        if path.suffix == ".py" and not _is_test_path(path, package_root)
    )


def _documentation_files(asset: HarnessAsset) -> tuple[str, ...]:
    package_root = _harness_package_root(asset)
    candidates = [Path(asset.path) / "README.md"]
    if package_root is not None:
        candidates.insert(0, package_root / "README.md")
    return tuple(str(path) for path in candidates)


def _metadata_files(asset: Asset, check_id: str) -> tuple[str, ...]:
    if isinstance(asset, HarnessAsset):
        if check_id in _HARNESS_SETUP_CHECKS:
            return (asset.setup_path,) if asset.setup_path else ()
        if check_id == "skill-mirror":
            return tuple(
                path
                for path in (asset.packaged_skill, asset.canonical_skill)
                if path
            )
        if check_id in _HARNESS_TEST_CHECKS:
            return asset.test_files
        files: list[str] = []
        if check_id in _HARNESS_PRODUCTION_SOURCE_CHECKS:
            files.extend(_production_source_files(asset))
        if check_id in _HARNESS_DOCUMENTATION_CHECKS:
            files.extend(_documentation_files(asset))
        if files:
            return tuple(files)
    if isinstance(asset, SkillAsset) and check_id in _SKILL_DOCUMENT_CHECKS:
        return (asset.path.rstrip("/\\") + "/SKILL.md",)
    return ()


def _evidence_files(summary: str) -> tuple[str, ...]:
    paths: list[str] = []
    for clause in summary.split(";"):
        searchable = clause.strip()
        if " -> " in searchable:
            searchable = searchable.split(" -> ", 1)[0].rstrip()
        paths.extend(
            match.group("path")
            for match in _FILE_REFERENCE.finditer(searchable)
        )
        if match := _BARE_EVIDENCE_FILE.search(searchable):
            paths.append(match.group("path"))
    return tuple(paths)


def _implicated_files(
    asset: Asset | None,
    check_id: str,
    command: list[str],
    evidence: tuple[str, ...],
) -> list[str]:
    if asset is None:
        return []
    implicated: set[str] = set()
    for part in command:
        if candidate := _approved_file(asset, part):
            implicated.add(candidate)
    for summary in evidence:
        for path in _evidence_files(summary):
            if candidate := _approved_file(asset, path):
                implicated.add(candidate)
    if not implicated:
        for path in _metadata_files(asset, check_id):
            if candidate := _approved_file(asset, path):
                implicated.add(candidate)
    if implicated:
        return sorted(implicated)
    return []


def _required_external_dependency(
    check: CheckResult, payload: dict[str, object]
) -> dict[str, str] | None:
    if check.status is not Status.BLOCKED:
        return None
    return {
        "category": str(payload["outcome"] or "blocked-prerequisite"),
        "evidence": _bounded(
            str(payload["evidence_summary"] or payload["message"]),
            EVIDENCE_LIMIT,
        ),
    }


def _proof(payload: dict[str, object]) -> dict[str, object]:
    command = [str(part) for part in payload["command"]]
    requires_isolated_environment = any(
        "<audit-temp>" in part for part in command
    )
    runnable = bool(command) and not requires_isolated_environment
    if requires_isolated_environment:
        note = "This proof requires a recreated isolated audit environment."
    elif runnable:
        note = "Run this recorded command after applying the remediation."
    else:
        note = "Rerun the recorded inspection method after remediation."
    return {
        "command": command if runnable else None,
        "command_template": command or None,
        "method": payload["evidence_method"],
        "note": note,
        "runnable": runnable,
    }


def _selected(check: CheckResult) -> bool:
    return (check.required and check.status is Status.FAIL) or (
        check.status is Status.BLOCKED
    )


def _unique_checks(report: AuditReport) -> tuple[CheckResult, ...]:
    assets = {asset.asset_id for asset in report.assets}
    unique: dict[tuple[str, str, str, int], CheckResult] = {}
    for check in report.checks:
        if (
            check.asset_id not in assets
            and not is_reserved_audit_global_check(check)
        ):
            raise RemediationError(f"orphan remediation check: {check.asset_id}")
        if check.tier not in {0, 1, 2, 3}:
            raise RemediationError(
                f"remediation check has invalid tier: {check.asset_id}/{check.check_id}"
            )
        key = (check.asset_id, check.check_id, check.profile, check.tier)
        previous = unique.get(key)
        if previous is None:
            unique[key] = check
            continue
        if previous.to_dict() != check.to_dict():
            identity = "/".join(str(part) for part in key)
            raise RemediationError(
                f"conflicting duplicate remediation findings for {identity}"
            )
    return tuple(unique.values())


def _record(check: CheckResult, asset: Asset | None) -> dict[str, object]:
    audit_global = asset is None
    if audit_global and not is_reserved_audit_global_check(check):
        raise RemediationError(f"orphan remediation check: {check.asset_id}")
    owner = "audit" if audit_global else asset.owner
    editable = False if audit_global else asset.editable
    payload = check.to_dict()
    command = [str(part) for part in payload["command"]]
    implicated_files = _implicated_files(
        asset,
        check.check_id,
        command,
        (str(check.evidence_summary or ""), check.message),
    )
    phase, priority, actionability = _phase(
        check,
        editable,
        audit_global=audit_global,
        has_direct_target=bool(implicated_files),
    )
    cluster_content = {
        "check_id": check.check_id,
        "outcome": payload["outcome"],
        "owner": owner,
        "phase": phase,
        "profile": check.profile,
    }
    record: dict[str, object] = {
        "actionability": actionability,
        "asset_id": check.asset_id if audit_global else asset.asset_id,
        "asset_kind": "audit-infrastructure" if audit_global else asset.kind,
        "asset_path": None if audit_global else asset.path,
        "check_id": check.check_id,
        "cluster_id": "cluster-" + _fingerprint(cluster_content),
        "editable": editable,
        "evidence_method": payload["evidence_method"],
        "evidence_summary": _bounded(
            str(payload["evidence_summary"] or payload["message"]),
            EVIDENCE_LIMIT,
        ),
        "execution_context": (
            None
            if payload["execution_context"] is None
            else _bounded(str(payload["execution_context"]), EVIDENCE_LIMIT)
        ),
        "implicated_files": implicated_files,
        "message": _bounded(str(payload["message"]), EVIDENCE_LIMIT),
        "outcome": payload["outcome"],
        "owner": owner,
        "phase": phase,
        "priority": priority,
        "profile": check.profile,
        "proof": _proof(payload),
        "remediation_hint": _bounded(
            str(payload["remediation_hint"] or ""), HINT_LIMIT
        ),
        "required": check.required,
        "required_external_dependency": _required_external_dependency(
            check, payload
        ),
        "severity": check.severity.value,
        "status": check.status.value,
        "tier": check.tier,
    }
    record["record_id"] = "rem-" + _fingerprint(record)
    return record


def build_remediation_manifest(report: AuditReport) -> dict[str, object]:
    """Project required failures and blockers into stable remediation records."""
    assets = {asset.asset_id: asset for asset in report.assets}
    records = sorted(
        (
            _record(check, assets.get(check.asset_id))
            for check in _unique_checks(report)
            if _selected(check)
        ),
        key=lambda record: (
            str(record["priority"]),
            str(record["phase"]),
            str(record["owner"]),
            str(record["asset_id"]),
            str(record["check_id"]),
            str(record["profile"]),
            int(record["tier"]),
            str(record["record_id"]),
        ),
    )
    by_phase: dict[str, list[str]] = defaultdict(list)
    by_cluster: dict[str, list[dict[str, object]]] = defaultdict(list)
    for record in records:
        by_phase[str(record["phase"])].append(str(record["record_id"]))
        by_cluster[str(record["cluster_id"])].append(record)

    phases = [
        {
            "phase_id": phase_id,
            "priority": priority,
            "record_ids": sorted(by_phase[phase_id]),
            "title": title,
        }
        for phase_id, priority, title in _PHASES
        if by_phase[phase_id]
    ]
    clusters = []
    for cluster_id in sorted(by_cluster):
        members = by_cluster[cluster_id]
        first = members[0]
        clusters.append(
            {
                "check_id": first["check_id"],
                "cluster_id": cluster_id,
                "outcome": first["outcome"],
                "owner": first["owner"],
                "phase": first["phase"],
                "priority": first["priority"],
                "profile": first["profile"],
                "record_ids": sorted(str(row["record_id"]) for row in members),
            }
        )

    report_payload = report.to_dict()
    return {
        "clusters": clusters,
        "inventory_fingerprint": _fingerprint(report_payload["assets"]),
        "phases": phases,
        "records": records,
        "schema_version": SCHEMA_VERSION,
        "source_report_fingerprint": _fingerprint(report_payload),
        "summary": {
            "advisory": sum(
                record["actionability"] == "advisory" for record in records
            ),
            "blocked": sum(record["status"] == "BLOCKED" for record in records),
            "editable": sum(record["editable"] is True for record in records),
            "record_count": len(records),
            "required_failures": sum(
                record["required"] is True and record["status"] == "FAIL"
                for record in records
            ),
        },
    }


def render_remediation_json(report: AuditReport) -> str:
    """Render a byte-stable remediation manifest."""
    return json.dumps(
        build_remediation_manifest(report),
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    )


def _markdown_text(value: object) -> str:
    return str(value).replace("\n", " ").replace("|", "\\|")


def render_remediation_markdown(report: AuditReport) -> str:
    """Render one deterministic follow-up plan per remediation cluster."""
    manifest = build_remediation_manifest(report)
    records = {
        str(record["record_id"]): record for record in manifest["records"]
    }
    clusters = {
        str(cluster["cluster_id"]): cluster for cluster in manifest["clusters"]
    }
    lines = [
        "# Phase 2 Remediation Plans",
        "",
        f"- Source report: `{manifest['source_report_fingerprint']}`",
        f"- Records: `{manifest['summary']['record_count']}`",
        f"- Required failures: `{manifest['summary']['required_failures']}`",
        f"- Blockers: `{manifest['summary']['blocked']}`",
    ]
    if not manifest["phases"]:
        lines.extend(["", "No required failures or blockers."])
        return "\n".join(lines) + "\n"

    for phase in manifest["phases"]:
        lines.extend(
            [
                "",
                f"## {phase['priority']} — {phase['title']}",
            ]
        )
        phase_clusters = sorted(
            {
                str(records[record_id]["cluster_id"])
                for record_id in phase["record_ids"]
            }
        )
        for cluster_id in phase_clusters:
            cluster = clusters[cluster_id]
            lines.extend(
                [
                    "",
                    f"### Plan `{cluster_id}` — `{_markdown_text(cluster['check_id'])}`",
                    "",
                    f"- Owner: `{_markdown_text(cluster['owner'])}`",
                    f"- Profile: `{_markdown_text(cluster['profile'])}`",
                    f"- Outcome: `{_markdown_text(cluster['outcome'] or 'unspecified')}`",
                ]
            )
            for record_id in cluster["record_ids"]:
                record = records[record_id]
                asset_id = _markdown_text(record["asset_id"])
                check_id = _markdown_text(record["check_id"])
                asset_path = _markdown_text(
                    record["asset_path"] or "audit-controller"
                )
                proof = record["proof"]
                implicated = ", ".join(
                    f"`{_markdown_text(path)}`"
                    for path in record["implicated_files"]
                )
                if not implicated:
                    if record["asset_kind"] == "audit-infrastructure":
                        implicated = "audit infrastructure"
                    elif record["actionability"] == "triage":
                        implicated = "none — triage required"
                    else:
                        implicated = "none recorded"
                dependency = record["required_external_dependency"]
                lines.extend(
                    [
                        "",
                        f"#### `{asset_id}` / `{check_id}`",
                        "",
                        f"- Record: `{record_id}`",
                        (
                            f"- Status: `{record['status']}`; "
                            f"severity: `{record['severity']}`; tier: `{record['tier']}`"
                        ),
                        (
                            f"- Editable: `{str(record['editable']).lower()}`; "
                            f"actionability: `{record['actionability']}`"
                        ),
                        f"- Asset path: `{asset_path}`",
                        f"- Implicated files: {implicated}",
                        f"- Evidence: {_markdown_text(record['evidence_summary'])}",
                        f"- Remediation: {_markdown_text(record['remediation_hint'])}",
                    ]
                )
                if dependency is not None:
                    lines.append(
                        "- Required external dependency: "
                        f"`{_markdown_text(dependency['category'])}` — "
                        f"{_markdown_text(dependency['evidence'])}"
                    )
                if proof["command"] is not None:
                    command_text = json.dumps(
                        proof["command"], ensure_ascii=False
                    )
                    lines.append(
                        f"- Proof command: `{_markdown_text(command_text)}`"
                    )
                elif proof["command_template"] is not None:
                    template_text = json.dumps(
                        proof["command_template"], ensure_ascii=False
                    )
                    lines.extend(
                        [
                            "- Proof command template: "
                            f"`{_markdown_text(template_text)}`",
                            f"- Proof note: {_markdown_text(proof['note'])}",
                        ]
                    )
                else:
                    lines.extend(
                        [
                            f"- Proof method: `{_markdown_text(proof['method'])}`",
                            f"- Proof note: {_markdown_text(proof['note'])}",
                        ]
                    )
    return "\n".join(lines) + "\n"
