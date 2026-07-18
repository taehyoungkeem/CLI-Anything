"""Deterministic remediation manifests and Phase 2 plan rendering."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from pathlib import PurePath

from .artifacts import is_reserved_audit_global_check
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
    ("audit-infrastructure", "P1", "Audit infrastructure"),
    ("blocked-prerequisites", "P1", "Blocked prerequisites"),
    ("managed-advisories", "P2", "Managed advisories"),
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
    check: CheckResult, editable: bool, *, audit_global: bool = False
) -> tuple[str, str, str]:
    if audit_global:
        return ("audit-infrastructure", "P1", "advisory")
    if not editable:
        return ("managed-advisories", "P2", "advisory")
    if check.status is Status.BLOCKED:
        return ("blocked-prerequisites", "P1", "blocked")
    return ("direct-repairs", "P0", "direct")


def _implicated_files(asset: Asset | None, command: list[str]) -> list[str]:
    if asset is None:
        return []
    implicated = {asset.path}
    asset_prefix = asset.path.rstrip("/\\") + "/"
    for part in command:
        stable = normalise_audit_temp_paths(part).replace("\\", "/")
        if "<audit-temp>" in stable or not PurePath(stable).is_absolute():
            continue
        if stable == asset.path or stable.startswith(asset_prefix):
            implicated.add(stable)
    return sorted(implicated)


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
    phase, priority, actionability = _phase(
        check, editable, audit_global=audit_global
    )
    payload = check.to_dict()
    command = [str(part) for part in payload["command"]]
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
        "implicated_files": _implicated_files(asset, command),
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
                ) or "audit infrastructure"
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
