"""Deterministically combine canonical static and operational audit reports."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence

from .models import AuditReport, CheckResult


_DURATION_EVIDENCE = re.compile(r"(?<=; duration=)[0-9]+(?:\.[0-9]+)?s")


class AggregationError(ValueError):
    """Input reports cannot be combined without losing audit meaning."""


def _check_payload(check: CheckResult) -> str:
    return json.dumps(
        check.to_dict(),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def _operational_semantic_payload(check: CheckResult) -> str:
    payload = check.to_dict()
    payload["duration_seconds"] = None
    payload["message"] = _DURATION_EVIDENCE.sub(
        "<duration>s", str(payload["message"])
    )
    return json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def _inventory_payload(report: AuditReport) -> dict[str, str]:
    return {
        asset.asset_id: json.dumps(
            asset.to_dict(),
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        for asset in report.assets
    }


def _check_key(check: CheckResult) -> tuple[str, str, str, int]:
    if check.tier not in {0, 1, 2, 3}:
        raise AggregationError(
            f"check {check.asset_id}/{check.check_id} has no valid tier"
        )
    return (check.asset_id, check.check_id, check.profile, check.tier)


def _unique_checks(
    checks: Sequence[CheckResult],
    *,
    tiers: frozenset[int],
    label: str,
) -> dict[tuple[str, str, str, int], CheckResult]:
    unique: dict[tuple[str, str, str, int], CheckResult] = {}
    for check in checks:
        if check.tier not in tiers:
            continue
        key = _check_key(check)
        previous = unique.get(key)
        if previous is None:
            unique[key] = check
        elif _check_payload(previous) != _check_payload(check):
            identity = "/".join(str(part) for part in key)
            raise AggregationError(f"conflicting {label} rows for {identity}")
    return unique


def _payload_map(
    checks: dict[tuple[str, str, str, int], CheckResult],
) -> dict[tuple[str, str, str, int], str]:
    return {key: _check_payload(check) for key, check in checks.items()}


def aggregate_reports(
    static_report: AuditReport,
    operational_reports: Sequence[AuditReport],
) -> AuditReport:
    """Keep canonical static rows once and add unique operational rows."""
    if any(check.tier not in {0, 1} for check in static_report.checks):
        raise AggregationError(
            "canonical static report contains a Tier 2/3 operational row"
        )
    canonical_inventory = _inventory_payload(static_report)
    canonical_static = _unique_checks(
        static_report.checks,
        tiers=frozenset({0, 1}),
        label="static",
    )
    canonical_static_payload = _payload_map(canonical_static)
    operational: dict[tuple[str, str, str, int], CheckResult] = {}
    for index, report in enumerate(operational_reports, start=1):
        report_inventory = _inventory_payload(report)
        if any(
            asset_id not in canonical_inventory
            or payload != canonical_inventory[asset_id]
            for asset_id, payload in report_inventory.items()
        ):
            raise AggregationError(
                f"operational report {index} inventory differs from canonical"
            )
        report_static = _unique_checks(
            report.checks,
            tiers=frozenset({0, 1}),
            label="static",
        )
        expected_static_payload = {
            key: payload
            for key, payload in canonical_static_payload.items()
            if key[0] in report_inventory
        }
        if _payload_map(report_static) != expected_static_payload:
            raise AggregationError(
                f"operational report {index} static checks differ from canonical"
            )
        report_operational: list[
            tuple[tuple[str, str, str, int], CheckResult]
        ] = []
        for check in report.checks:
            key = _check_key(check)
            if check.tier in {2, 3}:
                report_operational.append((key, check))
        if not report_operational:
            raise AggregationError(
                f"operational report {index} contains no Tier 2/3 rows"
            )
        for key, check in report_operational:
            previous = operational.get(key)
            if previous is None:
                operational[key] = check
            elif _operational_semantic_payload(
                previous
            ) != _operational_semantic_payload(check):
                identity = "/".join(str(part) for part in key)
                raise AggregationError(
                    f"conflicting operational rows for {identity}"
                )
            else:
                operational[key] = min(
                    (previous, check),
                    key=_check_payload,
                )
    return AuditReport(
        static_report.assets,
        (*canonical_static.values(), *operational.values()),
    )
