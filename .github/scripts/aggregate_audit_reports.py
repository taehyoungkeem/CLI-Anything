#!/usr/bin/env python3
"""Combine one canonical static audit with repeated operational reports."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from auditlib.aggregation import AggregationError, aggregate_reports
from auditlib.artifacts import AuditArtifactError, load_audit_report
from auditlib.output import ArtifactOutputError, write_artifact_pair
from auditlib.reporting import render_json, render_markdown


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--static-report",
        type=Path,
        required=True,
        help="canonical JSON report containing only Tier 0/1 checks",
    )
    parser.add_argument(
        "--operational-report",
        type=Path,
        action="append",
        default=[],
        help=(
            "JSON report containing an exact canonical inventory subset plus "
            "Tier 2/3 checks"
        ),
    )
    parser.add_argument("--json-out", type=Path, required=True)
    parser.add_argument("--markdown-out", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        static_report = load_audit_report(args.static_report)
        operational_reports = tuple(
            load_audit_report(path) for path in args.operational_report
        )
        report = aggregate_reports(static_report, operational_reports)
        write_artifact_pair(
            args.json_out,
            render_json(report) + "\n",
            args.markdown_out,
            render_markdown(report),
        )
    except (AuditArtifactError, AggregationError, ArtifactOutputError) as error:
        print(f"audit aggregation error: {error}", file=sys.stderr)
        return 2
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
