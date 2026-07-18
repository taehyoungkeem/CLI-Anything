#!/usr/bin/env python3
"""Generate deterministic remediation records and Phase 2 plans."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from auditlib.artifacts import AuditArtifactError, load_audit_report
from auditlib.output import ArtifactOutputError, write_artifact_pair
from auditlib.remediation import (
    RemediationError,
    render_remediation_json,
    render_remediation_markdown,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report",
        type=Path,
        required=True,
        help="final aggregate audit JSON",
    )
    parser.add_argument("--manifest-out", type=Path, required=True)
    parser.add_argument("--markdown-out", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = load_audit_report(args.report)
        manifest = render_remediation_json(report) + "\n"
        markdown = render_remediation_markdown(report)
        write_artifact_pair(
            args.manifest_out,
            manifest,
            args.markdown_out,
            markdown,
        )
    except (AuditArtifactError, RemediationError, ArtifactOutputError) as error:
        print(f"audit remediation error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
