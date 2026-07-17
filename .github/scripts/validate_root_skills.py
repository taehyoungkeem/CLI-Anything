#!/usr/bin/env python3
"""Validate that harness-local skill packages are mirrored in repo-root skills/."""

from __future__ import annotations

import difflib
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]


def _mirror_only_lines(expected: str, actual: str) -> list[str]:
    """Lines present in the root mirror but absent from the regenerated source.

    These are exactly what `sync_root_skills.py` would overwrite and destroy,
    because it regenerates the mirror from the harness source unconditionally.
    """
    expected_lines = expected.splitlines(keepends=True)
    actual_lines = actual.splitlines(keepends=True)
    matcher = difflib.SequenceMatcher(
        None, expected_lines, actual_lines, autojunk=False
    )
    mirror_only: list[str] = []
    for (
        tag,
        _expected_start,
        _expected_end,
        actual_start,
        actual_end,
    ) in matcher.get_opcodes():
        if tag not in {"insert", "replace"}:
            continue
        for line in actual_lines[actual_start:actual_end]:
            content = line.rstrip("\r\n")
            if not content:
                mirror_only.append("<blank line>")
            elif not content.strip():
                mirror_only.append(f"<whitespace-only line {content!r}>")
            else:
                mirror_only.append(content)
    return mirror_only


def _mirror_only_content(expected: bytes, actual: bytes) -> list[str]:
    """Describe mirror-only content that source-first sync would destroy.

    Text resources use the same line-level direction check as SKILL.md. Binary
    resources are only considered source-newer when the mirror bytes are an
    exact subsequence of the expected bytes; all other binary drift is
    ambiguous and therefore fails closed as potential clobbering.
    """
    if actual in expected:
        return []
    try:
        return _mirror_only_lines(expected.decode("utf-8"), actual.decode("utf-8"))
    except UnicodeDecodeError:
        return ["<binary content differs; direction is ambiguous>"]


def _load_sync_helpers():
    namespace: dict[str, object] = {
        "__file__": str(REPO_ROOT / ".github" / "scripts" / "sync_root_skills.py")
    }
    sync_script = REPO_ROOT / ".github" / "scripts" / "sync_root_skills.py"
    exec(sync_script.read_text(encoding="utf-8"), namespace)
    return namespace


def main() -> int:
    sync = _load_sync_helpers()
    discover_sources = sync["_discover_sources"]
    expected_mirror_files = sync["_expected_mirror_files"]

    # Drift where the mirror holds content the source lacks. Regenerating would
    # delete it, so these must be resolved by editing the source instead.
    clobber: list[tuple[Path, Path, list[str]]] = []
    # Drift the sync script can safely repair: the source moved ahead.
    stale: list[str] = []

    for source in discover_sources():
        for source_file, target, expected in expected_mirror_files(source):
            if not target.is_file():
                stale.append(
                    "Missing root skill file for "
                    f"{source_file.relative_to(REPO_ROOT)}: "
                    f"expected {target.relative_to(REPO_ROOT)}"
                )
                continue

            actual = target.read_bytes()
            if actual == expected:
                continue

            mirror_only = _mirror_only_content(expected, actual)
            if mirror_only:
                clobber.append((source_file, target, mirror_only))
            else:
                stale.append(
                    f"Out-of-sync root skill file for "
                    f"{source_file.relative_to(REPO_ROOT)}: "
                    f"{target.relative_to(REPO_ROOT)}"
                )

    if not clobber and not stale:
        print("Root skills validation passed.")
        return 0

    print("Root skills validation failed:", file=sys.stderr)

    if clobber:
        print(
            "\nYou edited a GENERATED file. `skills/` is produced from harness-local\n"
            "skill sources; running the sync script would DELETE these edits.",
            file=sys.stderr,
        )
        for source, target, mirror_only in clobber:
            print(f"\n- {target.relative_to(REPO_ROOT)}", file=sys.stderr)
            print(
                f"  contains content not present in {source.relative_to(REPO_ROOT)}:",
                file=sys.stderr,
            )
            for line in mirror_only[:10]:
                print(f"    + {line}", file=sys.stderr)
            if len(mirror_only) > 10:
                print(
                    f"    … and {len(mirror_only) - 10} more line(s)",
                    file=sys.stderr,
                )
            print(
                f"  Fix: move the change into {source.relative_to(REPO_ROOT)},\n"
                f"       then run `python3 .github/scripts/sync_root_skills.py`.",
                file=sys.stderr,
            )

    if stale:
        print(
            "\nThe following root skills are stale and can be regenerated:",
            file=sys.stderr,
        )
        for error in stale:
            print(f"- {error}", file=sys.stderr)
        print(
            "Run `python3 .github/scripts/sync_root_skills.py` and commit the "
            "updated root skills.",
            file=sys.stderr,
        )

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
