#!/usr/bin/env python3
"""Validate that harness-local skill packages are mirrored in repo-root skills/."""

from __future__ import annotations

import difflib
import os
import stat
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
    exec(_read_repo_file_no_follow(sync_script).decode("utf-8"), namespace)
    return namespace


def _read_repo_file_no_follow(path: Path) -> bytes:
    """Read a repository file only through non-symlink path components."""
    root = Path(os.path.abspath(os.fspath(REPO_ROOT)))
    target = Path(os.path.abspath(os.fspath(path)))
    try:
        relative = target.relative_to(root)
    except ValueError as exc:
        raise OSError(f"path is outside repository: {target}") from exc
    current = root
    for component in relative.parts:
        current = current / component
        entry = current.lstat()
        if stat.S_ISLNK(entry.st_mode):
            raise OSError(f"symlink path component refused: {current}")
    entry = target.lstat()
    if not stat.S_ISREG(entry.st_mode):
        raise OSError(f"non-regular file refused: {target}")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(target, flags)
    try:
        opened = os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (opened.st_dev, opened.st_ino) != (entry.st_dev, entry.st_ino)
        ):
            raise OSError(f"file changed during no-follow read: {target}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
    finally:
        os.close(fd)


def main() -> int:
    try:
        sync = _load_sync_helpers()
        repo_anchor = sync["_RepoAnchor"]
        build_sync_plan = sync["_build_sync_plan"]
        open_existing_dir = sync["_open_existing_dir"]
        read_regular_at = sync["_read_regular_at"]
        safety_error = sync["SyncSafetyError"]
    except (OSError, UnicodeError) as exc:
        print(f"Root skills validation refused: {exc}", file=sys.stderr)
        return 1

    # Drift where the mirror holds content the source lacks. Regenerating would
    # delete it, so these must be resolved by editing the source instead.
    clobber: list[tuple[Path, Path, list[str]]] = []
    # Drift the sync script can safely repair: the source moved ahead.
    stale: list[str] = []

    try:
        with repo_anchor(REPO_ROOT) as anchor:
            plan = build_sync_plan(anchor)
            for entry in plan:
                parent_fd = open_existing_dir(
                    anchor.fd, entry.target_parts[:-1], missing_ok=True
                )
                if parent_fd is None:
                    stale.append(
                        "Missing root skill file for "
                        f"{entry.source.relative_to(REPO_ROOT)}: "
                        f"expected {entry.target.relative_to(REPO_ROOT)}"
                    )
                    continue
                try:
                    try:
                        actual, _mode = read_regular_at(
                            parent_fd,
                            entry.target_parts[-1],
                            entry.target_parts,
                        )
                    except safety_error as exc:
                        if "missing path" not in str(exc):
                            raise
                        actual = None
                finally:
                    os.close(parent_fd)
                if actual is None:
                    stale.append(
                        "Missing root skill file for "
                        f"{entry.source.relative_to(REPO_ROOT)}: "
                        f"expected {entry.target.relative_to(REPO_ROOT)}"
                    )
                    continue
                if actual == entry.expected:
                    continue

                mirror_only = _mirror_only_content(entry.expected, actual)
                if mirror_only:
                    clobber.append((entry.source, entry.target, mirror_only))
                else:
                    stale.append(
                        f"Out-of-sync root skill file for "
                        f"{entry.source.relative_to(REPO_ROOT)}: "
                        f"{entry.target.relative_to(REPO_ROOT)}"
                    )
    except (OSError, safety_error) as exc:
        print(f"Root skills validation refused: {exc}", file=sys.stderr)
        return 1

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
