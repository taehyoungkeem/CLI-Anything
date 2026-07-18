#!/usr/bin/env python3
"""Sync repo-root skills/ from harness-local skill packages.

The mirror is a write-sensitive operation.  All filesystem access is anchored
to an already-open repository directory and refuses symbolic links rather than
letting a path lookup escape the repository.
"""

from __future__ import annotations

import inspect
import ntpath
import os
import posixpath
import re
import secrets
import stat
import sys
from pathlib import Path
from typing import NamedTuple


REPO_ROOT = Path(__file__).resolve().parents[2]
ROOT_SKILLS_DIR = REPO_ROOT / "skills"
RESOURCE_DIRECTORIES = ("scripts", "references", "assets")
# The published package is cli-anything-iterm2, while its Python namespace is
# iterm2_ctl. Its hand-authored root skill consumes the same bundled references.
RESOURCE_TARGET_ALIASES = {
    "cli-anything-iterm2-ctl": ("cli-anything-iterm2",),
}
AGENT_SKILL_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")


class SyncSafetyError(RuntimeError):
    """Raised when a path cannot be handled without following aliases."""


class _SyncPlanEntry(NamedTuple):
    source: Path
    target: Path
    target_parts: tuple[str, ...]
    expected: bytes
    source_mode: int


def _require_secure_dir_fd_support() -> None:
    missing: list[str] = []
    if os.name != "posix":
        missing.append("POSIX")
    for flag_name in ("O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC"):
        if not isinstance(getattr(os, flag_name, None), int):
            missing.append(flag_name)
    for function in (os.open, os.stat, os.mkdir, os.unlink, os.rename):
        if function not in os.supports_dir_fd:
            missing.append(f"{function.__name__}(dir_fd=...)")
    if os.listdir not in os.supports_fd:
        missing.append("listdir(fd)")
    try:
        replace_parameters = inspect.signature(os.replace).parameters
    except (TypeError, ValueError):
        replace_parameters = {}
    if not {"src_dir_fd", "dst_dir_fd"}.issubset(replace_parameters):
        missing.append("replace(src_dir_fd=..., dst_dir_fd=...)")
    for function_name in ("dup", "fchmod", "fsync", "write"):
        if not callable(getattr(os, function_name, None)):
            missing.append(function_name)
    if missing:
        raise SyncSafetyError(
            "secure POSIX dir-fd operations unavailable: " + ", ".join(missing)
        )


def _path_label(parts: tuple[str, ...]) -> str:
    return "/".join(parts) or "."


def _validate_relative_parts(
    parts: tuple[str, ...],
    *,
    description: str,
) -> tuple[str, ...]:
    """Validate a relative path before it reaches any dir-fd operation."""
    if isinstance(parts, (str, bytes)):
        raise SyncSafetyError(f"invalid {description}: path parts must be a tuple")
    validated = tuple(parts)
    if not validated:
        raise SyncSafetyError(f"invalid {description}: empty relative path")
    for component in validated:
        if not isinstance(component, str):
            raise SyncSafetyError(
                f"invalid {description}: non-string path component {component!r}"
            )
        drive, _tail = ntpath.splitdrive(component)
        if (
            not component
            or component in {".", ".."}
            or "\x00" in component
            or "/" in component
            or "\\" in component
            or drive
            or posixpath.isabs(component)
            or ntpath.isabs(component)
        ):
            raise SyncSafetyError(
                f"invalid {description} component: {component!r}"
            )
    return validated


def _validate_skill_id(skill_id: str, *, description: str) -> str:
    _validate_relative_parts((skill_id,), description=description)
    if len(skill_id) > 64 or AGENT_SKILL_ID.fullmatch(skill_id) is None:
        raise SyncSafetyError(
            f"invalid Agent Skills identifier for {description}: {skill_id!r}"
        )
    return skill_id


def _validated_alias_config() -> dict[str, tuple[str, ...]]:
    validated: dict[str, tuple[str, ...]] = {}
    for source_id, configured_aliases in RESOURCE_TARGET_ALIASES.items():
        source_id = _validate_skill_id(source_id, description="alias source id")
        if isinstance(configured_aliases, (str, bytes)):
            raise SyncSafetyError(
                f"invalid aliases for {source_id}: expected a sequence of ids"
            )
        aliases = tuple(
            _validate_skill_id(alias, description=f"alias for {source_id}")
            for alias in configured_aliases
        )
        validated[source_id] = aliases
    return validated


class _RepoAnchor:
    """An open canonical repository directory used for every path traversal."""

    def __init__(self, repo_root: Path):
        _require_secure_dir_fd_support()
        self.root = Path(os.path.abspath(os.fspath(repo_root)))
        canonical = Path(os.path.realpath(os.fspath(self.root)))
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            self.fd = os.open(canonical, flags)
        except OSError as exc:
            raise SyncSafetyError(
                f"cannot securely open repository root {self.root}: {exc}"
            ) from exc
        if not stat.S_ISDIR(os.fstat(self.fd).st_mode):
            os.close(self.fd)
            raise SyncSafetyError(f"repository root is not a directory: {self.root}")

    def __enter__(self) -> "_RepoAnchor":
        return self

    def __exit__(self, _type, _value, _traceback) -> None:
        os.close(self.fd)

    def relative_parts(self, path: Path, *, description: str) -> tuple[str, ...]:
        absolute = Path(os.path.abspath(os.fspath(path)))
        try:
            relative = absolute.relative_to(self.root)
        except ValueError as exc:
            raise SyncSafetyError(
                f"{description} is outside repository: {absolute}"
            ) from exc
        return _validate_relative_parts(
            tuple(relative.parts),
            description=description,
        )

    def absolute(self, parts: tuple[str, ...]) -> Path:
        validated = _validate_relative_parts(parts, description="anchored path")
        return self.root.joinpath(*validated)


def _entry_stat(
    parent_fd: int,
    name: str,
    full_parts: tuple[str, ...],
    *,
    missing_ok: bool = False,
):
    validated = _validate_relative_parts(full_parts, description="dir-fd path")
    if name != validated[-1]:
        raise SyncSafetyError(
            f"invalid dir-fd path: final component {name!r} does not match plan"
        )
    try:
        return os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise SyncSafetyError(f"missing path: {_path_label(full_parts)}") from None


def _open_existing_dir(
    anchor_fd: int,
    parts: tuple[str, ...],
    *,
    missing_ok: bool = False,
) -> int | None:
    parts = _validate_relative_parts(parts, description="directory path")
    current_fd = os.dup(anchor_fd)
    traversed: list[str] = []
    try:
        for name in parts:
            traversed.append(name)
            full_parts = tuple(traversed)
            entry = _entry_stat(
                current_fd,
                name,
                full_parts,
                missing_ok=missing_ok,
            )
            if entry is None:
                os.close(current_fd)
                return None
            if stat.S_ISLNK(entry.st_mode):
                raise SyncSafetyError(
                    f"symlink path component refused: {_path_label(full_parts)}"
                )
            if not stat.S_ISDIR(entry.st_mode):
                raise SyncSafetyError(
                    f"non-directory path component refused: {_path_label(full_parts)}"
                )
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            try:
                next_fd = os.open(name, flags, dir_fd=current_fd)
            except OSError as exc:
                raise SyncSafetyError(
                    f"directory changed during secure traversal: "
                    f"{_path_label(full_parts)}: {exc}"
                ) from exc
            os.close(current_fd)
            current_fd = next_fd
        return current_fd
    except BaseException:
        try:
            os.close(current_fd)
        except OSError:
            pass
        raise


def _read_regular_at(
    parent_fd: int,
    name: str,
    full_parts: tuple[str, ...],
) -> tuple[bytes, int]:
    entry = _entry_stat(parent_fd, name, full_parts)
    if stat.S_ISLNK(entry.st_mode):
        raise SyncSafetyError(f"symlink source refused: {_path_label(full_parts)}")
    if not stat.S_ISREG(entry.st_mode):
        raise SyncSafetyError(
            f"non-regular source file refused: {_path_label(full_parts)}"
        )
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        file_fd = os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        raise SyncSafetyError(
            f"source changed during secure open: {_path_label(full_parts)}: {exc}"
        ) from exc
    try:
        opened = os.fstat(file_fd)
        if not stat.S_ISREG(opened.st_mode):
            raise SyncSafetyError(
                f"non-regular source file refused: {_path_label(full_parts)}"
            )
        chunks: list[bytes] = []
        while True:
            chunk = os.read(file_fd, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks), stat.S_IMODE(opened.st_mode)
    finally:
        os.close(file_fd)


def _read_regular(
    anchor: _RepoAnchor,
    parts: tuple[str, ...],
) -> tuple[bytes, int]:
    if not parts:
        raise SyncSafetyError("repository root cannot be used as a source file")
    parent_fd = _open_existing_dir(anchor.fd, parts[:-1])
    assert parent_fd is not None
    try:
        return _read_regular_at(parent_fd, parts[-1], parts)
    finally:
        os.close(parent_fd)


def _canonical_skill_id(source: Path) -> str:
    source_absolute = Path(os.path.abspath(os.fspath(source)))
    repo_absolute = Path(os.path.abspath(os.fspath(REPO_ROOT)))
    rel = source_absolute.relative_to(repo_absolute)
    parts = rel.parts
    if "cli_anything" in parts:
        package_index = parts.index("cli_anything") + 1
        if package_index < len(parts):
            package_name = parts[package_index]
            return _validate_skill_id(
                f"cli-anything-{package_name.replace('_', '-')}",
                description="canonical skill id",
            )

    software_dir = parts[0]
    return _validate_skill_id(
        f"cli-anything-{software_dir.replace('_', '-')}",
        description="canonical skill id",
    )


def _rewrite_name_frontmatter(content: str, skill_id: str) -> str:
    if not content.startswith("---\n"):
        return content

    parts = content.split("---\n", 2)
    if len(parts) < 3:
        return content

    _, frontmatter, body = parts
    lines = frontmatter.splitlines(keepends=True)
    rewritten: list[str] = []
    replaced = False
    i = 0
    while i < len(lines):
        line = lines[i]
        if not replaced and line.startswith("name:"):
            rewritten.append(f'name: "{skill_id}"\n')
            replaced = True
            i += 1
            while i < len(lines) and (
                lines[i].startswith(" ") or lines[i].startswith("\t")
            ):
                i += 1
            continue
        rewritten.append(line)
        i += 1

    if not replaced:
        rewritten.insert(0, f'name: "{skill_id}"\n')

    frontmatter = "".join(rewritten)
    return f"---\n{frontmatter}---\n{body}"


def _discover_sources_with_anchor(anchor: _RepoAnchor) -> list[Path]:
    sources: list[Path] = []

    def open_directory_entry(
        parent_fd: int,
        name: str,
        parts: tuple[str, ...],
        *,
        missing_ok: bool,
    ) -> int | None:
        entry = _entry_stat(parent_fd, name, parts, missing_ok=missing_ok)
        if entry is None:
            return None
        if stat.S_ISLNK(entry.st_mode):
            raise SyncSafetyError(
                f"symlink source path component refused: {_path_label(parts)}"
            )
        if not stat.S_ISDIR(entry.st_mode):
            return None
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            return os.open(name, flags, dir_fd=parent_fd)
        except OSError as exc:
            raise SyncSafetyError(
                f"source directory changed during secure traversal: "
                f"{_path_label(parts)}: {exc}"
            ) from exc

    def add_source_if_present(
        parent_fd: int,
        parent_parts: tuple[str, ...],
    ) -> None:
        source_parts = (*parent_parts, "SKILL.md")
        entry = _entry_stat(
            parent_fd,
            "SKILL.md",
            source_parts,
            missing_ok=True,
        )
        if entry is None:
            return
        if stat.S_ISLNK(entry.st_mode):
            raise SyncSafetyError(
                f"symlink source refused: {_path_label(source_parts)}"
            )
        if not stat.S_ISREG(entry.st_mode):
            raise SyncSafetyError(
                f"non-regular source file refused: {_path_label(source_parts)}"
            )
        # Open and verify now so discovery itself never silently accepts an
        # entry that is swapped after lstat.
        _read_regular_at(parent_fd, "SKILL.md", source_parts)
        sources.append(anchor.absolute(source_parts))

    for software_name in sorted(os.listdir(anchor.fd)):
        software_parts = (software_name,)
        software_entry = _entry_stat(anchor.fd, software_name, software_parts)
        if stat.S_ISLNK(software_entry.st_mode):
            # A top-level symlink could hide a complete harness tree.  There is
            # no safe way to determine that without following it, so fail
            # closed instead of silently omitting a source.
            raise SyncSafetyError(
                f"symlink source path component refused: {software_name}"
            )
        if not stat.S_ISDIR(software_entry.st_mode):
            continue
        software_fd = open_directory_entry(
            anchor.fd,
            software_name,
            software_parts,
            missing_ok=False,
        )
        assert software_fd is not None
        try:
            harness_parts = (*software_parts, "agent-harness")
            harness_fd = open_directory_entry(
                software_fd,
                "agent-harness",
                harness_parts,
                missing_ok=True,
            )
            if harness_fd is None:
                continue
            try:
                namespace_parts = (*harness_parts, "cli_anything")
                namespace_fd = open_directory_entry(
                    harness_fd,
                    "cli_anything",
                    namespace_parts,
                    missing_ok=True,
                )
                if namespace_fd is None:
                    continue
                try:
                    for package_name in sorted(os.listdir(namespace_fd)):
                        package_parts = (*namespace_parts, package_name)
                        package_entry = _entry_stat(
                            namespace_fd,
                            package_name,
                            package_parts,
                        )
                        if stat.S_ISLNK(package_entry.st_mode):
                            raise SyncSafetyError(
                                "symlink source path component refused: "
                                f"{_path_label(package_parts)}"
                            )
                        if not stat.S_ISDIR(package_entry.st_mode):
                            continue
                        package_fd = open_directory_entry(
                            namespace_fd,
                            package_name,
                            package_parts,
                            missing_ok=False,
                        )
                        assert package_fd is not None
                        try:
                            add_source_if_present(package_fd, package_parts)
                            skills_parts = (*package_parts, "skills")
                            skills_fd = open_directory_entry(
                                package_fd,
                                "skills",
                                skills_parts,
                                missing_ok=True,
                            )
                            if skills_fd is not None:
                                try:
                                    add_source_if_present(skills_fd, skills_parts)
                                finally:
                                    os.close(skills_fd)
                        finally:
                            os.close(package_fd)
                finally:
                    os.close(namespace_fd)
            finally:
                os.close(harness_fd)
        finally:
            os.close(software_fd)
    return sorted(set(sources))


def _discover_sources() -> list[Path]:
    """Compatibility helper used by validate_root_skills.py."""
    with _RepoAnchor(REPO_ROOT) as anchor:
        return _discover_sources_with_anchor(anchor)


def _walk_resource_dir(
    anchor: _RepoAnchor,
    directory_parts: tuple[str, ...],
) -> list[tuple[tuple[str, ...], bytes, int]]:
    directory_fd = _open_existing_dir(
        anchor.fd,
        directory_parts,
        missing_ok=True,
    )
    if directory_fd is None:
        return []

    resources: list[tuple[tuple[str, ...], bytes, int]] = []

    def walk(parent_fd: int, parent_parts: tuple[str, ...]) -> None:
        for name in sorted(os.listdir(parent_fd)):
            full_parts = (*parent_parts, name)
            entry = _entry_stat(parent_fd, name, full_parts)
            if stat.S_ISLNK(entry.st_mode):
                raise SyncSafetyError(
                    f"symlink source resource refused: {_path_label(full_parts)}"
                )
            if stat.S_ISDIR(entry.st_mode):
                flags = (
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
                )
                try:
                    child_fd = os.open(name, flags, dir_fd=parent_fd)
                except OSError as exc:
                    raise SyncSafetyError(
                        f"resource directory changed during secure traversal: "
                        f"{_path_label(full_parts)}: {exc}"
                    ) from exc
                try:
                    walk(child_fd, full_parts)
                finally:
                    os.close(child_fd)
                continue
            if not stat.S_ISREG(entry.st_mode):
                raise SyncSafetyError(
                    f"non-regular source resource refused: {_path_label(full_parts)}"
                )
            data, mode = _read_regular_at(parent_fd, name, full_parts)
            resources.append((full_parts, data, mode))

    try:
        walk(directory_fd, directory_parts)
    finally:
        os.close(directory_fd)
    return resources


def _root_skills_parts(anchor: _RepoAnchor) -> tuple[str, ...]:
    parts = anchor.relative_parts(
        ROOT_SKILLS_DIR,
        description="root skills directory",
    )
    if parts != ("skills",):
        raise SyncSafetyError(
            "invalid root skills directory: expected repository-relative skills/"
        )
    return parts


def _validated_target_parts(
    root_skills_parts: tuple[str, ...],
    skill_id: str,
    relative_tail: tuple[str, ...],
) -> tuple[str, ...]:
    root_parts = _validate_relative_parts(
        root_skills_parts,
        description="root skills target",
    )
    if root_parts != ("skills",):
        raise SyncSafetyError(
            "invalid mirror target root: expected repository-relative skills/"
        )
    safe_id = _validate_skill_id(skill_id, description="mirror target skill id")
    tail = _validate_relative_parts(relative_tail, description="mirror target tail")
    target_parts = _validate_relative_parts(
        (*root_parts, safe_id, *tail),
        description="mirror target",
    )
    if len(target_parts) < 3 or target_parts[:2] != ("skills", safe_id):
        raise SyncSafetyError(
            f"invalid mirror target shape: {_path_label(target_parts)}"
        )
    return target_parts


def _source_mirrors(
    anchor: _RepoAnchor,
    source: Path,
    root_skills_parts: tuple[str, ...],
    aliases: dict[str, tuple[str, ...]],
) -> list[_SyncPlanEntry]:
    source_parts = anchor.relative_parts(source, description="source")
    source_bytes, source_mode = _read_regular(anchor, source_parts)
    try:
        content = source_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SyncSafetyError(f"source SKILL.md is not UTF-8: {source}") from exc
    skill_id = _canonical_skill_id(source)
    skill_target_parts = _validated_target_parts(
        root_skills_parts,
        skill_id,
        ("SKILL.md",),
    )
    expected = _rewrite_name_frontmatter(content, skill_id).encode("utf-8")
    mirrors = [
        _SyncPlanEntry(
            source,
            anchor.absolute(skill_target_parts),
            skill_target_parts,
            expected,
            source_mode,
        )
    ]
    source_dir_parts = source_parts[:-1]
    resource_target_ids = (skill_id, *aliases.get(skill_id, ()))
    for directory_name in RESOURCE_DIRECTORIES:
        resource_root = (*source_dir_parts, directory_name)
        for resource_parts, resource_bytes, resource_mode in _walk_resource_dir(
            anchor, resource_root
        ):
            relative_resource = resource_parts[len(source_dir_parts) :]
            source_file = anchor.absolute(resource_parts)
            for target_id in resource_target_ids:
                target_parts = _validated_target_parts(
                    root_skills_parts,
                    target_id,
                    relative_resource,
                )
                mirrors.append(
                    _SyncPlanEntry(
                        source_file,
                        anchor.absolute(target_parts),
                        target_parts,
                        resource_bytes,
                        resource_mode,
                    )
                )
    return mirrors


def _discover_resources(source: Path) -> list[Path]:
    """Return portable resources after no-follow traversal (compatibility API)."""
    with _RepoAnchor(REPO_ROOT) as anchor:
        source_parts = anchor.relative_parts(source, description="source")
        resources: list[Path] = []
        for directory_name in RESOURCE_DIRECTORIES:
            for resource_parts, _data, _mode in _walk_resource_dir(
                anchor, (*source_parts[:-1], directory_name)
            ):
                resources.append(anchor.absolute(resource_parts))
        return resources


def _expected_mirror_files(source: Path) -> list[tuple[Path, Path, bytes]]:
    """Compatibility helper used by validate_root_skills.py."""
    with _RepoAnchor(REPO_ROOT) as anchor:
        root_skills_parts = _root_skills_parts(anchor)
        aliases = _validated_alias_config()
        return [
            (mirror.source, mirror.target, mirror.expected)
            for mirror in _source_mirrors(
                anchor,
                source,
                root_skills_parts,
                aliases,
            )
        ]


def _preflight_target(anchor: _RepoAnchor, parts: tuple[str, ...]) -> None:
    parent_fd = _open_existing_dir(anchor.fd, parts[:-1], missing_ok=True)
    if parent_fd is None:
        return
    try:
        entry = _entry_stat(parent_fd, parts[-1], parts, missing_ok=True)
        if entry is None:
            return
        if stat.S_ISLNK(entry.st_mode):
            raise SyncSafetyError(
                f"destination symlink refused: {_path_label(parts)}"
            )
        if not stat.S_ISREG(entry.st_mode):
            raise SyncSafetyError(
                f"non-regular destination refused: {_path_label(parts)}"
            )
        # Open/read now as part of preflight so every existing target is checked
        # before the first mutation.  Execution re-checks to close the race.
        _read_regular_at(parent_fd, parts[-1], parts)
    finally:
        os.close(parent_fd)


def _preflight_directory_prefix(
    anchor: _RepoAnchor,
    parts: tuple[str, ...],
) -> None:
    directory_fd = _open_existing_dir(anchor.fd, parts, missing_ok=True)
    if directory_fd is not None:
        os.close(directory_fd)


def _validate_plan_entry(anchor: _RepoAnchor, entry: _SyncPlanEntry) -> None:
    anchor.relative_parts(entry.source, description="plan source")
    target_parts = _validate_relative_parts(
        entry.target_parts,
        description="plan target",
    )
    if len(target_parts) < 3:
        raise SyncSafetyError(
            f"invalid mirror target shape: {_path_label(target_parts)}"
        )
    reconstructed = _validated_target_parts(
        (target_parts[0],),
        target_parts[1],
        target_parts[2:],
    )
    expected_target = anchor.absolute(reconstructed)
    actual_target = Path(os.path.abspath(os.fspath(entry.target)))
    if reconstructed != target_parts or actual_target != expected_target:
        raise SyncSafetyError(
            f"invalid anchored mirror target: {_path_label(target_parts)}"
        )


def _reject_plan_target_collisions(plan: list[_SyncPlanEntry]) -> None:
    ordered = sorted((entry.target_parts, entry.source) for entry in plan)
    previous: tuple[str, ...] | None = None
    previous_source: Path | None = None
    for current, current_source in ordered:
        if previous is not None and current == previous:
            raise SyncSafetyError(
                f"duplicate mirror target: {_path_label(current)}"
            )
        if (
            previous is not None
            and len(previous) < len(current)
            and current[: len(previous)] == previous
        ):
            raise SyncSafetyError(
                "file target prefix collision: "
                f"{_path_label(previous)} from {previous_source} conflicts with "
                f"{_path_label(current)} from {current_source}"
            )
        previous = current
        previous_source = current_source


def _build_sync_plan(anchor: _RepoAnchor) -> list[_SyncPlanEntry]:
    aliases = _validated_alias_config()
    root_skills_parts = _root_skills_parts(anchor)
    _preflight_directory_prefix(anchor, root_skills_parts)
    plan: list[_SyncPlanEntry] = []
    for source in _discover_sources_with_anchor(anchor):
        for mirror in _source_mirrors(
            anchor,
            source,
            root_skills_parts,
            aliases,
        ):
            _validate_plan_entry(anchor, mirror)
            plan.append(mirror)

    _reject_plan_target_collisions(plan)

    # This entire pass completes before mkdir or write.  An unsafe late target
    # therefore cannot leave earlier, otherwise-safe mirror files half-written.
    for entry in plan:
        _preflight_target(anchor, entry.target_parts)
    return plan


def _open_or_create_dir(anchor_fd: int, parts: tuple[str, ...]) -> int:
    parts = _validate_relative_parts(parts, description="destination directory")
    current_fd = os.dup(anchor_fd)
    traversed: list[str] = []
    try:
        for name in parts:
            traversed.append(name)
            full_parts = tuple(traversed)
            entry = _entry_stat(
                current_fd,
                name,
                full_parts,
                missing_ok=True,
            )
            if entry is None:
                try:
                    os.mkdir(name, 0o755, dir_fd=current_fd)
                except FileExistsError:
                    pass
                entry = _entry_stat(current_fd, name, full_parts)
            if stat.S_ISLNK(entry.st_mode):
                raise SyncSafetyError(
                    f"destination symlink path component refused: "
                    f"{_path_label(full_parts)}"
                )
            if not stat.S_ISDIR(entry.st_mode):
                raise SyncSafetyError(
                    f"non-directory destination component refused: "
                    f"{_path_label(full_parts)}"
                )
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            try:
                next_fd = os.open(name, flags, dir_fd=current_fd)
            except OSError as exc:
                raise SyncSafetyError(
                    f"destination directory changed during secure traversal: "
                    f"{_path_label(full_parts)}: {exc}"
                ) from exc
            os.close(current_fd)
            current_fd = next_fd
        return current_fd
    except BaseException:
        try:
            os.close(current_fd)
        except OSError:
            pass
        raise


def _current_target(
    parent_fd: int,
    name: str,
    parts: tuple[str, ...],
) -> tuple[bytes | None, int | None, bool]:
    entry = _entry_stat(parent_fd, name, parts, missing_ok=True)
    if entry is None:
        return None, None, False
    if stat.S_ISLNK(entry.st_mode):
        # A target may be swapped after preflight.  Never open it; the atomic
        # rename below replaces the directory entry itself.
        return None, None, True
    if not stat.S_ISREG(entry.st_mode):
        raise SyncSafetyError(
            f"non-regular destination refused: {_path_label(parts)}"
        )
    data, mode = _read_regular_at(parent_fd, name, parts)
    return data, mode, True


def _atomic_replace(
    parent_fd: int,
    target_name: str,
    expected: bytes,
    mode: int,
) -> None:
    _validate_relative_parts((target_name,), description="atomic target")
    temp_name = ""
    temp_fd: int | None = None
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )
    for _attempt in range(128):
        candidate = f".root-skill-sync-{os.getpid()}-{secrets.token_hex(8)}"
        _validate_relative_parts((candidate,), description="atomic temp file")
        try:
            temp_fd = os.open(candidate, flags, mode, dir_fd=parent_fd)
        except FileExistsError:
            continue
        temp_name = candidate
        break
    if temp_fd is None:
        raise SyncSafetyError("could not allocate an exclusive sync temp file")

    replaced = False
    try:
        offset = 0
        while offset < len(expected):
            written = os.write(temp_fd, expected[offset:])
            if written <= 0:
                raise OSError("short write while staging root skill")
            offset += written
        os.fchmod(temp_fd, mode)
        os.fsync(temp_fd)
        os.close(temp_fd)
        temp_fd = None
        os.replace(
            temp_name,
            target_name,
            src_dir_fd=parent_fd,
            dst_dir_fd=parent_fd,
        )
        replaced = True
        os.fsync(parent_fd)
    finally:
        if temp_fd is not None:
            os.close(temp_fd)
        if not replaced:
            try:
                os.unlink(temp_name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass


def _execute_sync_plan(anchor: _RepoAnchor, plan: list[_SyncPlanEntry]) -> int:
    written = 0
    unchanged = 0
    for entry in plan:
        parent_fd = _open_or_create_dir(anchor.fd, entry.target_parts[:-1])
        try:
            actual, existing_mode, exists = _current_target(
                parent_fd,
                entry.target_parts[-1],
                entry.target_parts,
            )
            if actual == entry.expected:
                unchanged += 1
                continue
            action = "overwrite" if exists else "create"
            source_parts = anchor.relative_parts(
                entry.source,
                description="source",
            )
            print(
                f"{action}: {_path_label(entry.target_parts)}"
                f" <- {_path_label(source_parts)}"
            )
            mode = existing_mode if existing_mode is not None else entry.source_mode
            _atomic_replace(
                parent_fd,
                entry.target_parts[-1],
                entry.expected,
                mode,
            )
            written += 1
        finally:
            os.close(parent_fd)

    print(f"Synced {written} root skill file(s); {unchanged} already up to date.")
    return 0


def main() -> int:
    try:
        with _RepoAnchor(REPO_ROOT) as anchor:
            plan = _build_sync_plan(anchor)
            return _execute_sync_plan(anchor, plan)
    except (OSError, SyncSafetyError) as exc:
        print(f"Root skill sync refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
