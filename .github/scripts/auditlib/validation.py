"""Profile-aware static validation for skills and CLI-Anything harnesses.

The validators in this module read files and parse syntax only.  They never
import a discovered skill, harness package, or setup module.
"""

from __future__ import annotations

import ast
import importlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import unquote, urlsplit

import yaml
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from .discovery import (
    HarnessAsset,
    SkillAsset,
    _harness_setup_metadata,
    _read_regular_bytes_no_follow,
    _regular_files_no_follow,
    read_python_source_no_follow,
)
from .models import Asset, CheckResult, Severity, Status


STANDARD_SKILL_FIELDS = frozenset(
    {
        "name",
        "description",
        "license",
        "compatibility",
        "metadata",
        "allowed-tools",
    }
)
SKILL_NAME_PATTERN = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
PROJECT_BEHAVIOR_PATTERN = re.compile(
    r"(load|save|open|read|write|persist|create).*"
    r"(project|scene|document|workspace|state)|"
    r"(project|scene|document|workspace|state).*"
    r"(load|save|open|read|write|persist|create)"
)
HARNESS_PROFILE = "cli-anything-harness"
SKILL_TIER1_CHECK_MATRIX = (
    ("skill-frontmatter", "agent-skills-standard", True),
    ("skill-runtime", None, True),
    ("skill-name", "agent-skills-standard", True),
    ("skill-trigger", "agent-skills-standard", False),
    ("skill-length", "agent-skills-standard", False),
    ("progressive-disclosure", "agent-skills-standard", False),
    ("skill-references", "agent-skills-standard", True),
    ("skill-helper-syntax", "openai-codex", True),
    ("openai-agent-config", "openai-codex", True),
    ("openai-quick-validator-availability", "openai-codex", True),
    ("openai-quick-validator-result", "openai-codex", True),
)
HARNESS_TIER1_CHECK_MATRIX = (
    "harness-structure",
    "harness-python-syntax",
    "pep420-namespace",
    "python-floor",
    "entry-point",
    "dependency-metadata",
    "skill-mirror",
    "click-groups",
    "project-behavior",
    "session-behavior",
    "render-export-behavior",
    "render-backend",
    "render-output-test",
    "json-output",
    "default-repl",
    "session-locking",
    "installed-resolver",
    "backend-documentation",
    "security-unsafe-xml",
    "security-shell-execution",
    "security-path-traversal",
    "security-bare-exception",
    "security-hardcoded-secret",
    "security-unsafe-tempfile",
)
_SNAPSHOT_DIRECTORY_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
)
_SNAPSHOT_FILE_FLAGS = (
    os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
)
EDITOR_EXPORT_TERMS = frozenset(
    "artifact audio canvas document frame image media mesh model preview scene "
    "texture video".split()
)
EXPLICIT_EDITOR_CONTEXT_TERMS = frozenset(
    "artifact canvas editor frame mesh model preview render scene texture".split()
)
API_EXPORT_CONTEXT_TERMS = frozenset(
    "api data database json record records row rows service table tables".split()
)
CAPABILITY_BEHAVIOR_TERMS = {
    "project": frozenset("create load open persist read save write".split()),
    "session": frozenset("checkpoint history redo restore snapshot undo".split()),
    "render_export": EDITOR_EXPORT_TERMS | frozenset("export output render".split()),
}
BACKEND_ACTION_TERMS = frozenset(
    "connect execute export invoke open render run save".split()
)
BACKEND_HELPER_TERMS = frozenset(
    "config description id info message metadata name status".split()
)
MARKDOWN_LINK_PATTERN = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
INLINE_CODE_PATTERN = re.compile(r"(?<!`)(`+)([^`\n]*?)\1(?!`)")
FENCE_PATTERN = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})")
PLACEHOLDER_PATH_PATTERN = re.compile(
    r"(?i)(?:^|[/_.-])x{2,}(?=$|[/_.-])"
)
SKILL_RESOURCE_DIRECTORIES = frozenset(
    {"agents", "assets", "references", "resources", "scripts"}
)
GENERATED_OUTPUT_NAMES = frozenset({"session.json", "trajectory.json"})
UNSAFE_REFERENCE_MARKERS = frozenset("${}*?[]<>")
TRIGGER_DESCRIPTION_PATTERNS = (
    "use when",
    "use this",
    "use for",
    "trigger",
    "whenever",
    "when the user",
    "for tasks",
)
JSON_SERIALIZERS = frozenset(
    {
        "json.dump",
        "json.dumps",
        "orjson.dumps",
        "simplejson.dump",
        "simplejson.dumps",
        "ujson.dump",
        "ujson.dumps",
    }
)
JSON_STREAM_SERIALIZERS = frozenset(
    {"json.dump", "simplejson.dump", "ujson.dump"}
)
JSON_OUTPUT_SINKS = frozenset(
    {"click.echo", "click.echo_via_pager", "click.secho", "print", "sys.stdout.write"}
)


def validate_inventory(
    asset: SkillAsset | HarnessAsset,
    assets: Iterable[SkillAsset | HarnessAsset],
) -> list[CheckResult]:
    """Emit the four deterministic Tier 0 integrity records for one asset."""
    owner_root = Path(asset.source_root).resolve(strict=False)
    resolved = Path(
        asset.resolved_path
        if isinstance(asset, SkillAsset)
        else asset.resolved_root
    )
    contained = resolved == owner_root or resolved.is_relative_to(owner_root)
    logical_id = asset.logical_id or asset.asset_id
    peers = sorted(
        (
            candidate
            for candidate in assets
            if candidate.kind == asset.kind
            and (candidate.logical_id or candidate.asset_id) == logical_id
        ),
        key=lambda candidate: (candidate.path, candidate.owner, candidate.asset_id),
    )
    unique = len(peers) == 1
    peer_evidence = ", ".join(
        f"{candidate.owner}:{candidate.path}" for candidate in peers
    )

    broken = asset.broken_symlink
    is_symlink = asset.is_symlink
    symlink_paths = tuple(asset.symlink_paths)
    evidence = ", ".join(symlink_paths[:10])
    if len(symlink_paths) > 10:
        evidence += f", … and {len(symlink_paths) - 10} more"
    if broken:
        symlink_status = Status.FAIL
        symlink_message = f"symlink target does not exist: {asset.path}"
    elif is_symlink and not contained:
        symlink_status = Status.FAIL
        symlink_message = (
            f"symlink target {resolved} escapes declared owner root {owner_root}"
        )
    elif is_symlink:
        symlink_status = Status.FAIL
        symlink_message = f"asset root is a symbolic link: {evidence or '.'}"
    elif symlink_paths:
        symlink_status = Status.FAIL
        symlink_message = f"asset contains symbolic link(s): {evidence}"
    else:
        symlink_status = Status.PASS
        symlink_message = "asset is not a symlink"

    ownership_labels = {
        "personal": "editable/personal",
        "repository": "editable/repository",
        "system-managed": "managed/read-only",
        "plugin-managed": "managed/read-only",
    }
    ownership_label = ownership_labels.get(asset.owner)
    return [
        _inventory_result(
            asset,
            "inventory-containment",
            Status.PASS if contained else Status.FAIL,
            (
                f"resolved path {resolved} is contained by {owner_root}"
                if contained
                else f"resolved path {resolved} escapes declared root {owner_root}"
            ),
        ),
        _inventory_result(
            asset,
            "inventory-logical-id",
            Status.PASS if unique else Status.FAIL,
            (
                f"logical ID {logical_id!r} is unique"
                if unique
                else f"duplicate or shadowed logical ID {logical_id!r}: {peer_evidence}"
            ),
        ),
        _inventory_result(
            asset,
            "inventory-symlink",
            symlink_status,
            symlink_message,
        ),
        _inventory_result(
            asset,
            "inventory-ownership",
            Status.PASS if ownership_label is not None else Status.FAIL,
            (
                f"ownership is explicitly classified as {ownership_label}"
                if ownership_label is not None
                else f"unknown ownership class {asset.owner!r}"
            ),
        ),
    ]


def _current_symlink_paths(asset: SkillAsset | HarnessAsset) -> tuple[str, ...]:
    """Return inventory evidence; the pinned snapshot performs the fresh scan."""
    evidence = set(asset.symlink_paths)
    if asset.is_symlink or asset.broken_symlink:
        evidence.add(".")
    return tuple(sorted(evidence))


def _bounded_symlink_evidence(paths: tuple[str, ...]) -> str:
    evidence = ", ".join(paths[:10])
    if len(paths) > 10:
        evidence += f", … and {len(paths) - 10} more"
    return evidence


def _blocked_skill_tier1_results(
    asset: SkillAsset,
    symlink_paths: tuple[str, ...] = (),
    *,
    reason: str | None = None,
) -> list[CheckResult]:
    message = reason or (
        "Tier 1 blocked: asset contains symbolic link(s): "
        f"{_bounded_symlink_evidence(symlink_paths)}"
    )
    return [
        _result(
            asset,
            check_id=check_id,
            profile=asset.required_profile if profile is None else profile,
            status=Status.BLOCKED,
            severity=Severity.WARNING,
            required=required,
            message=message,
        )
        for check_id, profile, required in SKILL_TIER1_CHECK_MATRIX
    ]


def _blocked_harness_tier1_results(
    asset: HarnessAsset,
    symlink_paths: tuple[str, ...] = (),
    *,
    reason: str | None = None,
) -> list[CheckResult]:
    message = reason or (
        "Tier 1 blocked: asset contains symbolic link(s): "
        f"{_bounded_symlink_evidence(symlink_paths)}"
    )
    return [
        _harness_result(
            asset,
            check_id,
            Status.BLOCKED,
            Severity.WARNING,
            True,
            message,
        )
        for check_id in HARNESS_TIER1_CHECK_MATRIX
    ]


class _UnsafeSnapshotError(Exception):
    def __init__(
        self, evidence: str, *, symlink_paths: tuple[str, ...] = ()
    ) -> None:
        super().__init__(evidence)
        self.evidence = evidence
        self.symlink_paths = symlink_paths


@dataclass(frozen=True)
class _SnapshotOutcome:
    asset: SkillAsset | HarnessAsset | None
    mappings: tuple[tuple[str, str], ...] = ()
    temporary_root: str = ""
    failure: _UnsafeSnapshotError | None = None


def _snapshot_signature(entry: os.stat_result) -> tuple[int, ...]:
    return (
        entry.st_dev,
        entry.st_ino,
        entry.st_mode,
        entry.st_size,
        entry.st_mtime_ns,
        entry.st_ctime_ns,
    )


def _snapshot_identity(entry: os.stat_result) -> tuple[int, ...]:
    return (entry.st_dev, entry.st_ino, stat.S_IFMT(entry.st_mode))


def _open_directory_no_follow(
    path: Path, label: str, *, missing_ok: bool = False
) -> int | None:
    """Open every absolute path component through a pinned parent dir-fd."""
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise _UnsafeSnapshotError(f"{label}: no-follow directory opens unavailable")
    absolute = Path(os.path.abspath(os.fspath(path)))
    current_fd = os.open(os.sep, _SNAPSHOT_DIRECTORY_FLAGS)
    try:
        for component in absolute.parts[1:]:
            try:
                before = os.stat(
                    component, dir_fd=current_fd, follow_symlinks=False
                )
            except FileNotFoundError:
                if missing_ok:
                    os.close(current_fd)
                    return None
                raise _UnsafeSnapshotError(f"{label}: path is missing") from None
            except OSError:
                raise _UnsafeSnapshotError(
                    f"{label}: path component is unsafe"
                ) from None
            if stat.S_ISLNK(before.st_mode):
                raise _UnsafeSnapshotError(
                    f"{label}: path component is a symbolic link",
                    symlink_paths=((".",) if label == "asset root" else ()),
                )
            if not stat.S_ISDIR(before.st_mode):
                raise _UnsafeSnapshotError(
                    f"{label}: path component is not a regular directory"
                )
            try:
                next_fd = os.open(
                    component, _SNAPSHOT_DIRECTORY_FLAGS, dir_fd=current_fd
                )
            except OSError:
                raise _UnsafeSnapshotError(
                    f"{label}: directory changed during open"
                ) from None
            opened = os.fstat(next_fd)
            try:
                after = os.stat(
                    component, dir_fd=current_fd, follow_symlinks=False
                )
            except OSError:
                os.close(next_fd)
                raise _UnsafeSnapshotError(
                    f"{label}: directory changed during open"
                ) from None
            if (
                _snapshot_identity(before) != _snapshot_identity(opened)
                or _snapshot_identity(before) != _snapshot_identity(after)
            ):
                os.close(next_fd)
                raise _UnsafeSnapshotError(
                    f"{label}: directory changed during open"
                )
            os.close(current_fd)
            current_fd = next_fd
        return current_fd
    except Exception:
        try:
            os.close(current_fd)
        except OSError:
            pass
        raise


def _copy_regular_file_from_fd(
    source_directory_fd: int,
    name: str,
    destination: Path,
    before: os.stat_result,
    label: str,
) -> None:
    try:
        source_fd = os.open(
            name, _SNAPSHOT_FILE_FLAGS, dir_fd=source_directory_fd
        )
    except OSError:
        raise _UnsafeSnapshotError(f"{label}: file changed during open") from None
    try:
        opened = os.fstat(source_fd)
        if _snapshot_signature(before) != _snapshot_signature(opened):
            raise _UnsafeSnapshotError(f"{label}: file changed during open")
        destination_fd = os.open(
            destination,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            while True:
                chunk = os.read(source_fd, 1024 * 1024)
                if not chunk:
                    break
                offset = 0
                while offset < len(chunk):
                    offset += os.write(destination_fd, chunk[offset:])
            os.fchmod(destination_fd, stat.S_IMODE(before.st_mode) & 0o777)
        finally:
            os.close(destination_fd)
        if _snapshot_signature(before) != _snapshot_signature(os.fstat(source_fd)):
            raise _UnsafeSnapshotError(f"{label}: file changed during copy")
        try:
            parent_after = os.stat(
                name, dir_fd=source_directory_fd, follow_symlinks=False
            )
        except OSError:
            raise _UnsafeSnapshotError(f"{label}: file changed during copy") from None
        if _snapshot_signature(before) != _snapshot_signature(parent_after):
            raise _UnsafeSnapshotError(f"{label}: file changed during copy")
    finally:
        os.close(source_fd)


def _copy_directory_from_fd(
    source_fd: int, destination: Path, relative: Path = Path(".")
) -> None:
    directory_before = os.fstat(source_fd)
    try:
        initial_names = tuple(sorted(os.listdir(source_fd)))
    except OSError:
        raise _UnsafeSnapshotError(
            f"{relative.as_posix()}: directory cannot be listed"
        ) from None
    for name in initial_names:
        child_relative = relative / name
        label = child_relative.as_posix()
        try:
            before = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
        except OSError:
            raise _UnsafeSnapshotError(f"{label}: entry changed during scan") from None
        if stat.S_ISLNK(before.st_mode):
            raise _UnsafeSnapshotError(
                f"{label}: symbolic link is not a safe Tier 1 input",
                symlink_paths=(label,),
            )
        if stat.S_ISDIR(before.st_mode):
            try:
                child_fd = os.open(
                    name, _SNAPSHOT_DIRECTORY_FLAGS, dir_fd=source_fd
                )
            except OSError:
                raise _UnsafeSnapshotError(
                    f"{label}: directory changed during open"
                ) from None
            try:
                if _snapshot_identity(before) != _snapshot_identity(os.fstat(child_fd)):
                    raise _UnsafeSnapshotError(
                        f"{label}: directory changed during open"
                    )
                child_destination = destination / name
                os.mkdir(child_destination, 0o700)
                _copy_directory_from_fd(
                    child_fd, child_destination, child_relative
                )
            finally:
                os.close(child_fd)
            try:
                parent_after = os.stat(
                    name, dir_fd=source_fd, follow_symlinks=False
                )
            except OSError:
                raise _UnsafeSnapshotError(
                    f"{label}: directory changed during copy"
                ) from None
            if _snapshot_identity(before) != _snapshot_identity(parent_after):
                raise _UnsafeSnapshotError(
                    f"{label}: directory changed during copy"
                )
        elif stat.S_ISREG(before.st_mode):
            _copy_regular_file_from_fd(
                source_fd, name, destination / name, before, label
            )
        else:
            raise _UnsafeSnapshotError(
                f"{label}: non-regular filesystem entry is not allowed"
            )
    try:
        final_names = tuple(sorted(os.listdir(source_fd)))
        directory_after = os.fstat(source_fd)
    except OSError:
        raise _UnsafeSnapshotError(
            f"{relative.as_posix()}: directory changed during copy"
        ) from None
    if (
        initial_names != final_names
        or _snapshot_signature(directory_before)
        != _snapshot_signature(directory_after)
    ):
        raise _UnsafeSnapshotError(
            f"{relative.as_posix()}: directory changed during copy"
        )


def _scan_symlinks_from_fd(
    source_fd: int, relative: Path = Path(".")
) -> tuple[str, ...]:
    """Collect fresh link evidence from the already pinned asset tree."""
    directory_before = os.fstat(source_fd)
    try:
        initial_names = tuple(sorted(os.listdir(source_fd)))
    except OSError:
        raise _UnsafeSnapshotError(
            f"{relative.as_posix()}: directory cannot be scanned"
        ) from None
    symlinks: list[str] = []
    for name in initial_names:
        child_relative = relative / name
        label = child_relative.as_posix()
        try:
            before = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
        except OSError:
            raise _UnsafeSnapshotError(f"{label}: entry changed during scan") from None
        if stat.S_ISLNK(before.st_mode):
            symlinks.append(label)
            continue
        if not stat.S_ISDIR(before.st_mode):
            continue
        try:
            child_fd = os.open(
                name, _SNAPSHOT_DIRECTORY_FLAGS, dir_fd=source_fd
            )
        except OSError:
            raise _UnsafeSnapshotError(
                f"{label}: directory changed during scan"
            ) from None
        try:
            if _snapshot_identity(before) != _snapshot_identity(os.fstat(child_fd)):
                raise _UnsafeSnapshotError(
                    f"{label}: directory changed during scan"
                )
            symlinks.extend(_scan_symlinks_from_fd(child_fd, child_relative))
        finally:
            os.close(child_fd)
        try:
            parent_after = os.stat(
                name, dir_fd=source_fd, follow_symlinks=False
            )
        except OSError:
            raise _UnsafeSnapshotError(
                f"{label}: directory changed during scan"
            ) from None
        if _snapshot_identity(before) != _snapshot_identity(parent_after):
            raise _UnsafeSnapshotError(
                f"{label}: directory changed during scan"
            )
    try:
        final_names = tuple(sorted(os.listdir(source_fd)))
        directory_after = os.fstat(source_fd)
    except OSError:
        raise _UnsafeSnapshotError(
            f"{relative.as_posix()}: directory changed during scan"
        ) from None
    if (
        initial_names != final_names
        or _snapshot_signature(directory_before)
        != _snapshot_signature(directory_after)
    ):
        raise _UnsafeSnapshotError(
            f"{relative.as_posix()}: directory changed during scan"
        )
    return tuple(sorted(symlinks))


def _copy_asset_root_to_snapshot(
    asset: SkillAsset | HarnessAsset, destination: Path
) -> None:
    root_fd = _open_directory_no_follow(Path(asset.path), "asset root")
    if root_fd is None:
        raise _UnsafeSnapshotError("asset root: path is missing")
    try:
        symlink_paths = tuple(
            sorted(
                set(_current_symlink_paths(asset))
                | set(_scan_symlinks_from_fd(root_fd))
            )
        )
        if symlink_paths:
            raise _UnsafeSnapshotError(
                "asset contains symbolic links", symlink_paths=symlink_paths
            )
        os.mkdir(destination, 0o700)
        _copy_directory_from_fd(root_fd, destination)
    finally:
        os.close(root_fd)


def _copy_optional_directory_to_snapshot(
    source: Path, destination: Path, label: str
) -> bool:
    source_fd = _open_directory_no_follow(source, label, missing_ok=True)
    if source_fd is None:
        return False
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        os.mkdir(destination, 0o700)
        _copy_directory_from_fd(source_fd, destination)
    finally:
        os.close(source_fd)
    return True


def _snapshot_relative_path(root: Path, value: str) -> Path | None:
    candidate = Path(os.path.abspath(value))
    lexical_root = Path(os.path.abspath(os.fspath(root)))
    try:
        return candidate.relative_to(lexical_root)
    except ValueError:
        return None


def _managed_snapshot_sibling_names(snapshot_root: Path) -> tuple[str, ...]:
    names: set[str] = set()
    for markdown in _regular_files_no_follow(snapshot_root):
        if markdown.suffix != ".md":
            continue
        for target, _is_code in _markdown_reference_targets(_read_text(markdown)):
            parts = Path(target).parts
            if ".." not in parts:
                continue
            last_parent = max(
                index for index, component in enumerate(parts) if component == ".."
            )
            for component in parts[last_parent + 1 :]:
                if component not in {"", ".", "..", snapshot_root.name}:
                    names.add(component)
                    break
    return tuple(sorted(names))


@contextmanager
def _skill_snapshot(asset: SkillAsset) -> Iterator[_SnapshotOutcome]:
    with tempfile.TemporaryDirectory(prefix="audit-tier1-") as temporary:
        temporary_root = Path(temporary).resolve(strict=True)
        collection = temporary_root / "collection"
        os.mkdir(collection, 0o700)
        snapshot_root = collection / Path(asset.path).name
        mappings: list[tuple[str, str]] = [
            (str(snapshot_root), asset.path),
            (str(temporary_root), "<asset-snapshot>"),
        ]
        try:
            _copy_asset_root_to_snapshot(asset, snapshot_root)
            if asset.owner in {"plugin-managed", "system-managed"}:
                original_collection = Path(asset.path).parent
                for sibling_name in _managed_snapshot_sibling_names(snapshot_root):
                    sibling_source = original_collection / sibling_name
                    sibling_destination = collection / sibling_name
                    if _copy_optional_directory_to_snapshot(
                        sibling_source,
                        sibling_destination,
                        f"managed sibling {sibling_name}",
                    ):
                        mappings.append(
                            (str(sibling_destination), str(sibling_source))
                        )
            snapshot_asset = replace(
                asset,
                path=str(snapshot_root),
                resolved_path=str(snapshot_root),
                source_root=str(collection),
                is_symlink=False,
                broken_symlink=False,
                symlink_paths=(),
            )
        except _UnsafeSnapshotError as error:
            yield _SnapshotOutcome(
                None,
                temporary_root=str(temporary_root),
                failure=error,
            )
            return
        yield _SnapshotOutcome(
            snapshot_asset,
            tuple(mappings),
            str(temporary_root),
        )


def _snapshot_external_file(
    source_file: Path,
    temporary_root: Path,
    slot: str,
    mappings: list[tuple[str, str]],
) -> Path:
    source_parent = source_file.parent
    destination_parent = (
        temporary_root / "dependencies" / slot / source_parent.name
    )
    _copy_optional_directory_to_snapshot(
        source_parent, destination_parent, f"{slot} directory"
    )
    mappings.append((str(destination_parent), str(source_parent)))
    return destination_parent / source_file.name


@contextmanager
def _harness_snapshot(
    asset: HarnessAsset, *, include_dependencies: bool
) -> Iterator[_SnapshotOutcome]:
    with tempfile.TemporaryDirectory(prefix="audit-tier1-") as temporary:
        temporary_root = Path(temporary).resolve(strict=True)
        asset_container = temporary_root / "asset"
        os.mkdir(asset_container, 0o700)
        original_root = Path(asset.path)
        snapshot_root = asset_container / original_root.name
        mappings: list[tuple[str, str]] = [
            (str(snapshot_root), asset.path),
            (str(temporary_root), "<asset-snapshot>"),
        ]
        try:
            _copy_asset_root_to_snapshot(asset, snapshot_root)
            setup_relative = _snapshot_relative_path(
                original_root, asset.setup_path
            )
            if setup_relative is None:
                raise _UnsafeSnapshotError("setup.py escapes the harness root")
            snapshot_setup = snapshot_root / setup_relative

            snapshot_packaged: str | None = None
            if asset.packaged_skill:
                packaged_relative = _snapshot_relative_path(
                    original_root, asset.packaged_skill
                )
                if packaged_relative is not None:
                    snapshot_packaged = str(snapshot_root / packaged_relative)
                elif include_dependencies:
                    snapshot_packaged = str(
                        _snapshot_external_file(
                            Path(asset.packaged_skill),
                            temporary_root,
                            "packaged-skill",
                            mappings,
                        )
                    )

            snapshot_canonical: str | None = None
            if include_dependencies:
                canonical_source = (
                    Path(asset.canonical_skill)
                    if asset.canonical_skill
                    else Path(asset.source_root or "")
                    / "skills"
                    / (
                        f"cli-anything-{asset.package_name.replace('_', '-')}"
                        if asset.package_name
                        else "unresolved"
                    )
                    / "SKILL.md"
                )
                canonical_relative = _snapshot_relative_path(
                    original_root, str(canonical_source)
                )
                if canonical_relative is not None:
                    snapshot_canonical = str(snapshot_root / canonical_relative)
                else:
                    snapshot_canonical = str(
                        _snapshot_external_file(
                            canonical_source,
                            temporary_root,
                            "canonical-skill",
                            mappings,
                        )
                    )

            snapshot_tests = tuple(
                str(snapshot_root / relative)
                for value in asset.test_files
                if (
                    relative := _snapshot_relative_path(original_root, value)
                )
                is not None
            )
            snapshot_asset = replace(
                asset,
                path=str(snapshot_root),
                setup_path=str(snapshot_setup),
                resolved_root=str(snapshot_root),
                resolved_path=str(snapshot_root),
                source_root=str(temporary_root / "source-root"),
                test_files=snapshot_tests,
                canonical_skill=snapshot_canonical,
                packaged_skill=snapshot_packaged,
                is_symlink=False,
                broken_symlink=False,
                symlink_paths=(),
            )
        except _UnsafeSnapshotError as error:
            yield _SnapshotOutcome(
                None,
                temporary_root=str(temporary_root),
                failure=error,
            )
            return
        yield _SnapshotOutcome(
            snapshot_asset,
            tuple(mappings),
            str(temporary_root),
        )


def _remap_snapshot_results(
    results: list[CheckResult], outcome: _SnapshotOutcome
) -> list[CheckResult]:
    mappings = sorted(outcome.mappings, key=lambda item: len(item[0]), reverse=True)

    def remap(value: str | None) -> str | None:
        if value is None:
            return None
        for snapshot_path, original_path in mappings:
            value = value.replace(snapshot_path, original_path)
        return value

    return [
        replace(
            result,
            message=remap(result.message) or "",
            command=tuple(remap(part) or "" for part in result.command),
            execution_context=remap(result.execution_context),
            evidence_summary=remap(result.evidence_summary),
            remediation_hint=remap(result.remediation_hint),
        )
        for result in results
    ]


def _snapshot_failure_message(error: _UnsafeSnapshotError) -> str:
    return f"Tier 1 blocked: unsafe asset snapshot: {error.evidence}"


def validate_skill(
    asset: SkillAsset, policy: Mapping[str, Any]
) -> list[CheckResult]:
    """Validate one skill against portable and owning-runtime profiles."""
    with _skill_snapshot(asset) as outcome:
        if outcome.failure is not None:
            if outcome.failure.symlink_paths:
                return _blocked_skill_tier1_results(
                    asset, outcome.failure.symlink_paths
                )
            return _blocked_skill_tier1_results(
                asset, reason=_snapshot_failure_message(outcome.failure)
            )
        assert isinstance(outcome.asset, SkillAsset)
        results = _validate_skill_snapshot(outcome.asset, asset, policy)
        return _remap_snapshot_results(results, outcome)


def _validate_skill_snapshot(
    asset: SkillAsset,
    identity_asset: SkillAsset,
    policy: Mapping[str, Any],
) -> list[CheckResult]:
    skill_file = Path(asset.path) / "SKILL.md"
    text, frontmatter, load_errors = _load_skill_frontmatter(skill_file)
    expected_name = _expected_skill_name(identity_asset)
    provider_name, provider_fields = _provider_extension(identity_asset, policy)
    is_managed_provider = (
        asset.owner == "plugin-managed"
        and asset.required_profile == "provider-extension"
        and provider_name is not None
    )

    standard_errors = [
        *load_errors,
        *_skill_metadata_errors(
            frontmatter,
            allowed_fields=STANDARD_SKILL_FIELDS,
            expected_name=expected_name,
        ),
    ]
    results = [
        _result(
            asset,
            check_id="skill-frontmatter",
            profile="agent-skills-standard",
            status=Status.FAIL if standard_errors else Status.PASS,
            severity=(
                Severity.WARNING
                if standard_errors and is_managed_provider
                else Severity.ERROR
                if standard_errors
                else Severity.INFO
            ),
            required=not is_managed_provider,
            message=(
                "; ".join(standard_errors)
                if standard_errors
                else "portable Agent Skills frontmatter is valid"
            ),
        )
    ]

    runtime_allowed_fields = set(STANDARD_SKILL_FIELDS)
    runtime_errors = list(load_errors)
    if asset.required_profile == "provider-extension":
        if not is_managed_provider:
            runtime_errors.append(
                "provider extension profile has no matching managed provider policy"
            )
        else:
            runtime_allowed_fields.update(provider_fields)
    runtime_errors.extend(
        _skill_metadata_errors(
            frontmatter,
            allowed_fields=frozenset(runtime_allowed_fields),
            expected_name=expected_name,
        )
    )
    results.append(
        _result(
            asset,
            check_id="skill-runtime",
            profile=asset.required_profile,
            status=Status.FAIL if runtime_errors else Status.PASS,
            severity=Severity.ERROR if runtime_errors else Severity.INFO,
            required=True,
            message=(
                "; ".join(runtime_errors)
                if runtime_errors
                else f"frontmatter is valid for {asset.required_profile}"
            ),
        )
    )

    name_errors = _skill_name_errors(frontmatter, expected_name)
    results.append(
        _result(
            asset,
            check_id="skill-name",
            profile="agent-skills-standard",
            status=Status.FAIL if name_errors else Status.PASS,
            severity=Severity.ERROR if name_errors else Severity.INFO,
            required=True,
            message=(
                "; ".join(name_errors)
                if name_errors
                else f"skill name matches {expected_name!r} and naming constraints"
            ),
        )
    )

    description = frontmatter.get("description") if frontmatter else None
    trigger_quality = (
        isinstance(description, str)
        and any(pattern in description.lower() for pattern in TRIGGER_DESCRIPTION_PATTERNS)
    )
    results.append(
        _result(
            asset,
            check_id="skill-trigger",
            profile="agent-skills-standard",
            status=Status.PASS if trigger_quality else Status.FAIL,
            severity=Severity.INFO if trigger_quality else Severity.WARNING,
            required=False,
            message=(
                "description includes actionable when-to-use guidance"
                if trigger_quality
                else "description should say when an agent should use this skill"
            ),
        )
    )

    line_count = len(text.splitlines())
    oversized = line_count > 500
    results.append(
        _result(
            asset,
            check_id="skill-length",
            profile="agent-skills-standard",
            status=Status.FAIL if oversized else Status.PASS,
            severity=Severity.WARNING if oversized else Severity.INFO,
            required=False,
            message=(
                f"SKILL.md has {line_count} lines; maximum is 500"
                if oversized
                else f"SKILL.md has {line_count} lines (limit 500)"
            ),
        )
    )
    results.append(
        _result(
            asset,
            check_id="progressive-disclosure",
            profile="agent-skills-standard",
            status=Status.FAIL if oversized else Status.PASS,
            severity=Severity.WARNING if oversized else Severity.INFO,
            required=False,
            message=(
                f"SKILL.md has {line_count} lines; move detail into references"
                if oversized
                else f"SKILL.md has {line_count} lines (limit 500)"
            ),
        )
    )
    results.append(_skill_reference_result(asset))
    results.append(_skill_helper_syntax_result(asset))
    results.append(_openai_agent_config_result(asset))
    results.extend(_openai_quick_validator_results(asset))
    return results


def infer_harness_capabilities(asset: HarnessAsset) -> frozenset[str]:
    """Infer declared harness capabilities from Click syntax and documentation."""
    with _harness_snapshot(asset, include_dependencies=False) as outcome:
        if outcome.failure is not None:
            return frozenset()
        assert isinstance(outcome.asset, HarnessAsset)
        return _infer_harness_capabilities_snapshot(outcome.asset)


def _infer_harness_capabilities_snapshot(asset: HarnessAsset) -> frozenset[str]:
    package_root = _harness_package_root(asset)
    if package_root is None:
        return frozenset()

    option_names: set[str] = set()
    command_names: set[str] = set()
    has_default_repl = False

    parsed_sources: list[tuple[Path, ast.Module]] = []
    for source_path in _regular_files_no_follow(package_root):
        if source_path.suffix != ".py":
            continue
        if _is_test_path(source_path, package_root):
            continue
        source = _read_text(source_path)
        tree = _parse_python(source)
        if tree is None:
            continue
        parsed_sources.append((source_path, tree))

    definition_index = _package_definition_index(package_root, parsed_sources)
    for source_path, tree in parsed_sources:
        module_aliases, decorator_aliases = _click_imports(tree)
        group_names = _click_group_names(
            tree, module_aliases, decorator_aliases
        )
        has_default_repl = has_default_repl or _has_structural_default_repl(
            tree,
            module_aliases,
            decorator_aliases,
            group_names,
            _relative_imported_definitions(
                source_path,
                package_root,
                tree,
                definition_index,
            ),
        )

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for decorator in node.decorator_list:
                    call = decorator if isinstance(decorator, ast.Call) else None
                    decorator_kind = _click_decorator_kind(
                        call.func if call else decorator,
                        module_aliases,
                        decorator_aliases,
                        group_names,
                    )
                    if decorator_kind == "option" and call is not None:
                        option_names.update(_option_declarations(call))
                    if decorator_kind in {"command", "group"}:
                        command_names.add(_decorated_command_name(node, call))

    documentation = _harness_documentation(asset, package_root).lower()
    capabilities: set[str] = set()
    if "--project" in option_names:
        capabilities.add("project")
    if command_names & {"session", "undo", "redo", "history"}:
        capabilities.add("session")
    if _has_render_or_export_command(command_names, documentation):
        capabilities.add("render_export")
    if "--json" in option_names:
        capabilities.add("json")
    if has_default_repl and (
        "repl" in documentation or "interactive" in documentation
    ):
        capabilities.add("repl")
    return frozenset(capabilities)


def validate_harness(
    asset: HarnessAsset, capabilities: Iterable[str] | Mapping[str, bool]
) -> list[CheckResult]:
    """Validate portable invariants and only the capabilities a harness declares."""
    with _harness_snapshot(asset, include_dependencies=True) as outcome:
        if outcome.failure is not None:
            if outcome.failure.symlink_paths:
                return _blocked_harness_tier1_results(
                    asset, outcome.failure.symlink_paths
                )
            return _blocked_harness_tier1_results(
                asset, reason=_snapshot_failure_message(outcome.failure)
            )
        assert isinstance(outcome.asset, HarnessAsset)
        results = _validate_harness_snapshot(outcome.asset, capabilities)
        return _remap_snapshot_results(results, outcome)


def _validate_harness_snapshot(
    asset: HarnessAsset, capabilities: Iterable[str] | Mapping[str, bool]
) -> list[CheckResult]:
    declared = _normalise_capabilities(capabilities)
    harness_root = Path(asset.path)
    package_root = _harness_package_root(asset)
    results: list[CheckResult] = []
    setup_metadata, setup_errors = _harness_setup_metadata(Path(asset.setup_path))

    results.append(_harness_structure_result(asset, package_root))
    results.append(_harness_python_syntax_result(asset, package_root))

    namespace_init = harness_root / "cli_anything" / "__init__.py"
    results.append(
        _harness_result(
            asset,
            "pep420-namespace",
            Status.FAIL if namespace_init.exists() else Status.PASS,
            Severity.ERROR if namespace_init.exists() else Severity.INFO,
            True,
            (
                f"remove {namespace_init}: cli_anything must remain a PEP 420 namespace"
                if namespace_init.exists()
                else "cli_anything is a PEP 420 namespace package"
            ),
        )
    )

    declared_python = setup_metadata.get("python_requires")
    python_requires = declared_python if isinstance(declared_python, str) else None
    valid_floor = _python_310_is_effective_minimum(python_requires)
    results.append(
        _harness_result(
            asset,
            "python-floor",
            Status.PASS if valid_floor else Status.FAIL,
            Severity.INFO if valid_floor else Severity.ERROR,
            True,
            (
                f"python_requires={python_requires!r} has an effective Python 3.10 minimum"
                if valid_floor
                else (
                    "python_requires effective minimum must accept Python 3.10 "
                    f"and exclude every lower version; found {python_requires!r}"
                    if python_requires is not None
                    else "setup.py must declare an effective Python 3.10 minimum"
                )
            ),
        )
    )

    results.append(
        _entry_point_result(asset, package_root, setup_metadata, setup_errors)
    )
    results.append(
        _dependency_metadata_result(asset, setup_metadata, setup_errors)
    )
    results.append(_skill_mirror_result(asset, package_root))
    results.append(_click_groups_result(asset, package_root))

    results.append(
        _capability_behavior_result(asset, package_root, declared, "project")
    )
    results.append(
        _capability_behavior_result(asset, package_root, declared, "session")
    )
    results.append(
        _capability_behavior_result(asset, package_root, declared, "render_export")
    )

    if "render_export" not in declared:
        results.extend(
            [
                _not_applicable(
                    asset,
                    "render-backend",
                    "render/export capability is not declared",
                ),
                _not_applicable(
                    asset,
                    "render-output-test",
                    "render/export capability is not declared",
                ),
            ]
        )
    else:
        backend_evidence = _has_backend_evidence(package_root)
        results.append(
            _harness_result(
                asset,
                "render-backend",
                Status.PASS if backend_evidence else Status.BLOCKED,
                Severity.INFO if backend_evidence else Severity.WARNING,
                True,
                (
                    "render/export backend implementation is present"
                    if backend_evidence
                    else "render/export is declared but no backend implementation is available"
                ),
            )
        )
        output_test_evidence = _has_output_test_evidence(harness_root)
        results.append(
            _harness_result(
                asset,
                "render-output-test",
                Status.PASS if output_test_evidence else Status.FAIL,
                Severity.INFO if output_test_evidence else Severity.ERROR,
                True,
                (
                    "a focused test asserts render/export output evidence"
                    if output_test_evidence
                    else "render/export requires a focused test that asserts output evidence"
                ),
            )
        )

    has_json = "json" in declared and _has_json_output_path(package_root)
    results.append(
        _harness_result(
            asset,
            "json-output",
            Status.PASS if has_json else Status.FAIL,
            Severity.INFO if has_json else Severity.ERROR,
            True,
            (
                "Click exposes --json and routes output through JSON serialization"
                if has_json
                else (
                    "portable harnesses need both a Click --json option and "
                    "JSON serialization path"
                )
            ),
        )
    )
    has_default_repl = "repl" in declared
    results.append(
        _harness_result(
            asset,
            "default-repl",
            Status.PASS if has_default_repl else Status.FAIL,
            Severity.INFO if has_default_repl else Severity.ERROR,
            True,
            (
                "no-subcommand invocation dispatches to the documented REPL"
                if has_default_repl
                else "portable harnesses must enter the REPL when no command is supplied"
            ),
        )
    )
    results.append(_session_locking_result(asset, package_root, declared))
    results.append(_installed_resolver_result(asset))
    results.append(_backend_documentation_result(asset, package_root))
    results.extend(_security_results(asset, package_root))
    return results


def _load_skill_frontmatter(
    skill_file: Path,
) -> tuple[str, Mapping[str, Any] | None, list[str]]:
    try:
        text = skill_file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        return "", None, [f"cannot read SKILL.md: {error}"]
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return text, None, ["SKILL.md must start with YAML frontmatter"]
    try:
        closing = next(
            index
            for index, line in enumerate(lines[1:], start=1)
            if line.strip() == "---"
        )
    except StopIteration:
        return text, None, ["SKILL.md frontmatter is not closed"]
    try:
        loaded = yaml.safe_load("\n".join(lines[1:closing]))
    except yaml.YAMLError as error:
        return text, None, [f"invalid YAML frontmatter: {error}"]
    if not isinstance(loaded, Mapping):
        return text, None, ["frontmatter must be a mapping"]
    return text, loaded, []


def _skill_metadata_errors(
    metadata: Mapping[str, Any] | None,
    *,
    allowed_fields: frozenset[str],
    expected_name: str,
) -> list[str]:
    if metadata is None:
        return []
    errors: list[str] = []
    non_string_fields = sorted(
        (repr(field) for field in metadata if not isinstance(field, str))
    )
    if non_string_fields:
        errors.append(
            "frontmatter keys must be strings: " + ", ".join(non_string_fields)
        )
    unknown_fields = sorted(
        field
        for field in metadata
        if isinstance(field, str) and field not in allowed_fields
    )
    if unknown_fields:
        errors.append("unsupported top-level fields: " + ", ".join(unknown_fields))

    name = metadata.get("name")
    if not isinstance(name, str) or not name.strip():
        errors.append("name must be a non-empty string")
    else:
        if len(name) > 64:
            errors.append("name must be at most 64 characters")
        if SKILL_NAME_PATTERN.fullmatch(name) is None:
            errors.append("name must use lowercase hyphen-case")
        if name != expected_name:
            errors.append(
                f"name {name!r} must match canonical skill name {expected_name!r}"
            )

    description = metadata.get("description")
    if not isinstance(description, str) or not description.strip():
        errors.append("description must be a non-empty string")
    elif len(description) > 1024:
        errors.append("description must be at most 1024 characters")

    compatibility = metadata.get("compatibility")
    if compatibility is not None:
        if not isinstance(compatibility, str):
            errors.append("compatibility must be a string")
        elif len(compatibility) > 500:
            errors.append("compatibility must be at most 500 characters")

    extension_metadata = metadata.get("metadata")
    if extension_metadata is not None and (
        not isinstance(extension_metadata, Mapping)
        or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in extension_metadata.items()
        )
    ):
        errors.append("metadata must map strings to strings")

    for optional_string_field in ("license", "allowed-tools"):
        value = metadata.get(optional_string_field)
        if value is not None and not isinstance(value, str):
            errors.append(f"{optional_string_field} must be a string")
    return errors


def _skill_name_errors(
    metadata: Mapping[str, Any] | None,
    expected_name: str,
) -> list[str]:
    if metadata is None:
        return ["cannot validate name until frontmatter is readable"]
    name = metadata.get("name")
    if not isinstance(name, str) or not name.strip():
        return ["name must be a non-empty string"]
    errors: list[str] = []
    if len(name) > 64:
        errors.append("name must be at most 64 characters")
    if SKILL_NAME_PATTERN.fullmatch(name) is None:
        errors.append("name must use lowercase hyphen-case")
    if name != expected_name:
        errors.append(f"name {name!r} must match canonical skill name {expected_name!r}")
    return errors


def _skill_reference_result(asset: SkillAsset) -> CheckResult:
    skill_root = Path(asset.path)
    markdown_files = sorted(
        path for path in _regular_files_no_follow(skill_root) if path.suffix == ".md"
    )
    missing: list[str] = []
    escapes: list[str] = []
    unsafe: list[str] = []
    inspected = 0
    lexical_root = _lexical_absolute(skill_root)
    managed = asset.owner in {"plugin-managed", "system-managed"}
    for markdown in markdown_files:
        content = _read_text(markdown)
        for relative, is_code_span in _markdown_reference_targets(content):
            inspected += 1
            recognized_target = _recognized_managed_sibling_target(
                asset, lexical_root, relative
            )
            target = recognized_target or _lexical_absolute(
                (lexical_root if is_code_span else markdown.parent) / relative
            )
            label = f"{markdown.relative_to(skill_root)} -> {relative}"
            anchor = lexical_root
            if recognized_target is not None:
                anchor = lexical_root.parent
            elif not _lexically_within(target, lexical_root):
                sibling_root = _recognized_managed_sibling_root(
                    asset, lexical_root, target
                )
                if sibling_root is None:
                    escapes.append(label)
                    continue
                anchor = lexical_root.parent
            state = _no_follow_path_state(anchor, target)
            if state == "missing":
                missing.append(label)
            elif state != "exists":
                unsafe.append(f"{label} ({state})")
    problems = [
        *(f"missing {value}" for value in sorted(set(missing))),
        *(f"escapes skill root {value}" for value in sorted(set(escapes))),
        *(f"unsafe {value}" for value in sorted(set(unsafe))),
    ]
    advisory = bool(problems and managed)
    return _result(
        asset,
        check_id="skill-references",
        profile="agent-skills-standard",
        status=Status.FAIL if problems else Status.PASS,
        severity=(
            Severity.WARNING if advisory else Severity.ERROR if problems else Severity.INFO
        ),
        required=not advisory,
        message=(
            "; ".join(problems)
            if problems
            else f"{inspected} local Markdown reference(s) resolve within the skill"
        ),
    )


def _relative_markdown_targets(content: str) -> list[str]:
    return list(
        dict.fromkeys(target for target, _is_code in _markdown_reference_targets(content))
    )


def _markdown_reference_targets(content: str) -> list[tuple[str, bool]]:
    visible = _without_fenced_code(content)
    code_targets: list[str] = []

    def mask_code_span(match: re.Match[str]) -> str:
        candidate = _normalise_reference_target(match.group(2), code_span=True)
        if candidate is not None:
            code_targets.append(candidate)
        return " " * len(match.group(0))

    prose = INLINE_CODE_PATTERN.sub(mask_code_span, visible)
    raw_targets = list(MARKDOWN_LINK_PATTERN.findall(prose))
    targets: list[tuple[str, bool]] = []
    for raw in raw_targets:
        target = _normalise_reference_target(raw, code_span=False)
        if target is not None:
            targets.append((target, False))
    targets.extend((target, True) for target in code_targets)
    return list(dict.fromkeys(targets))


def _without_fenced_code(content: str) -> str:
    visible: list[str] = []
    fence_character = ""
    fence_length = 0
    for line in content.splitlines(keepends=True):
        match = FENCE_PATTERN.match(line)
        if fence_character:
            if (
                match is not None
                and match.group(1)[0] == fence_character
                and len(match.group(1)) >= fence_length
            ):
                fence_character = ""
                fence_length = 0
            continue
        if match is not None:
            fence_character = match.group(1)[0]
            fence_length = len(match.group(1))
            continue
        visible.append(line)
    return "".join(visible)


def _normalise_reference_target(raw: str, *, code_span: bool) -> str | None:
    target = raw.strip()
    if not target:
        return None
    if target.startswith("<") and target.endswith(">"):
        if code_span:
            return None
        target = target[1:-1]
    else:
        target = target.split(maxsplit=1)[0]
    parsed = urlsplit(target)
    if (
        parsed.scheme
        or parsed.netloc
        or not parsed.path
        or parsed.path.startswith(("/", "~/"))
    ):
        return None
    path_text = unquote(parsed.path)
    if (
        not path_text
        or "\\" in path_text
        or "..." in path_text
        or PLACEHOLDER_PATH_PATTERN.search(path_text) is not None
        or any(marker in path_text for marker in UNSAFE_REFERENCE_MARKERS)
    ):
        return None
    path = Path(path_text)
    if path.name in GENERATED_OUTPUT_NAMES:
        return None
    if code_span:
        if any(part in {".", ".."} for part in path.parts):
            return None
        first = path.parts[0] if path.parts else ""
        if path_text != "HARNESS.md" and first not in SKILL_RESOURCE_DIRECTORIES:
            return None
    return path_text


def _lexical_absolute(path: Path) -> Path:
    return Path(os.path.abspath(os.path.normpath(os.fspath(path))))


def _lexically_within(path: Path, root: Path) -> bool:
    return path == root or path.is_relative_to(root)


def _no_follow_path_state(anchor: Path, target: Path) -> str:
    anchor = _lexical_absolute(anchor)
    target = _lexical_absolute(target)
    if not _lexically_within(target, anchor):
        return "escape"
    current = anchor
    try:
        anchor_entry = current.lstat()
    except OSError:
        return "missing"
    if stat.S_ISLNK(anchor_entry.st_mode):
        return "symlink"
    for component in target.relative_to(anchor).parts:
        current = current / component
        try:
            entry = current.lstat()
        except OSError:
            return "missing"
        if stat.S_ISLNK(entry.st_mode):
            return "symlink"
    return "exists"


def _recognized_managed_sibling_root(
    asset: SkillAsset, skill_root: Path, target: Path
) -> Path | None:
    if asset.owner not in {"plugin-managed", "system-managed"}:
        return None
    collection = skill_root.parent
    if not _lexically_within(target, collection):
        return None
    relative = target.relative_to(collection)
    if len(relative.parts) < 2 or relative.parts[0] == skill_root.name:
        return None
    sibling_root = collection / relative.parts[0]
    if _no_follow_path_state(collection, sibling_root / "SKILL.md") != "exists":
        return None
    return sibling_root


def _recognized_managed_sibling_target(
    asset: SkillAsset, skill_root: Path, relative: str
) -> Path | None:
    if asset.owner not in {"plugin-managed", "system-managed"}:
        return None
    collection = skill_root.parent
    parts = Path(relative).parts
    for index, component in enumerate(parts):
        if component in {".", "..", skill_root.name}:
            continue
        sibling_root = collection / component
        if _no_follow_path_state(collection, sibling_root / "SKILL.md") != "exists":
            continue
        suffix = parts[index + 1 :]
        if not suffix or any(part in {".", ".."} for part in suffix):
            return None
        target = _lexical_absolute(sibling_root.joinpath(*suffix))
        return target if _lexically_within(target, sibling_root) else None
    return None


def _skill_helper_syntax_result(asset: SkillAsset) -> CheckResult:
    scripts_root = Path(asset.path) / "scripts"
    if not scripts_root.is_dir():
        return _result(
            asset,
            check_id="skill-helper-syntax",
            profile="openai-codex",
            status=Status.NOT_APPLICABLE,
            severity=Severity.INFO,
            required=False,
            message="skill has no scripts directory",
        )

    helpers = sorted(path for path in scripts_root.rglob("*") if path.is_file())
    errors: list[str] = []
    blocked: list[str] = []
    checked = 0
    for helper in helpers:
        relative = helper.relative_to(Path(asset.path)).as_posix()
        suffix = helper.suffix.lower()
        if suffix == ".py":
            checked += 1
            try:
                ast.parse(_read_text(helper), filename=str(helper))
            except (OSError, UnicodeError, SyntaxError) as error:
                errors.append(f"{relative} syntax error: {error}")
            continue
        parser: tuple[str, ...] | None = None
        if suffix in {".sh", ".bash", ".zsh"}:
            executable = shutil.which("bash")
            parser = (executable, "-n") if executable else None
        elif suffix in {".js", ".mjs", ".cjs"}:
            executable = shutil.which("node")
            parser = (executable, "--check") if executable else None
        elif suffix == ".ps1":
            executable = shutil.which("pwsh")
            parser = (
                (
                    executable,
                    "-NoProfile",
                    "-Command",
                    "[void][scriptblock]::Create((Get-Content -Raw -- $args[0]))",
                    "--",
                )
                if executable
                else None
            )
        elif helper.stat().st_mode & 0o111:
            blocked.append(f"{relative}: no static parser for executable helper")
            continue
        else:
            continue
        checked += 1
        if parser is None:
            blocked.append(f"{relative}: required syntax parser is unavailable")
            continue
        completed = subprocess.run(
            [*parser, str(helper)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip().replace("\n", " ")
            errors.append(f"{relative} syntax error: {detail}")

    if errors:
        status, severity, required = Status.FAIL, Severity.ERROR, True
        message = "; ".join(errors)
    elif blocked:
        status, severity, required = Status.BLOCKED, Severity.WARNING, True
        message = "; ".join(blocked)
    elif checked:
        status, severity, required = Status.PASS, Severity.INFO, True
        message = f"{checked} executable helper(s) pass static syntax parsing"
    else:
        status, severity, required = Status.NOT_APPLICABLE, Severity.INFO, False
        message = "scripts directory contains no executable helpers"
    return _result(
        asset,
        check_id="skill-helper-syntax",
        profile="openai-codex",
        status=status,
        severity=severity,
        required=required,
        message=message,
    )


def _openai_agent_config_result(asset: SkillAsset) -> CheckResult:
    skill_root = Path(asset.path)
    agents_root = skill_root / "agents"
    config_path = agents_root / "openai.yaml"
    applicable = (
        asset.required_profile == "openai-codex"
        and asset.owner in {"personal", "system-managed"}
    ) or agents_root.exists() or config_path.exists()
    if not applicable:
        return _result(
            asset,
            check_id="openai-agent-config",
            profile="openai-codex",
            status=Status.NOT_APPLICABLE,
            severity=Severity.INFO,
            required=False,
            message="Codex agent interface metadata is not applicable",
        )
    if not config_path.is_file():
        return _result(
            asset,
            check_id="openai-agent-config",
            profile="openai-codex",
            status=Status.FAIL,
            severity=Severity.ERROR,
            required=True,
            message="applicable skill is missing agents/openai.yaml",
        )

    errors: list[str] = []
    try:
        config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as error:
        config = None
        errors.append(f"agents/openai.yaml is invalid: {error}")
    if not isinstance(config, Mapping):
        if not errors:
            errors.append("agents/openai.yaml must contain a mapping")
    else:
        interface = config.get("interface")
        if not isinstance(interface, Mapping):
            errors.append("agents/openai.yaml interface must be a mapping")
        else:
            for field in ("display_name", "short_description"):
                value = interface.get(field)
                if not isinstance(value, str) or not value.strip():
                    errors.append(
                        f"agents/openai.yaml interface.{field} must be a "
                        "non-empty string"
                    )
            default_prompt = interface.get("default_prompt")
            if default_prompt is not None and not isinstance(default_prompt, str):
                errors.append("agents/openai.yaml interface.default_prompt must be a string")
            for icon_field in ("icon_small", "icon_large"):
                icon = interface.get(icon_field)
                if icon is None:
                    continue
                if not isinstance(icon, str) or not icon.startswith("./"):
                    errors.append(
                        f"agents/openai.yaml interface.{icon_field} must be a "
                        "./ relative path"
                    )
                    continue
                icon_path = (skill_root / icon[2:]).resolve(strict=False)
                resolved_root = skill_root.resolve(strict=False)
                if not (
                    (icon_path == resolved_root or icon_path.is_relative_to(resolved_root))
                    and icon_path.is_file()
                ):
                    errors.append(f"agents/openai.yaml interface.{icon_field} target is missing")
    return _result(
        asset,
        check_id="openai-agent-config",
        profile="openai-codex",
        status=Status.FAIL if errors else Status.PASS,
        severity=Severity.ERROR if errors else Severity.INFO,
        required=True,
        message="; ".join(errors) if errors else "agents/openai.yaml is structurally consistent",
    )


def _load_openai_quick_validator():
    try:
        module = importlib.import_module("skills_ref")
    except (ImportError, ModuleNotFoundError):
        return None
    validator = getattr(module, "validate", None)
    return validator if callable(validator) else None


def _openai_quick_validator_results(asset: SkillAsset) -> list[CheckResult]:
    applicable = asset.required_profile == "openai-codex"
    if not applicable:
        return [
            _result(
                asset,
                check_id=check_id,
                profile="openai-codex",
                status=Status.NOT_APPLICABLE,
                severity=Severity.INFO,
                required=False,
                message="installed OpenAI quick-validator is not applicable to this profile",
            )
            for check_id in (
                "openai-quick-validator-availability",
                "openai-quick-validator-result",
            )
        ]
    validator = _load_openai_quick_validator()
    if validator is None:
        return [
            _result(
                asset,
                check_id=check_id,
                profile="openai-codex",
                status=Status.BLOCKED,
                severity=Severity.WARNING,
                required=True,
                message="installed skills_ref quick-validator is unavailable",
            )
            for check_id in (
                "openai-quick-validator-availability",
                "openai-quick-validator-result",
            )
        ]
    availability = _result(
        asset,
        check_id="openai-quick-validator-availability",
        profile="openai-codex",
        status=Status.PASS,
        severity=Severity.INFO,
        required=True,
        message="installed skills_ref quick-validator is available",
    )
    try:
        raw_errors = validator(Path(asset.path))
        errors = [str(error) for error in raw_errors]
    except Exception as error:  # validator isolation: report, never crash the audit
        return [
            availability,
            _result(
                asset,
                check_id="openai-quick-validator-result",
                profile="openai-codex",
                status=Status.FAIL,
                severity=Severity.ERROR,
                required=True,
                message=f"skills_ref quick-validator raised {type(error).__name__}: {error}",
            ),
        ]
    return [
        availability,
        _result(
            asset,
            check_id="openai-quick-validator-result",
            profile="openai-codex",
            status=Status.FAIL if errors else Status.PASS,
            severity=Severity.ERROR if errors else Severity.INFO,
            required=True,
            message="; ".join(errors) if errors else "skills_ref quick-validator passed",
        ),
    ]


def _expected_skill_name(asset: SkillAsset) -> str:
    skill_path = Path(asset.path)
    parts = skill_path.parts
    cli_anything_indexes = [
        index for index, part in enumerate(parts) if part == "cli_anything"
    ]
    if cli_anything_indexes:
        package_index = cli_anything_indexes[-1] + 1
        if package_index < len(parts):
            package_name = parts[package_index]
            return f"cli-anything-{package_name.replace('_', '-')}"
    if skill_path.name != "skills":
        return skill_path.name
    return asset.asset_id.removeprefix("skill:")


def _provider_extension(
    asset: SkillAsset, policy: Mapping[str, Any]
) -> tuple[str | None, frozenset[str]]:
    extensions = policy.get("provider_extensions", {})
    if not isinstance(extensions, Mapping):
        return None, frozenset()
    path_parts = {
        part.lower()
        for raw_path in (asset.path, asset.source_root)
        for part in Path(raw_path).parts
    }
    for provider, fields in extensions.items():
        if not isinstance(provider, str) or provider.lower() not in path_parts:
            continue
        if not isinstance(fields, list) or not all(
            isinstance(field, str) for field in fields
        ):
            return provider, frozenset()
        return provider, frozenset(fields)
    return None, frozenset()


def _harness_package_root(asset: HarnessAsset) -> Path | None:
    namespace_root = Path(asset.path) / "cli_anything"
    if asset.package_name:
        package_root = namespace_root / asset.package_name
        if package_root.is_dir():
            return package_root
    if not namespace_root.is_dir():
        return None
    packages = sorted(
        path
        for path in namespace_root.iterdir()
        if path.is_dir() and not path.name.startswith(".")
    )
    return packages[0] if len(packages) == 1 else None


def _harness_structure_result(
    asset: HarnessAsset, package_root: Path | None
) -> CheckResult:
    harness_root = Path(asset.path)
    missing: list[str] = []
    if not Path(asset.setup_path).is_file():
        missing.append("setup.py")
    namespace_root = harness_root / "cli_anything"
    if not namespace_root.is_dir():
        missing.append("cli_anything/")
    packages = (
        sorted(
            path
            for path in namespace_root.iterdir()
            if path.is_dir() and not path.name.startswith(".")
        )
        if namespace_root.is_dir()
        else []
    )
    if len(packages) != 1:
        missing.append(
            f"exactly one cli_anything subpackage (found {len(packages)})"
        )
    if package_root is None:
        missing.append("resolvable package root")
    else:
        required_paths = (
            package_root / "__init__.py",
            package_root / "__main__.py",
            package_root / "README.md",
            package_root / "core",
            package_root / "utils",
            package_root / "tests",
        )
        missing.extend(
            str(path.relative_to(harness_root))
            for path in required_paths
            if not path.exists()
        )
        if not any(package_root.glob("*_cli.py")):
            missing.append(f"{package_root.name}/*_cli.py")
        if not any((package_root / "tests").glob("test*.py")):
            missing.append(f"{package_root.name}/tests/test*.py")
    return _harness_result(
        asset,
        "harness-structure",
        Status.FAIL if missing else Status.PASS,
        Severity.ERROR if missing else Severity.INFO,
        True,
        (
            "missing or invalid structure: " + ", ".join(missing)
            if missing
            else "required CLI-Anything directory structure is present"
        ),
    )


def _harness_python_syntax_result(
    asset: HarnessAsset, package_root: Path | None
) -> CheckResult:
    paths = [Path(asset.setup_path)]
    if package_root is not None:
        paths.extend(
            path
            for path in _regular_files_no_follow(package_root)
            if path.suffix == ".py"
        )
    errors: list[str] = []
    for path in paths:
        if not path.is_file():
            errors.append(f"missing {path}")
            continue
        try:
            ast.parse(read_python_source_no_follow(path), filename=str(path))
        except (OSError, UnicodeError, SyntaxError) as error:
            errors.append(f"{_relative_harness_path(asset, path)}: {error}")
    return _harness_result(
        asset,
        "harness-python-syntax",
        Status.FAIL if errors else Status.PASS,
        Severity.ERROR if errors else Severity.INFO,
        True,
        "; ".join(errors) if errors else f"{len(paths)} Python file(s) parse successfully",
    )


def _entry_point_result(
    asset: HarnessAsset,
    package_root: Path | None,
    setup_metadata: Mapping[str, object],
    setup_errors: list[str],
) -> CheckResult:
    entry_point = _setup_console_entry_point(setup_metadata.get("entry_points"))
    relevant_errors = [error for error in setup_errors if "entry_points" in error]
    if relevant_errors:
        return _harness_result(
            asset,
            "entry-point",
            Status.BLOCKED,
            Severity.WARNING,
            True,
            "; ".join(relevant_errors),
        )
    if entry_point is None:
        return _harness_result(
            asset,
            "entry-point",
            Status.FAIL,
            Severity.ERROR,
            True,
            "setup.py must declare one console_scripts entry point",
        )
    match = re.fullmatch(
        r"\s*([A-Za-z0-9_.-]+)\s*=\s*"
        r"([A-Za-z_][A-Za-z0-9_.]*):([A-Za-z_][A-Za-z0-9_.]*)\s*",
        entry_point,
    )
    if match is None:
        return _harness_result(
            asset,
            "entry-point",
            Status.FAIL,
            Severity.ERROR,
            True,
            f"invalid console_scripts entry point syntax: {entry_point!r}",
        )
    _command, module_name, callable_name = match.groups()
    harness_root = Path(asset.path)
    module_parts = module_name.split(".")
    module_path = harness_root.joinpath(*module_parts).with_suffix(".py")
    if not module_path.is_file():
        package_init = harness_root.joinpath(*module_parts, "__init__.py")
        module_path = package_init if package_init.is_file() else module_path
    if not module_path.is_file():
        return _harness_result(
            asset,
            "entry-point",
            Status.FAIL,
            Severity.ERROR,
            True,
            f"entry point module does not exist: {module_name}",
        )
    try:
        tree = ast.parse(read_python_source_no_follow(module_path), filename=str(module_path))
    except (OSError, UnicodeError, SyntaxError) as error:
        return _harness_result(
            asset,
            "entry-point",
            Status.BLOCKED,
            Severity.WARNING,
            True,
            f"cannot inspect entry point module: {error}",
        )
    root_callable = callable_name.split(".", 1)[0]
    defined = any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        and node.name == root_callable
        or isinstance(node, (ast.Assign, ast.AnnAssign))
        and root_callable in {
            name
            for target in (node.targets if isinstance(node, ast.Assign) else [node.target])
            for name in _assigned_names(target)
        }
        for node in tree.body
    )
    return _harness_result(
        asset,
        "entry-point",
        Status.PASS if defined else Status.FAIL,
        Severity.INFO if defined else Severity.ERROR,
        True,
        (
            f"console entry point resolves statically: {entry_point}"
            if defined
            else f"entry point callable is missing: {module_name}:{callable_name}"
        ),
    )


def _setup_console_entry_point(value: object) -> str | None:
    if not isinstance(value, Mapping):
        return None
    scripts = value.get("console_scripts")
    if not isinstance(scripts, (list, tuple)):
        return None
    entries = sorted(item for item in scripts if isinstance(item, str))
    return entries[0] if entries else None


def _dependency_metadata_result(
    asset: HarnessAsset,
    setup_metadata: Mapping[str, object],
    setup_errors: list[str],
) -> CheckResult:
    relevant_errors = [error for error in setup_errors if "install_requires" in error]
    dependencies = setup_metadata.get("install_requires")
    valid_sequence = isinstance(dependencies, (list, tuple)) and all(
        isinstance(item, str) and item.strip() for item in dependencies
    )
    has_click = valid_sequence and any(
        re.split(r"[<>=!~\s\[]", dependency, maxsplit=1)[0].lower() == "click"
        for dependency in dependencies
    )
    valid = bool(valid_sequence and dependencies and has_click and not relevant_errors)
    problems = list(relevant_errors)
    if not valid_sequence:
        problems.append("install_requires must be a statically resolvable string list")
    elif not dependencies:
        problems.append("install_requires must not be empty")
    elif not has_click:
        problems.append("install_requires must declare Click")
    return _harness_result(
        asset,
        "dependency-metadata",
        Status.PASS if valid else Status.FAIL,
        Severity.INFO if valid else Severity.ERROR,
        True,
        (
            f"{len(dependencies)} dependency declaration(s) include Click"
            if valid
            else "; ".join(dict.fromkeys(problems))
        ),
    )


def _skill_mirror_result(
    asset: HarnessAsset, package_root: Path | None
) -> CheckResult:
    if package_root is None:
        return _harness_result(
            asset,
            "skill-mirror",
            Status.BLOCKED,
            Severity.WARNING,
            True,
            "package root is unresolved; cannot inspect skill mirrors",
        )
    packaged = (
        Path(asset.packaged_skill)
        if asset.packaged_skill
        else package_root / "skills" / "SKILL.md"
    )
    canonical = (
        Path(asset.canonical_skill)
        if asset.canonical_skill
        else Path(asset.source_root)
        / "skills"
        / f"cli-anything-{package_root.name.replace('_', '-')}"
        / "SKILL.md"
    )
    problems: list[str] = []
    if not packaged.is_file():
        problems.append(f"missing packaged skill {packaged}")
    if not canonical.is_file():
        problems.append(f"missing canonical skill {canonical}")
    if not problems:
        try:
            source = packaged.read_text(encoding="utf-8")
            actual = canonical.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as error:
            problems.append(f"cannot read skill mirror: {error}")
        else:
            expected_name = canonical.parent.name
            if _rewrite_skill_name(source, expected_name) != actual:
                problems.append("canonical SKILL.md is stale relative to packaged source")
            source_resources = _skill_resource_map(packaged.parent)
            canonical_resources = _skill_resource_map(canonical.parent)
            if source_resources != canonical_resources:
                problems.append("canonical skill resources differ from packaged resources")
    return _harness_result(
        asset,
        "skill-mirror",
        Status.FAIL if problems else Status.PASS,
        Severity.ERROR if problems else Severity.INFO,
        True,
        (
            "; ".join(problems)
            if problems
            else "canonical and packaged skill mirrors are synchronized"
        ),
    )


def _rewrite_skill_name(content: str, skill_id: str) -> str:
    if not content.startswith("---\n"):
        return content
    parts = content.split("---\n", 2)
    if len(parts) < 3:
        return content
    _, frontmatter, body = parts
    lines = frontmatter.splitlines(keepends=True)
    rewritten: list[str] = []
    replaced = False
    index = 0
    while index < len(lines):
        line = lines[index]
        if not replaced and line.startswith("name:"):
            rewritten.append(f'name: "{skill_id}"\n')
            replaced = True
            index += 1
            while index < len(lines) and lines[index].startswith((" ", "\t")):
                index += 1
            continue
        rewritten.append(line)
        index += 1
    if not replaced:
        rewritten.insert(0, f'name: "{skill_id}"\n')
    return f"---\n{''.join(rewritten)}---\n{body}"


def _skill_resource_map(skill_root: Path) -> dict[str, bytes]:
    resources: dict[str, bytes] = {}
    for directory_name in ("assets", "references", "scripts"):
        directory = skill_root / directory_name
        if not directory.is_dir():
            continue
        for path in sorted(candidate for candidate in directory.rglob("*") if candidate.is_file()):
            resources[path.relative_to(skill_root).as_posix()] = path.read_bytes()
    return resources


def _click_groups_result(
    asset: HarnessAsset, package_root: Path | None
) -> CheckResult:
    if package_root is None:
        return _harness_result(
            asset,
            "click-groups",
            Status.BLOCKED,
            Severity.WARNING,
            True,
            "package root is unresolved",
        )
    groups: set[str] = set()
    parse_errors: list[str] = []
    for path in _production_python_paths(package_root):
        tree = _parse_python(_read_text(path))
        if tree is None:
            parse_errors.append(_relative_harness_path(asset, path))
            continue
        module_aliases, decorator_aliases = _click_imports(tree)
        groups.update(_click_group_names(tree, module_aliases, decorator_aliases))
    if groups:
        return _harness_result(
            asset,
            "click-groups",
            Status.PASS,
            Severity.INFO,
            True,
            "Click group(s) discovered: " + ", ".join(sorted(groups)),
        )
    if parse_errors:
        return _harness_result(
            asset,
            "click-groups",
            Status.BLOCKED,
            Severity.WARNING,
            True,
            "unparseable source prevents Click group inspection: " + ", ".join(parse_errors),
        )
    return _harness_result(
        asset,
        "click-groups",
        Status.FAIL,
        Severity.ERROR,
        True,
        "no real Click @group declaration was found",
    )


def _has_json_output_path(package_root: Path | None) -> bool:
    if package_root is None:
        return False
    for path in _production_python_paths(package_root):
        tree = _parse_python(_read_text(path))
        if tree is not None and _tree_has_structural_json_output(tree):
            return True
    return False


def _tree_has_structural_json_output(tree: ast.Module) -> bool:
    """Prove a Click JSON option reaches serialization and an output sink."""
    imports = _import_bindings(tree)
    click_modules, click_decorators = _click_imports(tree)
    group_names = _click_group_names(tree, click_modules, click_decorators)
    definitions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    controlled: dict[str, set[str]] = {}
    for name, function in definitions.items():
        option_parameter = _click_json_option_parameter(
            function,
            click_modules,
            click_decorators,
            group_names,
        )
        if option_parameter is not None:
            controlled[name] = {option_parameter}

    changed = True
    while changed:
        changed = False
        for name in sorted(controlled):
            function = definitions[name]
            control_names = _controlled_local_names(function, controlled[name])
            for call in (
                node
                for node in _walk_function_body(function)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            ):
                helper = definitions.get(call.func.id)
                if helper is None:
                    continue
                propagated = _propagated_parameters(call, helper, control_names)
                new_names = propagated - controlled.get(helper.name, set())
                if new_names:
                    controlled.setdefault(helper.name, set()).update(new_names)
                    changed = True

    control_names_by_function = {
        name: _controlled_local_names(definitions[name], parameters)
        for name, parameters in controlled.items()
    }
    returning_helpers: set[str] = set()
    for name in sorted(controlled):
        emits, returns_json = _function_json_flow(
            definitions[name],
            control_names_by_function[name],
            imports,
            definitions,
            set(),
        )
        if emits:
            return True
        if returns_json:
            returning_helpers.add(name)

    if returning_helpers:
        for name in sorted(controlled):
            emits, _returns_json = _function_json_flow(
                definitions[name],
                control_names_by_function[name],
                imports,
                definitions,
                returning_helpers,
            )
            if emits:
                return True
    return False


def _click_json_option_parameter(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    module_aliases: set[str],
    decorator_aliases: Mapping[str, str],
    group_names: set[str],
) -> str | None:
    parameter_names = _function_parameter_names(function)
    for decorator in function.decorator_list:
        if not isinstance(decorator, ast.Call):
            continue
        if _click_decorator_kind(
            decorator.func,
            module_aliases,
            decorator_aliases,
            group_names,
        ) != "option" or "--json" not in _option_declarations(decorator):
            continue
        declarations: list[str] = []
        for argument in decorator.args:
            try:
                value = ast.literal_eval(argument)
            except (ValueError, TypeError):
                continue
            if isinstance(value, str):
                declarations.append(value)
        explicit_names = [name for name in declarations if not name.startswith("-")]
        parameter = (
            explicit_names[-1]
            if explicit_names
            else "json"
        ).replace("-", "_")
        if parameter in parameter_names:
            return parameter
    return None


def _function_parameter_names(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> set[str]:
    arguments = function.args
    names = {
        argument.arg
        for argument in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)
    }
    if arguments.vararg is not None:
        names.add(arguments.vararg.arg)
    if arguments.kwarg is not None:
        names.add(arguments.kwarg.arg)
    return names


def _walk_function_body(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Iterable[ast.AST]:
    """Walk a function deterministically without entering nested definitions."""
    stack: list[ast.AST] = list(reversed(function.body))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(
            node,
            (ast.AsyncFunctionDef, ast.ClassDef, ast.FunctionDef, ast.Lambda),
        ):
            continue
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


def _controlled_local_names(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    initial: set[str],
) -> set[str]:
    controlled = set(initial)
    nodes = list(_walk_function_body(function))
    changed = True
    while changed:
        changed = False
        for node in nodes:
            targets: list[ast.expr] = []
            value: ast.AST | None = None
            if isinstance(node, ast.Assign):
                targets = list(node.targets)
                value = node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets = [node.target]
                value = node.value
            elif isinstance(node, ast.NamedExpr):
                targets = [node.target]
                value = node.value
            if value is None or not _references_names(value, controlled):
                continue
            assigned = {
                name
                for target in targets
                for name in _assigned_names(target)
            }
            if not assigned <= controlled:
                controlled.update(assigned)
                changed = True
    return controlled


def _propagated_parameters(
    call: ast.Call,
    helper: ast.FunctionDef | ast.AsyncFunctionDef,
    controlled: set[str],
) -> set[str]:
    positional = [*helper.args.posonlyargs, *helper.args.args]
    propagated = {
        positional[index].arg
        for index, argument in enumerate(call.args[: len(positional)])
        if _references_names(argument, controlled)
    }
    helper_parameters = _function_parameter_names(helper)
    propagated.update(
        keyword.arg
        for keyword in call.keywords
        if keyword.arg in helper_parameters
        and _references_names(keyword.value, controlled)
    )
    return propagated


def _function_json_flow(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    controlled: set[str],
    imports: Mapping[str, str],
    definitions: Mapping[str, ast.FunctionDef | ast.AsyncFunctionDef],
    returning_helpers: set[str],
) -> tuple[bool, bool]:
    emits, returns_json, _states = _analyze_json_statements(
        function.body,
        [(frozenset({False, True}), frozenset())],
        controlled,
        imports,
        definitions,
        returning_helpers,
    )
    return emits, returns_json


def _analyze_json_statements(
    statements: Iterable[ast.stmt],
    states: list[tuple[frozenset[bool], frozenset[str]]],
    controlled: set[str],
    imports: Mapping[str, str],
    definitions: Mapping[str, ast.FunctionDef | ast.AsyncFunctionDef],
    returning_helpers: set[str],
) -> tuple[bool, bool, list[tuple[frozenset[bool], frozenset[str]]]]:
    emits = False
    returns_json = False
    current_states = states
    for statement in statements:
        reachable_truths = frozenset(
            truth
            for truths, _serialized in current_states
            for truth in truths
        )
        exclusively_true = reachable_truths == frozenset({True})
        direct_emission_truths: set[bool] = set()
        next_states: list[tuple[frozenset[bool], frozenset[str]]] = []
        for truths, serialized in current_states:
            if isinstance(statement, ast.If):
                polarity = _json_condition_polarity(statement.test, controlled)
                true_truths = _refine_json_truths(truths, polarity, branch=True)
                false_truths = _refine_json_truths(truths, polarity, branch=False)
                if true_truths:
                    body_emits, body_returns, body_states = _analyze_json_statements(
                        statement.body,
                        [(true_truths, serialized)],
                        controlled,
                        imports,
                        definitions,
                        returning_helpers,
                    )
                    emits = emits or body_emits
                    returns_json = returns_json or body_returns
                    next_states.extend(body_states)
                if false_truths:
                    else_emits, else_returns, else_states = _analyze_json_statements(
                        statement.orelse,
                        [(false_truths, serialized)],
                        controlled,
                        imports,
                        definitions,
                        returning_helpers,
                    )
                    emits = emits or else_emits
                    returns_json = returns_json or else_returns
                    next_states.extend(else_states)
                continue

            direct_emission = _node_has_direct_json_emission(
                statement, imports, serialized
            )
            helper_emission = _node_has_sunk_helper_return(
                statement,
                imports,
                controlled,
                definitions,
                returning_helpers,
            )
            if direct_emission:
                direct_emission_truths.update(truths)
            if True in truths and helper_emission:
                emits = True

            if isinstance(statement, ast.Return):
                if (
                    exclusively_true
                    and statement.value is not None
                    and (
                        _contains_json_serializer(statement.value, imports)
                        or _references_names(statement.value, set(serialized))
                    )
                ):
                    returns_json = True
                continue
            if isinstance(statement, ast.Raise):
                continue

            assigned_names: set[str] = set()
            value: ast.AST | None = None
            if isinstance(statement, ast.Assign):
                assigned_names = {
                    name
                    for target in statement.targets
                    for name in _assigned_names(target)
                }
                value = statement.value
            elif isinstance(statement, ast.AnnAssign):
                assigned_names = _assigned_names(statement.target)
                value = statement.value
            updated_serialized = set(serialized)
            if assigned_names:
                updated_serialized.difference_update(assigned_names)
                if value is not None and (
                    _contains_json_serializer(value, imports)
                    or _references_names(value, set(serialized))
                ):
                    updated_serialized.update(assigned_names)
                elif value is not None:
                    helper_polarity = _controlled_helper_return_polarity(
                        value,
                        controlled,
                        definitions,
                        returning_helpers,
                    )
                    if helper_polarity is not None:
                        serialized_truths = truths & frozenset({helper_polarity})
                        plain_truths = truths - serialized_truths
                        if serialized_truths:
                            helper_serialized = updated_serialized | assigned_names
                            next_states.append(
                                (
                                    serialized_truths,
                                    frozenset(helper_serialized),
                                )
                            )
                        if plain_truths:
                            next_states.append(
                                (plain_truths, frozenset(updated_serialized))
                            )
                        continue
            next_states.append((truths, frozenset(updated_serialized)))
        if direct_emission_truths == {True}:
            emits = True
        current_states = list(dict.fromkeys(next_states))
        if not current_states:
            break
    return emits, returns_json, current_states


def _json_condition_polarity(node: ast.AST, controlled: set[str]) -> bool | None:
    """Return the option value that makes a simple condition true."""
    if isinstance(node, ast.Name) and node.id in controlled:
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        nested = _json_condition_polarity(node.operand, controlled)
        return None if nested is None else not nested
    if not isinstance(node, ast.Compare) or len(node.ops) != 1:
        return None
    if len(node.comparators) != 1:
        return None
    left = node.left
    right = node.comparators[0]
    option_on_left = isinstance(left, ast.Name) and left.id in controlled
    option_on_right = isinstance(right, ast.Name) and right.id in controlled
    constant = right if option_on_left else left if option_on_right else None
    if not isinstance(constant, ast.Constant) or not isinstance(
        constant.value, bool
    ):
        return None
    operator = node.ops[0]
    if isinstance(operator, (ast.Eq, ast.Is)):
        return constant.value
    if isinstance(operator, (ast.NotEq, ast.IsNot)):
        return not constant.value
    return None


def _refine_json_truths(
    truths: frozenset[bool], polarity: bool | None, *, branch: bool
) -> frozenset[bool]:
    if polarity is None:
        return truths
    required = polarity if branch else not polarity
    return truths & frozenset({required})


def _node_has_direct_json_emission(
    node: ast.AST,
    imports: Mapping[str, str],
    serialized: frozenset[str],
) -> bool:
    for call in (
        candidate for candidate in ast.walk(node) if isinstance(candidate, ast.Call)
    ):
        call_name = _resolved_expression_name(call.func, imports)
        if call_name in JSON_STREAM_SERIALIZERS:
            return True
        if call_name in JSON_OUTPUT_SINKS and any(
            _contains_json_serializer(value, imports)
            or _references_names(value, set(serialized))
            for value in (*call.args, *(keyword.value for keyword in call.keywords))
        ):
            return True
    return False


def _node_has_sunk_helper_return(
    node: ast.AST,
    imports: Mapping[str, str],
    controlled: set[str],
    definitions: Mapping[str, ast.FunctionDef | ast.AsyncFunctionDef],
    returning_helpers: set[str],
) -> bool:
    if not returning_helpers:
        return False
    for sink in (
        candidate for candidate in ast.walk(node) if isinstance(candidate, ast.Call)
    ):
        if _resolved_expression_name(sink.func, imports) not in JSON_OUTPUT_SINKS:
            continue
        for value in (*sink.args, *(keyword.value for keyword in sink.keywords)):
            for call in (
                candidate
                for candidate in ast.walk(value)
                if isinstance(candidate, ast.Call) and isinstance(candidate.func, ast.Name)
            ):
                helper = definitions.get(call.func.id)
                if helper is None or helper.name not in returning_helpers:
                    continue
                if _propagated_parameters(call, helper, controlled):
                    return True
    return False


def _controlled_helper_return_polarity(
    node: ast.AST,
    controlled: set[str],
    definitions: Mapping[str, ast.FunctionDef | ast.AsyncFunctionDef],
    returning_helpers: set[str],
) -> bool | None:
    polarities: set[bool] = set()
    for call in (
        candidate
        for candidate in ast.walk(node)
        if isinstance(candidate, ast.Call) and isinstance(candidate.func, ast.Name)
    ):
        helper = definitions.get(call.func.id)
        if helper is None or helper.name not in returning_helpers:
            continue
        for argument in (*call.args, *(keyword.value for keyword in call.keywords)):
            polarity = _json_condition_polarity(argument, controlled)
            if polarity is not None:
                polarities.add(polarity)
    if len(polarities) == 1:
        return next(iter(polarities))
    return None


def _contains_json_serializer(
    node: ast.AST, imports: Mapping[str, str]
) -> bool:
    return any(
        isinstance(candidate, ast.Call)
        and _resolved_expression_name(candidate.func, imports) in JSON_SERIALIZERS
        for candidate in ast.walk(node)
    )


def _references_names(node: ast.AST, names: set[str]) -> bool:
    return bool(names) and any(
        isinstance(candidate, ast.Name) and candidate.id in names
        for candidate in ast.walk(node)
    )


def _session_locking_result(
    asset: HarnessAsset,
    package_root: Path | None,
    declared: set[str],
) -> CheckResult:
    if "session" not in declared:
        return _not_applicable(
            asset,
            "session-locking",
            "session persistence capability is not declared",
        )
    evidence: list[str] = []
    if package_root is not None:
        for path in _production_python_paths(package_root):
            tree = _parse_python(_read_text(path))
            if tree is None:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and (
                    _call_name(node.func).endswith(("flock", "locking", ".lock"))
                    or _call_name(node.func).split(".")[-1] in {"FileLock", "SoftFileLock"}
                ):
                    evidence.append(f"{_relative_harness_path(asset, path)}:{node.lineno}")
    return _harness_result(
        asset,
        "session-locking",
        Status.PASS if evidence else Status.FAIL,
        Severity.INFO if evidence else Severity.ERROR,
        True,
        (
            "exclusive session lock evidence: " + ", ".join(evidence)
            if evidence
            else "declared session persistence lacks exclusive file-lock evidence"
        ),
    )


def _installed_resolver_result(asset: HarnessAsset) -> CheckResult:
    test_paths = [
        path
        for path in _regular_files_no_follow(Path(asset.path))
        if path.name.startswith("test") and path.suffix == ".py"
    ]
    parse_errors: list[str] = []
    for path in test_paths:
        source = _read_text(path)
        tree = _parse_python(source)
        if tree is None:
            parse_errors.append(_relative_harness_path(asset, path))
            continue
        for function in (
            node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "_resolve_cli"
        ):
            function_source = ast.get_source_segment(source, function) or ""
            has_force = "CLI_ANYTHING_FORCE_INSTALLED" in function_source
            has_which = any(
                isinstance(node, ast.Call)
                and _call_name(node.func).endswith("which")
                for node in ast.walk(function)
            )
            has_fail_closed = any(isinstance(node, ast.Raise) for node in ast.walk(function))
            if has_force and has_which and has_fail_closed:
                return _harness_result(
                    asset,
                    "installed-resolver",
                    Status.PASS,
                    Severity.INFO,
                    True,
                    f"installed-command resolver found in {_relative_harness_path(asset, path)}",
                )
    if parse_errors:
        return _harness_result(
            asset,
            "installed-resolver",
            Status.BLOCKED,
            Severity.WARNING,
            True,
            "test syntax prevents resolver inspection: " + ", ".join(parse_errors),
        )
    return _harness_result(
        asset,
        "installed-resolver",
        Status.FAIL,
        Severity.ERROR,
        True,
        "tests must provide _resolve_cli with PATH lookup and fail-closed force-installed mode",
    )


def _backend_documentation_result(
    asset: HarnessAsset, package_root: Path | None
) -> CheckResult:
    if package_root is None:
        return _harness_result(
            asset,
            "backend-documentation",
            Status.BLOCKED,
            Severity.WARNING,
            True,
            "package root is unresolved",
        )
    backend_paths = sorted(package_root.rglob("*backend*.py"))
    backend_type = asset.backend_type or ("python-module" if backend_paths else None)
    if backend_type is None:
        return _not_applicable(
            asset,
            "backend-documentation",
            "no backend integration is statically declared",
        )
    documentation = _harness_documentation(asset, package_root).lower()
    documented = "backend" in documentation and any(
        term in documentation
        for term in ("install", "prerequisite", "require", "service", "executable")
    )
    return _harness_result(
        asset,
        "backend-documentation",
        Status.PASS if documented else Status.FAIL,
        Severity.INFO if documented else Severity.ERROR,
        True,
        (
            f"README documents {backend_type} backend requirements"
            if documented
            else f"README must document requirements for the {backend_type} backend"
        ),
    )


def _security_results(
    asset: HarnessAsset, package_root: Path | None
) -> list[CheckResult]:
    checkers = (
        ("security-unsafe-xml", _unsafe_xml_findings),
        ("security-shell-execution", _shell_execution_findings),
        ("security-path-traversal", _path_traversal_findings),
        ("security-bare-exception", _bare_exception_findings),
        ("security-hardcoded-secret", _hardcoded_secret_findings),
        ("security-unsafe-tempfile", _unsafe_tempfile_findings),
    )
    if package_root is None:
        return [
            _harness_result(
                asset,
                check_id,
                Status.BLOCKED,
                Severity.WARNING,
                True,
                "package root is unresolved; static security inspection is blocked",
            )
            for check_id, _checker in checkers
        ]
    parsed: list[tuple[Path, ast.Module]] = []
    parse_errors: list[str] = []
    for path in _production_python_paths(package_root):
        tree = _parse_python(_read_text(path))
        if tree is None:
            parse_errors.append(_relative_harness_path(asset, path))
        else:
            parsed.append((path, tree))
    results: list[CheckResult] = []
    for check_id, checker in checkers:
        findings = checker(asset, parsed)
        if findings:
            status, severity = Status.FAIL, Severity.ERROR
            message = "; ".join(findings)
        elif parse_errors:
            status, severity = Status.BLOCKED, Severity.WARNING
            message = "unparseable source prevents complete inspection: " + ", ".join(parse_errors)
        else:
            status, severity = Status.PASS, Severity.INFO
            message = f"no {check_id.removeprefix('security-').replace('-', ' ')} evidence found"
        results.append(
            _harness_result(asset, check_id, status, severity, True, message)
        )
    return results


def _unsafe_xml_findings(
    asset: HarnessAsset, parsed: list[tuple[Path, ast.Module]]
) -> list[str]:
    findings: list[str] = []
    unsafe_calls = {
        f"{module}.{call}"
        for module in (
            "lxml.etree",
            "xml.dom.minidom",
            "xml.etree.ElementTree",
            "xml.sax",
        )
        for call in ("parse", "fromstring", "parseString", "XML", "XMLParser")
    }
    for path, tree in parsed:
        imports = _import_bindings(tree)
        for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
            name = _resolved_expression_name(call.func, imports)
            if name in unsafe_calls:
                findings.append(
                    f"{_relative_harness_path(asset, path)}:{call.lineno} "
                    f"unsafe XML parser call {name}"
                )
    return findings


def _shell_execution_findings(
    asset: HarnessAsset, parsed: list[tuple[Path, ast.Module]]
) -> list[str]:
    findings: list[str] = []
    subprocess_calls = {
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.run",
    }
    for path, tree in parsed:
        imports = _import_bindings(tree)
        for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
            name = _resolved_expression_name(call.func, imports)
            unsafe = name in {"os.system", "os.popen"}
            if name in subprocess_calls:
                unsafe = any(
                    keyword.arg == "shell"
                    and isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is True
                    for keyword in call.keywords
                )
            if unsafe:
                findings.append(
                    f"{_relative_harness_path(asset, path)}:{call.lineno} "
                    f"unsafe shell execution via {name}"
                )
    return findings


def _path_traversal_findings(
    asset: HarnessAsset, parsed: list[tuple[Path, ast.Module]]
) -> list[str]:
    findings: list[str] = []
    unsafe_extractors = {
        "shutil.unpack_archive",
        "tarfile.TarFile.extract",
        "tarfile.TarFile.extractall",
        "tarfile.open.extract",
        "tarfile.open.extractall",
        "zipfile.ZipFile.extract",
        "zipfile.ZipFile.extractall",
    }
    for path, tree in parsed:
        imports = _import_bindings(tree)
        bindings = {**imports, **_call_result_bindings(tree, imports)}
        for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
            name = _resolved_expression_name(call.func, bindings)
            terminal = name.split(".")[-1]
            unsafe = name in unsafe_extractors
            if terminal == "extractall" and any(
                keyword.arg == "filter"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value == "data"
                for keyword in call.keywords
            ):
                unsafe = False
            if unsafe:
                findings.append(
                    f"{_relative_harness_path(asset, path)}:{call.lineno} "
                    "archive extraction lacks containment evidence"
                )
    return findings


def _bare_exception_findings(
    asset: HarnessAsset, parsed: list[tuple[Path, ast.Module]]
) -> list[str]:
    return [
        f"{_relative_harness_path(asset, path)}:{node.lineno} bare except clause"
        for path, tree in parsed
        for node in ast.walk(tree)
        if isinstance(node, ast.ExceptHandler) and node.type is None
    ]


def _hardcoded_secret_findings(
    asset: HarnessAsset, parsed: list[tuple[Path, ast.Module]]
) -> list[str]:
    findings: list[str] = []
    secret_name = re.compile(
        r"(?i)(?:^|_)(?:api_?)?(?:token|key|password|passwd|secret|credential)(?:$|_)"
    )
    placeholders = ("example", "placeholder", "replace", "test", "your-")
    for path, tree in parsed:
        for node in ast.walk(tree):
            candidates: list[tuple[str, str]] = []
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                if isinstance(node.value, ast.Constant) and isinstance(
                    node.value.value, str
                ):
                    targets = (
                        node.targets if isinstance(node, ast.Assign) else [node.target]
                    )
                    candidates.extend(
                        (name, node.value.value)
                        for target in targets
                        for name in _assigned_names(target)
                    )
            elif isinstance(node, ast.Call):
                candidates.extend(
                    (keyword.arg, keyword.value.value)
                    for keyword in node.keywords
                    if keyword.arg is not None
                    and isinstance(keyword.value, ast.Constant)
                    and isinstance(keyword.value.value, str)
                )
            for name, value in candidates:
                if (
                    len(value) >= 8
                    and not any(marker in value.lower() for marker in placeholders)
                    and secret_name.search(name)
                    and _looks_like_secret_value(name, value)
                ):
                    findings.append(
                        f"{_relative_harness_path(asset, path)}:{node.lineno} "
                        f"hard-coded secret in {name}"
                    )
    return findings


def _looks_like_secret_value(name: str, value: str) -> bool:
    normalized_name = name.upper().strip("_")
    if re.fullmatch(r"(?:AKIA|ASIA)[A-Z0-9]{16}", value) or re.match(
        r"(?i)^(?:sk-(?:live|prod|proj)|gh[pousr]_|github_pat_|xox[baprs]-|AIza|eyJ)",
        value,
    ) or "PRIVATE KEY-----" in value:
        return True
    if normalized_name.startswith("ENV_") or normalized_name.endswith(
        ("_URL", "_URI", "_ENDPOINT", "_PATH", "_FILE", "_DIR", "_ALPHABET")
    ):
        return False
    if "COLLECTION_KEY" in normalized_name or value.startswith(("http://", "https://")):
        return False
    if normalized_name.endswith(("PASSWORD", "PASSWD")):
        return len(value) >= 8
    if len(value) < 20 or any(character.isspace() for character in value):
        return False
    if re.fullmatch(r"[A-Z][A-Z0-9_]+", value):
        return False
    character_classes = sum(
        any(predicate(character) for character in value)
        for predicate in (str.islower, str.isupper, str.isdigit)
    )
    character_classes += int(any(not character.isalnum() for character in value))
    return character_classes >= 2


def _unsafe_tempfile_findings(
    asset: HarnessAsset, parsed: list[tuple[Path, ast.Module]]
) -> list[str]:
    findings: list[str] = []
    for path, tree in parsed:
        imports = _import_bindings(tree)
        for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
            name = _resolved_expression_name(call.func, imports)
            if name == "tempfile.mktemp":
                findings.append(
                    f"{_relative_harness_path(asset, path)}:{call.lineno} "
                    "insecure tempfile.mktemp call"
                )
    return findings


def _production_python_paths(package_root: Path) -> list[Path]:
    return [
        path
        for path in _regular_files_no_follow(package_root)
        if path.suffix == ".py" and not _is_test_path(path, package_root)
    ]


def _relative_harness_path(asset: HarnessAsset, path: Path) -> str:
    try:
        return path.relative_to(Path(asset.path)).as_posix()
    except ValueError:
        return str(path)


def _parse_python(source: str) -> ast.Module | None:
    try:
        return ast.parse(source)
    except SyntaxError:
        return None


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _import_bindings(tree: ast.Module) -> dict[str, str]:
    """Map unambiguous local import names to their canonical objects."""
    bindings: dict[str, str] = {}
    ambiguous: set[str] = set()

    def record(local_name: str, canonical_name: str) -> None:
        existing = bindings.get(local_name)
        if existing is not None and existing != canonical_name:
            ambiguous.add(local_name)
        else:
            bindings[local_name] = canonical_name

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    record(alias.asname, alias.name)
                else:
                    root_name = alias.name.split(".", 1)[0]
                    record(root_name, root_name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                record(alias.asname or alias.name, f"{node.module}.{alias.name}")

    for local_name in ambiguous:
        bindings.pop(local_name, None)
    return bindings


def _resolved_expression_name(node: ast.AST, bindings: Mapping[str, str]) -> str:
    """Resolve an imported alias or a call result to a canonical dotted name."""
    if isinstance(node, ast.Name):
        return bindings.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        prefix = _resolved_expression_name(node.value, bindings)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return _resolved_expression_name(node.func, bindings)
    return ""


def _call_result_bindings(
    tree: ast.Module, imports: Mapping[str, str]
) -> dict[str, str]:
    """Track names bound directly to imported constructor/call results."""
    bindings: dict[str, str] = {}
    for node in ast.walk(tree):
        call: ast.Call | None = None
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            call = node.value
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.value, ast.Call):
            call = node.value
            targets = [node.target]
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if isinstance(item.context_expr, ast.Call) and item.optional_vars:
                    canonical = _resolved_expression_name(
                        item.context_expr.func, imports
                    )
                    for name in _assigned_names(item.optional_vars):
                        bindings[name] = canonical
            continue
        if call is None:
            continue
        canonical = _resolved_expression_name(call.func, imports)
        for target in targets:
            for name in _assigned_names(target):
                bindings[name] = canonical
    return bindings


def _click_imports(tree: ast.Module) -> tuple[set[str], dict[str, str]]:
    module_aliases: set[str] = set()
    decorator_aliases: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "click":
                    module_aliases.add(alias.asname or "click")
        elif isinstance(node, ast.ImportFrom) and node.module == "click":
            for alias in node.names:
                if alias.name in {"command", "group", "option"}:
                    decorator_aliases[alias.asname or alias.name] = alias.name
    return module_aliases, decorator_aliases


def _click_group_names(
    tree: ast.Module,
    module_aliases: set[str],
    decorator_aliases: Mapping[str, str],
) -> set[str]:
    functions = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    group_names: set[str] = set()
    changed = True
    while changed:
        changed = False
        for function in functions:
            if function.name in group_names:
                continue
            if any(
                _click_decorator_kind(
                    decorator.func if isinstance(decorator, ast.Call) else decorator,
                    module_aliases,
                    decorator_aliases,
                    group_names,
                )
                == "group"
                for decorator in function.decorator_list
            ):
                group_names.add(function.name)
                changed = True
    return group_names


def _click_decorator_kind(
    target: ast.AST,
    module_aliases: set[str],
    decorator_aliases: Mapping[str, str],
    group_names: set[str],
) -> str | None:
    if isinstance(target, ast.Name):
        return decorator_aliases.get(target.id)
    if not isinstance(target, ast.Attribute):
        return None
    owner = _call_name(target.value)
    if owner in module_aliases and target.attr in {"command", "group", "option"}:
        return target.attr
    if (
        owner.split(".")[-1] in group_names
        and target.attr in {"command", "group"}
    ):
        return target.attr
    return None


def _has_structural_default_repl(
    tree: ast.Module,
    module_aliases: set[str],
    decorator_aliases: Mapping[str, str],
    group_names: set[str],
    imported_definitions: Mapping[
        str, list[ast.FunctionDef | ast.AsyncFunctionDef]
    ],
) -> bool:
    definitions: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            definitions.setdefault(node.name, []).append(node)
    for name, imported in imported_definitions.items():
        definitions.setdefault(name, []).extend(imported)

    for function in (
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        if not any(
            isinstance(decorator, ast.Call)
            and _click_decorator_kind(
                decorator.func,
                module_aliases,
                decorator_aliases,
                group_names,
            )
            == "group"
            and _true_keyword(decorator, "invoke_without_command")
            for decorator in function.decorator_list
        ):
            continue
        for branch in (
            node
            for node in ast.walk(function)
            if isinstance(node, ast.If) and _is_no_subcommand_test(node.test)
        ):
            for statement in branch.body:
                for call in (
                    node for node in ast.walk(statement) if isinstance(node, ast.Call)
                ):
                    called_name = _call_name(call.func).split(".")[-1]
                    target_name = called_name
                    if called_name in {"invoke", "forward"} and call.args:
                        target_name = _call_name(call.args[0]).split(".")[-1]
                    if not any(
                        token in target_name.lower() for token in ("repl", "prompt")
                    ):
                        continue
                    if any(
                        _definition_has_behavior(definition)
                        for definition in definitions.get(target_name, [])
                    ):
                        return True
    return False


def _is_no_subcommand_test(test: ast.expr) -> bool:
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _is_invoked_subcommand(test.operand)
    if (
        not isinstance(test, ast.Compare)
        or len(test.ops) != 1
        or not isinstance(test.ops[0], (ast.Is, ast.Eq))
    ):
        return False
    operands = (test.left, test.comparators[0])
    return any(_is_invoked_subcommand(operand) for operand in operands) and any(
        isinstance(operand, ast.Constant) and operand.value is None
        for operand in operands
    )


def _is_invoked_subcommand(node: ast.expr) -> bool:
    return isinstance(node, ast.Attribute) and node.attr == "invoked_subcommand"


def _package_definition_index(
    package_root: Path,
    parsed_sources: Iterable[tuple[Path, ast.Module]],
) -> dict[str, dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]]]:
    index: dict[
        str, dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]]
    ] = {}
    for source_path, tree in parsed_sources:
        module_name = _source_module_name(source_path, package_root)
        definitions: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                definitions.setdefault(node.name, []).append(node)
        index[module_name] = definitions
    return index


def _relative_imported_definitions(
    source_path: Path,
    package_root: Path,
    tree: ast.Module,
    definition_index: Mapping[
        str, Mapping[str, list[ast.FunctionDef | ast.AsyncFunctionDef]]
    ],
) -> dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]]:
    current_module = _source_module_name(source_path, package_root)
    current_parts = current_module.split(".") if current_module else []
    package_parts = (
        current_parts
        if source_path.name == "__init__.py"
        else current_parts[:-1]
    )
    imported: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom) or node.level < 1:
            continue
        parents_to_drop = node.level - 1
        if parents_to_drop > len(package_parts):
            continue
        base_parts = package_parts[: len(package_parts) - parents_to_drop]
        module_parts = node.module.split(".") if node.module else []
        target_module = ".".join((*base_parts, *module_parts))
        target_definitions = definition_index.get(target_module, {})
        for alias in node.names:
            definitions = target_definitions.get(alias.name, [])
            if definitions:
                imported.setdefault(alias.asname or alias.name, []).extend(definitions)
    return imported


def _source_module_name(source_path: Path, package_root: Path) -> str:
    parts = list(source_path.relative_to(package_root).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _option_declarations(call: ast.Call) -> set[str]:
    declarations: set[str] = set()
    for argument in call.args:
        try:
            value = ast.literal_eval(argument)
        except (ValueError, TypeError):
            continue
        if isinstance(value, str) and value.startswith("-"):
            declarations.add(value.split("=", 1)[0])
    return declarations


def _decorated_command_name(
    node: ast.FunctionDef | ast.AsyncFunctionDef, call: ast.Call | None
) -> str:
    if call and call.args:
        try:
            value = ast.literal_eval(call.args[0])
        except (ValueError, TypeError):
            value = None
        if isinstance(value, str):
            return value.lower()
    if call:
        for keyword in call.keywords:
            if keyword.arg == "name" and isinstance(keyword.value, ast.Constant):
                if isinstance(keyword.value.value, str):
                    return keyword.value.value.lower()
    return node.name.lower().replace("_", "-")


def _true_keyword(call: ast.Call, name: str) -> bool:
    return any(
        keyword.arg == name
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is True
        for keyword in call.keywords
    )


def _has_render_or_export_command(commands: set[str], documentation: str) -> bool:
    candidates = {
        name
        for name in commands
        if {"render", "export"} & set(name.split("-"))
    }
    if not candidates:
        return False
    documented_terms = set(re.findall(r"[a-z0-9]+", documentation.lower()))
    command_terms = {
        token for command in candidates for token in command.split("-")
    }
    has_api_data_context = (
        bool({"api", "database", "service"} & documented_terms)
        and len(API_EXPORT_CONTEXT_TERMS & documented_terms) >= 2
    )
    has_explicit_editor_context = bool(
        EXPLICIT_EDITOR_CONTEXT_TERMS & documented_terms
    )
    if has_api_data_context and not has_explicit_editor_context:
        return False
    return (
        "render" in documented_terms
        or bool(EDITOR_EXPORT_TERMS & documented_terms)
        or bool(EDITOR_EXPORT_TERMS & command_terms)
    )


def _harness_documentation(asset: HarnessAsset, package_root: Path) -> str:
    candidates = [package_root / "README.md", Path(asset.path) / "README.md"]
    return "\n".join(_read_text(path) for path in candidates if path.is_file())


def _normalise_capabilities(
    capabilities: Iterable[str] | Mapping[str, bool],
) -> set[str]:
    if isinstance(capabilities, Mapping):
        return {name for name, enabled in capabilities.items() if enabled}
    return set(capabilities)


def _python_310_is_effective_minimum(specifier: str | None) -> bool:
    if specifier is None:
        return False
    try:
        declared = SpecifierSet(specifier)
    except InvalidSpecifier:
        return False
    target = Version("3.10")
    if not declared.contains(target, prereleases=True):
        return False
    if _targets_python_310_prerelease_floor(declared, target):
        return False
    return not any(
        declared.contains(candidate, prereleases=False)
        for candidate in _stable_release_boundary_probes(declared, target)
    )


def _targets_python_310_prerelease_floor(
    declared: SpecifierSet, target: Version
) -> bool:
    """Reject effective 3.10 prerelease floors, including strict bounds."""
    boundaries: list[Version] = []
    has_prerelease_lower_bound = False
    for clause in declared:
        try:
            boundary = Version(clause.version.removesuffix(".*"))
        except InvalidVersion:
            continue
        relevant = (
            boundary < target
            and boundary.release[:2] == target.release[:2]
            and (boundary.is_prerelease or boundary.is_devrelease)
        )
        if not relevant:
            continue
        boundaries.append(boundary)
        if clause.operator in {">", ">=", "~="}:
            has_prerelease_lower_bound = True
    if not has_prerelease_lower_bound:
        return False

    witnesses = {
        witness
        for boundary in boundaries
        for witness in _python_310_prerelease_witnesses(boundary, target)
    }
    return any(
        witness < target
        and declared.contains(witness, prereleases=True)
        for witness in witnesses
    )


def _python_310_prerelease_witnesses(
    boundary: Version, target: Version
) -> tuple[Version, ...]:
    """Return boundary-derived witnesses without assuming a finite rc cap."""
    base = ".".join(str(part) for part in target.release)
    witnesses = {boundary}
    phase = boundary.pre
    if boundary.dev is not None:
        if phase is None:
            witnesses.add(Version(f"{base}.dev{boundary.dev + 1}"))
            witnesses.add(Version(f"{base}a0"))
            witnesses.add(Version(f"{base}b0"))
            witnesses.add(Version(f"{base}rc0"))
        else:
            phase_name, phase_number = phase
            witnesses.add(
                Version(
                    f"{base}{phase_name}{phase_number}.dev{boundary.dev + 1}"
                )
            )
            witnesses.add(Version(f"{base}{phase_name}{phase_number}"))
    elif phase is not None:
        phase_name, phase_number = phase
        witnesses.add(Version(f"{base}{phase_name}{phase_number + 1}"))

    if phase is not None:
        phase_name, _phase_number = phase
        later_phases = {
            "a": ("b", "rc"),
            "b": ("rc",),
            "rc": (),
        }
        witnesses.update(
            Version(f"{base}{later}0")
            for later in later_phases.get(phase_name, ())
        )
    return tuple(sorted(witnesses))


def _stable_release_boundary_probes(
    declared: SpecifierSet, target: Version
) -> tuple[Version, ...]:
    """Build finite witnesses for every stable release interval below 3.10.

    PEP 440 conjunctions partition release versions only at their finite clause
    boundaries.  Probing each boundary, its adjacent micro/minor releases, and
    the historical Python minor lines therefore detects an admitted stable
    version without guessing from a single lower-bound clause.
    """
    releases: set[tuple[int, int, int]] = {
        (major, 0, micro)
        for major in range(3)
        for micro in (0, 1)
    }
    releases.update(
        (3, minor, micro) for minor in range(10) for micro in (0, 1)
    )

    def add_neighbors(release: tuple[int, ...]) -> None:
        padded = (*release, 0, 0)[:3]
        major, minor, micro = padded
        releases.add((major, minor, micro))
        releases.add((major, minor, micro + 1))
        if micro:
            releases.add((major, minor, micro - 1))
        releases.add((major, minor + 1, 0))
        if minor:
            releases.add((major, minor - 1, 0))
        releases.add((major + 1, 0, 0))
        if major:
            releases.add((major - 1, 0, 0))

    for clause in declared:
        version_text = clause.version.removesuffix(".*")
        try:
            boundary = Version(version_text)
        except InvalidVersion:
            continue
        add_neighbors(boundary.release)

    candidates = {
        Version(f"{major}.{minor}.{micro}")
        for major, minor, micro in releases
    }
    return tuple(sorted(candidate for candidate in candidates if candidate < target))


def _capability_behavior_result(
    asset: HarnessAsset,
    package_root: Path | None,
    declared: set[str],
    capability: str,
) -> CheckResult:
    check_ids = {
        "project": "project-behavior",
        "session": "session-behavior",
        "render_export": "render-export-behavior",
    }
    labels = {
        "project": "project persistence",
        "session": "session/undo",
        "render_export": "render/export",
    }
    check_id = check_ids[capability]
    label = labels[capability]
    if capability not in declared:
        return _not_applicable(asset, check_id, f"{label} capability is not declared")
    has_evidence = _has_behavior_evidence(package_root, capability)
    return _harness_result(
        asset,
        check_id,
        Status.PASS if has_evidence else Status.FAIL,
        Severity.INFO if has_evidence else Severity.ERROR,
        True,
        (
            f"focused {label} behavior evidence is present"
            if has_evidence
            else f"declared {label} capability lacks focused behavior evidence"
        ),
    )


def _has_behavior_evidence(
    package_root: Path | None, capability: str
) -> bool:
    if package_root is None:
        return False
    for source_path in _regular_files_no_follow(package_root):
        if source_path.suffix != ".py":
            continue
        if _is_test_path(source_path, package_root) or source_path.name in {
            "__main__.py",
        } or source_path.name.endswith("_cli.py"):
            continue
        tree = _parse_python(_read_text(source_path))
        if tree is None:
            continue
        stem = source_path.stem.lower()
        for definition in ast.walk(tree):
            if not isinstance(
                definition, (ast.FunctionDef, ast.AsyncFunctionDef)
            ):
                continue
            if _definition_matches_capability(
                definition.name.lower(), stem, capability
            ) and _definition_has_behavior(definition):
                return True
    return False


def _definition_matches_capability(name: str, stem: str, capability: str) -> bool:
    if capability == "project":
        return PROJECT_BEHAVIOR_PATTERN.search(name) is not None or (
            stem == "project"
            and any(token in name for token in CAPABILITY_BEHAVIOR_TERMS[capability])
        )
    return any(token in name for token in CAPABILITY_BEHAVIOR_TERMS[capability])


def _has_backend_evidence(package_root: Path | None) -> bool:
    if package_root is None:
        return False
    for source_path in _regular_files_no_follow(package_root):
        if source_path.suffix != ".py":
            continue
        if _is_test_path(source_path, package_root):
            continue
        tree = _parse_python(_read_text(source_path))
        if tree is None:
            continue
        backend_module = "backend" in source_path.stem.lower()
        if any(
            _backend_definition_has_behavior(node, backend_module)
            for node in ast.walk(tree)
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        ):
            return True
    return False


def _backend_definition_has_behavior(
    node: ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef,
    backend_module: bool,
) -> bool:
    if not backend_module and "backend" not in node.name.lower():
        return False
    if isinstance(node, ast.ClassDef):
        return any(
            _is_backend_operation(method.name)
            and _definition_has_behavior(method)
            for method in node.body
            if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))
        )
    return _is_backend_operation(node.name) and _definition_has_behavior(node)


def _is_backend_operation(name: str) -> bool:
    terms = set(re.findall(r"[a-z0-9]+", name.lower()))
    return bool(BACKEND_ACTION_TERMS & terms) and not bool(
        BACKEND_HELPER_TERMS & terms
    )


def _definition_has_behavior(
    node: ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    if isinstance(node, ast.ClassDef):
        return any(
            _definition_has_behavior(child)
            for child in node.body
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
        )
    return _body_has_behavior(node.body)


def _body_has_behavior(statements: Iterable[ast.stmt]) -> bool:
    return any(not _is_noop_statement(statement) for statement in statements)


def _is_noop_statement(statement: ast.stmt) -> bool:
    if isinstance(statement, ast.Pass):
        return True
    if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant):
        return isinstance(statement.value.value, (str, type(Ellipsis)))
    if isinstance(statement, ast.Return):
        return _is_placeholder_value(statement.value)
    if isinstance(statement, ast.Raise):
        exception = statement.exc
        if isinstance(exception, ast.Call):
            exception = exception.func
        return _call_name(exception).split(".")[-1] == "NotImplementedError"
    if isinstance(statement, ast.If):
        return not _body_has_behavior(statement.body) and not _body_has_behavior(
            statement.orelse
        )
    if isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
        return not _body_has_behavior(statement.body) and not _body_has_behavior(
            statement.orelse
        )
    if isinstance(statement, (ast.With, ast.AsyncWith)):
        return not _body_has_behavior(statement.body)
    if isinstance(statement, ast.Try) or type(statement).__name__ == "TryStar":
        bodies = [
            statement.body,
            statement.orelse,
            statement.finalbody,
            *(handler.body for handler in statement.handlers),
        ]
        return all(not _body_has_behavior(body) for body in bodies)
    if isinstance(statement, ast.Match):
        return all(
            not _body_has_behavior(case.body) for case in statement.cases
        )
    return False


def _is_placeholder_value(value: ast.expr | None) -> bool:
    return (
        value is None
        or isinstance(value, ast.Constant)
        and value.value in {None, Ellipsis}
        or isinstance(value, ast.Name)
        and value.id == "NotImplemented"
    )


def _has_output_test_evidence(harness_root: Path) -> bool:
    for test_path in _regular_files_no_follow(harness_root):
        if not test_path.name.startswith("test") or test_path.suffix != ".py":
            continue
        tree = _parse_python(_read_text(test_path))
        if tree is None:
            continue
        for function in ast.walk(tree):
            if isinstance(
                function, (ast.FunctionDef, ast.AsyncFunctionDef)
            ) and _test_asserts_rendered_output(function):
                return True
    return False


def _test_asserts_rendered_output(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    rendered_names: set[str] = set()
    for node in ast.walk(function):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            if value is None:
                continue
            calls = [
                child
                for child in ast.walk(value)
                if isinstance(child, ast.Call) and _is_render_export_call(child)
            ]
            if not calls:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            rendered_names.update(
                name
                for target in targets
                for name in _assigned_names(target)
            )

    for assertion in (
        node for node in ast.walk(function) if isinstance(node, ast.Assert)
    ):
        asserted_nodes = list(ast.walk(assertion.test))
        if any(
            isinstance(node, ast.Call) and _is_render_export_call(node)
            for node in asserted_nodes
        ):
            return True
        asserted_names = {
            node.id for node in asserted_nodes if isinstance(node, ast.Name)
        }
        if rendered_names & asserted_names:
            return True
    return False


def _is_render_export_call(call: ast.Call) -> bool:
    name = _call_name(call.func).lower().split(".")[-1]
    return "render" in name or "export" in name


def _assigned_names(target: ast.expr) -> set[str]:
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        return {
            name
            for element in target.elts
            for name in _assigned_names(element)
        }
    return set()


def _is_test_path(path: Path, package_root: Path) -> bool:
    try:
        relative = path.relative_to(package_root)
    except ValueError:
        return False
    return any(part == "tests" or part.startswith("test_") for part in relative.parts)


def _read_text(path: Path) -> str:
    try:
        if path.suffix == ".py":
            return read_python_source_no_follow(path)
        return _read_regular_bytes_no_follow(path).decode("utf-8")
    except (OSError, UnicodeError, SyntaxError):
        return "\0" if path.suffix == ".py" else ""


def _result(
    asset: SkillAsset,
    *,
    check_id: str,
    profile: str,
    status: Status,
    severity: Severity,
    required: bool,
    message: str,
) -> CheckResult:
    return CheckResult(
        asset.asset_id,
        check_id,
        profile,
        status,
        severity,
        required,
        message,
        tier=1,
    )


def _inventory_result(
    asset: Asset,
    check_id: str,
    status: Status,
    message: str,
) -> CheckResult:
    return CheckResult(
        asset.asset_id,
        check_id,
        "inventory-integrity",
        status,
        Severity.INFO if status is Status.PASS else Severity.ERROR,
        True,
        message,
        tier=0,
    )


def _harness_result(
    asset: HarnessAsset,
    check_id: str,
    status: Status,
    severity: Severity,
    required: bool,
    message: str,
) -> CheckResult:
    return CheckResult(
        asset.asset_id,
        check_id,
        HARNESS_PROFILE,
        status,
        severity,
        required,
        message,
        tier=1,
    )


def _not_applicable(
    asset: HarnessAsset, check_id: str, message: str
) -> CheckResult:
    return _harness_result(
        asset,
        check_id,
        Status.NOT_APPLICABLE,
        Severity.INFO,
        False,
        message,
    )
