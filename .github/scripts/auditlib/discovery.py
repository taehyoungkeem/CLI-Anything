"""Filesystem-only discovery for skills and CLI-Anything harnesses."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import stat
import tokenize
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import yaml

from .models import Asset


@dataclass(frozen=True)
class SkillRoot:
    """A filesystem root with caller-supplied ownership and validation policy."""

    path: Path
    owner: str
    required_profile: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", Path(self.path))


@dataclass(frozen=True)
class SkillAsset(Asset):
    """A discovered skill plus inventory metadata needed by static checks."""

    required_profile: str
    resolved_path: str
    source_root: str
    is_symlink: bool
    broken_symlink: bool
    content_hash: str | None
    symlink_paths: tuple[str, ...] = field(default=(), kw_only=True)

    def __post_init__(self) -> None:
        super().__post_init__()
        object.__setattr__(self, "symlink_paths", tuple(self.symlink_paths))

    @property
    def symlink_broken(self) -> bool:
        """Alias that reads naturally in report and policy code."""
        return self.broken_symlink

    def to_dict(self) -> dict[str, object]:
        """Return base identity and skill-specific inventory evidence."""
        return {
            **super().to_dict(),
            "required_profile": self.required_profile,
            "resolved_path": self.resolved_path,
            "source_root": self.source_root,
            "is_symlink": self.is_symlink,
            "broken_symlink": self.broken_symlink,
            "content_hash": self.content_hash,
            "symlink_paths": list(self.symlink_paths),
        }


@dataclass(frozen=True)
class HarnessAsset(Asset):
    """A discovered repository harness and its filesystem package identity."""

    package_name: str | None
    resolved_path: str | None = None
    setup_path: str = ""
    content_hash: str = ""
    resolved_root: str | None = None
    source_root: str | None = None
    distribution_name: str | None = None
    declared_version: str | None = None
    python_requires: str | None = None
    entry_point: str | None = None
    dependencies: tuple[str, ...] | None = None
    test_files: tuple[str, ...] = ()
    canonical_skill: str | None = None
    packaged_skill: str | None = None
    backend_type: str | None = None
    package_candidates: tuple[str, ...] = ()
    setup_errors: tuple[str, ...] = ()
    is_symlink: bool = False
    broken_symlink: bool = False
    symlink_paths: tuple[str, ...] = field(default=(), kw_only=True)

    def __post_init__(self) -> None:
        super().__post_init__()
        resolved_root = self.resolved_root or self.resolved_path
        if self.resolved_root and self.resolved_path:
            if self.resolved_root != self.resolved_path:
                raise ValueError("resolved_root and resolved_path must identify the same path")
        if resolved_root is None:
            resolved_root = str(Path(self.path).resolve(strict=False))
        source_root = self.source_root or _legacy_harness_source_root(self.path)
        object.__setattr__(self, "resolved_root", resolved_root)
        object.__setattr__(self, "resolved_path", resolved_root)
        object.__setattr__(self, "source_root", source_root)
        object.__setattr__(
            self,
            "dependencies",
            None if self.dependencies is None else tuple(self.dependencies),
        )
        object.__setattr__(self, "test_files", tuple(self.test_files))
        object.__setattr__(self, "package_candidates", tuple(self.package_candidates))
        object.__setattr__(self, "setup_errors", tuple(self.setup_errors))
        object.__setattr__(self, "symlink_paths", tuple(self.symlink_paths))

    def to_dict(self) -> dict[str, object]:
        """Return all import-free harness discovery evidence."""
        return {
            **super().to_dict(),
            "package_name": self.package_name,
            "resolved_root": self.resolved_root,
            "resolved_path": self.resolved_path,
            "source_root": self.source_root,
            "setup_path": self.setup_path,
            "content_hash": self.content_hash,
            "distribution_name": self.distribution_name,
            "declared_version": self.declared_version,
            "python_requires": self.python_requires,
            "entry_point": self.entry_point,
            "dependencies": (
                None if self.dependencies is None else list(self.dependencies)
            ),
            "test_files": list(self.test_files),
            "canonical_skill": self.canonical_skill,
            "packaged_skill": self.packaged_skill,
            "backend_type": self.backend_type,
            "package_candidates": list(self.package_candidates),
            "setup_errors": list(self.setup_errors),
            "is_symlink": self.is_symlink,
            "broken_symlink": self.broken_symlink,
            "symlink_paths": list(self.symlink_paths),
        }

    @classmethod
    def from_dict(cls, record: dict[str, object]) -> "HarnessAsset":
        """Restore a harness record emitted by :meth:`to_dict`."""
        values = dict(record)
        values.pop("editable", None)
        for name in (
            "dependencies",
            "test_files",
            "package_candidates",
            "setup_errors",
            "symlink_paths",
        ):
            value = values.get(name)
            if isinstance(value, list):
                values[name] = tuple(str(item) for item in value)
        return cls(**values)  # type: ignore[arg-type]


def _legacy_harness_source_root(path: str) -> str:
    """Infer the repository root encoded by the historical harness path."""
    harness_path = Path(path)
    if harness_path.name == "agent-harness" and len(harness_path.parents) >= 2:
        return str(harness_path.parent.parent)
    return str(harness_path.parent)


def _symlink_parent(path: Path) -> Path | None:
    """Return the nearest symlinked parent without resolving any component."""
    absolute = Path(os.path.abspath(os.fspath(path)))
    for parent in absolute.parents:
        if parent == parent.parent:
            continue
        try:
            entry = parent.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(entry.st_mode):
            return parent
    return None


def _read_regular_bytes_no_follow(path: Path) -> bytes:
    """Read a regular file without dereferencing it or a symlinked parent."""
    path = Path(path)
    linked_parent = _symlink_parent(path)
    if linked_parent is not None:
        raise OSError(f"refusing symlink parent {linked_parent} for file: {path}")
    before = path.lstat()
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise OSError(f"refusing non-regular or symlink file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
        ):
            raise OSError(f"file changed during no-follow read: {path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
    finally:
        os.close(fd)


def _symlink_paths_no_follow(path: Path) -> tuple[str, ...]:
    """List root/internal symlinks without reading files or following targets."""
    root = Path(path)
    if _symlink_parent(root) is not None:
        return (".",)
    try:
        root_entry = root.lstat()
    except OSError:
        return ()
    if stat.S_ISLNK(root_entry.st_mode):
        return (".",)
    if not stat.S_ISDIR(root_entry.st_mode):
        return ()

    symlinks: list[str] = []
    for current, directory_names, file_names in os.walk(
        root, topdown=True, followlinks=False
    ):
        current_path = Path(current)
        safe_directories: list[str] = []
        for name in sorted(directory_names):
            candidate = current_path / name
            try:
                entry = candidate.lstat()
            except OSError:
                continue
            relative = candidate.relative_to(root).as_posix()
            if stat.S_ISLNK(entry.st_mode):
                symlinks.append(relative)
            elif stat.S_ISDIR(entry.st_mode):
                safe_directories.append(name)
        directory_names[:] = safe_directories
        for name in sorted(file_names):
            candidate = current_path / name
            try:
                entry = candidate.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(entry.st_mode):
                symlinks.append(candidate.relative_to(root).as_posix())
    return tuple(sorted(symlinks))


def _tree_inventory(path: Path) -> tuple[str, tuple[str, ...]]:
    """Hash regular bytes and link text while never traversing a symlink."""
    root = Path(path)
    digest = hashlib.sha256()
    symlinks: list[str] = []

    def add_link(link: Path, relative_name: str) -> None:
        symlinks.append(relative_name)
        digest.update(b"L\0")
        digest.update(relative_name.encode("utf-8", "surrogateescape"))
        digest.update(b"\0")
        digest.update(os.fsencode(os.readlink(link)))
        digest.update(b"\0")

    def add_file(file_path: Path, relative_name: str) -> None:
        digest.update(b"F\0")
        digest.update(relative_name.encode("utf-8", "surrogateescape"))
        digest.update(b"\0")
        digest.update(_read_regular_bytes_no_follow(file_path))
        digest.update(b"\0")

    linked_parent = _symlink_parent(root)
    if linked_parent is not None:
        add_link(linked_parent, ".")
        return digest.hexdigest(), tuple(symlinks)
    root_entry = root.lstat()
    if stat.S_ISLNK(root_entry.st_mode):
        add_link(root, ".")
        return digest.hexdigest(), tuple(symlinks)
    if stat.S_ISREG(root_entry.st_mode):
        add_file(root, root.name)
        return digest.hexdigest(), ()
    if not stat.S_ISDIR(root_entry.st_mode):
        return digest.hexdigest(), ()

    for current, directory_names, file_names in os.walk(
        root, topdown=True, followlinks=False
    ):
        current_path = Path(current)
        safe_directories: list[str] = []
        for name in sorted(directory_names):
            candidate = current_path / name
            relative = candidate.relative_to(root).as_posix()
            entry = candidate.lstat()
            if stat.S_ISLNK(entry.st_mode):
                add_link(candidate, relative)
            elif stat.S_ISDIR(entry.st_mode):
                safe_directories.append(name)
        directory_names[:] = safe_directories
        for name in sorted(file_names):
            candidate = current_path / name
            relative = candidate.relative_to(root).as_posix()
            entry = candidate.lstat()
            if stat.S_ISLNK(entry.st_mode):
                add_link(candidate, relative)
            elif stat.S_ISREG(entry.st_mode):
                add_file(candidate, relative)
    return digest.hexdigest(), tuple(sorted(symlinks))


def hash_tree(path: Path) -> str:
    """Hash a tree deterministically without following symbolic links."""
    return _tree_inventory(Path(path))[0]


def _root_symlink_is_broken(path: Path) -> bool:
    """Classify broken/cyclic root links without reading target file contents."""
    current = Path(os.path.abspath(os.fspath(path)))
    seen: set[Path] = set()
    for _ in range(64):
        if current in seen:
            return True
        seen.add(current)
        try:
            entry = current.lstat()
        except (OSError, RuntimeError):
            return True
        if not stat.S_ISLNK(entry.st_mode):
            return False
        target = Path(os.readlink(current))
        current = Path(
            os.path.normpath(
                os.fspath(target if target.is_absolute() else current.parent / target)
            )
        )
    return True


def _reported_resolved_path(path: Path) -> Path:
    absolute = Path(os.path.abspath(os.fspath(path)))
    try:
        if not stat.S_ISLNK(absolute.lstat().st_mode):
            return absolute
        target = Path(os.readlink(absolute))
        return Path(
            os.path.normpath(
                os.fspath(target if target.is_absolute() else absolute.parent / target)
            )
        )
    except (OSError, RuntimeError):
        return absolute


def discover_skills(roots: Iterable[SkillRoot]) -> list[SkillAsset]:
    """Discover skills under declared roots without loading executable content."""
    declared_roots = _normalise_skill_roots(roots)
    candidates: set[Path] = set()

    for root in declared_roots:
        try:
            root_entry = root.path.lstat()
        except OSError:
            continue
        if not stat.S_ISDIR(root_entry.st_mode):
            continue

        for current, directory_names, file_names in os.walk(
            root.path, topdown=True, followlinks=False
        ):
            current_path = Path(current)
            safe_directories: list[str] = []
            for name in sorted(directory_names):
                child = current_path / name
                if stat.S_ISLNK(child.lstat().st_mode):
                    if current_path == root.path:
                        candidates.add(child)
                else:
                    safe_directories.append(name)
            directory_names[:] = safe_directories
            if current_path == root.path:
                for name in sorted(file_names):
                    child = current_path / name
                    if name != "SKILL.md" and stat.S_ISLNK(child.lstat().st_mode):
                        candidates.add(child)
            if "SKILL.md" in file_names:
                candidates.add(current_path)

    assets: list[SkillAsset] = []
    for skill_path in sorted(candidates, key=lambda candidate: candidate.as_posix()):
        declared_root = _classifying_root(skill_path, declared_roots)
        skill_file = skill_path / "SKILL.md"
        is_symlink = stat.S_ISLNK(skill_path.lstat().st_mode)
        broken_symlink = is_symlink and _root_symlink_is_broken(skill_path)
        name = (
            skill_path.name
            if is_symlink
            else _read_skill_name(skill_file, fallback=skill_path.name)
        )
        content_hash, symlink_paths = _tree_inventory(skill_path)
        assets.append(
            SkillAsset(
                asset_id=f"skill:{name}",
                kind="skill",
                path=str(skill_path),
                owner=declared_root.owner,
                required_profile=declared_root.required_profile,
                resolved_path=str(_reported_resolved_path(skill_path)),
                source_root=str(declared_root.path),
                is_symlink=is_symlink,
                broken_symlink=broken_symlink,
                content_hash=None if broken_symlink else content_hash,
                symlink_paths=symlink_paths,
            )
        )
    return assets


def discover_harnesses(repo_root: Path) -> list[HarnessAsset]:
    """Discover top-level CLI-Anything harnesses without importing setup code."""
    root = Path(repo_root).expanduser().absolute()
    assets: list[HarnessAsset] = []
    for harness_path in _harness_roots_no_follow(root):
        setup_path = harness_path / "setup.py"
        harness_is_symlink = stat.S_ISLNK(harness_path.lstat().st_mode)
        content_hash, symlink_paths = _tree_inventory(harness_path)
        software_name = harness_path.parent.name
        package_candidates = (
            () if harness_is_symlink else _harness_package_candidates(harness_path)
        )
        package_name = package_candidates[0] if len(package_candidates) == 1 else None
        setup_metadata, setup_errors = (
            ({}, ["harness root is a symbolic link; setup.py was not read"])
            if harness_is_symlink
            else _harness_setup_metadata(setup_path)
        )
        package_root = (
            harness_path / "cli_anything" / package_name
            if package_name is not None
            else None
        )
        packaged_skill = (
            package_root / "skills" / "SKILL.md"
            if package_root is not None
            else None
        )
        canonical_name = (
            f"cli-anything-{package_name.replace('_', '-')}"
            if package_name is not None
            else f"cli-anything-{software_name.replace('_', '-').lower()}"
        )
        canonical_skill = root / "skills" / canonical_name / "SKILL.md"
        assets.append(
            HarnessAsset(
                asset_id=f"harness:{software_name}",
                kind="harness",
                path=str(harness_path),
                owner="repository",
                package_name=package_name,
                resolved_root=str(_reported_resolved_path(harness_path)),
                source_root=str(root),
                setup_path=str(setup_path),
                content_hash=content_hash,
                distribution_name=_string_value(setup_metadata.get("name")),
                declared_version=_string_value(setup_metadata.get("version")),
                python_requires=_string_value(setup_metadata.get("python_requires")),
                entry_point=_console_entry_point(setup_metadata.get("entry_points")),
                dependencies=_string_sequence(setup_metadata.get("install_requires")),
                test_files=tuple(
                    str(path)
                    for path in _regular_files_no_follow(harness_path)
                    if path.name.startswith("test") and path.suffix == ".py"
                ),
                canonical_skill=str(canonical_skill),
                packaged_skill=(str(packaged_skill) if packaged_skill is not None else None),
                backend_type=(
                    None
                    if harness_is_symlink
                    else _harness_backend_type(harness_path, package_root)
                ),
                package_candidates=package_candidates,
                setup_errors=tuple(setup_errors),
                is_symlink=harness_is_symlink,
                broken_symlink=(
                    harness_is_symlink and _root_symlink_is_broken(harness_path)
                ),
                symlink_paths=symlink_paths,
            )
        )
    return assets


def _harness_roots_no_follow(root: Path) -> tuple[Path, ...]:
    harnesses: list[Path] = []
    try:
        software_entries = sorted(root.iterdir(), key=lambda path: path.name)
    except OSError:
        return ()
    for software in software_entries:
        software_entry = software.lstat()
        if stat.S_ISLNK(software_entry.st_mode) or not stat.S_ISDIR(
            software_entry.st_mode
        ):
            continue
        harness = software / "agent-harness"
        try:
            harness_entry = harness.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(harness_entry.st_mode):
            harnesses.append(harness)
            continue
        if not stat.S_ISDIR(harness_entry.st_mode):
            continue
        setup = harness / "setup.py"
        try:
            setup_entry = setup.lstat()
        except OSError:
            continue
        if stat.S_ISREG(setup_entry.st_mode) or stat.S_ISLNK(setup_entry.st_mode):
            harnesses.append(harness)
    return tuple(harnesses)


def _normalise_skill_roots(roots: Iterable[SkillRoot]) -> list[SkillRoot]:
    normalised: dict[Path, SkillRoot] = {}
    for root in roots:
        path = root.path.expanduser().absolute()
        candidate = SkillRoot(path, root.owner, root.required_profile)
        existing = normalised.get(path)
        if existing is not None and (
            existing.owner != candidate.owner
            or existing.required_profile != candidate.required_profile
        ):
            raise ValueError(f"ambiguous skill root classification: {path}")
        normalised[path] = candidate
    return sorted(normalised.values(), key=lambda root: root.path.as_posix())


def _classifying_root(path: Path, roots: list[SkillRoot]) -> SkillRoot:
    matches = [
        root
        for root in roots
        if path == root.path or path.is_relative_to(root.path)
    ]
    if not matches:
        raise ValueError(f"skill path is outside declared roots: {path}")
    return max(matches, key=lambda root: len(root.path.parts))


def _read_skill_name(skill_file: Path, fallback: str) -> str:
    try:
        lines = _read_regular_bytes_no_follow(skill_file).decode("utf-8").splitlines()
    except (OSError, UnicodeError):
        return fallback
    if not lines or lines[0].strip() != "---":
        return fallback

    try:
        closing_delimiter = next(
            index
            for index, line in enumerate(lines[1:], start=1)
            if line.strip() == "---"
        )
    except StopIteration:
        return fallback

    try:
        frontmatter = yaml.safe_load("\n".join(lines[1:closing_delimiter]))
    except yaml.YAMLError:
        return fallback
    if isinstance(frontmatter, dict):
        name = frontmatter.get("name")
        if isinstance(name, str) and name:
            return name
    return fallback


def _safe_resolve(path: Path) -> Path:
    try:
        return path.resolve(strict=False)
    except (OSError, RuntimeError):
        return path.absolute()


def _harness_package_candidates(harness_path: Path) -> tuple[str, ...]:
    package_root = harness_path / "cli_anything"
    try:
        package_entry = package_root.lstat()
    except OSError:
        return ()
    if stat.S_ISLNK(package_entry.st_mode) or not stat.S_ISDIR(package_entry.st_mode):
        return ()
    packages: list[Path] = []
    for child in package_root.iterdir():
        entry = child.lstat()
        if (
            stat.S_ISDIR(entry.st_mode)
            and not child.name.startswith(".")
            and child.name != "__pycache__"
        ):
            packages.append(child)
    packages.sort(key=lambda child: child.name)
    return tuple(package.name for package in packages)


def _regular_files_no_follow(root: Path) -> tuple[Path, ...]:
    files: list[Path] = []
    try:
        root_entry = root.lstat()
    except OSError:
        return ()
    if stat.S_ISLNK(root_entry.st_mode) or not stat.S_ISDIR(root_entry.st_mode):
        return ()
    for current, directory_names, file_names in os.walk(
        root, topdown=True, followlinks=False
    ):
        current_path = Path(current)
        safe_directories: list[str] = []
        for name in sorted(directory_names):
            child = current_path / name
            entry = child.lstat()
            if stat.S_ISDIR(entry.st_mode) and not stat.S_ISLNK(entry.st_mode):
                safe_directories.append(name)
        directory_names[:] = safe_directories
        for name in sorted(file_names):
            candidate = current_path / name
            entry = candidate.lstat()
            if stat.S_ISREG(entry.st_mode) and not stat.S_ISLNK(entry.st_mode):
                files.append(candidate)
    return tuple(files)


def read_python_source_no_follow(path: Path) -> str:
    """Decode Python source using PEP 263 without following the file entry."""
    data = _read_regular_bytes_no_follow(Path(path))
    encoding, _lines = tokenize.detect_encoding(io.BytesIO(data).readline)
    return data.decode(encoding)


def _safe_ast_value(node: ast.AST, constants: dict[str, object]) -> object:
    if isinstance(node, ast.Name):
        if node.id not in constants:
            raise ValueError(node.id)
        return constants[node.id]
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        values = [_safe_ast_value(element, constants) for element in node.elts]
        return tuple(values) if isinstance(node, ast.Tuple) else values
    if isinstance(node, ast.Dict):
        return {
            _safe_ast_value(key, constants): _safe_ast_value(value, constants)
            for key, value in zip(node.keys, node.values)
            if key is not None
        }
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _safe_ast_value(node.left, constants) + _safe_ast_value(  # type: ignore[operator]
            node.right, constants
        )
    raise ValueError(type(node).__name__)


def _harness_setup_metadata(setup_path: Path) -> tuple[dict[str, object], list[str]]:
    try:
        tree = ast.parse(read_python_source_no_follow(setup_path), filename=str(setup_path))
    except (OSError, UnicodeError, SyntaxError) as error:
        return {}, [f"cannot parse setup.py: {error}"]

    constants: dict[str, object] = {}
    for statement in tree.body:
        if not isinstance(statement, (ast.Assign, ast.AnnAssign)) or statement.value is None:
            continue
        targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
        try:
            value = _safe_ast_value(statement.value, constants)
        except (TypeError, ValueError):
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                constants[target.id] = value

    setup_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and (
            isinstance(node.func, ast.Name) and node.func.id == "setup"
            or isinstance(node.func, ast.Attribute) and node.func.attr == "setup"
        )
    ]
    if len(setup_calls) != 1:
        return {}, [f"setup.py must contain exactly one setup() call (found {len(setup_calls)})"]
    metadata: dict[str, object] = {}
    errors: list[str] = []
    for keyword in setup_calls[0].keywords:
        if keyword.arg is None:
            errors.append("setup.py uses unsupported **kwargs metadata")
            continue
        try:
            metadata[keyword.arg] = _safe_ast_value(keyword.value, constants)
        except (TypeError, ValueError):
            if keyword.arg in {
                "name",
                "version",
                "python_requires",
                "install_requires",
                "entry_points",
            }:
                errors.append(f"cannot statically resolve setup.py {keyword.arg}")
    return metadata, errors


def _string_value(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _string_sequence(value: object) -> tuple[str, ...] | None:
    if not isinstance(value, (list, tuple)) or not all(isinstance(item, str) for item in value):
        return None
    return tuple(value)


def _console_entry_point(value: object) -> str | None:
    if not isinstance(value, dict):
        return None
    scripts = value.get("console_scripts")
    if not isinstance(scripts, (list, tuple)):
        return None
    entries = sorted(item for item in scripts if isinstance(item, str))
    return entries[0] if entries else None


def _harness_backend_type(harness_path: Path, package_root: Path | None) -> str | None:
    for config_path in (
        harness_path / "e2e.backend.json",
        harness_path.parent / "e2e.backend.json",
    ):
        if not config_path.is_file():
            continue
        try:
            payload = json.loads(
                _read_regular_bytes_no_follow(config_path).decode("utf-8")
            )
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict) and isinstance(payload.get("backend_type"), str):
            return payload["backend_type"]
    if package_root is not None and any(
        "backend" in path.name for path in _regular_files_no_follow(package_root)
    ):
        return "python-module"
    return None
