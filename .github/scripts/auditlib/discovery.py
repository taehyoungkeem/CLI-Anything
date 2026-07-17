"""Filesystem-only discovery for skills and CLI-Anything harnesses."""

from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import dataclass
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
        }

    @classmethod
    def from_dict(cls, record: dict[str, object]) -> "HarnessAsset":
        """Restore a harness record emitted by :meth:`to_dict`."""
        values = dict(record)
        values.pop("editable", None)
        for name in ("dependencies", "test_files", "package_candidates", "setup_errors"):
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


def hash_tree(path: Path) -> str:
    """Hash a tree deterministically from each relative filename and its bytes."""
    root = Path(path)
    digest = hashlib.sha256()
    if root.is_file():
        files = [root]
        relative_to = root.parent
    else:
        files = sorted(
            (candidate for candidate in root.rglob("*") if candidate.is_file()),
            key=lambda candidate: candidate.relative_to(root).as_posix(),
        )
        relative_to = root

    for file_path in files:
        relative_name = file_path.relative_to(relative_to).as_posix().encode("utf-8")
        digest.update(relative_name)
        digest.update(b"\0")
        digest.update(file_path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def discover_skills(roots: Iterable[SkillRoot]) -> list[SkillAsset]:
    """Discover skills under declared roots without loading executable content."""
    declared_roots = _normalise_skill_roots(roots)
    candidates: set[Path] = set()

    for root in declared_roots:
        if not root.path.is_dir():
            continue

        for skill_file in root.path.rglob("SKILL.md"):
            if skill_file.is_file():
                candidates.add(skill_file.parent)

        # Path.rglob does not traverse directory symlinks. Direct children are
        # the skill boundary for a declared root, so inspect those explicitly.
        for child in root.path.iterdir():
            if not child.is_symlink():
                continue
            if (child / "SKILL.md").is_file() or not child.exists():
                candidates.add(child)

    assets: list[SkillAsset] = []
    for skill_path in sorted(candidates, key=lambda candidate: candidate.as_posix()):
        declared_root = _classifying_root(skill_path, declared_roots)
        skill_file = skill_path / "SKILL.md"
        broken_symlink = skill_path.is_symlink() and not skill_path.exists()
        name = _read_skill_name(skill_file, fallback=skill_path.name)
        assets.append(
            SkillAsset(
                asset_id=f"skill:{name}",
                kind="skill",
                path=str(skill_path),
                owner=declared_root.owner,
                required_profile=declared_root.required_profile,
                resolved_path=str(_safe_resolve(skill_path)),
                source_root=str(declared_root.path),
                is_symlink=skill_path.is_symlink(),
                broken_symlink=broken_symlink,
                content_hash=None if broken_symlink else hash_tree(skill_path),
            )
        )
    return assets


def discover_harnesses(repo_root: Path) -> list[HarnessAsset]:
    """Discover top-level CLI-Anything harnesses without importing setup code."""
    root = Path(repo_root).expanduser().absolute()
    assets: list[HarnessAsset] = []
    for setup_path in sorted(root.glob("*/agent-harness/setup.py")):
        if not setup_path.is_file():
            continue
        harness_path = setup_path.parent
        software_name = harness_path.parent.name
        package_candidates = _harness_package_candidates(harness_path)
        package_name = package_candidates[0] if len(package_candidates) == 1 else None
        setup_metadata, setup_errors = _harness_setup_metadata(setup_path)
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
                resolved_root=str(harness_path.resolve(strict=False)),
                source_root=str(root),
                setup_path=str(setup_path),
                content_hash=hash_tree(harness_path),
                distribution_name=_string_value(setup_metadata.get("name")),
                declared_version=_string_value(setup_metadata.get("version")),
                python_requires=_string_value(setup_metadata.get("python_requires")),
                entry_point=_console_entry_point(setup_metadata.get("entry_points")),
                dependencies=_string_sequence(setup_metadata.get("install_requires")),
                test_files=tuple(
                    str(path)
                    for path in sorted(harness_path.rglob("test*.py"))
                    if path.is_file()
                ),
                canonical_skill=str(canonical_skill),
                packaged_skill=(str(packaged_skill) if packaged_skill is not None else None),
                backend_type=_harness_backend_type(harness_path, package_root),
                package_candidates=package_candidates,
                setup_errors=tuple(setup_errors),
                is_symlink=harness_path.is_symlink(),
                broken_symlink=harness_path.is_symlink() and not harness_path.exists(),
            )
        )
    return assets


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
    if not skill_file.is_file():
        return fallback
    try:
        lines = skill_file.read_text(encoding="utf-8").splitlines()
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
    if not package_root.is_dir():
        return ()
    packages = sorted(
        (
            child
            for child in package_root.glob("*")
            if child.is_dir()
            and not child.name.startswith(".")
            and child.name != "__pycache__"
        ),
        key=lambda child: child.name,
    )
    return tuple(package.name for package in packages)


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
        tree = ast.parse(setup_path.read_text(encoding="utf-8"), filename=str(setup_path))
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
            payload = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict) and isinstance(payload.get("backend_type"), str):
            return payload["backend_type"]
    if package_root is not None and any(package_root.rglob("*backend*.py")):
        return "python-module"
    return None
