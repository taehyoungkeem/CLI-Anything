"""Filesystem-only discovery for skills and CLI-Anything harnesses."""

from __future__ import annotations

import hashlib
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
    resolved_path: str
    setup_path: str
    content_hash: str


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
        assets.append(
            HarnessAsset(
                asset_id=f"harness:{software_name}",
                kind="harness",
                path=str(harness_path),
                owner="repository",
                package_name=_harness_package_name(harness_path),
                resolved_path=str(harness_path.resolve(strict=False)),
                setup_path=str(setup_path),
                content_hash=hash_tree(harness_path),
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


def _harness_package_name(harness_path: Path) -> str | None:
    package_root = harness_path / "cli_anything"
    if not package_root.is_dir():
        return None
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
    if len(packages) > 1:
        names = ", ".join(package.name for package in packages)
        raise ValueError(f"ambiguous harness packages in {package_root}: {names}")
    return packages[0].name if packages else None
