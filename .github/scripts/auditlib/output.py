"""Safe paired output writes for deterministic audit artifacts."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


class ArtifactOutputError(OSError):
    """A JSON/Markdown artifact pair could not be written safely."""


def _destinations_alias(first: Path, second: Path) -> bool:
    first_resolved = first.expanduser().resolve(strict=False)
    second_resolved = second.expanduser().resolve(strict=False)
    if first_resolved == second_resolved:
        return True
    if not first.exists() or not second.exists():
        return False
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def _stage(path: Path, content: str) -> Path:
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as handle:
        handle.write(content)
        return Path(handle.name)


def write_artifact_pair(
    first_path: Path,
    first_content: str,
    second_path: Path,
    second_content: str,
) -> None:
    """Stage both outputs, then replace destinations without partial staging."""
    first = first_path.expanduser()
    second = second_path.expanduser()
    if _destinations_alias(first, second):
        raise ArtifactOutputError("artifact outputs resolve to the same destination")

    staged: list[Path] = []
    try:
        for parent in dict.fromkeys((first.parent, second.parent)):
            parent.mkdir(parents=True, exist_ok=True)
        for destination in (first, second):
            if destination.exists() and destination.is_dir():
                raise IsADirectoryError(destination)
        staged.extend(
            (
                _stage(first, first_content),
                _stage(second, second_content),
            )
        )
        os.replace(staged[0], first)
        staged.pop(0)
        os.replace(staged[0], second)
        staged.pop(0)
    except ArtifactOutputError:
        raise
    except OSError as error:
        raise ArtifactOutputError(
            f"cannot write artifact outputs: {error}"
        ) from error
    finally:
        for temporary in staged:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
