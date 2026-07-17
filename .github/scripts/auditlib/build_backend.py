"""Validate the installed-tier's explicit, hash-locked build backend."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from packaging.utils import canonicalize_name


_LOCK_PATTERN = re.compile(
    r"^(?P<name>[A-Za-z0-9_.-]+)==(?P<version>[A-Za-z0-9_.+-]+) "
    r"--hash=sha256:(?P<sha256>[0-9a-f]{64})$"
)


class BuildBackendError(ValueError):
    """The local build-backend lock or wheelhouse is not trustworthy."""


@dataclass(frozen=True)
class BuildBackendLock:
    """One exact universal wheel locked by distribution, version, and digest."""

    name: str
    version: str
    sha256: str
    filename: str
    requirements_path: Path


@dataclass(frozen=True)
class BuildBackendProvision:
    """A validated local wheelhouse safe to pass to offline pip."""

    lock: BuildBackendLock
    wheelhouse: Path
    wheel_path: Path


def load_build_backend_lock(path: Path) -> BuildBackendLock:
    """Read one exact hashed requirement from *path*."""
    try:
        lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
    except (OSError, UnicodeError) as error:
        raise BuildBackendError(
            f"cannot read build-backend lock {path}: {error}"
        ) from error
    if len(lines) != 1:
        raise BuildBackendError(
            "build-backend lock must contain exactly one hashed requirement"
        )
    match = _LOCK_PATTERN.fullmatch(lines[0])
    if match is None:
        raise BuildBackendError(
            "build-backend lock must use NAME==VERSION --hash=sha256:DIGEST"
        )
    name = canonicalize_name(match.group("name"))
    version = match.group("version")
    filename_name = name.replace("-", "_")
    return BuildBackendLock(
        name=name,
        version=version,
        sha256=match.group("sha256"),
        filename=f"{filename_name}-{version}-py3-none-any.whl",
        requirements_path=path.absolute(),
    )


def validate_build_backend_wheelhouse(
    wheelhouse: Path | None,
    lock_path: Path,
) -> BuildBackendProvision:
    """Validate one explicit local wheelhouse without executing or downloading."""
    if wheelhouse is None:
        raise BuildBackendError(
            "installed execution requires --build-backend-wheelhouse"
        )
    lock = load_build_backend_lock(lock_path)
    requested_root = wheelhouse.expanduser().absolute()
    try:
        root = requested_root.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise BuildBackendError(
            f"cannot resolve build-backend wheelhouse {requested_root}: {error}"
        ) from error
    if not root.is_dir():
        raise BuildBackendError(f"build-backend wheelhouse is not a directory: {root}")
    wheel = root / lock.filename
    if wheel.is_symlink():
        raise BuildBackendError(
            f"locked build-backend wheel must not be a symlink: {wheel}"
        )
    if not wheel.is_file():
        raise BuildBackendError(f"locked build-backend wheel is missing: {wheel}")
    digest = _sha256(wheel)
    if digest != lock.sha256:
        raise BuildBackendError(
            f"build-backend wheel sha256 mismatch for {lock.filename}: "
            f"expected {lock.sha256}, got {digest}"
        )
    return BuildBackendProvision(lock=lock, wheelhouse=root, wheel_path=wheel)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as error:
        raise BuildBackendError(
            f"cannot hash build-backend wheel {path}: {error}"
        ) from error
    return digest.hexdigest()
