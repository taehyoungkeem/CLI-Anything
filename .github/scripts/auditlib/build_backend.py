"""Validate the installed-tier's explicit, hash-locked build backend."""

from __future__ import annotations

import csv
import hashlib
import importlib.util
import io
import os
import re
import stat
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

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


@dataclass(frozen=True)
class BuildBackendTreeVerification:
    """Exact installed-tree comparison against the locked wheel payload."""

    valid: bool
    message: str
    missing: tuple[str, ...] = ()
    modified: tuple[str, ...] = ()
    unexpected: tuple[str, ...] = ()
    unsafe: tuple[str, ...] = ()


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


def verify_installed_build_backend(
    provision: BuildBackendProvision,
    environment_root: Path,
    audit_temporary_root: Path,
) -> BuildBackendTreeVerification:
    """Fail closed if the fresh venv's backend differs from the locked wheel.

    The verifier is read-only.  It inspects only known setuptools roots inside
    one resolved audit-owned temporary venv and never follows symbolic links.
    """
    if provision.lock.name != "setuptools":
        return _tree_verification(
            unsafe=(
                "installed-tree verification supports only the locked "
                f"setuptools backend, not {provision.lock.name}",
            )
        )
    try:
        environment, site_packages = _audit_venv_paths(
            environment_root,
            audit_temporary_root,
        )
    except BuildBackendError as error:
        return _tree_verification(unsafe=(str(error),))
    try:
        expected_hashes, expected_names, dist_info_root = _locked_tree(
            provision
        )
    except (BuildBackendError, OSError, zipfile.BadZipFile) as error:
        return _tree_verification(
            unsafe=(f"cannot inspect locked wheel payload: {error}",)
        )

    actual_hashes: dict[str, str] = {}
    unsafe: list[str] = []
    known_roots = (
        site_packages / "setuptools",
        site_packages / "_distutils_hack",
        site_packages / "distutils-precedence.pth",
        site_packages / "pkg_resources",
        site_packages / "easy_install.py",
        site_packages / dist_info_root,
    )
    for root in known_roots:
        _snapshot_known_path(
            root,
            site_packages,
            expected_names,
            actual_hashes,
            unsafe,
        )

    unexpected_dist_info = [
        path.name
        for path in _setuptools_dist_info_roots(site_packages, unsafe)
        if path.name != dist_info_root
    ]

    ignored_generated = {
        f"{dist_info_root}/INSTALLER",
        f"{dist_info_root}/REQUESTED",
        f"{dist_info_root}/direct_url.json",
    }
    actual_names = set(actual_hashes)
    missing = tuple(sorted(expected_names - actual_names))
    unexpected = tuple(
        sorted(
            (actual_names - expected_names - ignored_generated)
            | set(unexpected_dist_info)
        )
    )
    modified = tuple(
        sorted(
            name
            for name, digest in expected_hashes.items()
            if name in actual_hashes and actual_hashes[name] != digest
        )
    )
    return _tree_verification(
        missing=missing,
        modified=modified,
        unexpected=unexpected,
        unsafe=tuple(sorted(unsafe)),
    )


def verify_build_backend_install_target(
    provision: BuildBackendProvision,
    environment_root: Path,
    audit_temporary_root: Path,
) -> BuildBackendTreeVerification:
    """Reject backend-install targets that could make pip escape the venv.

    A fresh venv can contain an ensurepip-provided setuptools.  Before pip is
    allowed to replace it, every existing backend path and every path named by
    its RECORD must be a non-symlinked, single-link entry inside this audit's
    temporary venv.
    """
    if provision.lock.name != "setuptools":
        return _tree_verification(
            unsafe=(
                "install-target verification supports only the locked "
                f"setuptools backend, not {provision.lock.name}",
            )
        )
    try:
        environment, site_packages = _audit_venv_paths(
            environment_root,
            audit_temporary_root,
        )
    except BuildBackendError as error:
        return _tree_verification(unsafe=(str(error),))

    unsafe: list[str] = []
    roots = [
        site_packages / "setuptools",
        site_packages / "_distutils_hack",
        site_packages / "distutils-precedence.pth",
        site_packages / "pkg_resources",
        site_packages / "easy_install.py",
        *_setuptools_dist_info_roots(site_packages, unsafe),
    ]
    for root in dict.fromkeys(roots):
        _inspect_preinstall_path(root, site_packages, unsafe)
    for dist_info in roots[5:]:
        _validate_existing_record(
            dist_info / "RECORD",
            site_packages,
            environment,
            unsafe,
        )
    return _tree_verification(unsafe=tuple(sorted(set(unsafe))))


def _audit_venv_paths(
    environment_root: Path,
    audit_temporary_root: Path,
) -> tuple[Path, Path]:
    requested_audit = audit_temporary_root.expanduser().absolute()
    requested_environment = environment_root.expanduser().absolute()
    try:
        audit_root = requested_audit.resolve(strict=True)
        relative_environment = requested_environment.relative_to(requested_audit)
    except (OSError, RuntimeError, ValueError) as error:
        raise BuildBackendError(
            f"cannot contain audit venv under its temporary root: {error}"
        ) from error
    if not relative_environment.parts or ".." in relative_environment.parts:
        raise BuildBackendError("venv must be below the audit temporary root")
    environment = audit_root.joinpath(*relative_environment.parts)
    _require_directory_chain(audit_root, environment, "venv")
    site_packages = (
        environment / "Lib" / "site-packages"
        if os.name == "nt"
        else environment
        / "lib"
        / f"python{sys.version_info.major}.{sys.version_info.minor}"
        / "site-packages"
    )
    _require_directory_chain(environment, site_packages, "venv site-packages")
    if not environment.is_relative_to(audit_root):
        raise BuildBackendError(f"venv escapes audit temporary root: {environment}")
    if not site_packages.is_relative_to(environment):
        raise BuildBackendError(f"site-packages escapes audit venv: {site_packages}")
    return environment, site_packages


def _require_directory_chain(anchor: Path, target: Path, label: str) -> None:
    try:
        anchor_metadata = anchor.lstat()
    except OSError as error:
        raise BuildBackendError(
            f"cannot lstat trusted root {anchor}: {error}"
        ) from error
    if stat.S_ISLNK(anchor_metadata.st_mode) or not stat.S_ISDIR(
        anchor_metadata.st_mode
    ):
        raise BuildBackendError(f"unsafe trusted directory root: {anchor}")
    try:
        relative = target.relative_to(anchor)
    except ValueError as error:
        raise BuildBackendError(
            f"{label} escapes its trusted root: {target}"
        ) from error
    current = anchor
    for part in relative.parts:
        current /= part
        try:
            metadata = current.lstat()
        except OSError as error:
            raise BuildBackendError(
                f"cannot lstat {label} path {current}: {error}"
            ) from error
        if stat.S_ISLNK(metadata.st_mode):
            raise BuildBackendError(f"symbolic link in {label} path: {current}")
        if not stat.S_ISDIR(metadata.st_mode):
            raise BuildBackendError(f"non-directory in {label} path: {current}")


def _setuptools_dist_info_roots(
    site_packages: Path,
    unsafe: list[str],
) -> list[Path]:
    names = _directory_names_no_follow(site_packages, "site-packages", unsafe)
    return [
        site_packages / name
        for name in names
        if name.startswith("setuptools-") and name.endswith(".dist-info")
    ]


def _locked_tree(
    provision: BuildBackendProvision,
) -> tuple[dict[str, str], set[str], str]:
    dist_info_root = (
        f"{provision.lock.name.replace('-', '_')}-"
        f"{provision.lock.version}.dist-info"
    )
    expected_hashes: dict[str, str] = {}
    expected_names: set[str] = set()
    wheel_bytes = _read_regular_no_follow(provision.wheel_path)
    digest = hashlib.sha256(wheel_bytes).hexdigest()
    if digest != provision.lock.sha256:
        raise BuildBackendError("locked wheel changed after preflight")
    with zipfile.ZipFile(io.BytesIO(wheel_bytes)) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            path = PurePosixPath(info.filename)
            if path.is_absolute() or ".." in path.parts:
                raise BuildBackendError(
                    f"locked wheel contains unsafe member: {info.filename}"
                )
            name = path.as_posix()
            is_package_payload = (
                name == "distutils-precedence.pth"
                or name.startswith("setuptools/")
                or name.startswith("_distutils_hack/")
            )
            is_dist_info = name.startswith(f"{dist_info_root}/")
            if not is_package_payload and not is_dist_info:
                raise BuildBackendError(
                    f"locked setuptools wheel contains unexpected member: {name}"
                )
            archive_mode = (info.external_attr >> 16) & 0o170000
            if stat.S_ISLNK(archive_mode):
                raise BuildBackendError(
                    f"locked wheel contains symbolic link member: {name}"
                )
            if name in expected_names:
                raise BuildBackendError(
                    f"locked wheel contains duplicate member: {name}"
                )
            expected_names.add(name)
            if name != f"{dist_info_root}/RECORD":
                expected_hashes[name] = hashlib.sha256(
                    archive.read(info)
                ).hexdigest()
    if "setuptools/__init__.py" not in expected_hashes:
        raise BuildBackendError("locked wheel has no setuptools package payload")
    return expected_hashes, expected_names, dist_info_root


def _inspect_preinstall_path(
    path: Path,
    site_packages: Path,
    unsafe: list[str],
) -> None:
    relative = path.relative_to(site_packages).as_posix()
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        unsafe.append(f"cannot lstat preinstall path {relative}: {error}")
        return
    if stat.S_ISLNK(metadata.st_mode):
        unsafe.append(f"symbolic link in preinstall build-backend tree: {relative}")
        return
    if stat.S_ISREG(metadata.st_mode):
        if metadata.st_nlink != 1:
            unsafe.append(f"hard-linked preinstall build-backend file: {relative}")
        return
    if not stat.S_ISDIR(metadata.st_mode):
        unsafe.append(f"non-regular preinstall build-backend entry: {relative}")
        return
    for name in _directory_names_no_follow(path, relative, unsafe):
        _inspect_preinstall_path(path / name, site_packages, unsafe)


def _validate_existing_record(
    record_path: Path,
    site_packages: Path,
    environment: Path,
    unsafe: list[str],
) -> None:
    try:
        metadata = record_path.lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        unsafe.append(f"cannot lstat existing backend RECORD: {error}")
        return
    if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        unsafe.append(f"unsafe existing backend RECORD: {record_path.name}")
        return
    try:
        content = _read_regular_no_follow(record_path).decode("utf-8")
        rows = csv.reader(io.StringIO(content))
        recorded_paths = [row[0] for row in rows if row]
    except (BuildBackendError, UnicodeError, csv.Error) as error:
        unsafe.append(f"cannot safely read existing backend RECORD: {error}")
        return
    for recorded in recorded_paths:
        pure_path = PurePosixPath(recorded)
        if pure_path.is_absolute() or "\\" in recorded:
            unsafe.append(f"unsafe path in existing backend RECORD: {recorded}")
            continue
        candidate = Path(
            os.path.abspath(site_packages.joinpath(*pure_path.parts))
        )
        if not candidate.is_relative_to(environment):
            unsafe.append(f"backend RECORD path escapes audit venv: {recorded}")
            continue
        _validate_existing_path_chain(environment, candidate, recorded, unsafe)


def _validate_existing_path_chain(
    anchor: Path,
    target: Path,
    recorded: str,
    unsafe: list[str],
) -> None:
    current = anchor
    for part in target.relative_to(anchor).parts:
        current /= part
        try:
            metadata = current.lstat()
        except FileNotFoundError:
            return
        except OSError as error:
            unsafe.append(f"cannot lstat backend RECORD path {recorded}: {error}")
            return
        if stat.S_ISLNK(metadata.st_mode):
            unsafe.append(f"symbolic link in backend RECORD path: {recorded}")
            return
        if stat.S_ISREG(metadata.st_mode) and metadata.st_nlink != 1:
            unsafe.append(f"hard link in backend RECORD path: {recorded}")
            return


def _snapshot_known_path(
    path: Path,
    site_packages: Path,
    expected_names: set[str],
    files: dict[str, str],
    unsafe: list[str],
) -> None:
    relative = path.relative_to(site_packages).as_posix()
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        unsafe.append(f"cannot lstat {relative}: {error}")
        return
    if stat.S_ISLNK(metadata.st_mode):
        unsafe.append(f"symbolic link in build-backend tree: {relative}")
        return
    if stat.S_ISREG(metadata.st_mode):
        if path.suffix == ".pyc":
            if not _is_expected_bytecode(path, site_packages, expected_names):
                unsafe.append(f"unexpected build-backend bytecode: {relative}")
            return
        digest = _hash_no_follow(path, relative, unsafe)
        if digest is not None:
            files[relative] = digest
        return
    if not stat.S_ISDIR(metadata.st_mode):
        unsafe.append(f"non-regular build-backend entry: {relative}")
        return
    for name in _directory_names_no_follow(path, relative, unsafe):
        _snapshot_known_path(
            path / name,
            site_packages,
            expected_names,
            files,
            unsafe,
        )


def _is_expected_bytecode(
    path: Path,
    site_packages: Path,
    expected_names: set[str],
) -> bool:
    try:
        source = Path(importlib.util.source_from_cache(str(path)))
        source_name = source.relative_to(site_packages).as_posix()
    except (ValueError, OSError):
        return False
    return source_name in expected_names


def _directory_names_no_follow(
    path: Path,
    relative: str,
    unsafe: list[str],
) -> tuple[str, ...]:
    descriptor: int | None = None
    try:
        if os.name != "nt" and hasattr(os, "O_DIRECTORY"):
            flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(path, flags)
            metadata = os.fstat(descriptor)
            if not stat.S_ISDIR(metadata.st_mode):
                unsafe.append(f"non-directory build-backend path: {relative}")
                return ()
            with os.scandir(descriptor) as iterator:
                return tuple(sorted(entry.name for entry in iterator))
        with os.scandir(path) as iterator:
            return tuple(sorted(entry.name for entry in iterator))
    except OSError as error:
        unsafe.append(f"cannot scan {relative} without following links: {error}")
        return ()
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _hash_no_follow(
    path: Path,
    relative: str,
    unsafe: list[str],
) -> str | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                unsafe.append(f"non-regular build-backend file: {relative}")
                return None
            if metadata.st_nlink != 1:
                unsafe.append(f"hard-linked build-backend file: {relative}")
                return None
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
            return digest.hexdigest()
    except OSError as error:
        unsafe.append(f"cannot read {relative} without following links: {error}")
        return None


def _read_regular_no_follow(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise BuildBackendError(
                    f"build-backend file is not regular: {path}"
                )
            if metadata.st_nlink != 1:
                raise BuildBackendError(
                    f"build-backend file must not be hard linked: {path}"
                )
            return stream.read()
    except OSError as error:
        raise BuildBackendError(
            f"cannot read build-backend file without following links {path}: {error}"
        ) from error


def _tree_verification(
    *,
    missing: tuple[str, ...] = (),
    modified: tuple[str, ...] = (),
    unexpected: tuple[str, ...] = (),
    unsafe: tuple[str, ...] = (),
) -> BuildBackendTreeVerification:
    findings = {
        "missing": missing,
        "modified": modified,
        "unexpected": unexpected,
        "unsafe": unsafe,
    }
    details = "; ".join(
        f"{category}=" + ", ".join(values)
        for category, values in findings.items()
        if values
    )
    valid = not details
    return BuildBackendTreeVerification(
        valid=valid,
        message=(
            "installed build-backend tree matches locked wheel"
            if valid
            else "installed build-backend tree verification failed; " + details
        ),
        missing=missing,
        modified=modified,
        unexpected=unexpected,
        unsafe=unsafe,
    )


def _sha256(path: Path) -> str:
    return hashlib.sha256(_read_regular_no_follow(path)).hexdigest()
