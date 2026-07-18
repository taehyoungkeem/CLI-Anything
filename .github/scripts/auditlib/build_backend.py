"""Validate the installed-tier's explicit, hash-locked build backend."""

from __future__ import annotations

import hashlib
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
_SETUPTOOLS_DIST_INFO_PATTERN = re.compile(
    r"(?i)^setuptools-[a-z0-9][a-z0-9_.!+~-]*\.dist-info$"
)
_EASY_INSTALL_PATTERN = re.compile(
    r"(?i)^easy[-_]install(?:\.py[co]?|\.pth)?$"
)
_FIXED_BUILD_BACKEND_TRACES = frozenset(
    {
        "setuptools",
        "_distutils_hack",
        "pkg_resources",
        "distutils-precedence.pth",
    }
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


@dataclass(frozen=True)
class BuildBackendPurgeResult:
    """Result of removing inherited backend traces before child Python starts."""

    valid: bool
    message: str
    removed: tuple[str, ...] = ()
    remaining: tuple[str, ...] = ()
    untrusted_pth: tuple[str, ...] = ()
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
    direct_names = _directory_names_no_follow(
        site_packages,
        "site-packages",
        unsafe,
    )
    trace_names = tuple(
        name for name in direct_names if _is_build_backend_trace(name)
    )
    for name in trace_names:
        _snapshot_known_path(
            site_packages / name,
            site_packages,
            actual_hashes,
            unsafe,
        )
    expected_roots = {
        "setuptools",
        "_distutils_hack",
        "distutils-precedence.pth",
        dist_info_root,
    }
    unexpected_roots = set(trace_names) - expected_roots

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
            | unexpected_roots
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


def validate_build_backend_purge_platform() -> None:
    """Fail before installed-tier subprocesses if secure purge is unavailable."""
    _require_secure_dir_fd_capabilities()


def purge_build_backend_install_target(
    provision: BuildBackendProvision,
    environment_root: Path,
    audit_temporary_root: Path,
    *,
    allowed_pth_targets: tuple[Path, ...] = (),
) -> BuildBackendPurgeResult:
    """Remove inherited setuptools traces before any child Python can load them.

    Only exact, known direct children of the canonical audit-created
    ``site-packages`` directory are selected.  The canonical temporary root is
    opened once, every descendant is opened relative to its parent's retained
    descriptor, and all removal is descriptor-relative.  Nested links are
    unlinked rather than followed and hard links lose only the in-venv directory
    entry.  Post-editable callers may preserve a ``.pth`` only when its entire
    regular-file payload is one exact canonical path explicitly supplied here.
    """
    if provision.lock.name != "setuptools":
        return _purge_result(
            unsafe=(
                "install-target purge supports only the locked "
                f"setuptools backend, not {provision.lock.name}",
            )
        )
    unsafe: list[str] = []
    removed: list[str] = []
    descriptors: tuple[int, ...] = ()
    try:
        resolved_allowed_pth_values = tuple(
            str(path.expanduser().resolve(strict=True))
            for path in allowed_pth_targets
        )
    except (OSError, RuntimeError) as error:
        return _purge_result(
            unsafe=(f"cannot resolve allowed editable .pth target: {error}",)
        )
    if any(
        "\n" in value or "\r" in value
        for value in resolved_allowed_pth_values
    ):
        return _purge_result(
            unsafe=("allowed editable .pth target contains a line break",)
        )
    allowed_pth_values = frozenset(resolved_allowed_pth_values)
    try:
        descriptors = _open_audit_site_packages_chain(
            environment_root,
            audit_temporary_root,
        )
        descriptor = descriptors[-1]
        initial_names = _directory_names_from_fd(
            descriptor,
            "site-packages",
            unsafe,
        )
        for name in initial_names:
            if not _is_build_backend_trace(name):
                continue
            if _remove_entry_at(descriptor, name, name, unsafe):
                removed.append(name)
        final_names = _directory_names_from_fd(
            descriptor,
            "site-packages after purge",
            unsafe,
        )
        remaining = tuple(
            sorted(name for name in final_names if _is_build_backend_trace(name))
        )
        untrusted_pth = tuple(
            sorted(
                name
                for name in final_names
                if name.casefold().endswith(".pth")
                and not _is_build_backend_trace(name)
                and not _is_allowed_inert_pth(
                    descriptor,
                    name,
                    allowed_pth_values,
                    unsafe,
                )
            )
        )
    except BuildBackendError as error:
        unsafe.append(str(error))
        remaining = ()
        untrusted_pth = ()
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
    return _purge_result(
        removed=tuple(sorted(removed)),
        remaining=remaining,
        untrusted_pth=untrusted_pth,
        unsafe=tuple(sorted(set(unsafe))),
    )


def _is_allowed_inert_pth(
    parent_fd: int,
    name: str,
    allowed_values: frozenset[str],
    unsafe: list[str],
) -> bool:
    if not allowed_values:
        return False
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(name, flags, dir_fd=parent_fd)
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                unsafe.append(f"editable .pth is not a private regular file: {name}")
                return False
            if metadata.st_size > 4096:
                unsafe.append(f"editable .pth exceeds the audit size limit: {name}")
                return False
            payload = stream.read()
    except OSError as error:
        unsafe.append(
            f"cannot read editable .pth without following links {name}: {error}"
        )
        return False
    try:
        text = payload.decode("utf-8")
    except UnicodeError:
        unsafe.append(f"editable .pth is not UTF-8: {name}")
        return False
    return any(text in {value + "\n", value + "\r\n"} for value in allowed_values)


def _is_build_backend_trace(name: str) -> bool:
    folded = name.casefold()
    return (
        folded in _FIXED_BUILD_BACKEND_TRACES
        or _SETUPTOOLS_DIST_INFO_PATTERN.fullmatch(name) is not None
        or _EASY_INSTALL_PATTERN.fullmatch(name) is not None
    )


def _require_secure_dir_fd_capabilities() -> None:
    missing: list[str] = []
    if not hasattr(os, "O_DIRECTORY"):
        missing.append("O_DIRECTORY")
    if not hasattr(os, "O_NOFOLLOW"):
        missing.append("O_NOFOLLOW")

    supports_dir_fd = getattr(os, "supports_dir_fd", ())
    for label, operation in (
        ("open(dir_fd)", os.open),
        ("stat(dir_fd)", os.stat),
        ("unlink(dir_fd)", os.unlink),
        ("rmdir(dir_fd)", os.rmdir),
    ):
        if operation not in supports_dir_fd:
            missing.append(label)

    supports_follow_symlinks = getattr(os, "supports_follow_symlinks", ())
    if os.stat not in supports_follow_symlinks:
        missing.append("stat(follow_symlinks=False)")

    supports_fd = getattr(os, "supports_fd", ())
    if os.scandir not in supports_fd:
        missing.append("scandir(fd)")

    if missing:
        raise BuildBackendError(
            "platform lacks required secure directory operations: "
            + ", ".join(missing)
        )


def _open_audit_site_packages_chain(
    environment_root: Path,
    audit_temporary_root: Path,
) -> tuple[int, ...]:
    """Anchor the audit root and retain each no-follow descendant descriptor."""
    validate_build_backend_purge_platform()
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

    site_components = (
        ("Lib", "site-packages")
        if os.name == "nt"
        else (
            "lib",
            f"python{sys.version_info.major}.{sys.version_info.minor}",
            "site-packages",
        )
    )
    components = relative_environment.parts + site_components
    descriptors: list[int] = []
    try:
        descriptors.append(_open_directory_no_follow(audit_root))
        for component in components:
            if (
                not component
                or component in {".", ".."}
                or Path(component).name != component
            ):
                raise BuildBackendError(
                    f"unsafe audit venv directory component: {component!r}"
                )
            descriptors.append(
                _open_directory_no_follow(
                    Path(component),
                    dir_fd=descriptors[-1],
                )
            )
    except (BuildBackendError, OSError, TypeError):
        for descriptor in reversed(descriptors):
            os.close(descriptor)
        raise
    return tuple(descriptors)


def _open_directory_no_follow(path: Path, *, dir_fd: int | None = None) -> int:
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise BuildBackendError(
            "platform lacks required no-follow directory operations"
        )
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, dir_fd=dir_fd)
    except (OSError, TypeError) as error:
        raise BuildBackendError(
            f"cannot open directory without following links {path}: {error}"
        ) from error
    metadata = os.fstat(descriptor)
    if not stat.S_ISDIR(metadata.st_mode):
        os.close(descriptor)
        raise BuildBackendError(f"not a directory after no-follow open: {path}")
    return descriptor


def _directory_names_from_fd(
    descriptor: int,
    label: str,
    unsafe: list[str],
) -> tuple[str, ...]:
    try:
        with os.scandir(descriptor) as iterator:
            return tuple(sorted(entry.name for entry in iterator))
    except (OSError, TypeError) as error:
        unsafe.append(f"cannot scan {label} without following links: {error}")
        return ()


def _remove_entry_at(
    parent_fd: int,
    name: str,
    label: str,
    unsafe: list[str],
) -> bool:
    if not name or name in {".", ".."} or "/" in name or "\\" in name:
        unsafe.append(f"refused unsafe purge entry name: {label}")
        return False
    try:
        metadata = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return True
    except OSError as error:
        unsafe.append(f"cannot lstat purge entry {label}: {error}")
        return False
    if not stat.S_ISDIR(metadata.st_mode):
        try:
            os.unlink(name, dir_fd=parent_fd)
            return True
        except OSError as error:
            unsafe.append(f"cannot unlink purge entry {label}: {error}")
            return False

    child_fd: int | None = None
    try:
        child_fd = _open_directory_no_follow(Path(name), dir_fd=parent_fd)
        children = _directory_names_from_fd(child_fd, label, unsafe)
        children_removed = all(
            _remove_entry_at(child_fd, child, f"{label}/{child}", unsafe)
            for child in children
        )
    except BuildBackendError as error:
        unsafe.append(str(error))
        children_removed = False
    finally:
        if child_fd is not None:
            os.close(child_fd)
    if not children_removed:
        return False
    try:
        os.rmdir(name, dir_fd=parent_fd)
        return True
    except OSError as error:
        unsafe.append(f"cannot remove purge directory {label}: {error}")
        return False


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


def _snapshot_known_path(
    path: Path,
    site_packages: Path,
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
    is_bytecode_cache = path.name == "__pycache__"
    if is_bytecode_cache:
        unsafe.append(f"build-backend bytecode cache is forbidden: {relative}")
    if stat.S_ISLNK(metadata.st_mode):
        unsafe.append(f"symbolic link in build-backend tree: {relative}")
        return
    if stat.S_ISREG(metadata.st_mode):
        if path.suffix == ".pyc":
            if metadata.st_nlink != 1:
                unsafe.append(f"hard-linked build-backend bytecode: {relative}")
            else:
                unsafe.append(f"build-backend bytecode is forbidden: {relative}")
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
            files,
            unsafe,
        )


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


def _purge_result(
    *,
    removed: tuple[str, ...] = (),
    remaining: tuple[str, ...] = (),
    untrusted_pth: tuple[str, ...] = (),
    unsafe: tuple[str, ...] = (),
) -> BuildBackendPurgeResult:
    valid = not remaining and not untrusted_pth and not unsafe
    details: list[str] = []
    if removed:
        details.append("removed=" + ", ".join(removed))
    if remaining:
        details.append("remaining=" + ", ".join(remaining))
    if untrusted_pth:
        details.append("untrusted-pth=" + ", ".join(untrusted_pth))
    if unsafe:
        details.append("unsafe=" + ", ".join(unsafe))
    return BuildBackendPurgeResult(
        valid=valid,
        message=(
            "pre-existing build-backend traces purged"
            + ("; " + "; ".join(details) if details else "")
            if valid
            else "build-backend trace purge failed; " + "; ".join(details)
        ),
        removed=removed,
        remaining=remaining,
        untrusted_pth=untrusted_pth,
        unsafe=unsafe,
    )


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
