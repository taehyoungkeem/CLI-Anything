import hashlib
import os
import sys
from pathlib import Path

import pytest

from auditlib import build_backend
from auditlib.build_backend import (
    BuildBackendError,
    load_build_backend_lock,
    validate_build_backend_wheelhouse,
)


OFFICIAL_SHA256 = "29b23c360f22f414dc7336bb39178cc7bcbf6021ed2733cde173f09dba19abb3"


def _lock(path: Path, digest: str) -> Path:
    path.write_text(
        f"setuptools==83.0.0 --hash=sha256:{digest}\n",
        encoding="utf-8",
    )
    return path


def test_repository_lock_pins_exact_official_setuptools_wheel():
    lock_path = Path(__file__).parents[1] / "requirements-build-backend.txt"

    lock = load_build_backend_lock(lock_path)

    assert lock.name == "setuptools"
    assert lock.version == "83.0.0"
    assert lock.filename == "setuptools-83.0.0-py3-none-any.whl"
    assert lock.sha256 == OFFICIAL_SHA256


def test_wheelhouse_validation_returns_exact_hash_locked_wheel(tmp_path):
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    wheel = wheelhouse / "setuptools-83.0.0-py3-none-any.whl"
    wheel.write_bytes(b"fixture wheel")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()

    provision = validate_build_backend_wheelhouse(
        wheelhouse,
        _lock(tmp_path / "lock.txt", digest),
    )

    assert provision.wheel_path == wheel
    assert provision.lock.sha256 == digest


@pytest.mark.parametrize(
    "content",
    (
        "setuptools>=83.0.0\n",
        "setuptools==83.0.0\n",
        "setuptools==83.0.0 --hash=sha256:abc\n",
        (
            "setuptools==83.0.0 --hash=sha256:"
            + "0" * 64
            + "\nwheel==1.0 --hash=sha256:"
            + "1" * 64
            + "\n"
        ),
    ),
)
def test_build_backend_lock_rejects_unpinned_or_ambiguous_content(
    tmp_path, content
):
    lock_path = tmp_path / "lock.txt"
    lock_path.write_text(content, encoding="utf-8")

    with pytest.raises(BuildBackendError):
        load_build_backend_lock(lock_path)


def test_wheelhouse_validation_rejects_symlinked_wheel(tmp_path):
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    outside = tmp_path / "outside.whl"
    outside.write_bytes(b"fixture wheel")
    wheel = wheelhouse / "setuptools-83.0.0-py3-none-any.whl"
    wheel.symlink_to(outside)
    digest = hashlib.sha256(outside.read_bytes()).hexdigest()

    with pytest.raises(BuildBackendError, match="must not be a symlink"):
        validate_build_backend_wheelhouse(
            wheelhouse,
            _lock(tmp_path / "lock.txt", digest),
        )


def test_wheelhouse_validation_pins_canonical_path_across_symlink_retarget(
    tmp_path,
):
    first_parent = tmp_path / "first"
    second_parent = tmp_path / "second"
    first_wheelhouse = first_parent / "wheels"
    second_wheelhouse = second_parent / "wheels"
    first_wheelhouse.mkdir(parents=True)
    second_wheelhouse.mkdir(parents=True)
    filename = "setuptools-83.0.0-py3-none-any.whl"
    first_wheel = first_wheelhouse / filename
    first_wheel.write_bytes(b"trusted locked wheel")
    (second_wheelhouse / filename).write_bytes(b"retargeted wheel")
    digest = hashlib.sha256(first_wheel.read_bytes()).hexdigest()
    alias = tmp_path / "current"
    alias.symlink_to(first_parent, target_is_directory=True)

    provision = validate_build_backend_wheelhouse(
        alias / "wheels",
        _lock(tmp_path / "lock.txt", digest),
    )
    alias.unlink()
    alias.symlink_to(second_parent, target_is_directory=True)

    assert provision.wheelhouse == first_wheelhouse.resolve(strict=True)
    assert provision.wheel_path == first_wheel.resolve(strict=True)
    assert provision.wheel_path.read_bytes() == b"trusted locked wheel"


def test_purge_fails_before_mutation_without_secure_dir_fd_support(
    tmp_path, monkeypatch
):
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    wheel = wheelhouse / "setuptools-83.0.0-py3-none-any.whl"
    wheel.write_bytes(b"fixture wheel")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    provision = validate_build_backend_wheelhouse(
        wheelhouse,
        _lock(tmp_path / "lock.txt", digest),
    )
    audit_root = tmp_path / "audit"
    environment_root = audit_root / "venv"
    site_packages = (
        environment_root / "Lib" / "site-packages"
        if os.name == "nt"
        else environment_root
        / "lib"
        / f"python{sys.version_info.major}.{sys.version_info.minor}"
        / "site-packages"
    )
    site_packages.mkdir(parents=True)
    inherited_trace = site_packages / "distutils-precedence.pth"
    inherited_trace.write_text("INERT_PTH_PLACEHOLDER\n", encoding="utf-8")
    monkeypatch.setattr(build_backend.os, "supports_dir_fd", frozenset())

    result = build_backend.purge_build_backend_install_target(
        provision,
        environment_root,
        audit_root,
    )

    assert result.valid is False
    assert "platform lacks required secure directory operations" in result.message
    assert inherited_trace.read_text(encoding="utf-8") == (
        "INERT_PTH_PLACEHOLDER\n"
    )


def test_post_editable_purge_preserves_only_exact_allowed_inert_pth(tmp_path):
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    wheel = wheelhouse / "setuptools-83.0.0-py3-none-any.whl"
    wheel.write_bytes(b"fixture wheel")
    provision = validate_build_backend_wheelhouse(
        wheelhouse,
        _lock(tmp_path / "lock.txt", hashlib.sha256(wheel.read_bytes()).hexdigest()),
    )
    audit_root = tmp_path / "audit"
    environment_root = audit_root / "venv"
    site_packages = (
        environment_root / "Lib" / "site-packages"
        if os.name == "nt"
        else environment_root
        / "lib"
        / f"python{sys.version_info.major}.{sys.version_info.minor}"
        / "site-packages"
    )
    site_packages.mkdir(parents=True)
    (site_packages / "setuptools").mkdir()
    editable_root = tmp_path / "demo" / "agent-harness"
    editable_root.mkdir(parents=True)
    editable_pth = site_packages / "__editable__.cli_anything_demo-0.1.0.pth"
    editable_pth.write_text(str(editable_root.resolve()) + "\n", encoding="utf-8")

    result = build_backend.purge_build_backend_install_target(
        provision,
        environment_root,
        audit_root,
        allowed_pth_targets=(editable_root,),
    )

    assert result.valid is True
    assert not (site_packages / "setuptools").exists()
    assert editable_pth.read_text(encoding="utf-8") == (
        str(editable_root.resolve()) + "\n"
    )

    editable_pth.write_text(
        str(editable_root.resolve()) + "\nimport os\n",
        encoding="utf-8",
    )
    rejected = build_backend.purge_build_backend_install_target(
        provision,
        environment_root,
        audit_root,
        allowed_pth_targets=(editable_root,),
    )

    assert rejected.valid is False
    assert rejected.untrusted_pth == (editable_pth.name,)

    injected_root = tmp_path / "demo\nimport os"
    injected_root.mkdir()
    editable_pth.write_text(
        str(injected_root.resolve()) + "\n",
        encoding="utf-8",
    )
    injected = build_backend.purge_build_backend_install_target(
        provision,
        environment_root,
        audit_root,
        allowed_pth_targets=(injected_root,),
    )

    assert injected.valid is False
    assert "line break" in injected.message
