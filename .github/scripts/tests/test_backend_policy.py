import json
import sys
from pathlib import Path

import pytest

import audit_assets
from auditlib.backend_policy import (
    AUDIT_CONTROLLER_CODE,
    BackendProbeDefinition,
    BackendProbePolicyError,
    UnsupportedBackendDefinition,
    load_policy_document,
    validate_backend_policy,
)
from auditlib.discovery import HarnessAsset, discover_harnesses
from auditlib.execution import (
    MAX_OUTPUT_BYTES,
    ExecutionPolicy,
    run_checked,
)
from auditlib.models import Status


REPO_ROOT = Path(__file__).parents[3]
POLICY_PATH = REPO_ROOT / ".github" / "scripts" / "audit-policy.json"


def _probe_entry(
    executable: str,
    *,
    probe_kind: str = "executable_available",
    read_only: object = True,
    timeout_seconds: object = 2,
    max_output_bytes: object = MAX_OUTPUT_BYTES,
    redact_output: object = True,
) -> dict[str, object]:
    return {
        "probe_kind": probe_kind,
        "executable": executable,
        "read_only": read_only,
        "timeout_seconds": timeout_seconds,
        "max_output_bytes": max_output_bytes,
        "redact_output": redact_output,
    }


def _unsupported_entry() -> dict[str, object]:
    return {
        "unsupported_reason": {
            "code": "authenticated-remote-service",
            "message": (
                "The only backend requires authenticated remote network access, "
                "which audit probes prohibit."
            ),
            "requirements": [
                {"kind": "service", "name": "Example API"},
                {"kind": "environment", "name": "EXAMPLE_API_TOKEN"},
                {"kind": "network", "name": "remote HTTPS"},
            ],
        }
    }


def _validated_single(entry: dict[str, object]):
    return validate_backend_policy(
        {"backend_probes": {"harness:demo": entry}},
        ("harness:demo",),
    ).entry_for("harness:demo")


def _write_executable(path: Path, body: str) -> None:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(0o755)


def _harness_asset(tmp_path: Path) -> HarnessAsset:
    harness = tmp_path / "demo" / "agent-harness"
    package = harness / "cli_anything" / "demo"
    package.mkdir(parents=True)
    (package / "demo_cli.py").write_text("def status():\n    return 'ok'\n")
    return HarnessAsset(
        "harness:demo",
        "harness",
        str(harness),
        "repository",
        package_name="demo",
    )


def _run_definition(
    definition: BackendProbeDefinition,
    *,
    path: str,
):
    probe = definition.to_probe_spec()
    execution_policy = ExecutionPolicy.unisolated(
        selected_asset_ids=(definition.asset_id,),
        allowed_probes=(probe,),
    )
    return run_checked(
        probe.argv,
        definition.timeout_seconds,
        {"PATH": path},
        policy=execution_policy,
        probe=probe,
        require_read_only=True,
    )


def test_repository_policy_exactly_covers_discovered_harness_ids():
    document = load_policy_document(POLICY_PATH)
    discovered_ids = tuple(
        asset.asset_id for asset in discover_harnesses(REPO_ROOT)
    )

    policy = validate_backend_policy(document, discovered_ids)

    assert set(policy.asset_ids) == set(discovered_ids)
    assert len(policy.asset_ids) == len(set(discovered_ids))
    assert any(
        isinstance(policy.entry_for(asset_id), BackendProbeDefinition)
        for asset_id in policy.asset_ids
    )


def test_unrealinsights_uses_explicit_unsupported_prerequisites():
    document = load_policy_document(POLICY_PATH)
    discovered_ids = tuple(
        asset.asset_id for asset in discover_harnesses(REPO_ROOT)
    )
    definition = validate_backend_policy(document, discovered_ids).entry_for(
        "harness:unrealinsights"
    )

    assert isinstance(definition, UnsupportedBackendDefinition)
    assert definition.unsupported_reason.code == "platform-specific-installation"
    assert {
        (requirement.kind, requirement.name)
        for requirement in definition.unsupported_reason.requirements
    } >= {
        ("environment", "UNREALINSIGHTS_EXE"),
        ("path", "Unreal Engine root"),
    }


@pytest.mark.parametrize(
    ("entries", "known_ids", "fragment"),
    [
        (
            {"harness:a": _probe_entry("tool-a")},
            ("harness:a", "harness:b"),
            "missing entries: harness:b",
        ),
        (
            {
                "harness:a": _probe_entry("tool-a"),
                "harness:extra": _probe_entry("tool-extra"),
            },
            ("harness:a",),
            "unknown entries: harness:extra",
        ),
    ],
)
def test_policy_rejects_missing_and_unknown_asset_coverage(
    entries, known_ids, fragment
):
    with pytest.raises(BackendProbePolicyError, match=fragment):
        validate_backend_policy({"backend_probes": entries}, known_ids)


def test_policy_loader_rejects_duplicate_harness_entries(tmp_path):
    path = tmp_path / "policy.json"
    entry = json.dumps(_probe_entry("demo-tool"))
    path.write_text(
        "{\"backend_probes\":{"
        f"\"harness:demo\":{entry},"
        f"\"harness:demo\":{entry}"
        "}}",
        encoding="utf-8",
    )

    with pytest.raises(
        BackendProbePolicyError,
        match="duplicate JSON object key: harness:demo",
    ):
        load_policy_document(path)


@pytest.mark.parametrize(
    ("changes", "fragment"),
    [
        ({"argv": ["sh", "-c", "touch /tmp/pwned"]}, "unsupported fields: argv"),
        ({"probe_kind": "shell"}, "unsupported probe_kind"),
        ({"executable": "tool --version"}, "invalid executable"),
        ({"read_only": False}, "read_only must be true"),
        ({"read_only": "true"}, "read_only must be true"),
        ({"timeout_seconds": 0}, "timeout_seconds"),
        ({"timeout_seconds": 31}, "timeout_seconds"),
        ({"timeout_seconds": "2"}, "timeout_seconds"),
        ({"max_output_bytes": 64}, "max_output_bytes"),
        ({"max_output_bytes": True}, "max_output_bytes"),
        ({"redact_output": False}, "redact_output must be true"),
        ({"required_environment": ["SECRET"]}, "unsupported fields"),
    ],
)
def test_probe_schema_rejects_malicious_or_unbounded_policy(changes, fragment):
    entry = _probe_entry("demo-tool")
    entry.update(changes)

    with pytest.raises(BackendProbePolicyError, match=fragment):
        _validated_single(entry)


@pytest.mark.parametrize(
    ("reason_changes", "fragment"),
    [
        ({"code": "invented"}, "unsupported reason code"),
        ({"requirements": []}, "requirements must not be empty"),
        (
            {"requirements": [{"kind": "credential-value", "name": "secret"}]},
            "unsupported requirement kind",
        ),
        (
            {"requirements": [{"kind": "environment", "name": "NOT VALID"}]},
            "invalid environment requirement",
        ),
        ({"extra": "field"}, "unsupported fields: extra"),
    ],
)
def test_unsupported_schema_requires_structured_allowlisted_blockers(
    reason_changes, fragment
):
    entry = _unsupported_entry()
    reason = entry["unsupported_reason"]
    assert isinstance(reason, dict)
    reason.update(reason_changes)

    with pytest.raises(BackendProbePolicyError, match=fragment):
        _validated_single(entry)


def test_available_executable_passes_without_invoking_target(tmp_path):
    marker = tmp_path / "target-was-invoked"
    executable = tmp_path / "demo-tool"
    _write_executable(
        executable,
        "from pathlib import Path; "
        f"Path({str(marker)!r}).touch()",
    )
    definition = _validated_single(_probe_entry(executable.name))
    assert isinstance(definition, BackendProbeDefinition)

    result = _run_definition(definition, path=str(tmp_path))

    assert result.status is Status.PASS
    assert result.started is True
    assert result.command == definition.to_probe_spec().argv
    assert result.command[0] == sys.executable
    assert result.command[1:3] == ("-I", "-c")
    assert result.command[3] == AUDIT_CONTROLLER_CODE
    assert result.command[4] == executable.name
    assert not marker.exists()


def test_audit_controller_python_cannot_be_overridden():
    definition = _validated_single(_probe_entry("demo-tool"))
    assert isinstance(definition, BackendProbeDefinition)

    with pytest.raises(TypeError):
        definition.to_probe_spec("caller-controlled-python")


def test_missing_executable_is_structured_blocked(tmp_path):
    definition = _validated_single(_probe_entry("missing-demo-tool"))
    assert isinstance(definition, BackendProbeDefinition)

    result = _run_definition(definition, path=str(tmp_path))

    assert result.status is Status.BLOCKED
    assert result.started is False
    assert result.command[-1] == "missing-demo-tool"
    assert "executables not available: missing-demo-tool" in result.message


def test_executable_version_probe_kind_is_rejected():
    with pytest.raises(BackendProbePolicyError, match="unsupported probe_kind"):
        _validated_single(
            _probe_entry("safe-version-tool", probe_kind="executable_version")
        )


def test_main_blocks_selected_probe_when_policy_has_missing_and_extra_entries(
    tmp_path, monkeypatch
):
    document = load_policy_document(POLICY_PATH)
    entries = document["backend_probes"]
    assert isinstance(entries, dict)
    replacement = entries.pop("harness:3MF")
    entries["harness:ghost"] = replacement
    policy_path = tmp_path / "audit-policy.json"
    policy_path.write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setattr(audit_assets, "POLICY_PATH", policy_path)
    codex_home = tmp_path / "codex"
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"

    audit_assets.main(
        [
            "--repo-root",
            str(REPO_ROOT),
            "--codex-home",
            str(codex_home),
            "--mode",
            "backend",
            "--select",
            "harness:QGIS",
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(tmp_path / "audit.md"),
        ]
    )

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    availability = next(
        check for check in checks if check["check_id"] == "backend-availability"
    )
    assert availability["status"] == "BLOCKED"
    assert availability["command"] == []
    assert "missing entries: harness:3MF" in availability["message"]
    assert "unknown entries: harness:ghost" in availability["message"]


def test_main_blocks_selected_probe_for_malformed_unselected_entry(
    tmp_path, monkeypatch
):
    document = load_policy_document(POLICY_PATH)
    entries = document["backend_probes"]
    assert isinstance(entries, dict)
    entries["harness:3MF"] = {"probe_kind": "executable_available"}
    policy_path = tmp_path / "audit-policy.json"
    policy_path.write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setattr(audit_assets, "POLICY_PATH", policy_path)
    codex_home = tmp_path / "codex"
    codex_home.mkdir()
    json_out = tmp_path / "audit.json"

    audit_assets.main(
        [
            "--repo-root",
            str(REPO_ROOT),
            "--codex-home",
            str(codex_home),
            "--mode",
            "backend",
            "--select",
            "harness:QGIS",
            "--allow-unisolated-execution",
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(tmp_path / "audit.md"),
        ]
    )

    checks = json.loads(json_out.read_text(encoding="utf-8"))["checks"]
    availability = next(
        check for check in checks if check["check_id"] == "backend-availability"
    )
    assert availability["status"] == "BLOCKED"
    assert availability["command"] == []
    assert "harness:3MF is missing fields" in availability["message"]


def test_unsupported_backend_is_an_explicit_nonexecuting_blocker():
    definition = _validated_single(_unsupported_entry())

    assert isinstance(definition, UnsupportedBackendDefinition)
    assert definition.probe is None
    assert definition.blocked_message == (
        "backend probe unsupported by audit policy; "
        "code=authenticated-remote-service; "
        "The only backend requires authenticated remote network access, "
        "which audit probes prohibit.; requirements="
        "service:Example API, environment:EXAMPLE_API_TOKEN, network:remote HTTPS"
    )


def test_repository_probe_argv_has_no_network_credentials_or_target_imports():
    document = load_policy_document(POLICY_PATH)
    harness_ids = tuple(
        asset.asset_id for asset in discover_harnesses(REPO_ROOT)
    )
    policy = validate_backend_policy(document, harness_ids)

    for asset_id in policy.asset_ids:
        definition = policy.entry_for(asset_id)
        if not isinstance(definition, BackendProbeDefinition):
            continue
        probe = definition.to_probe_spec()
        command_text = " ".join(probe.argv).lower()
        assert definition.probe_kind == "executable_available"
        assert probe.argv == (
            sys.executable,
            "-I",
            "-c",
            AUDIT_CONTROLLER_CODE,
            definition.executable,
        )
        assert probe.required_environment == ()
        assert probe.required_applications == ()
        assert probe.required_services == ()
        assert "http" not in command_text
        assert "socket" not in command_text
        assert "urllib" not in command_text
        assert "requests" not in command_text
        assert "cli_anything" not in command_text
        assert (
            asset_id.removeprefix("harness:").lower()
            not in AUDIT_CONTROLLER_CODE.lower()
        )


def test_backend_tier_runs_validated_policy_probe_with_tier_three(
    tmp_path, monkeypatch
):
    marker = tmp_path / "target-was-invoked"
    executable = tmp_path / "demo-tool"
    _write_executable(
        executable,
        "from pathlib import Path; "
        f"Path({str(marker)!r}).touch()",
    )
    monkeypatch.setenv("PATH", str(tmp_path))
    asset = _harness_asset(tmp_path)
    policy = {
        "backend_probes": {
            asset.asset_id: _probe_entry(executable.name),
        },
        "unsafe_actions": [],
    }
    validated_policy = validate_backend_policy(policy, (asset.asset_id,))

    checks = audit_assets._backend_checks(
        (asset,),
        validated_policy,
        120,
        allow_unisolated=True,
    )

    assert [check.status for check in checks] == [Status.PASS, Status.PASS]
    assert [check.tier for check in checks] == [3, 3]
    assert checks[1].command == (
        sys.executable,
        "-I",
        "-c",
        AUDIT_CONTROLLER_CODE,
        executable.name,
    )
    assert checks[1].execution_context == "unisolated/user-trusted"
    assert not marker.exists()


def test_backend_tier_reports_structured_unsupported_blocker(tmp_path):
    asset = _harness_asset(tmp_path)
    policy = {
        "backend_probes": {
            asset.asset_id: _unsupported_entry(),
        },
        "unsafe_actions": [],
    }
    validated_policy = validate_backend_policy(policy, (asset.asset_id,))

    checks = audit_assets._backend_checks(
        (asset,),
        validated_policy,
        120,
        allow_unisolated=True,
    )

    assert [check.status for check in checks] == [Status.PASS, Status.BLOCKED]
    assert [check.tier for check in checks] == [3, 3]
    assert checks[1].command == ()
    assert "code=authenticated-remote-service" in checks[1].message
    assert "environment:EXAMPLE_API_TOKEN" in checks[1].message


def test_readme_documents_safe_backend_mode_boundary():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

    assert "--mode backend" in readme
    assert "--select harness:<software>" in readme
    assert "--allow-unisolated-execution" in readme
    assert "never imports the harness package" in readme
    assert "never opens a network connection" in readme
