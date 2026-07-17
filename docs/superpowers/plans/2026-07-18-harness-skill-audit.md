# Harness and Skill Audit Phase 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a reusable, profile-aware audit pipeline; align the CLI-Anything checkout with current upstream; repair the confirmed cross-cutting skill and packaging defects; and produce a complete baseline for all 84 active skills, 67 local harnesses, and 70 repo-root skills.

**Architecture:** A small Python `auditlib` package separates discovery, validation, safe execution, and reporting. The entry script emits stable JSON and Markdown, evaluates portable Agent Skills rules separately from provider-specific runtime rules, and infers harness requirements from declared behavior instead of forcing editor-specific files onto every API or service harness. Confirmed repository-wide defects are repaired through shared tests and source-first synchronization.

**Tech Stack:** Python 3.12, PyYAML 6.0.3, pytest 9.1.1, Click metadata parsed with Python AST, Git worktrees, GitHub Actions, Agent Skills specification, CLI-Anything HARNESS.md.

## Global Constraints

- Python support floor remains exactly `>=3.10` for harness packages.
- Never edit `.system` skills or files under `~/.codex/plugins/cache` in place.
- Modify only user-owned personal skills and the CLI-Anything worktree.
- Use `PASS`, `FAIL`, `BLOCKED`, and `NOT_APPLICABLE`; a missing backend is never `PASS`.
- Standard portability findings for managed provider extensions are advisory unless the owning runtime profile also fails.
- Never execute examples that send, publish, delete, deploy, purchase, or mutate remote production state.
- Develop every production behavior through a witnessed failing test, minimum implementation, and fresh passing run.
- Keep baseline and final user-facing reports under `/Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/outputs`.

---

## File Map

- `.github/scripts/audit_assets.py`: command-line entry point and aggregate exit behavior.
- `.github/scripts/auditlib/models.py`: immutable inventory and check result types.
- `.github/scripts/auditlib/discovery.py`: skill and harness discovery without importing target code.
- `.github/scripts/auditlib/validation.py`: profile-aware skill and context-aware harness checks.
- `.github/scripts/auditlib/execution.py`: time-bounded, redacted subprocess checks.
- `.github/scripts/auditlib/reporting.py`: deterministic JSON and Markdown rendering.
- `.github/scripts/audit-policy.json`: provider extensions, required profiles, and safe execution policy.
- `.github/scripts/requirements-audit.txt`: audit-only Python dependencies.
- `.github/scripts/tests/test_audit_models.py`: result semantics and deterministic serialization.
- `.github/scripts/tests/test_audit_discovery.py`: fixture-based discovery and ownership tests.
- `.github/scripts/tests/test_audit_validation.py`: standard/provider skill profiles and harness applicability.
- `.github/scripts/tests/test_audit_execution.py`: timeout, redaction, block classification, and safe command tests.
- `.github/workflows/audit-assets.yml`: static audit CI and report artifact upload.
- `skill_generation/tests/test_skill_path.py`: sandbox-safe ReplSkin path tests and repository integration assertions.
- `.github/scripts/sync_root_skills.py`: source-first synchronization of SKILL.md plus referenced skill resources.
- `.github/scripts/validate_root_skills.py`: direction-safe validation for SKILL.md and referenced resources.

---

### Task 1: Create an isolated current-main implementation worktree

**Files:**
- Preserve: `docs/superpowers/specs/2026-07-17-harness-skill-audit-design.md`
- Create in worktree: `docs/superpowers/plans/2026-07-18-harness-skill-audit.md`

**Interfaces:**
- Consumes: upstream `origin/main` and design commits `1060ed7`, `f598b7a`.
- Produces: branch `codex/harness-skill-audit` at `/Users/taehyoungkeem/Documents/Codex/2026-07-18/worktrees/harness-skill-audit`.

- [ ] **Step 1: Verify the source checkout and remote commit**

Run:

```bash
git -C /Users/taehyoungkeem/Documents/Codex/2026-07-11/git/work/CLI-Anything-v0.4.0 status --short
git -C /Users/taehyoungkeem/Documents/Codex/2026-07-11/git/work/CLI-Anything-v0.4.0 ls-remote origin refs/heads/main
```

Expected: no uncommitted source changes; remote `main` resolves to the current upstream commit.

- [ ] **Step 2: Create the branch and worktree from current upstream main**

Run:

```bash
git -C /Users/taehyoungkeem/Documents/Codex/2026-07-11/git/work/CLI-Anything-v0.4.0 fetch origin main:refs/remotes/origin/main
git -C /Users/taehyoungkeem/Documents/Codex/2026-07-11/git/work/CLI-Anything-v0.4.0 worktree add /Users/taehyoungkeem/Documents/Codex/2026-07-18/worktrees/harness-skill-audit -b codex/harness-skill-audit origin/main
```

Expected: the new worktree is attached to `codex/harness-skill-audit`.

- [ ] **Step 3: Bring the approved design history onto the branch**

Run:

```bash
git -C /Users/taehyoungkeem/Documents/Codex/2026-07-18/worktrees/harness-skill-audit cherry-pick 1060ed7 f598b7a
```

Expected: both documentation commits apply without source conflicts.

- [ ] **Step 4: Verify the isolated baseline**

Run:

```bash
git -C /Users/taehyoungkeem/Documents/Codex/2026-07-18/worktrees/harness-skill-audit status --short
git -C /Users/taehyoungkeem/Documents/Codex/2026-07-18/worktrees/harness-skill-audit log -3 --oneline
```

Expected: clean worktree; the two design commits sit above current upstream main.

---

### Task 2: Make the existing ReplSkin tests sandbox-safe

**Files:**
- Modify: `skill_generation/tests/test_skill_path.py`
- Test: `skill_generation/tests/test_skill_path.py`

**Interfaces:**
- Consumes: `ReplSkin(software, version, history_file, skill_path)`.
- Produces: `_make_skin(repl_skin, tmp_path, **kwargs)` that isolates persistent history from the real home directory.

- [ ] **Step 1: Reproduce the confirmed failure**

Run:

```bash
/Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python -m pytest skill_generation/tests/test_skill_path.py::TestSkillPathAutoDetect::test_auto_detects_skill_path -vv --tb=short -p no:cacheprovider
```

Expected: `PermissionError` while creating `/Users/taehyoungkeem/.cli-anything-demo`.

- [ ] **Step 2: Add the isolated constructor helper and a default-path assertion**

Add beside `_load_repl_skin`:

```python
def _make_skin(repl_skin, tmp_path: Path, **kwargs):
    """Construct ReplSkin without writing persistent history to the real home."""
    kwargs.setdefault("history_file", str(tmp_path / "history"))
    return repl_skin("demo", version="1.0.0", **kwargs)
```

Replace the seven direct `ReplSkin("demo", version="1.0.0", ...)` calls with `_make_skin(ReplSkin, tmp_path, ...)` and add:

```python
def test_explicit_history_file_is_preserved(self, tmp_path):
    utils = _build_package_tree(tmp_path)
    ReplSkin = _load_repl_skin(utils)

    skin = _make_skin(ReplSkin, tmp_path)

    assert skin.history_file == str(tmp_path / "history")
```

- [ ] **Step 3: Run the focused path tests**

Run:

```bash
/Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python -m pytest skill_generation/tests/test_skill_path.py -q -p no:cacheprovider
```

Expected: 80 tests pass with no real-home write.

- [ ] **Step 4: Commit the test isolation fix**

```bash
git add skill_generation/tests/test_skill_path.py
git commit -m "test: isolate repl history from user home"
```

---

### Task 3: Implement the audit result model and deterministic reporting

**Files:**
- Create: `.github/scripts/auditlib/__init__.py`
- Create: `.github/scripts/auditlib/models.py`
- Create: `.github/scripts/auditlib/reporting.py`
- Create: `.github/scripts/tests/test_audit_models.py`

**Interfaces:**
- Produces: `Status`, `Severity`, `Asset`, `CheckResult`, `AuditReport`, `render_json()`, and `render_markdown()`.
- Consumes: no target code; accepts plain dataclass records only.

- [ ] **Step 1: Write failing result semantics tests**

Create `.github/scripts/tests/test_audit_models.py`:

```python
from auditlib.models import Asset, AuditReport, CheckResult, Severity, Status
from auditlib.reporting import render_json, render_markdown


def test_required_failure_sets_nonzero_exit_code():
    report = AuditReport(
        assets=[Asset("skill:a", "skill", "/tmp/a", "personal")],
        checks=[CheckResult("skill:a", "schema", "agent-skills-standard", Status.FAIL, Severity.ERROR, True, "bad")],
    )
    assert report.exit_code == 1


def test_advisory_portability_failure_does_not_fail_runtime_audit():
    report = AuditReport(
        assets=[Asset("skill:a", "skill", "/tmp/a", "plugin-managed")],
        checks=[CheckResult("skill:a", "schema", "agent-skills-standard", Status.FAIL, Severity.WARNING, False, "provider field")],
    )
    assert report.exit_code == 0


def test_blocked_is_never_rendered_as_pass():
    report = AuditReport(
        assets=[Asset("harness:a", "harness", "/tmp/a", "repository")],
        checks=[CheckResult("harness:a", "backend", "runtime", Status.BLOCKED, Severity.WARNING, True, "backend absent")],
    )
    assert '"status": "BLOCKED"' in render_json(report)
    assert "BLOCKED" in render_markdown(report)


def test_json_is_stable_regardless_of_input_order():
    a = Asset("skill:a", "skill", "/tmp/a", "personal")
    b = Asset("skill:b", "skill", "/tmp/b", "personal")
    assert render_json(AuditReport([b, a], [])) == render_json(AuditReport([a, b], []))
```

- [ ] **Step 2: Run the tests and verify RED**

Run:

```bash
PYTHONPATH=.github/scripts /Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python -m pytest .github/scripts/tests/test_audit_models.py -q -p no:cacheprovider
```

Expected: import failure because `auditlib` does not exist.

- [ ] **Step 3: Implement the minimum immutable model**

Create `.github/scripts/auditlib/models.py` with string enums, frozen dataclasses, sorted `to_dict()` output, and this aggregate rule:

```python
@property
def exit_code(self) -> int:
    return int(any(
        check.required
        and check.severity is Severity.ERROR
        and check.status is Status.FAIL
        for check in self.checks
    ))
```

Create `.github/scripts/auditlib/reporting.py` so JSON uses `json.dumps(..., indent=2, sort_keys=True)` and Markdown groups counts by owner, kind, status, and profile while listing every required failure and blocker.

- [ ] **Step 4: Run and verify GREEN**

Run the command from Step 2.

Expected: 4 tests pass.

- [ ] **Step 5: Commit the result model**

```bash
git add .github/scripts/auditlib .github/scripts/tests/test_audit_models.py
git commit -m "feat: add deterministic audit result model"
```

---

### Task 4: Discover skills and harnesses without importing them

**Files:**
- Create: `.github/scripts/auditlib/discovery.py`
- Create: `.github/scripts/tests/test_audit_discovery.py`

**Interfaces:**
- Produces: `discover_skills(roots)`, `discover_harnesses(repo_root)`, `hash_tree(path)`, and `SkillRoot(path, owner, required_profile)`.
- Consumes: filesystem paths only.

- [ ] **Step 1: Write fixture-based failing discovery tests**

Cover these exact behaviors:

```python
def test_discovers_skill_and_records_owner(tmp_path): ...
def test_detects_broken_skill_directory_symlink(tmp_path): ...
def test_discovers_harness_from_agent_harness_setup(tmp_path): ...
def test_harness_package_name_comes_from_cli_anything_subpackage(tmp_path): ...
def test_tree_hash_changes_when_resource_changes(tmp_path): ...
def test_discovery_does_not_import_target_python(tmp_path): ...
```

The last fixture writes a package `__init__.py` that raises `RuntimeError`; discovery must still succeed.

- [ ] **Step 2: Run and verify RED**

```bash
PYTHONPATH=.github/scripts /Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python -m pytest .github/scripts/tests/test_audit_discovery.py -q -p no:cacheprovider
```

Expected: import failure for `auditlib.discovery`.

- [ ] **Step 3: Implement filesystem-only discovery**

Use `Path.rglob("SKILL.md")`, `Path.glob("*/agent-harness/setup.py")`, `Path.resolve(strict=False)`, and SHA-256 over relative filename plus bytes. Stable IDs are `skill:<frontmatter-name-or-folder>` and `harness:<software-directory>`; duplicate IDs remain separate assets and are flagged later.

- [ ] **Step 4: Run and verify GREEN**

Run the Step 2 command.

Expected: all discovery tests pass.

- [ ] **Step 5: Commit discovery**

```bash
git add .github/scripts/auditlib/discovery.py .github/scripts/tests/test_audit_discovery.py
git commit -m "feat: discover skills and harnesses without imports"
```

---

### Task 5: Add profile-aware skill validation and contextual harness checks

**Files:**
- Create: `.github/scripts/auditlib/validation.py`
- Create: `.github/scripts/audit-policy.json`
- Create: `.github/scripts/requirements-audit.txt`
- Create: `.github/scripts/tests/test_audit_validation.py`

**Interfaces:**
- Produces: `validate_skill(asset, policy)`, `infer_harness_capabilities(asset)`, and `validate_harness(asset, capabilities)`.
- Consumes: YAML metadata, Python AST, setup.py text, test and documentation paths; never imports a harness.

- [ ] **Step 1: Write failing profile tests**

Use temporary skills to assert:

```python
def test_standard_allows_compatibility_and_string_metadata(tmp_path): ...
def test_standard_rejects_top_level_version(tmp_path): ...
def test_provider_extension_is_runtime_pass_and_portability_advisory(tmp_path): ...
def test_name_must_match_root_skill_directory(tmp_path): ...
def test_packaged_mirror_uses_expected_canonical_name_instead_of_skills_directory(tmp_path): ...
def test_more_than_500_lines_is_a_progressive_disclosure_warning(tmp_path): ...
```

Use policy entries:

```json
{
  "provider_extensions": {
    "figma": ["disable-model-invocation"],
    "vito-agent-plugins": ["argument-hint"]
  },
  "unsafe_actions": ["send", "publish", "delete", "deploy", "purchase"],
  "timeout_seconds": 120
}
```

- [ ] **Step 2: Write failing contextual harness tests**

```python
def test_api_harness_without_export_module_is_not_applicable(tmp_path): ...
def test_project_flag_requires_project_behavior_evidence(tmp_path): ...
def test_undo_command_requires_session_behavior_evidence(tmp_path): ...
def test_render_command_requires_backend_and_output_test_evidence(tmp_path): ...
def test_namespace_init_is_always_a_pep420_failure(tmp_path): ...
def test_python_floor_below_310_is_a_failure(tmp_path): ...
def test_json_and_default_repl_are_portable_cli_requirements(tmp_path): ...
```

- [ ] **Step 3: Run and verify RED**

```bash
PYTHONPATH=.github/scripts /Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python -m pytest .github/scripts/tests/test_audit_validation.py -q -p no:cacheprovider
```

Expected: import failure for validation functions.

- [ ] **Step 4: Implement skill profiles**

Use `yaml.safe_load`; standard fields are exactly `name`, `description`, `license`, `compatibility`, `metadata`, and `allowed-tools`. Require non-empty `name` and `description`, hyphen-case names up to 64 characters, descriptions up to 1024 characters, compatibility up to 500 characters, string-to-string metadata, and parent-name matching for canonical roots. Emit separate `agent-skills-standard` and owning-runtime results.

- [ ] **Step 5: Implement contextual harness inference**

Parse Click decorators and option declarations with `ast`. Infer `project`, `session`, `render_export`, `json`, and `repl` capabilities from commands/options and corroborating README terms. Missing `core/project.py`, `core/session.py`, or `core/export.py` is `NOT_APPLICABLE` unless the matching capability is declared; observable behavior evidence may live in another focused module.

- [ ] **Step 6: Run and verify GREEN**

Run the Step 3 command.

Expected: all validation tests pass.

- [ ] **Step 7: Commit validation profiles**

```bash
git add .github/scripts/auditlib/validation.py .github/scripts/audit-policy.json .github/scripts/requirements-audit.txt .github/scripts/tests/test_audit_validation.py
git commit -m "feat: add profile-aware asset validation"
```

---

### Task 6: Add safe execution, CLI orchestration, reports, and CI

**Files:**
- Create: `.github/scripts/auditlib/execution.py`
- Create: `.github/scripts/audit_assets.py`
- Create: `.github/scripts/tests/test_audit_execution.py`
- Create: `.github/workflows/audit-assets.yml`

**Interfaces:**
- Produces: `run_checked(command, timeout, env_allowlist)`, `classify_backend()`, and CLI modes `static`, `offline`, `installed`, `backend`.
- Consumes: assets and static results from Tasks 3–5.

- [ ] **Step 1: Write failing execution tests**

```python
def test_timeout_is_reported_as_fail_not_pass(tmp_path): ...
def test_missing_executable_is_blocked(tmp_path): ...
def test_secret_shaped_environment_values_are_redacted(tmp_path): ...
def test_unsafe_action_command_is_refused(tmp_path): ...
def test_success_captures_exit_code_duration_and_bounded_output(tmp_path): ...
```

- [ ] **Step 2: Run and verify RED**

```bash
PYTHONPATH=.github/scripts /Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python -m pytest .github/scripts/tests/test_audit_execution.py -q -p no:cacheprovider
```

Expected: import failure for `auditlib.execution`.

- [ ] **Step 3: Implement the minimum safe executor**

Use `subprocess.run(..., shell=False, capture_output=True, text=True, timeout=...)`, a fixed environment allowlist, 8 KiB stdout/stderr caps, and regex redaction for token/key/password values. `backend` mode runs only an explicitly selected harness after a static safe-action check.

- [ ] **Step 4: Implement the audit CLI**

Required arguments and behavior:

```text
--repo-root PATH
--codex-home PATH
--mode static|offline|installed|backend
--select ASSET_ID        repeatable
--json-out PATH
--markdown-out PATH
```

`static` audits all assets. `offline` adds compilation and unit/offline tests. `installed` adds isolated editable install and forced console-command checks. `backend` requires `--select` and records unavailable apps, services, and credentials as `BLOCKED`.

- [ ] **Step 5: Add CI**

The workflow checks out the repository, uses Python 3.12, installs `.github/scripts/requirements-audit.txt`, runs the complete `.github/scripts/tests` suite, runs static audit, and uploads JSON/Markdown artifacts even when the static audit reports failures.

- [ ] **Step 6: Run focused and aggregate tests**

```bash
PYTHONPATH=.github/scripts /Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python -m pytest .github/scripts/tests/test_audit_execution.py .github/scripts/tests/test_audit_models.py .github/scripts/tests/test_audit_discovery.py .github/scripts/tests/test_audit_validation.py -q -p no:cacheprovider
```

Expected: all audit-tool tests pass.

- [ ] **Step 7: Commit orchestration and CI**

```bash
git add .github/scripts/auditlib/execution.py .github/scripts/audit_assets.py .github/scripts/tests/test_audit_execution.py .github/workflows/audit-assets.yml
git commit -m "feat: run safe tiered asset audits"
```

---

### Task 7: Repair confirmed namespace and Python-floor packaging failures

**Files:**
- Delete: `chromadb/agent-harness/cli_anything/__init__.py`
- Delete: `comfyui/agent-harness/cli_anything/__init__.py`
- Delete: `godot/agent-harness/cli_anything/__init__.py`
- Delete: `intelwatch/agent-harness/cli_anything/__init__.py`
- Delete: `obsidian/agent-harness/cli_anything/__init__.py`
- Delete: `pm2/agent-harness/cli_anything/__init__.py`
- Delete: `seaclip/agent-harness/cli_anything/__init__.py`
- Delete: `videocaptioner/agent-harness/cli_anything/__init__.py`
- Modify: `intelwatch/agent-harness/setup.py`
- Modify: `mubu/agent-harness/setup.py`
- Test: `.github/scripts/tests/test_audit_validation.py`

**Interfaces:**
- Produces: PEP 420-compatible namespace packages and explicit Python `>=3.10` metadata.
- Consumes: `validate_harness()` from Task 5.

- [ ] **Step 1: Add a real-repository regression test**

Parameterize the eight namespace paths and two setup paths; assert each namespace file is absent and each setup declares a parsed floor of at least `(3, 10)`.

- [ ] **Step 2: Run and verify RED**

```bash
PYTHONPATH=.github/scripts /Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python -m pytest .github/scripts/tests/test_audit_validation.py -k 'repository_namespace or repository_python_floor' -q -p no:cacheprovider
```

Expected: 10 parameter cases fail.

- [ ] **Step 3: Apply the minimum packaging corrections**

Remove only the eight confirmed zero-byte namespace `__init__.py` files. Change IntelWatch from `python_requires=">=3.8"` to `">=3.10"`. Add `python_requires=">=3.10"` to the Mubu `setup()` call.

- [ ] **Step 4: Run packaging regressions**

Run the Step 2 command and:

```bash
/Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python intelwatch/agent-harness/setup.py --name
/Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python mubu/agent-harness/setup.py --name
```

Expected: regression tests pass; package names are `cli-anything-intelwatch` and `cli-anything-mubu`.

- [ ] **Step 5: Commit packaging corrections**

```bash
git add chromadb/agent-harness/cli_anything/__init__.py comfyui/agent-harness/cli_anything/__init__.py godot/agent-harness/cli_anything/__init__.py intelwatch/agent-harness/cli_anything/__init__.py obsidian/agent-harness/cli_anything/__init__.py pm2/agent-harness/cli_anything/__init__.py seaclip/agent-harness/cli_anything/__init__.py videocaptioner/agent-harness/cli_anything/__init__.py intelwatch/agent-harness/setup.py mubu/agent-harness/setup.py .github/scripts/tests/test_audit_validation.py
git commit -m "fix: restore namespace packaging invariants"
```

---

### Task 8: Normalize skill metadata and synchronize referenced resources

**Files:**
- Modify: `.github/scripts/sync_root_skills.py`
- Modify: `.github/scripts/validate_root_skills.py`
- Create/modify tests under: `.github/scripts/tests/`
- Modify source skills:
  - `firefly-iii/agent-harness/cli_anything/firefly_iii/skills/SKILL.md`
  - `jumpserver/agent-harness/cli_anything/jumpserver/skills/SKILL.md`
  - `live2d/agent-harness/cli_anything/live2d/skills/SKILL.md`
  - `lldb/agent-harness/cli_anything/lldb/skills/SKILL.md`
  - `musescore/agent-harness/cli_anything/musescore/skills/SKILL.md`
  - `nsight-graphics/agent-harness/cli_anything/nsight_graphics/skills/SKILL.md`
  - `nslogger/agent-harness/cli_anything/nslogger/skills/SKILL.md`
  - `openrefine/agent-harness/cli_anything/openrefine/skills/SKILL.md`
  - `renderdoc/agent-harness/cli_anything/renderdoc/skills/SKILL.md`
  - `wiremock/agent-harness/cli_anything/wiremock/skills/SKILL.md`
  - `cloudcompare/agent-harness/cli_anything/cloudcompare/skills/SKILL.md`
- Create: `firefly-iii/agent-harness/cli_anything/firefly_iii/skills/references/command-reference.md`
- Create: `cloudcompare/agent-harness/cli_anything/cloudcompare/skills/references/command-reference.md`
- Modify: `firefly-iii/agent-harness/setup.py`
- Modify: `cloudcompare/agent-harness/setup.py`
- Regenerate: corresponding `skills/cli-anything-*/SKILL.md` and reference files.

**Interfaces:**
- Produces: standard-portable canonical frontmatter, sub-500-line main skills, and source-first resource mirroring.
- Consumes: `_discover_sources()`, `_canonical_skill_id()`, and `_rewrite_name_frontmatter()`.

- [ ] **Step 1: Add failing standard-validation integration tests**

Assert every `skills/*/SKILL.md` passes `agent-skills-standard`, every main skill is at most 500 lines, and every relative Markdown resource reference exists. The current baseline must fail for exactly the confirmed metadata/resource set before edits.

- [ ] **Step 2: Add failing resource-sync tests**

Create a fixture source with `skills/SKILL.md` linking `references/commands.md`; assert sync copies the reference, validation detects source-newer drift, and validation refuses mirror-only resource content that would be destroyed.

- [ ] **Step 3: Run and verify RED**

```bash
PYTHONPATH=.github/scripts /Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python -m pytest .github/scripts/tests -k 'root_skill or skill_standard or progressive_disclosure' -q -p no:cacheprovider
```

Expected: failures identify the 10 non-standard canonical skills, Firefly III and CloudCompare line limits, and missing resource mirroring.

- [ ] **Step 4: Extend source-first sync safely**

Copy only `scripts/`, `references/`, and `assets/` descendants from each harness-local skill directory. Compare bytes before writing, print create/overwrite actions, and extend clobber detection to resource files. Never delete an unrecognized root-mirror file automatically.

- [ ] **Step 5: Normalize the 10 source frontmatters**

Keep only standard top-level fields. Move scalar `version`, author/contributor, command, install, category, entrypoint, and tags values under string-valued `metadata`; express environment requirements in `compatibility`; remove JumpServer's duplicated structured command catalog from frontmatter because the body already documents commands. Convert Live2D and NSLogger flow mappings to block mappings. Preserve the packaged MuseScore source name while the canonical root rewrite remains `cli-anything-musescore`.

- [ ] **Step 6: Split the two oversized skills**

Move detailed command-by-command tables and examples into the two `skills/references/command-reference.md` files. Keep installation, prerequisites, safe workflow ordering, common workflows, error handling, and a direct reference link in each main SKILL.md. Add `skills/references/*.md` to both setup.py package-data entries.

- [ ] **Step 7: Regenerate root mirrors and rerun focused tests**

```bash
/Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python .github/scripts/sync_root_skills.py
PYTHONPATH=.github/scripts /Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python -m pytest .github/scripts/tests -k 'root_skill or skill_standard or progressive_disclosure' -q -p no:cacheprovider
```

Expected: root validation and standard skill checks pass; all main canonical skills are at most 500 lines.

- [ ] **Step 8: Forward-test every edited skill**

Use fresh-context agents sequentially with one read-only scenario per skill. Prompts must ask the agent to use the named skill for safe discovery or command planning and must not reveal the intended metadata fix. Firefly III and CloudCompare scenarios must require information moved into `references/command-reference.md` so progressive disclosure is exercised.

- [ ] **Step 9: Commit source and mirror updates**

```bash
git add .github/scripts/sync_root_skills.py .github/scripts/validate_root_skills.py .github/scripts/tests firefly-iii jumpserver live2d lldb musescore nsight-graphics nslogger openrefine renderdoc wiremock cloudcompare skills
git commit -m "fix: standardize and slim canonical CLI skills"
```

---

### Task 9: Audit active personal and managed skills plus all local harnesses

**Files:**
- Create: `/Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/outputs/harness-skill-audit-baseline.json`
- Create: `/Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/outputs/harness-skill-audit-baseline.md`
- Create: `/Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/outputs/harness-skill-audit-final.json`
- Create: `/Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/outputs/harness-skill-audit-final.md`

**Interfaces:**
- Consumes: audit CLI from Task 6, active roots `~/.codex/skills` and `~/.codex/plugins/cache`, repository worktree.
- Produces: complete baseline/final inventories and exact failure/blocker evidence.

- [ ] **Step 1: Run the baseline static audit**

```bash
/Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python .github/scripts/audit_assets.py --repo-root . --codex-home /Users/taehyoungkeem/.codex --mode static --json-out /Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/outputs/harness-skill-audit-baseline.json --markdown-out /Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/outputs/harness-skill-audit-baseline.md
```

Expected inventory: 84 active skills, 67 local harnesses, and 70 canonical root skills, with any count drift explained in the report.

- [ ] **Step 2: Validate personal skill helpers without side effects**

Run schema validation for `cli-anything`, `rtk-token-saver`, and `treetree`; compile CLI-Anything Python helpers to a temporary pycache; run `bash -n` on shell helpers. Do not execute `treetree_deploy.sh` beyond syntax validation because it publishes externally.

- [ ] **Step 3: Run the offline harness tier**

Run the audit CLI in `offline` mode. Compile every harness, run each available `test_core.py` and explicitly offline test module in a temporary environment, and classify missing Python/system dependencies as `BLOCKED` with exact package or executable evidence.

- [ ] **Step 4: Run installed-command checks**

For harnesses whose dependencies install safely, create isolated temporary virtual environments, install editable packages, run `--help`, and run forced installed-command subprocess tests with `CLI_ANYTHING_FORCE_INSTALLED=1`. Keep install logs bounded and record failures per harness.

- [ ] **Step 5: Probe real backends read-only**

Use `command -v`, version commands, or documented health/status calls only. Do not authenticate or mutate remote services. Mark unavailable applications, credentials, and services as `BLOCKED`.

- [ ] **Step 6: Run the final aggregate audit**

Write the final JSON and Markdown paths listed above. Expected: all known cross-cutting repository defects are resolved; remaining failures and blockers identify exact harnesses and evidence.

---

### Task 10: Verify the phase and produce exact Phase 2 remediation inputs

**Files:**
- Create: `/Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/outputs/harness-skill-remediation-manifest.json`
- Update: `docs/superpowers/specs/2026-07-17-harness-skill-audit-design.md` only if final evidence changes a documented invariant.

**Interfaces:**
- Consumes: final audit JSON.
- Produces: failure clusters keyed by check ID, owner, exact files, proof command, and backend blocker.

- [ ] **Step 1: Run fresh repository verification**

```bash
PYTHONPATH=.github/scripts /Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python -m pytest .github/scripts/tests cli-anything-plugin/tests/test_skill_generator.py skill_generation/tests/test_skill_path.py -q -p no:cacheprovider
PYTHONPYCACHEPREFIX=/private/tmp/cli-anything-final-pyc /Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python -m compileall -q .
/Users/taehyoungkeem/Documents/Codex/2026-07-17/new-chat/.venv/bin/python .github/scripts/validate_root_skills.py
```

Expected: all listed tests and compile checks exit 0; root skill mirrors validate.

- [ ] **Step 2: Verify the Git diff and ownership boundary**

```bash
git status --short
git diff --check origin/main...HEAD
git diff --name-only origin/main...HEAD
```

Expected: only intentional repository files appear; no `.system` or plugin-cache path was modified.

- [ ] **Step 3: Generate the remediation manifest**

Transform every remaining required `FAIL` and `BLOCKED` row into a stable record containing asset ID, check ID, exact evidence, implicated files, required external dependency, and the smallest proof command. Do not create speculative repairs for `NOT_APPLICABLE` checks.

- [ ] **Step 4: Self-review the manifest and reports**

Confirm inventory completeness, no `BLOCKED` converted to `PASS`, no credential text, and exact count reconciliation. Fix report-generation defects through a new failing test before regenerating.

- [ ] **Step 5: Commit final repository-only changes**

```bash
git add .github docs skill_generation
git commit -m "test: complete full harness and skill audit baseline"
```

- [ ] **Step 6: Transition to Phase 2**

Write one exact follow-up plan per failure cluster from `harness-skill-remediation-manifest.json`. Each plan names the affected harness files, required backend, failing test, minimum behavior repair, and proof command. Execute clusters that need no new credentials or destructive external actions; present credential/backend blockers without weakening the verification standard.

---

## Plan Self-Review

- The plan covers every approved design layer: inventory, profile-aware static validation, isolated execution, result semantics, safe remediation, reports, and ownership boundaries.
- All currently confirmed repository failures have explicit files and tests.
- Context-dependent per-harness repairs are intentionally deferred until the new audit removes false positives and emits exact evidence; Phase 2 consumes a concrete manifest rather than guesses.
- Function names and result fields are consistent across tasks.
- No external publication, cache rewrite, or credentialed mutation is authorized by this plan.
