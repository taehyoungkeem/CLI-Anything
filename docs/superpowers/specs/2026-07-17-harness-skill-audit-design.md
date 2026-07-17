# Harness and Skill Audit Design

**Date:** 2026-07-17

## Objective

Validate every currently discoverable Codex skill and every CLI-Anything harness in the local v0.4.0 checkout, update the checkout to the latest upstream `main`, repair reproducible failures in user-owned sources, and leave a reusable audit pipeline that makes future validation faster and safer.

## Scope

The audit covers two inventories:

1. **Active Codex skills**: personal and system skills under `~/.codex/skills`, plus skills exposed by installed plugin bundles under `~/.codex/plugins/cache`.
2. **CLI-Anything sources**: every `*/agent-harness/setup.py` harness and every canonical `skills/*/SKILL.md` in this repository.

The initial inventory found 84 active skill files, 67 local harness setup trees, 68 harness-local skill sources, and 70 canonical repo-root CLI-Anything skills. Counts are discovered at runtime and are not hard-coded acceptance targets.

## Ownership and Write Boundaries

- Modify user-owned personal skills only: `cli-anything`, `rtk-token-saver`, and `treetree`.
- Modify the user-owned CLI-Anything repository through a dedicated branch or worktree.
- Do not edit `.system` skills or plugin cache files in place. They are validated, but updates must use their owning Codex or plugin installation mechanism.
- Do not treat a missing application, API credential, service, or platform as a passing E2E result.
- Preserve unrelated local changes and never use destructive Git cleanup commands.

## Source of Truth

Use the following precedence:

1. Current local callable behavior and installed manifests.
2. Official OpenAI Codex and OpenAI Skills guidance.
3. The Agent Skills specification.
4. Latest `HKUDS/CLI-Anything` upstream `main`, HARNESS.md, repository CI, and security guidance.
5. Project-local documentation where it does not conflict with the sources above.

The local CLI-Anything checkout is at tag `v0.4.0` (`dc739248`) and was 13 commits behind upstream `main` (`bc536c9b`) when this design was approved. Upstream changes include direction-safe root-skill validation and harness fixes, so the implementation begins from an isolated checkout of current upstream `main`.

## Architecture

### 1. Inventory Layer

Discover assets without importing untrusted code:

- Skill roots, ownership class, resolved path, symlink state, bundle version, and content hash.
- Harness roots, package name, declared version, entry point, backend type, test files, canonical skill, and packaged skill.
- Duplicate skill names, shadowing, stale mirrors, missing companions, and generated-only versus installed harnesses.

Each discovered item receives a stable ID and an ownership class: `personal`, `system-managed`, `plugin-managed`, or `repository`.

### 2. Validation Layer

Run validations in increasing-cost tiers.

Validation is profile-aware:

- `agent-skills-standard` enforces the published Agent Skills fields and naming rules.
- `openai-codex` records the result from the installed OpenAI quick validator and Codex-facing metadata checks.
- `provider-extension` recognizes fields supplied by an installed plugin runtime, such as invocation controls or argument hints, without presenting them as portable Agent Skills fields.

An item can therefore be valid for its owning runtime while non-portable under the standard profile. A provider-only field in a managed cache is reported as a compatibility warning or update blocker, not automatically rewritten or mislabeled as a broken runtime skill.

#### Tier 0: Inventory integrity

- Paths resolve within the declared root.
- Skill and harness IDs are unique within their namespace.
- Symlink targets exist and do not escape an allowed owner root unexpectedly.
- Managed and editable assets are clearly separated.

#### Tier 1: Static validation

Skills:

- Valid YAML frontmatter and required metadata.
- Name, directory, and length constraints.
- Trigger description quality and duplicate-name detection.
- Referenced files exist; executable scripts parse; `agents/openai.yaml` is present and consistent when applicable.
- Progressive disclosure warnings for oversized or deeply nested instructions.

Harnesses:

- CLI-Anything directory structure and required files.
- PEP 420 packaging, entry point, Python floor, dependencies, canonical and packaged skill synchronization.
- Click command grouping, JSON output path, REPL behavior, session locking, installed-command resolver, and documented backend.
- Security checks for unsafe XML parsing, shell execution, path traversal, bare exceptions, hard-coded secrets, and unsafe temporary-file handling.

#### Tier 2: Isolated executable validation

- Python compilation and import smoke tests.
- Installed console command resolution and `--help` execution.
- Machine-readable output smoke tests where supported.
- Skill helper script smoke tests with inert inputs.

Dependencies run in an audit virtual environment, never in the system Python.

#### Tier 3: Test suites and real backends

- Unit and offline integration tests for every harness that provides them.
- Installed-command subprocess tests with `CLI_ANYTHING_FORCE_INSTALLED=1` where packaging succeeds.
- Real-backend E2E only when the required application/service and credentials are available.
- Output verification checks file structure or content, not only exit status.

### 3. Result Model

Every check reports one of:

- `PASS`: fresh evidence confirms the requirement.
- `FAIL`: the requirement was executed or inspected and did not hold.
- `BLOCKED`: a required external dependency, credential, service, platform, or permission is unavailable.
- `NOT_APPLICABLE`: the requirement is irrelevant to the item's declared capability.

Each record includes item ID, owner, tier, check ID, command or inspection method, duration, evidence summary, and remediation hint. Overall status is never upgraded from `BLOCKED` to `PASS`.

### 4. Remediation Layer

Repairs follow these rules:

- Add a failing regression test or validator fixture before changing behavior.
- Prefer a shared generator, validator, template, or helper fix when the same defect affects multiple harnesses.
- Regenerate mirrors only from the declared canonical source and validate direction before overwriting.
- Apply deterministic metadata fixes automatically only when the intended value is unambiguous.
- Review semantic instruction changes individually and forward-test every modified skill.
- Update managed plugins and system skills through their installer or product update path; otherwise record the exact blocked update.

## Data Flow

1. Snapshot versions, hashes, Git state, installed commands, and available backends.
2. Refresh upstream references and create an isolated implementation branch/worktree.
3. Run the baseline audit and preserve raw evidence.
4. Group failures by root cause rather than by file.
5. For each root-cause group, add a failing test, implement the minimum repair, and rerun the focused checks.
6. Rerun the complete audit and compare results with the baseline.
7. Produce Markdown and JSON reports plus a machine-runnable verification command.

## Error Handling and Safety

- Continue independent checks after individual failures and return a nonzero aggregate exit code when any `FAIL` remains.
- Time-box subprocesses and record timeouts as failures or dependency blocks according to cause.
- Redact credentials and environment values from logs.
- Never execute examples that send messages, publish, delete, deploy, purchase, or mutate remote production state.
- Use temporary directories for artifacts and retain only report evidence needed for review.
- Detect an unavailable test dependency explicitly; do not silently skip the validator.

## Testing Strategy

The audit tooling itself is developed with red-green-refactor tests covering:

- Valid and invalid skill metadata.
- Broken references, duplicate names, symlink escapes, stale mirrors, and ownership classification.
- Harness discovery, namespace packaging, entry-point parsing, missing test evidence, unsafe XML imports, and backend availability classification.
- Aggregate exit codes and `PASS`/`FAIL`/`BLOCKED`/`NOT_APPLICABLE` semantics.
- Stable JSON output and readable Markdown summaries.

Each repaired harness runs its focused regression test, existing local suite, packaging smoke test, and applicable backend test. Each edited skill runs schema validation, reference/script checks, and a fresh-context behavioral scenario.

## Deliverables

- Reusable audit command and tests in the CLI-Anything repository.
- Baseline and final JSON audit reports.
- Human-readable final Markdown report in the current Codex task outputs directory.
- Updated user-owned personal skills only where a recorded failure justifies the edit.
- Updated CLI-Anything repository based on latest upstream `main` with focused repairs.
- A remaining-blockers table listing exact missing applications, credentials, services, or platform constraints.

## Acceptance Criteria

- Every discovered active skill and repository harness appears in the final inventory.
- Every item completes Tier 0 and Tier 1 checks.
- Every locally executable item completes Tier 2.
- Every testable harness completes Tier 3 unit/offline tests; real-backend gaps are explicit `BLOCKED` records.
- No managed cache file is edited directly.
- No deterministic regression introduced by the changes remains in the complete audit.
- Reports include exact commands, counts, failures, blockers, and changed files.
- The repository working tree contains only intentional task changes at handoff.
