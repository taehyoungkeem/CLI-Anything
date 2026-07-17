"""Profile-aware static validation for skills and CLI-Anything harnesses.

The validators in this module read files and parse syntax only.  They never
import a discovered skill, harness package, or setup module.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import yaml

from .discovery import HarnessAsset, SkillAsset
from .models import CheckResult, Severity, Status


STANDARD_SKILL_FIELDS = frozenset(
    {
        "name",
        "description",
        "license",
        "compatibility",
        "metadata",
        "allowed-tools",
    }
)
SKILL_NAME_PATTERN = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
PROJECT_BEHAVIOR_PATTERN = re.compile(
    r"(load|save|open|read|write|persist|create).*"
    r"(project|scene|document|workspace|state)|"
    r"(project|scene|document|workspace|state).*"
    r"(load|save|open|read|write|persist|create)"
)
HARNESS_PROFILE = "cli-anything-harness"
EDITOR_EXPORT_TERMS = frozenset(
    "artifact audio canvas document frame image media mesh model preview scene "
    "texture video".split()
)
EXPLICIT_EDITOR_CONTEXT_TERMS = frozenset(
    "artifact canvas editor frame mesh model preview render scene texture".split()
)
API_EXPORT_CONTEXT_TERMS = frozenset(
    "api data database json record records row rows service table tables".split()
)
CAPABILITY_BEHAVIOR_TERMS = {
    "project": frozenset("create load open persist read save write".split()),
    "session": frozenset("checkpoint history redo restore snapshot undo".split()),
    "render_export": EDITOR_EXPORT_TERMS | frozenset("export output render".split()),
}
BACKEND_ACTION_TERMS = frozenset(
    "connect execute export invoke open render run save".split()
)
BACKEND_HELPER_TERMS = frozenset(
    "config description id info message metadata name status".split()
)


def validate_skill(
    asset: SkillAsset, policy: Mapping[str, Any]
) -> list[CheckResult]:
    """Validate one skill against portable and owning-runtime profiles."""
    skill_file = Path(asset.path) / "SKILL.md"
    text, frontmatter, load_errors = _load_skill_frontmatter(skill_file)
    expected_name = _expected_skill_name(asset)
    provider_name, provider_fields = _provider_extension(asset, policy)
    is_managed_provider = (
        asset.owner == "plugin-managed"
        and asset.required_profile == "provider-extension"
        and provider_name is not None
    )

    standard_errors = [
        *load_errors,
        *_skill_metadata_errors(
            frontmatter,
            allowed_fields=STANDARD_SKILL_FIELDS,
            expected_name=expected_name,
        ),
    ]
    results = [
        _result(
            asset,
            check_id="skill-frontmatter",
            profile="agent-skills-standard",
            status=Status.FAIL if standard_errors else Status.PASS,
            severity=(
                Severity.WARNING
                if standard_errors and is_managed_provider
                else Severity.ERROR
                if standard_errors
                else Severity.INFO
            ),
            required=not is_managed_provider,
            message=(
                "; ".join(standard_errors)
                if standard_errors
                else "portable Agent Skills frontmatter is valid"
            ),
        )
    ]

    runtime_allowed_fields = set(STANDARD_SKILL_FIELDS)
    runtime_errors = list(load_errors)
    if asset.required_profile == "provider-extension":
        if not is_managed_provider:
            runtime_errors.append(
                "provider extension profile has no matching managed provider policy"
            )
        else:
            runtime_allowed_fields.update(provider_fields)
    runtime_errors.extend(
        _skill_metadata_errors(
            frontmatter,
            allowed_fields=frozenset(runtime_allowed_fields),
            expected_name=expected_name,
        )
    )
    results.append(
        _result(
            asset,
            check_id="skill-runtime",
            profile=asset.required_profile,
            status=Status.FAIL if runtime_errors else Status.PASS,
            severity=Severity.ERROR if runtime_errors else Severity.INFO,
            required=True,
            message=(
                "; ".join(runtime_errors)
                if runtime_errors
                else f"frontmatter is valid for {asset.required_profile}"
            ),
        )
    )

    line_count = len(text.splitlines())
    oversized = line_count > 500
    results.append(
        _result(
            asset,
            check_id="progressive-disclosure",
            profile="agent-skills-standard",
            status=Status.FAIL if oversized else Status.PASS,
            severity=Severity.WARNING if oversized else Severity.INFO,
            required=False,
            message=(
                f"SKILL.md has {line_count} lines; move detail into references"
                if oversized
                else f"SKILL.md has {line_count} lines (limit 500)"
            ),
        )
    )
    return results


def infer_harness_capabilities(asset: HarnessAsset) -> frozenset[str]:
    """Infer declared harness capabilities from Click syntax and documentation."""
    package_root = _harness_package_root(asset)
    if package_root is None:
        return frozenset()

    option_names: set[str] = set()
    command_names: set[str] = set()
    has_default_repl = False

    parsed_sources: list[tuple[Path, ast.Module]] = []
    for source_path in sorted(package_root.rglob("*.py")):
        if _is_test_path(source_path, package_root):
            continue
        source = _read_text(source_path)
        tree = _parse_python(source)
        if tree is None:
            continue
        parsed_sources.append((source_path, tree))

    definition_index = _package_definition_index(package_root, parsed_sources)
    for source_path, tree in parsed_sources:
        module_aliases, decorator_aliases = _click_imports(tree)
        group_names = _click_group_names(
            tree, module_aliases, decorator_aliases
        )
        has_default_repl = has_default_repl or _has_structural_default_repl(
            tree,
            module_aliases,
            decorator_aliases,
            group_names,
            _relative_imported_definitions(
                source_path,
                package_root,
                tree,
                definition_index,
            ),
        )

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for decorator in node.decorator_list:
                    call = decorator if isinstance(decorator, ast.Call) else None
                    decorator_kind = _click_decorator_kind(
                        call.func if call else decorator,
                        module_aliases,
                        decorator_aliases,
                        group_names,
                    )
                    if decorator_kind == "option" and call is not None:
                        option_names.update(_option_declarations(call))
                    if decorator_kind in {"command", "group"}:
                        command_names.add(_decorated_command_name(node, call))

    documentation = _harness_documentation(asset, package_root).lower()
    capabilities: set[str] = set()
    if "--project" in option_names:
        capabilities.add("project")
    if command_names & {"session", "undo", "redo", "history"}:
        capabilities.add("session")
    if _has_render_or_export_command(command_names, documentation):
        capabilities.add("render_export")
    if "--json" in option_names:
        capabilities.add("json")
    if has_default_repl and (
        "repl" in documentation or "interactive" in documentation
    ):
        capabilities.add("repl")
    return frozenset(capabilities)


def validate_harness(
    asset: HarnessAsset, capabilities: Iterable[str] | Mapping[str, bool]
) -> list[CheckResult]:
    """Validate portable invariants and only the capabilities a harness declares."""
    declared = _normalise_capabilities(capabilities)
    harness_root = Path(asset.path)
    package_root = _harness_package_root(asset)
    results: list[CheckResult] = []

    namespace_init = harness_root / "cli_anything" / "__init__.py"
    results.append(
        _harness_result(
            asset,
            "pep420-namespace",
            Status.FAIL if namespace_init.exists() else Status.PASS,
            Severity.ERROR if namespace_init.exists() else Severity.INFO,
            True,
            (
                f"remove {namespace_init}: cli_anything must remain a PEP 420 namespace"
                if namespace_init.exists()
                else "cli_anything is a PEP 420 namespace package"
            ),
        )
    )

    python_requires = _read_python_requires(Path(asset.setup_path))
    valid_floor = _python_floor_is_at_least_310(python_requires)
    results.append(
        _harness_result(
            asset,
            "python-floor",
            Status.PASS if valid_floor else Status.FAIL,
            Severity.INFO if valid_floor else Severity.ERROR,
            True,
            (
                f"python_requires={python_requires!r} has a >=3.10 floor"
                if valid_floor
                else "setup.py must declare python_requires with a >=3.10 floor"
            ),
        )
    )

    results.append(
        _capability_behavior_result(asset, package_root, declared, "project")
    )
    results.append(
        _capability_behavior_result(asset, package_root, declared, "session")
    )
    results.append(
        _capability_behavior_result(asset, package_root, declared, "render_export")
    )

    if "render_export" not in declared:
        results.extend(
            [
                _not_applicable(
                    asset,
                    "render-backend",
                    "render/export capability is not declared",
                ),
                _not_applicable(
                    asset,
                    "render-output-test",
                    "render/export capability is not declared",
                ),
            ]
        )
    else:
        backend_evidence = _has_backend_evidence(package_root)
        results.append(
            _harness_result(
                asset,
                "render-backend",
                Status.PASS if backend_evidence else Status.BLOCKED,
                Severity.INFO if backend_evidence else Severity.WARNING,
                True,
                (
                    "render/export backend implementation is present"
                    if backend_evidence
                    else "render/export is declared but no backend implementation is available"
                ),
            )
        )
        output_test_evidence = _has_output_test_evidence(harness_root)
        results.append(
            _harness_result(
                asset,
                "render-output-test",
                Status.PASS if output_test_evidence else Status.FAIL,
                Severity.INFO if output_test_evidence else Severity.ERROR,
                True,
                (
                    "a focused test asserts render/export output evidence"
                    if output_test_evidence
                    else "render/export requires a focused test that asserts output evidence"
                ),
            )
        )

    has_json = "json" in declared
    results.append(
        _harness_result(
            asset,
            "json-output",
            Status.PASS if has_json else Status.FAIL,
            Severity.INFO if has_json else Severity.ERROR,
            True,
            (
                "Click exposes a --json option"
                if has_json
                else "portable harnesses must expose a Click --json option"
            ),
        )
    )
    has_default_repl = "repl" in declared
    results.append(
        _harness_result(
            asset,
            "default-repl",
            Status.PASS if has_default_repl else Status.FAIL,
            Severity.INFO if has_default_repl else Severity.ERROR,
            True,
            (
                "no-subcommand invocation dispatches to the documented REPL"
                if has_default_repl
                else "portable harnesses must enter the REPL when no command is supplied"
            ),
        )
    )
    return results


def _load_skill_frontmatter(
    skill_file: Path,
) -> tuple[str, Mapping[str, Any] | None, list[str]]:
    try:
        text = skill_file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        return "", None, [f"cannot read SKILL.md: {error}"]
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return text, None, ["SKILL.md must start with YAML frontmatter"]
    try:
        closing = next(
            index
            for index, line in enumerate(lines[1:], start=1)
            if line.strip() == "---"
        )
    except StopIteration:
        return text, None, ["SKILL.md frontmatter is not closed"]
    try:
        loaded = yaml.safe_load("\n".join(lines[1:closing]))
    except yaml.YAMLError as error:
        return text, None, [f"invalid YAML frontmatter: {error}"]
    if not isinstance(loaded, Mapping):
        return text, None, ["frontmatter must be a mapping"]
    return text, loaded, []


def _skill_metadata_errors(
    metadata: Mapping[str, Any] | None,
    *,
    allowed_fields: frozenset[str],
    expected_name: str,
) -> list[str]:
    if metadata is None:
        return []
    errors: list[str] = []
    non_string_fields = sorted(
        (repr(field) for field in metadata if not isinstance(field, str))
    )
    if non_string_fields:
        errors.append(
            "frontmatter keys must be strings: " + ", ".join(non_string_fields)
        )
    unknown_fields = sorted(
        field
        for field in metadata
        if isinstance(field, str) and field not in allowed_fields
    )
    if unknown_fields:
        errors.append("unsupported top-level fields: " + ", ".join(unknown_fields))

    name = metadata.get("name")
    if not isinstance(name, str) or not name.strip():
        errors.append("name must be a non-empty string")
    else:
        if len(name) > 64:
            errors.append("name must be at most 64 characters")
        if SKILL_NAME_PATTERN.fullmatch(name) is None:
            errors.append("name must use lowercase hyphen-case")
        if name != expected_name:
            errors.append(
                f"name {name!r} must match canonical skill name {expected_name!r}"
            )

    description = metadata.get("description")
    if not isinstance(description, str) or not description.strip():
        errors.append("description must be a non-empty string")
    elif len(description) > 1024:
        errors.append("description must be at most 1024 characters")

    compatibility = metadata.get("compatibility")
    if compatibility is not None:
        if not isinstance(compatibility, str):
            errors.append("compatibility must be a string")
        elif len(compatibility) > 500:
            errors.append("compatibility must be at most 500 characters")

    extension_metadata = metadata.get("metadata")
    if extension_metadata is not None and (
        not isinstance(extension_metadata, Mapping)
        or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in extension_metadata.items()
        )
    ):
        errors.append("metadata must map strings to strings")

    for optional_string_field in ("license", "allowed-tools"):
        value = metadata.get(optional_string_field)
        if value is not None and not isinstance(value, str):
            errors.append(f"{optional_string_field} must be a string")
    return errors


def _expected_skill_name(asset: SkillAsset) -> str:
    skill_path = Path(asset.path)
    parts = skill_path.parts
    cli_anything_indexes = [
        index for index, part in enumerate(parts) if part == "cli_anything"
    ]
    if cli_anything_indexes:
        package_index = cli_anything_indexes[-1] + 1
        if package_index < len(parts):
            package_name = parts[package_index]
            return f"cli-anything-{package_name.replace('_', '-')}"
    if skill_path.name != "skills":
        return skill_path.name
    return asset.asset_id.removeprefix("skill:")


def _provider_extension(
    asset: SkillAsset, policy: Mapping[str, Any]
) -> tuple[str | None, frozenset[str]]:
    extensions = policy.get("provider_extensions", {})
    if not isinstance(extensions, Mapping):
        return None, frozenset()
    path_parts = {
        part.lower()
        for raw_path in (asset.path, asset.source_root)
        for part in Path(raw_path).parts
    }
    for provider, fields in extensions.items():
        if not isinstance(provider, str) or provider.lower() not in path_parts:
            continue
        if not isinstance(fields, list) or not all(
            isinstance(field, str) for field in fields
        ):
            return provider, frozenset()
        return provider, frozenset(fields)
    return None, frozenset()


def _harness_package_root(asset: HarnessAsset) -> Path | None:
    namespace_root = Path(asset.path) / "cli_anything"
    if asset.package_name:
        package_root = namespace_root / asset.package_name
        if package_root.is_dir():
            return package_root
    if not namespace_root.is_dir():
        return None
    packages = sorted(
        path
        for path in namespace_root.iterdir()
        if path.is_dir() and not path.name.startswith(".")
    )
    return packages[0] if len(packages) == 1 else None


def _parse_python(source: str) -> ast.Module | None:
    try:
        return ast.parse(source)
    except SyntaxError:
        return None


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _click_imports(tree: ast.Module) -> tuple[set[str], dict[str, str]]:
    module_aliases: set[str] = set()
    decorator_aliases: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "click":
                    module_aliases.add(alias.asname or "click")
        elif isinstance(node, ast.ImportFrom) and node.module == "click":
            for alias in node.names:
                if alias.name in {"command", "group", "option"}:
                    decorator_aliases[alias.asname or alias.name] = alias.name
    return module_aliases, decorator_aliases


def _click_group_names(
    tree: ast.Module,
    module_aliases: set[str],
    decorator_aliases: Mapping[str, str],
) -> set[str]:
    functions = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    group_names: set[str] = set()
    changed = True
    while changed:
        changed = False
        for function in functions:
            if function.name in group_names:
                continue
            if any(
                _click_decorator_kind(
                    decorator.func if isinstance(decorator, ast.Call) else decorator,
                    module_aliases,
                    decorator_aliases,
                    group_names,
                )
                == "group"
                for decorator in function.decorator_list
            ):
                group_names.add(function.name)
                changed = True
    return group_names


def _click_decorator_kind(
    target: ast.AST,
    module_aliases: set[str],
    decorator_aliases: Mapping[str, str],
    group_names: set[str],
) -> str | None:
    if isinstance(target, ast.Name):
        return decorator_aliases.get(target.id)
    if not isinstance(target, ast.Attribute):
        return None
    owner = _call_name(target.value)
    if owner in module_aliases and target.attr in {"command", "group", "option"}:
        return target.attr
    if (
        owner.split(".")[-1] in group_names
        and target.attr in {"command", "group"}
    ):
        return target.attr
    return None


def _has_structural_default_repl(
    tree: ast.Module,
    module_aliases: set[str],
    decorator_aliases: Mapping[str, str],
    group_names: set[str],
    imported_definitions: Mapping[
        str, list[ast.FunctionDef | ast.AsyncFunctionDef]
    ],
) -> bool:
    definitions: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            definitions.setdefault(node.name, []).append(node)
    for name, imported in imported_definitions.items():
        definitions.setdefault(name, []).extend(imported)

    for function in (
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        if not any(
            isinstance(decorator, ast.Call)
            and _click_decorator_kind(
                decorator.func,
                module_aliases,
                decorator_aliases,
                group_names,
            )
            == "group"
            and _true_keyword(decorator, "invoke_without_command")
            for decorator in function.decorator_list
        ):
            continue
        for branch in (
            node
            for node in ast.walk(function)
            if isinstance(node, ast.If) and _is_no_subcommand_test(node.test)
        ):
            for statement in branch.body:
                for call in (
                    node for node in ast.walk(statement) if isinstance(node, ast.Call)
                ):
                    called_name = _call_name(call.func).split(".")[-1]
                    if not any(
                        token in called_name.lower() for token in ("repl", "prompt")
                    ):
                        continue
                    if any(
                        _definition_has_behavior(definition)
                        for definition in definitions.get(called_name, [])
                    ):
                        return True
    return False


def _is_no_subcommand_test(test: ast.expr) -> bool:
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _is_invoked_subcommand(test.operand)
    if (
        not isinstance(test, ast.Compare)
        or len(test.ops) != 1
        or not isinstance(test.ops[0], (ast.Is, ast.Eq))
    ):
        return False
    operands = (test.left, test.comparators[0])
    return any(_is_invoked_subcommand(operand) for operand in operands) and any(
        isinstance(operand, ast.Constant) and operand.value is None
        for operand in operands
    )


def _is_invoked_subcommand(node: ast.expr) -> bool:
    return isinstance(node, ast.Attribute) and node.attr == "invoked_subcommand"


def _package_definition_index(
    package_root: Path,
    parsed_sources: Iterable[tuple[Path, ast.Module]],
) -> dict[str, dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]]]:
    index: dict[
        str, dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]]
    ] = {}
    for source_path, tree in parsed_sources:
        module_name = _source_module_name(source_path, package_root)
        definitions: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                definitions.setdefault(node.name, []).append(node)
        index[module_name] = definitions
    return index


def _relative_imported_definitions(
    source_path: Path,
    package_root: Path,
    tree: ast.Module,
    definition_index: Mapping[
        str, Mapping[str, list[ast.FunctionDef | ast.AsyncFunctionDef]]
    ],
) -> dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]]:
    current_module = _source_module_name(source_path, package_root)
    current_parts = current_module.split(".") if current_module else []
    package_parts = (
        current_parts
        if source_path.name == "__init__.py"
        else current_parts[:-1]
    )
    imported: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom) or node.level < 1:
            continue
        parents_to_drop = node.level - 1
        if parents_to_drop > len(package_parts):
            continue
        base_parts = package_parts[: len(package_parts) - parents_to_drop]
        module_parts = node.module.split(".") if node.module else []
        target_module = ".".join((*base_parts, *module_parts))
        target_definitions = definition_index.get(target_module, {})
        for alias in node.names:
            definitions = target_definitions.get(alias.name, [])
            if definitions:
                imported.setdefault(alias.asname or alias.name, []).extend(definitions)
    return imported


def _source_module_name(source_path: Path, package_root: Path) -> str:
    parts = list(source_path.relative_to(package_root).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _option_declarations(call: ast.Call) -> set[str]:
    declarations: set[str] = set()
    for argument in call.args:
        try:
            value = ast.literal_eval(argument)
        except (ValueError, TypeError):
            continue
        if isinstance(value, str) and value.startswith("-"):
            declarations.add(value.split("=", 1)[0])
    return declarations


def _decorated_command_name(
    node: ast.FunctionDef | ast.AsyncFunctionDef, call: ast.Call | None
) -> str:
    if call and call.args:
        try:
            value = ast.literal_eval(call.args[0])
        except (ValueError, TypeError):
            value = None
        if isinstance(value, str):
            return value.lower()
    if call:
        for keyword in call.keywords:
            if keyword.arg == "name" and isinstance(keyword.value, ast.Constant):
                if isinstance(keyword.value.value, str):
                    return keyword.value.value.lower()
    return node.name.lower().replace("_", "-")


def _true_keyword(call: ast.Call, name: str) -> bool:
    return any(
        keyword.arg == name
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is True
        for keyword in call.keywords
    )


def _has_render_or_export_command(commands: set[str], documentation: str) -> bool:
    candidates = {
        name
        for name in commands
        if {"render", "export"} & set(name.split("-"))
    }
    if not candidates:
        return False
    documented_terms = set(re.findall(r"[a-z0-9]+", documentation.lower()))
    command_terms = {
        token for command in candidates for token in command.split("-")
    }
    has_api_data_context = (
        bool({"api", "database", "service"} & documented_terms)
        and len(API_EXPORT_CONTEXT_TERMS & documented_terms) >= 2
    )
    has_explicit_editor_context = bool(
        EXPLICIT_EDITOR_CONTEXT_TERMS & documented_terms
    )
    if has_api_data_context and not has_explicit_editor_context:
        return False
    return (
        "render" in documented_terms
        or bool(EDITOR_EXPORT_TERMS & documented_terms)
        or bool(EDITOR_EXPORT_TERMS & command_terms)
    )


def _harness_documentation(asset: HarnessAsset, package_root: Path) -> str:
    candidates = [package_root / "README.md", Path(asset.path) / "README.md"]
    return "\n".join(_read_text(path) for path in candidates if path.is_file())


def _normalise_capabilities(
    capabilities: Iterable[str] | Mapping[str, bool],
) -> set[str]:
    if isinstance(capabilities, Mapping):
        return {name for name, enabled in capabilities.items() if enabled}
    return set(capabilities)


def _read_python_requires(setup_path: Path) -> str | None:
    tree = _parse_python(_read_text(setup_path))
    if tree is None:
        return None
    constants: dict[str, str] = {}
    for node in tree.body:
        if (
            isinstance(node, (ast.Assign, ast.AnnAssign))
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    constants[target.id] = node.value.value
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _call_name(node.func).split(".")[-1] != "setup":
            continue
        for keyword in node.keywords:
            if keyword.arg != "python_requires":
                continue
            if isinstance(keyword.value, ast.Constant) and isinstance(
                keyword.value.value, str
            ):
                return keyword.value.value
            if isinstance(keyword.value, ast.Name):
                return constants.get(keyword.value.id)
    return None


def _python_floor_is_at_least_310(specifier: str | None) -> bool:
    if specifier is None:
        return False
    lower_bounds = [
        (int(major), int(minor))
        for operator, major, minor in re.findall(
            r"(>=|~=|>)\s*(\d+)\.(\d+)", specifier
        )
        if operator in {">=", "~="}
    ]
    return bool(lower_bounds) and max(lower_bounds) >= (3, 10)


def _capability_behavior_result(
    asset: HarnessAsset,
    package_root: Path | None,
    declared: set[str],
    capability: str,
) -> CheckResult:
    check_ids = {
        "project": "project-behavior",
        "session": "session-behavior",
        "render_export": "render-export-behavior",
    }
    labels = {
        "project": "project persistence",
        "session": "session/undo",
        "render_export": "render/export",
    }
    check_id = check_ids[capability]
    label = labels[capability]
    if capability not in declared:
        return _not_applicable(asset, check_id, f"{label} capability is not declared")
    has_evidence = _has_behavior_evidence(package_root, capability)
    return _harness_result(
        asset,
        check_id,
        Status.PASS if has_evidence else Status.FAIL,
        Severity.INFO if has_evidence else Severity.ERROR,
        True,
        (
            f"focused {label} behavior evidence is present"
            if has_evidence
            else f"declared {label} capability lacks focused behavior evidence"
        ),
    )


def _has_behavior_evidence(
    package_root: Path | None, capability: str
) -> bool:
    if package_root is None:
        return False
    for source_path in sorted(package_root.rglob("*.py")):
        if _is_test_path(source_path, package_root) or source_path.name in {
            "__main__.py",
        } or source_path.name.endswith("_cli.py"):
            continue
        tree = _parse_python(_read_text(source_path))
        if tree is None:
            continue
        stem = source_path.stem.lower()
        for definition in ast.walk(tree):
            if not isinstance(
                definition, (ast.FunctionDef, ast.AsyncFunctionDef)
            ):
                continue
            if _definition_matches_capability(
                definition.name.lower(), stem, capability
            ) and _definition_has_behavior(definition):
                return True
    return False


def _definition_matches_capability(name: str, stem: str, capability: str) -> bool:
    if capability == "project":
        return PROJECT_BEHAVIOR_PATTERN.search(name) is not None or (
            stem == "project"
            and any(token in name for token in CAPABILITY_BEHAVIOR_TERMS[capability])
        )
    return any(token in name for token in CAPABILITY_BEHAVIOR_TERMS[capability])


def _has_backend_evidence(package_root: Path | None) -> bool:
    if package_root is None:
        return False
    for source_path in sorted(package_root.rglob("*.py")):
        if _is_test_path(source_path, package_root):
            continue
        tree = _parse_python(_read_text(source_path))
        if tree is None:
            continue
        backend_module = "backend" in source_path.stem.lower()
        if any(
            _backend_definition_has_behavior(node, backend_module)
            for node in ast.walk(tree)
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        ):
            return True
    return False


def _backend_definition_has_behavior(
    node: ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef,
    backend_module: bool,
) -> bool:
    if not backend_module and "backend" not in node.name.lower():
        return False
    if isinstance(node, ast.ClassDef):
        return any(
            _is_backend_operation(method.name)
            and _definition_has_behavior(method)
            for method in node.body
            if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))
        )
    return _is_backend_operation(node.name) and _definition_has_behavior(node)


def _is_backend_operation(name: str) -> bool:
    terms = set(re.findall(r"[a-z0-9]+", name.lower()))
    return bool(BACKEND_ACTION_TERMS & terms) and not bool(
        BACKEND_HELPER_TERMS & terms
    )


def _definition_has_behavior(
    node: ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    if isinstance(node, ast.ClassDef):
        return any(
            _definition_has_behavior(child)
            for child in node.body
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
        )
    return _body_has_behavior(node.body)


def _body_has_behavior(statements: Iterable[ast.stmt]) -> bool:
    return any(not _is_noop_statement(statement) for statement in statements)


def _is_noop_statement(statement: ast.stmt) -> bool:
    if isinstance(statement, ast.Pass):
        return True
    if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant):
        return isinstance(statement.value.value, (str, type(Ellipsis)))
    if isinstance(statement, ast.Return):
        return _is_placeholder_value(statement.value)
    if isinstance(statement, ast.Raise):
        exception = statement.exc
        if isinstance(exception, ast.Call):
            exception = exception.func
        return _call_name(exception).split(".")[-1] == "NotImplementedError"
    if isinstance(statement, ast.If):
        return not _body_has_behavior(statement.body) and not _body_has_behavior(
            statement.orelse
        )
    if isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
        return not _body_has_behavior(statement.body) and not _body_has_behavior(
            statement.orelse
        )
    if isinstance(statement, (ast.With, ast.AsyncWith)):
        return not _body_has_behavior(statement.body)
    if isinstance(statement, ast.Try) or type(statement).__name__ == "TryStar":
        bodies = [
            statement.body,
            statement.orelse,
            statement.finalbody,
            *(handler.body for handler in statement.handlers),
        ]
        return all(not _body_has_behavior(body) for body in bodies)
    if isinstance(statement, ast.Match):
        return all(
            not _body_has_behavior(case.body) for case in statement.cases
        )
    return False


def _is_placeholder_value(value: ast.expr | None) -> bool:
    return (
        value is None
        or isinstance(value, ast.Constant)
        and value.value in {None, Ellipsis}
        or isinstance(value, ast.Name)
        and value.id == "NotImplemented"
    )


def _has_output_test_evidence(harness_root: Path) -> bool:
    for test_path in sorted(harness_root.rglob("test*.py")):
        tree = _parse_python(_read_text(test_path))
        if tree is None:
            continue
        for function in ast.walk(tree):
            if isinstance(
                function, (ast.FunctionDef, ast.AsyncFunctionDef)
            ) and _test_asserts_rendered_output(function):
                return True
    return False


def _test_asserts_rendered_output(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    rendered_names: set[str] = set()
    for node in ast.walk(function):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            if value is None:
                continue
            calls = [
                child
                for child in ast.walk(value)
                if isinstance(child, ast.Call) and _is_render_export_call(child)
            ]
            if not calls:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            rendered_names.update(
                name
                for target in targets
                for name in _assigned_names(target)
            )

    for assertion in (
        node for node in ast.walk(function) if isinstance(node, ast.Assert)
    ):
        asserted_nodes = list(ast.walk(assertion.test))
        if any(
            isinstance(node, ast.Call) and _is_render_export_call(node)
            for node in asserted_nodes
        ):
            return True
        asserted_names = {
            node.id for node in asserted_nodes if isinstance(node, ast.Name)
        }
        if rendered_names & asserted_names:
            return True
    return False


def _is_render_export_call(call: ast.Call) -> bool:
    name = _call_name(call.func).lower().split(".")[-1]
    return "render" in name or "export" in name


def _assigned_names(target: ast.expr) -> set[str]:
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        return {
            name
            for element in target.elts
            for name in _assigned_names(element)
        }
    return set()


def _is_test_path(path: Path, package_root: Path) -> bool:
    try:
        relative = path.relative_to(package_root)
    except ValueError:
        return False
    return any(part == "tests" or part.startswith("test_") for part in relative.parts)


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return ""


def _result(
    asset: SkillAsset,
    *,
    check_id: str,
    profile: str,
    status: Status,
    severity: Severity,
    required: bool,
    message: str,
) -> CheckResult:
    return CheckResult(
        asset.asset_id,
        check_id,
        profile,
        status,
        severity,
        required,
        message,
    )


def _harness_result(
    asset: HarnessAsset,
    check_id: str,
    status: Status,
    severity: Severity,
    required: bool,
    message: str,
) -> CheckResult:
    return CheckResult(
        asset.asset_id,
        check_id,
        HARNESS_PROFILE,
        status,
        severity,
        required,
        message,
    )


def _not_applicable(
    asset: HarnessAsset, check_id: str, message: str
) -> CheckResult:
    return _harness_result(
        asset,
        check_id,
        Status.NOT_APPLICABLE,
        Severity.INFO,
        False,
        message,
    )
