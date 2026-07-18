import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SOFTWARE_ROOT = Path(__file__).resolve().parents[4]
HARNESS_ROOT = SOFTWARE_ROOT / "agent-harness"
STANDALONE_ROOT = SOFTWARE_ROOT if (SOFTWARE_ROOT / "setup.py").is_file() else None


def _find_contribution_root() -> Path:
    candidates = [SOFTWARE_ROOT, *SOFTWARE_ROOT.parents]
    for candidate in candidates:
        if (candidate / "CONTRIBUTING.md").is_file() and (candidate / "registry.json").is_file():
            return candidate
    raise AssertionError("unable to locate contribution root containing CONTRIBUTING.md and registry.json")


CONTRIBUTION_ROOT = _find_contribution_root()


class AgentHarnessPackagingTests(unittest.TestCase):
    def test_agent_harness_packaging_files_exist(self):
        self.assertTrue((HARNESS_ROOT / "setup.py").is_file())
        self.assertTrue((HARNESS_ROOT / "pyproject.toml").is_file())

    def test_agent_harness_contains_canonical_package_tree(self):
        expected_paths = [
            HARNESS_ROOT / "cli_anything" / "mubu" / "__init__.py",
            HARNESS_ROOT / "cli_anything" / "mubu" / "__main__.py",
            HARNESS_ROOT / "cli_anything" / "mubu" / "mubu_cli.py",
            HARNESS_ROOT / "cli_anything" / "mubu" / "utils" / "__init__.py",
            HARNESS_ROOT / "cli_anything" / "mubu" / "utils" / "repl_skin.py",
            HARNESS_ROOT / "cli_anything" / "mubu" / "skills" / "SKILL.md",
            HARNESS_ROOT / "cli_anything" / "mubu" / "tests" / "TEST.md",
        ]
        for path in expected_paths:
            self.assertTrue(path.is_file(), msg=f"missing canonical harness file: {path}")

    def test_agent_harness_contains_canonical_test_modules(self):
        expected_paths = [
            HARNESS_ROOT / "cli_anything" / "mubu" / "tests" / "test_mubu_probe.py",
            HARNESS_ROOT / "cli_anything" / "mubu" / "tests" / "test_cli_entrypoint.py",
            HARNESS_ROOT / "cli_anything" / "mubu" / "tests" / "test_agent_harness.py",
            HARNESS_ROOT / "cli_anything" / "mubu" / "tests" / "test_core.py",
            HARNESS_ROOT / "cli_anything" / "mubu" / "tests" / "test_full_e2e.py",
        ]
        for path in expected_paths:
            self.assertTrue(path.is_file(), msg=f"missing canonical harness test: {path}")

    def test_contribution_files_exist(self):
        self.assertTrue((CONTRIBUTION_ROOT / "CONTRIBUTING.md").is_file())
        self.assertTrue((CONTRIBUTION_ROOT / "registry.json").is_file())

    def test_agent_harness_setup_reports_expected_name(self):
        result = subprocess.run(
            [sys.executable, str(HARNESS_ROOT / "setup.py"), "--name"],
            cwd=HARNESS_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(result.stdout.strip(), "cli-anything-mubu")

    def test_agent_harness_setup_reports_expected_version(self):
        result = subprocess.run(
            [sys.executable, str(HARNESS_ROOT / "setup.py"), "--version"],
            cwd=HARNESS_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(result.stdout.strip(), "0.1.1")

    def test_root_setup_targets_canonical_harness_source(self):
        if STANDALONE_ROOT is None:
            self.assertFalse((SOFTWARE_ROOT / "setup.py").exists())
            self.assertTrue((SOFTWARE_ROOT / "agent-harness" / "setup.py").is_file())
            return
        setup_text = (STANDALONE_ROOT / "setup.py").read_text()
        self.assertIn('find_namespace_packages(where="agent-harness"', setup_text)
        self.assertIn('package_dir={"": "agent-harness"}', setup_text)

    def test_setup_files_declare_click_runtime_dependency(self):
        harness_setup = (HARNESS_ROOT / "setup.py").read_text()
        if STANDALONE_ROOT is not None:
            root_setup = (STANDALONE_ROOT / "setup.py").read_text()
            self.assertIn('"click>=8.0"', root_setup)
        self.assertIn('"click>=8.0"', harness_setup)

    def test_skill_generator_assets_exist(self):
        self.assertTrue((HARNESS_ROOT / "skill_generator.py").is_file())
        self.assertTrue((HARNESS_ROOT / "templates" / "SKILL.md.template").is_file())

    def test_repl_skin_matches_cli_anything_copy_shape(self):
        repl_skin = (HARNESS_ROOT / "cli_anything" / "mubu" / "utils" / "repl_skin.py").read_text()
        self.assertIn('"""cli-anything REPL Skin — Unified terminal interface for all CLI harnesses.', repl_skin)
        self.assertIn("Copy this file into your CLI package at:", repl_skin)
        self.assertIn("skin.print_goodbye()", repl_skin)

    def test_skill_generator_explicit_output_does_not_modify_packaged_skill(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            private_software_root = Path(tmpdir) / SOFTWARE_ROOT.name
            private_harness = shutil.copytree(HARNESS_ROOT, private_software_root / "agent-harness")
            packaged_skill = private_harness / "cli_anything" / "mubu" / "skills" / "SKILL.md"
            packaged_skill.write_bytes(packaged_skill.read_bytes() + b"\n<!-- preserve-private-copy -->\n")
            packaged_skill_before = packaged_skill.read_bytes()
            output_path = Path(tmpdir) / "explicit-output" / "SKILL.md"
            result = subprocess.run(
                [
                    sys.executable,
                    str(private_harness / "skill_generator.py"),
                    str(private_harness),
                    "--output",
                    str(output_path),
                ],
                cwd=private_harness,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            self.assertEqual(packaged_skill.read_bytes(), packaged_skill_before)
            content = output_path.read_text()
            self.assertIn('name: >-\n  cli-anything-mubu', content)
            self.assertIn("## Command Groups", content)
            self.assertIn("### Discover", content)
            self.assertNotIn("### Cli", content)
            self.assertIn("| `docs` |", content)
            self.assertIn("`daily-current`", content)
            self.assertIn("`update-text`", content)
            self.assertIn("### Session", content)
            self.assertIn("| `status` |", content)
            self.assertIn("| `state-path` |", content)
            self.assertIn("MUBU_DAILY_FOLDER", content)
            self.assertNotIn("Workspace/Daily tasks", content)
            self.assertNotIn("Daily tasks resolution", content)
            self.assertIn("## Version\n\n0.1.1", content)

    def test_skill_generator_default_output_updates_canonical_and_packaged_skill(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            private_software_root = Path(tmpdir) / SOFTWARE_ROOT.name
            private_harness = shutil.copytree(HARNESS_ROOT, private_software_root / "agent-harness")
            packaged_skill = private_harness / "cli_anything" / "mubu" / "skills" / "SKILL.md"
            packaged_skill.write_bytes(b"stale packaged skill\n")
            canonical_skill = Path(tmpdir) / "skills" / "cli-anything-mubu" / "SKILL.md"

            result = subprocess.run(
                [sys.executable, str(private_harness / "skill_generator.py"), str(private_harness)],
                cwd=private_harness,
                capture_output=True,
                text=True,
            )

            self.assertEqual(result.returncode, 0, msg=result.stderr)
            self.assertEqual(result.stdout.strip(), str(canonical_skill))
            self.assertTrue(canonical_skill.is_file())
            self.assertEqual(packaged_skill.read_bytes(), canonical_skill.read_bytes())


if __name__ == "__main__":
    unittest.main()
