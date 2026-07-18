from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


HARNESS_ROOT = Path(__file__).resolve().parents[3]


class AgentHarnessPackagingTests(unittest.TestCase):
    def test_required_files_exist(self):
        required = [
            HARNESS_ROOT / "setup.py",
            HARNESS_ROOT / "pyproject.toml",
            HARNESS_ROOT / "ZOTERO.md",
            HARNESS_ROOT / "skill_generator.py",
            HARNESS_ROOT / "templates" / "SKILL.md.template",
            HARNESS_ROOT / "cli_anything" / "zotero" / "README.md",
            HARNESS_ROOT / "cli_anything" / "zotero" / "zotero_cli.py",
            HARNESS_ROOT / "cli_anything" / "zotero" / "utils" / "repl_skin.py",
            HARNESS_ROOT / "cli_anything" / "zotero" / "skills" / "SKILL.md",
            HARNESS_ROOT / "cli_anything" / "zotero" / "tests" / "TEST.md",
        ]
        for path in required:
            self.assertTrue(path.is_file(), msg=f"missing required file: {path}")

    def test_setup_reports_expected_name(self):
        result = subprocess.run([sys.executable, str(HARNESS_ROOT / "setup.py"), "--name"], cwd=HARNESS_ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(result.stdout.strip(), "cli-anything-zotero")

    def test_setup_reports_expected_version(self):
        result = subprocess.run([sys.executable, str(HARNESS_ROOT / "setup.py"), "--version"], cwd=HARNESS_ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(result.stdout.strip(), "0.1.0")

    def test_skill_generator_explicit_output_does_not_modify_packaged_skill(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            private_software_root = Path(tmpdir) / HARNESS_ROOT.parent.name
            private_harness = shutil.copytree(HARNESS_ROOT, private_software_root / "agent-harness")
            packaged_skill = private_harness / "cli_anything" / "zotero" / "skills" / "SKILL.md"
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
            content = output_path.read_text(encoding="utf-8")
            self.assertIn("cli-anything-zotero", content)
            self.assertIn("## Important Constraints", content)
            self.assertIn("require Zotero's Local API to be enabled", content)
            self.assertIn("## Command Groups", content)
            self.assertIn("### App", content)
            self.assertIn("### Item", content)
            self.assertIn("### Note", content)
            self.assertIn("| `add` |", content)

    def test_skill_generator_default_output_updates_canonical_and_packaged_skill(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            private_software_root = Path(tmpdir) / HARNESS_ROOT.parent.name
            private_harness = shutil.copytree(HARNESS_ROOT, private_software_root / "agent-harness")
            packaged_skill = private_harness / "cli_anything" / "zotero" / "skills" / "SKILL.md"
            packaged_skill.write_bytes(b"stale packaged skill\n")
            canonical_skill = Path(tmpdir) / "skills" / "cli-anything-zotero" / "SKILL.md"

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
