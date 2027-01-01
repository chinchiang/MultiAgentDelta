"""驗證輸入邊界與 library 命令列（#714）。"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ValidationInputs(unittest.TestCase):
    def test_library_rejects_cli(self):
        for option in ("selftest", "--help"):
            result = subprocess.run([sys.executable, "-X", "utf8", "-I", str(ROOT / "scripts/g1_screen.py"), option],
                                    capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(result.returncode, 2)
            self.assertIn("tests/test_g1_screen.py", result.stderr)

    def test_ignored_untracked_and_tracked(self):
        with tempfile.TemporaryDirectory() as d:
            tree = Path(d) / "repo"
            env = dict(os.environ, HOME=d, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                       VIBESEC_PROJECT_ROOT=str(tree), VIBESEC_VALIDATE_NO_TARGET_CODE="1")
            tree.mkdir()
            # 受驗樹只提供進入檔案收集流程需要的固定輸入，故意保留其他缺件。
            for name, data in {
                "vibesec.yaml": "mode: shadow\nrisk_tier: L2",
                "README.md": "",
                "config/catalogs/cwe-map.yaml": "rules: {vibesec.g4.sample: {}}",
                "config/checkov/.checkov.yaml": "{}",
                "config/promptfoo/promptfooconfig.yaml": "{}",
                "config/semgrep/vibesec-rules.yaml": "rules: []",
                "config/policy/blocking-policy.yaml": (
                    "default_tier: advisory\nincomplete_gate_is_blocking_in_enforce: [G1]\nblocking: []"),
                "docs/01-ignored.md": "| `vibesec.g4.sample` | blocking |",
                "docs/01-visible.md": "| `vibesec.g4.sample` | blocking |",
                "docs/templates/ignored.json": "invalid",
                "schemas/ignored.json": "invalid",
                "config/checkov/custom/ignored.yaml": "invalid: [",
                "docs/templates/new.json": "invalid",
            }.items():
                (tree / name).parent.mkdir(parents=True, exist_ok=True)
                (tree / name).write_text(data, encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=tree, env=env, check=True)
            (tree / ".gitignore").write_text("scratch/\nignored.*\n01-ignored.md\n", encoding="utf-8")
            (tree / "scratch").mkdir()
            cases = tree / "evals/cases/scratch"
            cases.mkdir(parents=True)
            (cases / "ignored.yaml").write_text("id: ignored", encoding="utf-8")
            workflows = tree / ".github/workflows"
            workflows.mkdir(parents=True)
            (workflows / "unsafe.yaml").write_text(
                "jobs: {sign: {permissions: {attestations: write}, steps: []}}", encoding="utf-8")
            for rel in ("scratch/ignored.md", "scratch/tracked.md", "new.md"):
                (tree / rel).write_text("vibesec.g4.invalid-test-id", encoding="utf-8")
            subprocess.run(["git", "add", "-f", "scratch/tracked.md"], cwd=tree, env=env, check=True)
            result = subprocess.run([sys.executable, "-X", "utf8", "-I", str(ROOT / "scripts/validate.py")],
                                    env=env,
                                    capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("01-ignored.md", result.stdout)
            self.assertIn("01-visible.md:1:", result.stdout)
            self.assertNotIn("ignored.json", result.stdout)
            self.assertIn("docs/templates/new.json", result.stdout, result.stderr)
            self.assertIn("new.md", result.stdout, result.stderr)
            self.assertIn("scratch/tracked.md", result.stdout)
            self.assertNotIn("scratch/ignored.md", result.stdout)
            self.assertNotIn("scratch/ignored.yaml", result.stdout)
            self.assertIn("unsafe.yaml: sign：attestations: write", result.stdout)
