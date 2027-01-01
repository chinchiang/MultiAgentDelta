"""驗證輸入邊界與 library 命令列（#714）。"""
import os
from pathlib import Path
import shutil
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
            for name in ("config", "schemas"):
                shutil.copytree(ROOT / name, tree / name)
            for name in ("vibesec.yaml", "AGENTS.md", "README.md"):
                shutil.copyfile(ROOT / name, tree / name)
            subprocess.run(["git", "init", "-q"], cwd=tree, env=env, check=True)
            (tree / ".gitignore").write_text("scratch/\n", encoding="utf-8")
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
            self.assertIn("new.md", result.stdout, result.stderr)
            self.assertIn("scratch/tracked.md", result.stdout)
            self.assertNotIn("scratch/ignored.md", result.stdout)
            self.assertNotIn("scratch/ignored.yaml", result.stdout)
            self.assertIn("unsafe.yaml: sign：attestations: write", result.stdout)
