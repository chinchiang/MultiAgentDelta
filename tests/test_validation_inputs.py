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
            result = subprocess.run([sys.executable, str(ROOT / "scripts/g1_screen.py"), option],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("tests/test_g1_screen.py", result.stderr)

    def test_ignored_untracked_and_tracked(self):
        with tempfile.TemporaryDirectory() as d:
            tree = Path(d) / "repo"
            shutil.copytree(ROOT, tree, ignore=shutil.ignore_patterns(".git", "scratch", ".venv", "reports", "_trusted"))
            subprocess.run(["git", "init", "-q"], cwd=tree, check=True)
            (tree / "scratch").mkdir()
            for rel in ("scratch/ignored.md", "scratch/tracked.md", "new.md"):
                (tree / rel).write_text("vibesec.g4.invalid-test-id", encoding="utf-8")
            subprocess.run(["git", "add", "-f", "scratch/tracked.md"], cwd=tree, check=True)
            result = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/validate.py")],
                                    env=dict(os.environ, VIBESEC_PROJECT_ROOT=d + "/repo", VIBESEC_VALIDATE_NO_TARGET_CODE="1"),
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("new.md", result.stdout)
            self.assertIn("scratch/tracked.md", result.stdout)
            self.assertNotIn("scratch/ignored.md", result.stdout)
