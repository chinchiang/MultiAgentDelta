"""第三方評測工具不能繼承工作流程的權杖與使用者設定。"""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import run_evals


class ScannerIsolation(unittest.TestCase):
    def test_fixture_tools_receive_only_local_settings(self):
        case = {"input": {"path": "sample.py", "snippet": "pass"}}
        for runner in (run_evals.SemgrepRunner(), run_evals.CheckovRunner(), run_evals.GitleaksRunner()):
            with self.subTest(tool=type(runner).__name__), patch.dict(os.environ, {
                "GH_TOKEN": "fixture", "PYTHONPATH": "fixture", "HOME": "/caller",
                "CUSTOM_API_KEY": "fixture", "GITHUB_ENV": "fixture",
            }), patch.object(run_evals.subprocess, "run") as run:
                run.return_value.stdout = "{}"
                run.return_value.returncode = 1 if runner.name == "gitleaks" else 0
                runner.run(case)
                env = run.call_args.kwargs["env"]
                self.assertEqual(set(env) & {"GH_TOKEN", "PYTHONPATH", "CUSTOM_API_KEY", "GITHUB_ENV"}, set())
                self.assertNotEqual(env["HOME"], "/caller")
                self.assertFalse(Path(env["HOME"]).exists())

    def test_garak_uses_only_trusted_lock_and_private_environment(self):
        wf = yaml.safe_load((ROOT / ".github/workflows/staging-blackbox.yml").read_text(encoding="utf-8"))
        step = next(s for j in wf["jobs"].values() for s in j["steps"] if s.get("name", "").startswith("G6 garak"))
        code = step["run"]
        self.assertNotIn("REQ=requirements-garak.txt", code)
        self.assertIn('REQ=_trusted/requirements-garak.txt', code)
        self.assertIn('python3 -I -m venv "$GARAK_ROOT/venv"', code)
        self.assertIn('env -i HOME="$GARAK_ROOT/home"', code)
        self.assertNotIn('find "$HOME/', code)
