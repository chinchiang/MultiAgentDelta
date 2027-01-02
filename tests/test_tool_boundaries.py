"""檢驗雜湊鎖檔拆分與兩個 staging 工具的私有環境。"""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / ".github/actions/vibesec-pip-install"


class ToolBoundaries(unittest.TestCase):
    def test_each_lock_keeps_exact_blocks(self):
        script = ACTION / "split.py"
        self.assertTrue(script.is_file())
        lock = ROOT / "requirements-evals.txt"
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, "-X", "utf8", "-I", script, lock, tmp], check=True)
            raw = lock.read_text(encoding="utf-8")
            for name, need, forbidden in (("semgrep", "mcp", {"checkov", "ecdsa", "orjson"}),
                                          ("checkov", "ecdsa", {"semgrep", "mcp"})):
                data = (Path(tmp) / f"{name}.txt").read_text(encoding="utf-8")
                packages = set(re.findall(r"^([\w.-]+)==", data, re.M))
                self.assertTrue({name, need} <= packages)
                self.assertFalse(forbidden & packages)
                for block in re.split(r"(?=^[\w.-]+==)", data, flags=re.M)[1:]:
                    self.assertIn("--hash=sha256:", block)
                    self.assertIn(block, raw)
        code = (ACTION / "action.yml").read_text(encoding="utf-8")
        self.assertIn('venv "$tools/$tool/venv"', code)
        self.assertIn('pip check', code)

    def test_staging_executors_do_not_share_home_or_inherit_the_job(self):
        wf = yaml.safe_load((ROOT / ".github/workflows/staging-blackbox.yml").read_text(encoding="utf-8"))
        def step(prefix):
            return next(s["run"] for job in wf["jobs"].values() for s in job["steps"]
                        if s.get("name", "").startswith(prefix))
        self.assertIn('env -i HOME="$PF_DIR/home"', step("G6 promptfoo eval"))
        self.assertIn("run_redteam()", step("G6 promptfoo redteam"))
        self.assertIn('TMPDIR="$GARAK_ROOT/tmp"', step("G6 garak"))

    def test_redteam_environment(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp) / "promptfoo-cli/node_modules/.bin/promptfoo"
            tool.parent.mkdir(parents=True)
            tool.write_text('#!/bin/sh\ntest "$GLM_LOCAL_KEY" = fixture && test -z "$OTHER" && test "$HOME" = "$TMPDIR" && test "$PWD" = "$HOME"\n')
            tool.chmod(0o700)
            env = dict(PATH=os.defpath, RUNNER_TEMP=tmp, GLM_LOCAL_KEY="fixture", OTHER="forbidden",
                       VIBESEC_TARGET_URL="http://127.0.0.1")
            wf = yaml.safe_load((ROOT / ".github/workflows/staging-blackbox.yml").read_text(encoding="utf-8"))
            code = next(s["run"] for job in wf["jobs"].values() for s in job["steps"] if s.get("id") == "pfred")
            function = code[code.index("run_redteam()"):code.index('run_redteam "$PF_DIR')]
            args = ["/bin/bash", "-eo", "pipefail", "-c", function + 'run_redteam "$@"', "test", tool, "redteam", "run"]
            subprocess.run(args, env=env, check=True)
            env["DEEPSEEK_LOCAL_KEY"] = "fixture"
            self.assertEqual(subprocess.run(args, env=env).returncode, 2)
