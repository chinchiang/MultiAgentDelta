"""本機標頭案例必須使用已核對的被動規則，執行錯誤不得當成未命中。"""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from run_evals import ZapRunner


class ZapFixture(unittest.TestCase):
    def test_verified_rules(self):
        runner = ZapRunner()
        self.assertTrue(hasattr(runner, "stage_rules"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            def download(url, dest, **kwargs):
                dest.write_bytes(b"fixture")
            with self.assertRaises(ValueError):
                runner.stage_rules(path, download)
            with patch.object(runner, "BETA_SHA256", hashlib.sha256(b"fixture").hexdigest()):
                self.assertEqual(runner.stage_rules(path, download).read_bytes(), b"fixture")

    def test_baseline_result(self):
        self.assertTrue(hasattr(ZapRunner, "baseline_ok"))
        for code in (0, 1, 2):
            self.assertTrue(ZapRunner.baseline_ok(code))
        for code in (-1, 3, 125):
            self.assertFalse(ZapRunner.baseline_ok(code))

    def test_offline(self):
        import os
        runner = ZapRunner()
        runner.network = False
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            with patch("fetch_gitleaks.https_download", side_effect=AssertionError("離線不可下載")):
                with self.assertRaises(OSError):
                    runner.stage_rules(Path(tmp))
        self.assertEqual(runner.pull_options(), ["--pull=never"])

    def test_redirect(self):
        import urllib.request
        self.assertTrue(hasattr(ZapRunner, "rule_opener"))
        opener = ZapRunner.rule_opener()
        redirect = next(h for h in opener.handlers if isinstance(h, urllib.request.HTTPRedirectHandler))
        req = urllib.request.Request("https://example.invalid")
        with self.assertRaises(OSError):
            redirect.redirect_request(req, None, 302, "", {}, "http://example.invalid")

    def test_volume_query_failure(self):
        import os
        import subprocess
        import shutil
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(__file__).resolve().parents[1] / "containers/c-claude/verify.sh"
            shutil.copy(script, tmp)
            for name in ("docker", "docker-compose"):
                tool = Path(tmp) / name
                tool.write_text('#!/bin/sh\nif [ "$1" = volume ]; then exit 42; fi\nexit 77\n')
                tool.chmod(0o700)
            result = subprocess.run(["bash", str(Path(tmp) / "verify.sh")], timeout=30,
                                    env={"PATH": tmp + os.pathsep + os.environ["PATH"], "TMPDIR": tmp})
            self.assertEqual(result.returncode, 42)

    def test_ci_inputs(self):
        import yaml
        workflow = Path(__file__).resolve().parents[1] / ".github/workflows/pr-gates.yml"
        steps = yaml.safe_load(workflow.read_bytes())["jobs"]["evals"]["steps"]
        prepare = next(s["run"] for s in steps if s.get("id") == "trees")
        self.assertIn("docker pull ghcr.io/zaproxy/zaproxy:stable@sha256:", prepare)
        self.assertIn(ZapRunner.BETA_SHA256, prepare)
        self.assertIn("sha256sum --check", prepare)
        self.assertIn("VIBESEC_ZAP_BETA=", prepare)

    def test_beta_diagnostics(self):
        self.assertTrue(hasattr(ZapRunner, "beta_observed"))
        first = "WARN-NEW: Permissions Policy Header Not Set [10063] x 1 "
        second = "PASS: Cross-Origin-Embedder-Policy [90004]"
        self.assertTrue(ZapRunner.beta_observed(first + "\n" + second))
        for log in ("", first, second, first + "\nDEBUG: rule [90004]"):
            self.assertFalse(ZapRunner.beta_observed(log))

    def test_truncated_download(self):
        import http.client
        def broken(*args, **kwargs):
            raise http.client.IncompleteRead(b"partial")
        with tempfile.TemporaryDirectory() as tmp:
            try:
                with self.assertRaises(OSError):
                    ZapRunner().stage_rules(Path(tmp), broken)
            except http.client.HTTPException:
                self.fail("下載中斷未正規化為 I/O 錯誤")
