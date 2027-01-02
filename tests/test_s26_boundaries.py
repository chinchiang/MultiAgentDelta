"""以實際部署設定和本機回環服務檢驗外送邊界。"""
from pathlib import Path
import unittest
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


class AgentIsolation(unittest.TestCase):
    def test_default_runtime_has_no_external_network(self):
        config = yaml.safe_load((ROOT / "containers/c-claude/compose.yaml").read_text(encoding="utf-8"))
        agent = config["services"]["c-claude"]
        self.assertEqual(agent.get("network_mode"), "none")
        self.assertFalse(agent.get("environment"))
        for limit in ("mem_limit", "cpus", "pids_limit"):
            self.assertTrue(agent.get(limit))


class ToolIsolation(unittest.TestCase):
    def test_evals_exports_only_scanner_commands(self):
        action = yaml.safe_load((ROOT / ".github/actions/vibesec-pip-install/action.yml").read_text(encoding="utf-8"))
        run = action["runs"]["steps"][0]["run"]
        self.assertIn("requirements-evals.txt", run)
        self.assertIn("python3 -I -m venv", run)
        self.assertIn('--require-hashes -r "$FILE"', run)
        self.assertIn('for tool in semgrep checkov', run)
        self.assertIn('echo "$tools/commands" >> "$GITHUB_PATH"', run)
        self.assertNotIn('/bin" >> "$GITHUB_PATH"', run)


class OutputBoundaries(unittest.TestCase):
    def test_comparison_outputs_are_private(self):
        import tempfile
        import prepare_comparison
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "experiment"
            prepare_comparison.write({"packets": {}, "plan.json": "{}", "answer-key.json": "{}", "run.sh": ""}, out)
            self.assertEqual((out / "run.sh").stat().st_mode & 0o777, 0o700)
            self.assertEqual(out.stat().st_mode & 0o077, 0)

    def test_oauth_rejects_non_https_before_transport(self):
        import g5_auth
        import target_profile
        prof = target_profile.TargetProfile(origin="http://127.0.0.1:8000", name="test", entry={
            "auth": {"kind": "oauth_client_credentials", "token_url": "http://example.invalid/token",
                     "token_path": "access_token"}, "checks": {}})
        requests = []

        def transport(url, *args):
            requests.append(url)
            return 403, ""

        result = g5_auth.acquire_tokens(prof.origin, prof, {"VIBESEC_CLIENT_ID_A": "a",
            "VIBESEC_CLIENT_SECRET_A": "fixture"}, root=ROOT, transport=transport)
        self.assertTrue(result.error_reason)
        self.assertEqual(requests, [])
