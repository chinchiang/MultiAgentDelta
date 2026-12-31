"""外部專案導入自舉腳本測試（#559）。"""
import pathlib
import sys
import tempfile
import unittest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bootstrap_project  # noqa: E402
import vibesec_policy  # noqa: E402


class TestBootstrapProject(unittest.TestCase):
    def test_bootstrap_sanitizes_configs_and_copies_required_files(self):
        with tempfile.TemporaryDirectory() as d:
            dest = pathlib.Path(d) / "clean-repo"
            info = bootstrap_project.bootstrap(
                ROOT,
                dest,
                project_name="acme-api",
                owner="acme-sec",
                risk_tier="L2",
                contains_llm=True,
                include_vulnapp=False,
            )
            self.assertGreater(info["files_copied"], 20)
            vs = yaml.safe_load((dest / "vibesec.yaml").read_text(encoding="utf-8"))
            self.assertEqual(vs["mode"], "shadow")
            self.assertEqual(vs["risk_tier"], "L2")
            self.assertEqual(vs["project"]["name"], "acme-api")
            self.assertEqual(vs["project"]["owner"], "acme-sec")
            self.assertTrue(vs["project"]["contains_llm"])

            bp = yaml.safe_load((dest / "config/policy/blocking-policy.yaml").read_text(encoding="utf-8"))
            self.assertEqual(bp["exceptions"], [])

            tp = yaml.safe_load((dest / "config/target-profiles.yaml").read_text(encoding="utf-8"))
            self.assertEqual(tp["targets"], {})

            for rel in (".github/CODEOWNERS", ".semgrepignore", "docs/threat-model.yaml", "tests"):
                self.assertTrue((dest / rel).exists(), f"缺少 {rel}")

            pol, err = vibesec_policy.load_policy(dest)
            self.assertIsNone(err)
            self.assertEqual(pol.mode, "shadow")
            self.assertEqual(pol.risk_tier, "L2")

    def test_selftest_passes(self):
        self.assertEqual(bootstrap_project.selftest(), [])


if __name__ == "__main__":
    unittest.main()
