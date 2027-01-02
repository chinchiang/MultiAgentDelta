"""/vibesec-harness 主 agent（orchestrator）資料分級守衛測試（#542）。"""
import contextlib
import io
import pathlib
import sys
import tempfile
import unittest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import harness_data_guard  # noqa: E402


class TestHarnessDataGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cfg = yaml.safe_load((ROOT / "config/providers.yaml").read_text(encoding="utf-8"))

    def make_policy_root(self, *, enable_onprem: bool = False) -> pathlib.Path:
        pr = self.tmp / f"pol-{len(list(self.tmp.iterdir()))}"
        (pr / "config").mkdir(parents=True)
        cfg = yaml.safe_load((ROOT / "config/providers.yaml").read_text(encoding="utf-8"))
        if enable_onprem:
            cfg["providers"]["onprem_vllm"]["enabled"] = True
        (pr / "config/providers.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
        return pr

    def run_cli(self, target: pathlib.Path, policy_root: pathlib.Path, provider: str = "anthropic-cloud"):
        buf, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            rc = harness_data_guard.main(
                ["--target", str(target), "--orchestrator-provider", provider],
                policy_root=policy_root,
            )
        return rc, buf.getvalue() + err.getvalue()

    def test_missing_threat_model_is_confidential_and_blocks_cloud_orchestrator(self):
        target = self.tmp / "no-tm"
        target.mkdir()
        pr = self.make_policy_root(enable_onprem=True)
        rc_cloud, out_cloud = self.run_cli(target, pr, "anthropic-cloud")
        self.assertEqual(rc_cloud, 2)
        self.assertIn("confidential", out_cloud)
        self.assertIn("incomplete", out_cloud)

        rc_local, out_local = self.run_cli(target, pr, "onprem_vllm")
        self.assertEqual(rc_local, 0)
        self.assertIn("允許", out_local)

    def test_internal_project_blocks_cloud_orchestrator(self):
        target = self.tmp / "internal-proj"
        (target / "docs").mkdir(parents=True)
        (target / "docs/threat-model.yaml").write_text(
            "assets:\n  - id: a1\n    sensitivity: public\n  - id: a2\n    sensitivity: internal\n",
            encoding="utf-8",
        )
        pr = self.make_policy_root()
        rc, out = self.run_cli(target, pr, "anthropic-cloud")
        self.assertEqual(rc, 2)
        self.assertIn("data_class=confidential", out)

    def test_pii_project_blocks_cloud_and_allows_enabled_local(self):
        target = self.tmp / "pii-proj"
        (target / "docs").mkdir(parents=True)
        (target / "docs/threat-model.yaml").write_text(
            "assets:\n  - id: a1\n    sensitivity: internal\n  - id: a2\n    sensitivity: pii\n",
            encoding="utf-8",
        )
        pr = self.make_policy_root(enable_onprem=True)
        rc_cloud, out_cloud = self.run_cli(target, pr, "anthropic-cloud")
        self.assertEqual(rc_cloud, 2)
        self.assertIn("pii", out_cloud)

        rc_local, _ = self.run_cli(target, pr, "onprem_vllm")
        self.assertEqual(rc_local, 0)

    def test_selftest_passes(self):
        self.assertEqual(harness_data_guard.selftest(), [])


if __name__ == "__main__":
    unittest.main()
