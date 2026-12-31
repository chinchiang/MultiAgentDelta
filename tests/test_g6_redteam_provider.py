"""G6 外部目標資料分級宣告與地端 provider 挑選測試（#359）。"""
import contextlib
import io
import pathlib
import shutil
import sys
import tempfile
import unittest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import g6_redteam_provider  # noqa: E402


class TestG6ExternalDataClass(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        # 執行期組假金鑰避免觸發 gitleaks
        self.secret = "-".join(("sk", "test", "fake", "359"))

    def make_tree(self, targets: dict, *, enable_onprem: bool = False) -> pathlib.Path:
        r = self.tmp / f"tree-{len(list(self.tmp.iterdir()))}"
        (r / "config/promptfoo").mkdir(parents=True)
        (r / "schemas").mkdir(parents=True)
        shutil.copy(ROOT / "config/promptfoo/promptfooconfig.yaml", r / "config/promptfoo/promptfooconfig.yaml")
        shutil.copy(ROOT / "schemas/target-profile.schema.json", r / "schemas/target-profile.schema.json")
        prov = yaml.safe_load((ROOT / "config/providers.yaml").read_text(encoding="utf-8"))
        if enable_onprem:
            prov["providers"]["onprem_vllm"]["enabled"] = True
        (r / "config/providers.yaml").write_text(yaml.safe_dump(prov, allow_unicode=True), encoding="utf-8")
        (r / "config/target-profiles.yaml").write_text(
            yaml.safe_dump({"targets": targets}, allow_unicode=True), encoding="utf-8"
        )
        return r

    def run_cli(self, root: pathlib.Path, args: list[str], env: dict[str, str]):
        out_path = root / "out-redteam.yaml"
        buf, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            rc = g6_redteam_provider.main(args + ["--out", str(out_path)], environ=env, root=root)
        text = out_path.read_text(encoding="utf-8") if out_path.exists() else None
        self.assertNotIn(self.secret, buf.getvalue() + err.getvalue() + (text or ""))
        return rc, buf.getvalue().strip(), yaml.safe_load(text) if text else None

    def test_external_without_data_class_is_skipped_even_with_onprem(self):
        root = self.make_tree({"https://staging.example:443": {"name": "stg", "checks": {}}}, enable_onprem=True)
        rc, out, cfg = self.run_cli(
            root,
            ["--target-kind", "external", "--target-url", "https://staging.example"],
            {"ANTHROPIC_API_KEY": self.secret, "ONPREM_VLLM_API_KEY": self.secret},
        )
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("skipped="))
        self.assertIn("data_class", out)
        self.assertIsNone(cfg)

    def test_external_internal_uses_cloud_provider(self):
        root = self.make_tree({"https://staging.example:443": {"name": "stg", "data_class": "internal", "checks": {}}})
        rc, out, cfg = self.run_cli(
            root,
            ["--target-kind", "external", "--target-url", "https://staging.example"],
            {"ANTHROPIC_API_KEY": self.secret},
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out, "provider=anthropic-cloud")
        self.assertIsNotNone(cfg)
        self.assertTrue(str(cfg["redteam"]["provider"]).startswith("anthropic:messages:"))

    def test_external_confidential_rejects_cloud_and_uses_onprem(self):
        root = self.make_tree(
            {"https://staging.example:443": {"name": "stg", "data_class": "confidential", "checks": {}}},
            enable_onprem=True,
        )
        rc, out, cfg = self.run_cli(
            root,
            ["--target-kind", "external", "--target-url", "https://staging.example"],
            {"ANTHROPIC_API_KEY": self.secret, "ONPREM_VLLM_API_KEY": self.secret},
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out, "provider=onprem_vllm")
        self.assertIsInstance(cfg["redteam"]["provider"], dict)
        self.assertEqual(cfg["redteam"]["provider"]["config"]["apiBaseUrl"], "http://vllm.internal:8000/v1")
        self.assertEqual(cfg["redteam"]["provider"]["config"]["apiKeyEnvar"], "ONPREM_VLLM_API_KEY")

    def test_external_pii_with_only_cloud_key_is_skipped(self):
        root = self.make_tree({"https://staging.example:443": {"name": "stg", "data_class": "pii", "checks": {}}})
        rc, out, cfg = self.run_cli(
            root,
            ["--target-kind", "external", "--target-url", "https://staging.example"],
            {"ANTHROPIC_API_KEY": self.secret, "OPENAI_API_KEY": self.secret},
        )
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("skipped="))
        self.assertIn("pii", out)
        self.assertIsNone(cfg)

    def test_lab_respects_stricter_profile_data_class(self):
        root = self.make_tree({"http://127.0.0.1:8000": {"name": "vulnapp", "data_class": "confidential", "checks": {}}})
        rc, out, cfg = self.run_cli(
            root,
            ["--target-kind", "lab", "--target-url", "http://127.0.0.1:8000"],
            {"ANTHROPIC_API_KEY": self.secret},
        )
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("skipped="))
        self.assertIn("confidential", out)
        self.assertIsNone(cfg)


if __name__ == "__main__":
    unittest.main()
