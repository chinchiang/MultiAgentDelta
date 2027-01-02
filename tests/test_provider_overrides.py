"""providers.yaml 不帶組織專屬端點，本機以不入版控的覆寫檔提供（#537）。

- config/providers.yaml 的內網 provider 是範例佔位、enabled: false。
- config/providers.local.yaml（.gitignore）由 vibesec_providers.load_config 合併：
  只能改既有 provider 的設定；allowed_data_classes 與 rotation 只能由 providers.yaml 決定（AGENTS.md 規則 7）。
- 啟用中的 provider 不得用範例佔位網域（validate 用 vibesec_providers.config_problems 檢查）。
預期值寫成字面值，不從程式推導。不連網、不讀任何金鑰值。
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import vibesec_providers  # noqa: E402

INTRANET = ("intranet-deepseek", "intranet-glm")
# 修改前（main 9fbce0b 之前的 providers.yaml）能收 confidential 的啟用 provider：iec-deepseek、iec-glm、lmstudio-local。
# 改名後提供覆寫，集合要相同（#537 驗收條件）。
CONFIDENTIAL_BEFORE = ["intranet-deepseek", "intranet-glm", "lmstudio-local"]
OVERRIDE = {"providers": {"intranet-glm": {"enabled": True, "base_url": "https://llm.corp.test-override.net/v1"},
                          "intranet-deepseek": {"enabled": True, "base_url": "https://llm.corp.test-override.net/v1"}}}


def committed() -> dict:
    return yaml.safe_load((ROOT / "config/providers.yaml").read_text(encoding="utf-8"))


def confidential_receivers(cfg: dict) -> list[str]:
    return sorted(n for n in cfg["providers"] if vibesec_providers.may_send(cfg, n, "confidential")[0])


class TreeTestCase(unittest.TestCase):
    """暫存樹：只放本 repo 的 config/providers.yaml，覆寫檔由各測試寫入。"""

    def setUp(self):
        self.root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "config").mkdir()
        shutil.copy(ROOT / "config/providers.yaml", self.root / "config/providers.yaml")

    def enable_approved_routes(self):
        cfg = committed()
        for n in INTRANET:
            cfg["providers"][n]["base_url"] = OVERRIDE["providers"][n]["base_url"]
        (self.root / "config/providers.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
        self.write_override({"providers": {n: {"enabled": True} for n in INTRANET}})

    def write_override(self, doc=None, text=None):
        (self.root / "config/providers.local.yaml").write_text(
            text if text is not None else yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")


class CommittedProvidersTest(unittest.TestCase):
    def test_intranet_providers_are_disabled_placeholders(self):
        pv = committed()["providers"]
        for name in INTRANET:
            self.assertIn(name, pv)
            self.assertIs(pv[name]["enabled"], False, name)
            self.assertTrue(vibesec_providers.is_placeholder_url(pv[name]["base_url"]), pv[name]["base_url"])

    def test_old_org_specific_names_are_gone(self):
        cfg = committed()
        self.assertEqual([n for n in cfg["providers"] if n.startswith("iec-")], [])
        rot = cfg["rotation"]
        self.assertEqual(rot["sensitive_data_providers"], ["intranet-deepseek", "intranet-glm", "lmstudio-local", "onprem_vllm"])
        # #364：沒有讀取者的 fallback_order、high_risk_min_families 已刪除；高風險門檻只看 vibesec.yaml review.min_families_for_high_risk
        self.assertEqual(sorted(rot), ["budget", "roles", "sensitive_data_providers"])

    def test_committed_config_has_no_problems(self):
        self.assertEqual(vibesec_providers.config_problems(committed()), [])

    def test_without_override_only_lmstudio_receives_confidential(self):
        self.assertEqual(confidential_receivers(committed()), ["lmstudio-local"])


class PlaceholderUrlTest(unittest.TestCase):
    def test_placeholder_hosts(self):
        for url in ("https://llm.example.internal/v1", "https://example.com/v1", "http://api.example.org",
                    "https://x.example.net:8443/v1", "https://llm.example/v1", "https://a.invalid/v1", "https://a.test/v1",
                    "HTTPS://LLM.EXAMPLE.INTERNAL/v1", "https://a.test./v1", "https://llm.example.internal./v1",
                    "http://192.0.2.10:8000/v1", "http://198.51.100.7/v1", "https://203.0.113.200/v1"):
            self.assertTrue(vibesec_providers.is_placeholder_url(url), url)

    def test_real_hosts(self):
        for url in ("https://api.anthropic.com", "https://api.openai.com/v1", "http://127.0.0.1:5422/v1",
                    "http://vllm.internal:8000/v1", "https://examples.com/v1", "https://myexample.org/v1", None, "",
                    "http://192.0.3.10/v1", "http://10.0.0.5:8000/v1"):
            self.assertFalse(vibesec_providers.is_placeholder_url(url), url)

    def test_enabled_provider_with_placeholder_is_a_problem(self):
        cfg = committed()
        self.assertIn("intranet-glm", cfg["providers"])
        cfg["providers"]["intranet-glm"]["enabled"] = True
        self.assertEqual(vibesec_providers.config_problems(cfg),
                         ["provider 'intranet-glm' 是 enabled: true，但 base_url 是範例佔位網域（https://llm.example.internal/v1）："
                          "請以受信任的 config/providers.yaml 設定核准端點（#708）"])

    def test_disabled_placeholder_is_fine(self):
        cfg = committed()
        cfg["providers"]["anthropic-cloud"]["base_url"] = "https://api.example.com"
        cfg["providers"]["anthropic-cloud"]["enabled"] = False
        self.assertEqual(vibesec_providers.config_problems(cfg), [])


class OverrideTest(TreeTestCase):
    def test_no_override_equals_committed(self):
        self.assertEqual(vibesec_providers.load_config(self.root), committed())

    def test_override_restores_the_same_confidential_receivers(self):
        self.enable_approved_routes()
        cfg = vibesec_providers.load_config(self.root)
        self.assertEqual(confidential_receivers(cfg), CONFIDENTIAL_BEFORE)
        self.assertIn("intranet-glm", cfg["providers"])
        self.assertEqual(cfg["providers"]["intranet-glm"]["base_url"], "https://llm.corp.test-override.net/v1")
        self.assertEqual(cfg["providers"]["intranet-glm"]["model"], committed()["providers"]["intranet-glm"]["model"])
        self.assertEqual(cfg["providers"]["intranet-glm"]["allowed_data_classes"], ["public", "internal", "confidential", "pii"])

    def test_override_that_enables_a_placeholder_fails_closed(self):
        """覆寫檔只寫 enabled: true、沒給 base_url：合併後仍是範例佔位網域 → 載入失敗，不會送往佔位主機。"""
        self.write_override({"providers": {"intranet-glm": {"enabled": True}}})
        with self.assertRaisesRegex(ValueError, "intranet-glm"):
            vibesec_providers.load_config(self.root)

    def test_override_may_change_other_keys(self):
        self.write_override({"providers": {"lmstudio-local": {"model": "qwen/qwen3", "family": "qwen", "timeout_seconds": 900}}})
        p = vibesec_providers.load_config(self.root)["providers"]["lmstudio-local"]
        self.assertEqual((p["model"], p["family"], p["timeout_seconds"]), ("qwen/qwen3", "qwen", 900))

    def test_override_cannot_widen_data_classes(self):
        self.write_override({"providers": {"anthropic-cloud": {"allowed_data_classes": ["public", "internal", "confidential"]}}})
        with self.assertRaisesRegex(ValueError, "allowed_data_classes"):
            vibesec_providers.load_config(self.root)

    def test_override_cannot_change_rotation(self):
        self.write_override({"providers": {}, "rotation": {"sensitive_data_providers": ["anthropic-cloud"]}})
        with self.assertRaisesRegex(ValueError, "rotation"):
            vibesec_providers.load_config(self.root)

    def test_override_cannot_add_providers(self):
        self.write_override({"providers": {"mystery-llm": {"enabled": True}}})
        with self.assertRaisesRegex(ValueError, "mystery-llm"):
            vibesec_providers.load_config(self.root)

    def test_broken_override_fails_closed(self):
        for label, text in (("壞 YAML", "providers: [\n"), ("不是物件", "- a\n"), ("providers 不是物件", "providers: [a]\n"),
                            ("provider 設定不是物件", "providers:\n  intranet-glm: on\n")):
            with self.subTest(label):
                self.write_override(text=text)
                with self.assertRaises(ValueError):
                    vibesec_providers.load_config(self.root)

    def test_review_provider_reads_the_override(self):
        import review_provider
        self.enable_approved_routes()
        try:
            p = review_provider.load_provider("intranet-glm", self.root)
        except KeyError as e:
            self.fail(f"load_provider 找不到 intranet-glm：{e}")
        self.assertEqual((p["name"], p["enabled"], p["base_url"]),
                         ("intranet-glm", True, "https://llm.corp.test-override.net/v1"))

    def test_g4_review_reads_the_override(self):
        import g4_review
        shutil.copy(ROOT / "vibesec.yaml", self.root / "vibesec.yaml")
        self.write_override({"providers": {"lmstudio-local": {"family": "qwen"}}})
        self.assertEqual(g4_review.load_cfg(self.root)["provider_family"]["lmstudio-local"], "qwen")


class OverrideTrackedTest(TreeTestCase):
    """validate 用 override_tracked 擋下被 git 追蹤的覆寫檔；git 無法回答時不得當成沒追蹤（規則 2）。"""

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)

    def test_absent_is_not_tracked(self):
        self.assertIs(vibesec_providers.override_tracked(self.root), False)

    def test_untracked_and_tracked(self):
        self.git("init", "-q")
        self.write_override(OVERRIDE)
        self.assertIs(vibesec_providers.override_tracked(self.root), False)
        self.git("add", "-f", "config/providers.local.yaml")
        self.assertIs(vibesec_providers.override_tracked(self.root), True)

    def test_not_a_git_tree_raises(self):
        self.write_override(OVERRIDE)
        # 主機的上層目錄可能本身就是 git repo（例如家目錄）：限制 git 不往暫存樹之外找
        with mock.patch.dict(os.environ, {"GIT_CEILING_DIRECTORIES": str(self.root.parent)}):
            with self.assertRaises(OSError):
                vibesec_providers.override_tracked(self.root)


class GitignoreTest(unittest.TestCase):
    def test_override_file_is_ignored(self):
        lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        self.assertIn("config/providers.local.yaml", lines)


if __name__ == "__main__":
    unittest.main()
