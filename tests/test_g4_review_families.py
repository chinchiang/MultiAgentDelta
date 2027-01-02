"""「至少兩個不同 family」要核對紀錄裡的 model 與 provider 是否啟用，不能只比設定檔的 family 標籤（#573，AGENTS.md 規則 6）。

以前 g4_review 只看 provider 名稱對應的 family 標籤：
- lmstudio-local（標 nvidia）實際載入 DeepSeek 權重，加上 deepseek-cloud → 算成 2 個 family；
- enabled: false 的 onprem_vllm 出現在紀錄中，照樣被接受為 state: ran 的 family；
- claude-code-subagent 寫死 anthropic，Claude Code 指向相容端點、或紀錄沒有 model 時也照算。
預期值寫成字面值。不連網、不讀金鑰。
"""
import copy
import pathlib
import shutil
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import g4_review  # noqa: E402
import vibesec_providers  # noqa: E402
from g4_static import LLM_CONTROL  # noqa: E402

BLOCKING_RULE = "vibesec.g4.missing-owner-filter"   # 本 repo（risk_tier L3）下是 blocking → 高風險


def record(providers, data_class="internal", finding_providers=None):
    """無分歧的審查紀錄：providers 是 [(provider, family, model, state)]；finding_providers 有值時附一筆
    blocking 發現，這些 provider 各給一筆第 1 輪 confirm（意見的 family／model 照 providers 的那一列）。"""
    rec = g4_review._example()
    rec["data_class"] = data_class
    rec["providers"] = [{"provider": p, "family": f, "model": m, "state": s} for p, f, m, s in providers]
    rec["coverage"] = [{"control_id": LLM_CONTROL, "state": "pass", "reason": None}]
    rec["findings"] = []
    if finding_providers:
        rows = {p: (f, m) for p, f, m, _ in providers}
        rec["findings"] = [{
            "id": "VS-20261005-9f3e2a1c", "rule_id": BLOCKING_RULE, "title": "t", "policy_tier": "blocking",
            "evidence_grade": "E2", "validation_status": "pending", "requires_human": False, "ruling_ref": None,
            "opinions": [{"role": "identity-authz", "provider": p, "family": rows[p][0], "model": rows[p][1],
                          "prompt_version": "identity-authz@2026-10-03.1", "round": 1, "verdict": "confirm", "rationale": "x"}
                         for p in finding_providers]}]
        rec["coverage"] = [{"control_id": LLM_CONTROL, "state": "fail", "reason": "1 筆發現"}]
    return rec


class Base(unittest.TestCase):
    def setUp(self):
        self.cfg, self.controls = g4_review.load_cfg(), g4_review.known_controls()

    def evaluate(self, rec, cfg=None):
        rec2, calls = g4_review._make_stub_calls(rec)
        ev = g4_review.evaluate(rec2, cfg or self.cfg, self.controls, None,
                                call_records=calls, verify_call=lambda d, s: (True, "test"))
        self.assertEqual(ev["errors"], [], "紀錄本身應通過驗證（這裡測的是 family 的計數，不是違規）")
        return ev

    def assert_not_two_families(self, ev, count, needle):
        self.assertEqual(ev["families"], count)
        gaps = [i for i in ev["incomplete"] if "個 family 實際執行" in i]
        self.assertEqual(len(gaps), 1, ev["incomplete"])
        self.assertIn(needle, gaps[0])


class ModelFamily(unittest.TestCase):
    """vibesec_providers.model_family：紀錄的 model 名稱 → family（樣式在 config/providers.yaml 的 model_families）。"""

    def setUp(self):
        self.config = vibesec_providers.load_config(ROOT)

    def test_models_declared_in_providers_yaml_match_their_family(self):
        got = {name: vibesec_providers.model_family(self.config, p["model"]) for name, p in self.config["providers"].items()}
        self.assertEqual(got, {"anthropic-cloud": "anthropic", "anthropic-bedrock": "anthropic", "openai-cloud": "openai",
                               "gemini-cloud": "google", "glm-cloud": "glm", "deepseek-cloud": "deepseek",
                               "onprem_vllm": "deepseek", "intranet-glm": "glm", "intranet-deepseek": "deepseek",
                               "lmstudio-local": "nvidia"})

    def test_served_model_names(self):
        for model, want in (("gpt-5-2026-08-07", "openai"), ("openai/gpt-oss-20b", "openai"), ("google/gemma-3-27b", "google"),
                            ("deepseek/deepseek-r1-0528-qwen3-8b", "deepseek"), ("claude-opus-5-5", "anthropic"),
                            ("glm-4.6", "glm"), ("Nemotron-3-Super", "nvidia")):
            with self.subTest(model=model):
                self.assertEqual(vibesec_providers.model_family(self.config, model), want)

    def test_unknown_ambiguous_or_missing_model_has_no_family(self):
        for model in ("qwen3-32b", "my-finetune", "", None, 5, "deepseek-glm-merge"):
            with self.subTest(model=model):
                self.assertIsNone(vibesec_providers.model_family(self.config, model))

    def test_no_patterns_means_no_family(self):
        self.assertIsNone(vibesec_providers.model_family({}, "claude-sonnet-5-5"))
        self.assertIsNone(vibesec_providers.model_family({"model_families": "claude"}, "claude-sonnet-5-5"))


class FamilyCount(Base):
    def test_two_verified_families_count(self):
        ev = self.evaluate(record([("anthropic-cloud", "anthropic", "claude-sonnet-5-5", "ran"),
                                   ("openai-cloud", "openai", "gpt-5-2026-08-07", "ran")]))
        self.assertEqual(ev["families"], 2)
        self.assertEqual(ev["incomplete"], [])

    # ---- issue 的三種情境
    def test_local_provider_loaded_with_another_familys_weights(self):
        """lmstudio-local 標 nvidia，實際載入 DeepSeek 權重，加上 deepseek-cloud → 只有 deepseek 一個 family。"""
        ev = self.evaluate(record([("lmstudio-local", "nvidia", "deepseek/deepseek-r1-0528-qwen3-8b", "ran"),
                                   ("deepseek-cloud", "deepseek", "deepseek-chat", "ran")], data_class="public"))
        self.assert_not_two_families(ev, 1, "lmstudio-local")

    def test_disabled_provider_is_not_a_family(self):
        """onprem_vllm 在 providers.yaml 是 enabled: false：紀錄寫 state: ran 也不計入。"""
        ev = self.evaluate(record([("onprem_vllm", "deepseek", "deepseek-r1-distill-qwen-32b", "ran"),
                                   ("openai-cloud", "openai", "gpt-5", "ran")]))
        self.assert_not_two_families(ev, 1, "enabled: false")

    def test_subagent_pointed_at_a_compatible_endpoint(self):
        """claude-code-subagent 的 model 不是 Anthropic 的模型（Claude Code 指向相容端點）→ 不憑 anthropic 標籤計入。"""
        ev = self.evaluate(record([("claude-code-subagent", "anthropic", "glm-4.6", "ran"),
                                   ("glm-cloud", "glm", "glm-4.5", "ran")], data_class="public"))
        self.assert_not_two_families(ev, 1, "claude-code-subagent")

    def test_subagent_without_a_model_is_not_counted(self):
        for model in (None, ""):
            with self.subTest(model=model):
                ev = self.evaluate(record([("claude-code-subagent", "anthropic", model, "ran"),
                                           ("openai-cloud", "openai", "gpt-5", "ran")]))
                self.assert_not_two_families(ev, 1, "沒有 model")

    # ---- 其他不計入的情況
    def test_cloud_provider_whose_model_is_another_family_is_not_counted(self):
        ev = self.evaluate(record([("anthropic-cloud", "anthropic", "gpt-5", "ran"),
                                   ("gemini-cloud", "google", "gemini-3.8-flash", "ran")]))
        self.assert_not_two_families(ev, 1, "anthropic-cloud")

    def test_model_matching_no_family_is_not_counted(self):
        ev = self.evaluate(record([("lmstudio-local", "nvidia", "qwen3-32b", "ran"),
                                   ("openai-cloud", "openai", "gpt-5", "ran")]))
        self.assert_not_two_families(ev, 1, "qwen3-32b")

    def test_local_provider_counts_as_the_family_of_the_loaded_model(self):
        """地端 provider 的 family 由載入的模型決定：lmstudio-local 載入 DeepSeek 權重＋openai-cloud 是兩個 family，
        而且要留下「標籤與模型不同」的附註。"""
        ev = self.evaluate(record([("lmstudio-local", "nvidia", "deepseek/deepseek-r1-0528-qwen3-8b", "ran"),
                                   ("openai-cloud", "openai", "gpt-5", "ran")]))
        self.assertEqual(ev["families"], 2)
        self.assertEqual([i for i in ev["incomplete"] if "family" in i], [])
        self.assertTrue(any("lmstudio-local" in n and "deepseek" in n for n in ev["family_notes"]), ev["family_notes"])

    def test_gate_reason_carries_the_family_notes(self):
        rec = record([("lmstudio-local", "nvidia", "deepseek/deepseek-r1-0528-qwen3-8b", "ran"), ("openai-cloud", "openai", "gpt-5", "ran")])
        gate, _ = g4_review.derive_gate(g4_review._static(), rec, self.evaluate(rec), None, "reviews/g4/x.yaml")
        self.assertEqual(gate["status"], "pass")
        self.assertIn("計為 deepseek", gate["status_reason"])

    def test_uncounted_provider_is_reported_even_when_enough_families_ran(self):
        ev = self.evaluate(record([("anthropic-cloud", "anthropic", "claude-sonnet-5-5", "ran"), ("openai-cloud", "openai", "gpt-5", "ran"),
                                   ("onprem_vllm", "deepseek", "deepseek-r1-distill-qwen-32b", "ran")]))
        self.assertEqual(ev["families"], 2)
        self.assertTrue(any("onprem_vllm" in n and "enabled: false" in n for n in ev["family_notes"]), ev["family_notes"])

    def test_provider_that_did_not_run_is_not_a_family(self):
        ev = self.evaluate(record([("anthropic-cloud", "anthropic", "claude-sonnet-5-5", "ran"),
                                   ("openai-cloud", "openai", "gpt-5", "timeout")]))
        self.assert_not_two_families(ev, 1, "openai-cloud=timeout")

    def test_config_without_patterns_counts_nothing(self):
        """model_families 讀不到（例如舊的 providers.yaml）→ 沒有任何 model 可核對 → 0 個 family（fail-closed）。"""
        ev = self.evaluate(record([("anthropic-cloud", "anthropic", "claude-sonnet-5-5", "ran"),
                                   ("openai-cloud", "openai", "gpt-5", "ran")]), cfg={**self.cfg, "model_families": None})
        self.assert_not_two_families(ev, 0, "anthropic-cloud")

    def test_gate_is_incomplete_not_pass(self):
        rec = record([("onprem_vllm", "deepseek", "deepseek-r1-distill-qwen-32b", "ran"), ("openai-cloud", "openai", "gpt-5", "ran")])
        gate, _ = g4_review.derive_gate(g4_review._static(), rec, self.evaluate(rec), None, "reviews/g4/x.yaml")
        self.assertEqual(gate["status"], "incomplete")
        self.assertIn("enabled: false", gate["status_reason"])


class HighRiskFinding(Base):
    """高風險發現的「意見來自幾個 family」同樣只算可核對的 family：不足 → 交人工裁決，不能憑標籤離開 pending。"""

    def test_opinions_from_two_verified_families_have_no_family_gap(self):
        rec = record([("anthropic-cloud", "anthropic", "claude-sonnet-5-5", "ran"), ("openai-cloud", "openai", "gpt-5", "ran")],
                     finding_providers=["anthropic-cloud", "openai-cloud"])
        ev = self.evaluate(rec)
        self.assertEqual(ev["family_notes"], [])
        # 沒有 family 缺口；但這是沒有裁決的 blocking 發現，有效狀態仍交人工（#502：derive_gate 在等它的裁決）
        self.assertIs(ev["findings"][0]["requires_human"], True)

    def test_opinions_from_one_real_family_need_a_human(self):
        rec = record([("lmstudio-local", "nvidia", "deepseek/deepseek-r1-0528-qwen3-8b", "ran"),
                      ("deepseek-cloud", "deepseek", "deepseek-chat", "ran")], data_class="public",
                     finding_providers=["lmstudio-local", "deepseek-cloud"])
        ev = self.evaluate(rec)
        self.assertIs(ev["findings"][0]["requires_human"], True)
        self.assertTrue(any("VS-20261005-9f3e2a1c" in n and "1 個" in n for n in ev["family_notes"]), ev["family_notes"])

    def test_opinion_from_a_disabled_provider_is_not_a_family(self):
        rec = record([("onprem_vllm", "deepseek", "deepseek-r1-distill-qwen-32b", "ran"), ("openai-cloud", "openai", "gpt-5", "ran")],
                     finding_providers=["onprem_vllm", "openai-cloud"])
        self.assertIs(self.evaluate(rec)["findings"][0]["requires_human"], True)

    def test_opinion_whose_model_differs_from_its_provider_row_is_not_a_family(self):
        """provider 那一列的 model 可核對，但這則意見自己記的 model 是另一個 family → 這則意見不計入。"""
        rec = record([("anthropic-cloud", "anthropic", "claude-sonnet-5-5", "ran"), ("openai-cloud", "openai", "gpt-5", "ran")],
                     finding_providers=["anthropic-cloud", "openai-cloud"])
        rec["findings"][0]["opinions"][0]["model"] = "gpt-5"
        self.assertIs(self.evaluate(rec)["findings"][0]["requires_human"], True)

    def test_gate_waits_for_a_ruling(self):
        rec = record([("lmstudio-local", "nvidia", "deepseek/deepseek-r1-0528-qwen3-8b", "ran"),
                      ("deepseek-cloud", "deepseek", "deepseek-chat", "ran")], data_class="public",
                     finding_providers=["lmstudio-local", "deepseek-cloud"])
        gate, _ = g4_review.derive_gate(g4_review._static(), rec, self.evaluate(rec), None, "reviews/g4/x.yaml")
        self.assertEqual(gate["status"], "incomplete")   # family 不足（未完成）優先於待人工裁決；兩個理由都要寫出來
        self.assertEqual(gate["findings_count"]["blocking"], 1)
        self.assertIn("rulings/：VS-20261005-9f3e2a1c", gate["status_reason"])
        self.assertIn("只有 1 個 family 實際執行", gate["status_reason"])


class LocalOverride(Base):
    """本機覆寫檔（#537）啟用的內網 provider：有覆寫檔的樹計入；沒有覆寫檔的樹（CI 的受信任樹）是 enabled: false → 不計入。"""

    RECORD = [("intranet-glm", "glm", "GLM-5.3-Flash-FP8", "ran"), ("intranet-deepseek", "deepseek", "DeepSeek-V4-Flash", "ran")]

    def tree(self, override):
        root = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "config").mkdir()
        shutil.copy(ROOT / "config/providers.yaml", root / "config/providers.yaml")
        shutil.copy(ROOT / "vibesec.yaml", root / "vibesec.yaml")
        if override:
            (root / "config/providers.local.yaml").write_text(yaml.safe_dump(override), encoding="utf-8")
        return root

    def test_enabled_by_the_override_counts(self):
        root = self.tree({"providers": {n: {"enabled": True}
                                        for n in ("intranet-glm", "intranet-deepseek")}})
        cfg = root / "config/providers.yaml"
        cfg.write_text(cfg.read_text(encoding="utf-8").replace("llm.example.internal", "llm.corp.test-override.net"), encoding="utf-8")
        ev = self.evaluate(record(self.RECORD, data_class="confidential"), cfg=g4_review.load_cfg(root))
        self.assertEqual(ev["families"], 2)
        self.assertEqual(ev["incomplete"], [])

    def test_without_the_override_it_is_disabled_and_not_counted(self):
        ev = self.evaluate(record(self.RECORD, data_class="confidential"), cfg=g4_review.load_cfg(self.tree(None)))
        self.assert_not_two_families(ev, 0, "enabled: false")

    def test_override_family_label_still_has_to_match_the_model(self):
        """覆寫檔可以改 family 標籤（#537）；標籤改了、model 沒有對應的樣式 → 不計入。"""
        cfg = g4_review.load_cfg(self.tree({"providers": {"lmstudio-local": {"family": "google"}}}))
        ev = self.evaluate(record([("lmstudio-local", "google", "google/gemma-3-27b", "ran"), ("openai-cloud", "openai", "gpt-5", "ran")]), cfg=cfg)
        self.assertEqual(ev["families"], 2)


if __name__ == "__main__":
    unittest.main()
