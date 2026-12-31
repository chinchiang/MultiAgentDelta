"""OWASP LLM Top 10 2025 目錄責任歸屬與 g6_checks 驗證測試（#358）。"""
import pathlib
import sys
import unittest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import llm_top10_catalog  # noqa: E402


class TestLlmTop10Catalog(unittest.TestCase):
    def test_repo_catalog_passes(self):
        llm = yaml.safe_load((ROOT / "config/catalogs/llm-top10-2025.yaml").read_text(encoding="utf-8"))
        vs = yaml.safe_load((ROOT / "vibesec.yaml").read_text(encoding="utf-8"))
        checks = set(vs["gates"]["g6_ai_red_team"]["checks"])
        self.assertEqual(llm_top10_catalog.catalog_problems(llm, checks), [])
        by_id = {x["id"]: x for x in llm["items"]}
        for cid in ("LLM03:2025", "LLM09:2025"):
            self.assertEqual(by_id[cid]["g6_checks"], [])
            self.assertTrue(by_id[cid]["other_gates"])
            self.assertTrue(by_id[cid]["g6_not_covered_reason"].strip())

    def test_rejects_unowned_item(self):
        errs = llm_top10_catalog.catalog_problems(
            {"items": [{"id": "LLM03:2025", "g6_checks": [], "g6_not_covered_reason": "無", "other_gates": []}]},
            {"direct_prompt_injection"},
        )
        self.assertTrue(any("不可同時為空" in e for e in errs))

    def test_rejects_missing_reason_when_g6_empty(self):
        errs = llm_top10_catalog.catalog_problems(
            {"items": [{"id": "LLM09:2025", "g6_checks": [], "other_gates": ["G1"]}]},
            {"direct_prompt_injection"},
        )
        self.assertTrue(any("g6_not_covered_reason" in e for e in errs))

    def test_rejects_unknown_g6_check(self):
        errs = llm_top10_catalog.catalog_problems(
            {"items": [{"id": "LLM01:2025", "g6_checks": ["nonexistent_probe"], "other_gates": []}]},
            {"direct_prompt_injection"},
        )
        self.assertTrue(any("未知檢查" in e for e in errs))

    def test_rejects_reason_when_g6_non_empty(self):
        errs = llm_top10_catalog.catalog_problems(
            {"items": [{"id": "LLM01:2025", "g6_checks": ["direct_prompt_injection"], "g6_not_covered_reason": "不應存在", "other_gates": []}]},
            {"direct_prompt_injection"},
        )
        self.assertTrue(any("不得填寫 g6_not_covered_reason" in e for e in errs))

    def test_selftest_passes(self):
        self.assertEqual(llm_top10_catalog.selftest(), [])


if __name__ == "__main__":
    unittest.main()
