"""14 審查領域目錄（config/catalogs/review-domains.yaml）、validate 檢查與 summary.md 領域覆蓋率分列測試（#351）。"""
from __future__ import annotations
import contextlib
import io
import json
import pathlib
import shutil
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_reports        # noqa: E402
import prepare_comparison   # noqa: E402
import review_domains       # noqa: E402
from vibesec_policy import temp_policy_root  # noqa: E402


class ReviewDomainsCatalogTests(unittest.TestCase):
    def _copy_minimal_tree(self, dst: pathlib.Path) -> pathlib.Path:
        shutil.copytree(ROOT / "config/catalogs", dst / "config/catalogs")
        (dst / "docs").mkdir(parents=True)
        shutil.copy(ROOT / "docs/09-multi-model-review.md", dst / "docs/09-multi-model-review.md")
        (dst / "evals/cases").mkdir(parents=True)
        (dst / "evals/cases/sample.yaml").write_text("id: x\ndomain: authorization\n", encoding="utf-8")
        return dst

    def test_real_repo_passes_domain_validation_and_has_14_domains(self):
        self.assertEqual(review_domains.validate_domains(ROOT), [])
        doms = review_domains.load_domains(ROOT)
        self.assertEqual(len(doms), 14)
        self.assertEqual(prepare_comparison.DOMAIN_ROLE, review_domains.domain_role_map(ROOT))

    def test_eval_case_typo_domain_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            dst = self._copy_minimal_tree(pathlib.Path(d))
            (dst / "evals/cases/typo.yaml").write_text("id: y\ndomain: authorizaton\n", encoding="utf-8")
            errs = review_domains.validate_domains(dst)
            self.assertTrue(any("authorizaton" in e for e in errs), errs)

    def test_docs09_table_drift_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            dst = self._copy_minimal_tree(pathlib.Path(d))
            doc = dst / "docs/09-multi-model-review.md"
            doc.write_text(doc.read_text(encoding="utf-8").replace("| 6 | Authorization |", "| 6 | AuthZ |"), encoding="utf-8")
            errs = review_domains.validate_domains(dst)
            self.assertTrue(any("第 6 列" in e and "名稱不一致" in e for e in errs), errs)

    def test_missing_domains_unknown_domain_and_empty_without_reason_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            dst = self._copy_minimal_tree(pathlib.Path(d))
            p = dst / "config/catalogs/maestro-layers.yaml"
            data = yaml.safe_load(p.read_text(encoding="utf-8"))
            del data["layers"][0]["domains"]
            data["layers"][1]["domains"] = ["nonexistent_domain"]
            data["layers"][2]["domains"] = []
            p.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
            errs = review_domains.validate_domains(dst)
            self.assertTrue(any("MAESTRO-L1" in e and "缺少 domains" in e for e in errs), errs)
            self.assertTrue(any("MAESTRO-L2" in e and "nonexistent_domain" in e for e in errs), errs)
            self.assertTrue(any("MAESTRO-L3" in e and "domains_exempt_reason" in e for e in errs), errs)


class SummaryDomainCoverageTests(unittest.TestCase):
    def test_multi_domain_fail_not_applicable_zero_denom_exempt_and_reproducible(self):
        # ASVS5-V1.2 屬於 general_vulnerabilities + xss → fail 時兩個領域都列出它
        # ASVS5-V15.1（github_actions 等）全 not_applicable → 第 9 列（GitHub Actions）寫「不適用」
        # CSP（第 4 列）沒有任何控制出現 → 寫「—」
        # VS-G4-LLM-REVIEW（domains: []）→ 列在「不屬於任何領域的控制」並附原因
        g3 = {"gate": "G3", "status": "fail", "status_reason": "fail", "mode": "enforce", "risk_tier": "L3",
              "scope": "diff", "diff_base": None, "commit": "0" * 40,
              "started_at": "2026-12-29T08:00:00+00:00", "finished_at": "2026-12-29T08:01:00+00:00",
              "tools": [], "findings_count": {"blocking": 0, "advisory": 0},
              "coverage": [
                  {"control_id": "ASVS5-V1.2", "state": "fail", "reason": "sqli"},
                  {"control_id": "ASVS5-V15.1", "state": "not_applicable", "reason": "非 GitHub 專案"},
              ]}
        g4 = {"gate": "G4", "status": "incomplete", "status_reason": "pending", "mode": "enforce", "risk_tier": "L3",
              "scope": "diff", "diff_base": None, "commit": "0" * 40,
              "started_at": "2026-12-29T08:00:00+00:00", "finished_at": "2026-12-29T08:01:00+00:00",
              "tools": [], "findings_count": {"blocking": 0, "advisory": 0},
              "coverage": [
                  {"control_id": "VS-G4-LLM-REVIEW", "state": "pending", "reason": "未執行"},
              ]}
        with temp_policy_root() as root, tempfile.TemporaryDirectory() as d, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            D = pathlib.Path(d)
            (D / "g3.json").write_text(json.dumps(g3), encoding="utf-8")
            (D / "g4.json").write_text(json.dumps(g4), encoding="utf-8")
            args = ["--gate", f"G3={D / 'g3.json'}", "--gate", f"G4={D / 'g4.json'}"]
            rc1 = build_reports.main([*args, "--out-dir", str(D / "a")], policy_root=root)
            rc2 = build_reports.main([*args, "--out-dir", str(D / "b")], policy_root=root)
            self.assertEqual((rc1, rc2), (0, 0))
            for name in build_reports.OUTPUTS.values():
                self.assertEqual((D / "a" / name).read_bytes(), (D / "b" / name).read_bytes())

            md = (D / "a/summary.md").read_text(encoding="utf-8")
            lines = {ln.split("|")[1].strip(): ln for ln in md.splitlines() if ln.startswith("| ")}
            self.assertIn("`ASVS5-V1.2`", lines["2. 一般安全弱點"])
            self.assertIn("`ASVS5-V1.2`", lines["3. XSS"])
            self.assertIn("| — | 0 | 0 | 0 | 0 | 0 | — |", lines["4. CSP"])
            self.assertIn("| 不適用 | 0 | 0 | 0 | 0 | 1 | — |", lines["9. GitHub Actions security"])
            self.assertIn("各領域加總不等於總體覆蓋率", md)
            self.assertIn("不屬於任何領域的控制：", md)
            self.assertIn("`VS-G4-LLM-REVIEW`（pending）：", md)


if __name__ == "__main__":
    unittest.main()
