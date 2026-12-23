"""semgrep 語言變體（-js、-supabase-js）逐一規則 ID 要有正反例（#513）。

以前覆蓋檢查按 cwe-map 的規則 ID 合併：JS 規則整條壞掉，只要 Python 案例有一正一反就看不出來。
"""
import os
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_validate  # noqa: E402
import run_evals  # noqa: E402

VALIDATE = ROOT / "scripts/validate.py"
FLAG = "VIBESEC_VALIDATE_NO_TARGET_CODE"
NESTED = "VIBESEC_EVALS_VARIANT_TEST_NESTED"
RULES = [{"id": "vibesec.g3.x", "languages": ["python"]}, {"id": "vibesec.g3.x-js", "languages": ["javascript", "typescript"]}]


def case(path, flag, **expected):
    return {"input": {"kind": "code", "path": path, "snippet": "s"},
            "expected": {"rule_id": "vibesec.g3.x", "should_flag": flag, **expected}}


PY = [case("a.py", True), case("a.py", False)]


class VariantCoverageGaps(unittest.TestCase):
    def setUp(self):
        self.assertTrue(hasattr(run_evals, "variant_coverage_gaps"), "run_evals 沒有 variant_coverage_gaps（#513 尚未實作）")

    def gaps(self, cases, rules=RULES):
        return run_evals.variant_coverage_gaps(cases, rules)

    def test_variant_without_cases(self):
        got = self.gaps(PY)
        self.assertEqual(len(got), 1, got)
        self.assertIn("vibesec.g3.x-js 缺正例反例", got[0])

    def test_one_polarity_is_not_enough(self):
        self.assertIn("缺反例", self.gaps(PY + [case("a.ts", True)])[0])
        self.assertIn("缺正例", self.gaps(PY + [case("a.js", False)])[0])

    def test_both_polarities(self):
        self.assertEqual(self.gaps(PY + [case("a.ts", True), case("a.js", False)]), [])

    def test_status_cases_and_missing_snippet_do_not_count(self):
        empty = case("a.js", True)
        empty["input"]["snippet"] = ""
        got = self.gaps(PY + [empty, case("a.js", False, gate_status="incomplete")])
        self.assertIn("缺正例反例", got[0])

    def test_other_rules_cases_do_not_count(self):
        other = [case("a.js", True, rule_id="vibesec.g3.y"), case("a.js", False, rule_id="vibesec.g3.y")]
        self.assertIn("缺正例反例", self.gaps(PY + other)[0])

    def test_rule_without_variants_is_left_to_validate(self):
        self.assertEqual(self.gaps([], RULES[:1]), [])

    def test_unknown_language_is_reported(self):
        got = self.gaps(PY, [RULES[0], {"id": "vibesec.g3.x-js", "languages": ["ruby"]}])
        self.assertIn("SEMGREP_LANG_EXTS", got[0])


@unittest.skipIf(os.environ.get(NESTED), "巢狀執行（外層的測試正在跑 validate）")
class ValidateChecksVariants(unittest.TestCase):
    def test_js_rule_without_cases_is_an_error(self):
        with ci_validate.enforce_copy(ROOT) as tree:
            tree = pathlib.Path(tree)
            rules = tree / "config/semgrep/vibesec-rules.yaml"
            s = rules.read_text(encoding="utf-8")
            self.assertIn("- id: vibesec.g3.code-injection\n", s)
            # 加一個沒有任何案例的語言變體
            rules.write_text(s + "\n  - id: vibesec.g3.code-injection-js\n    languages: [javascript]\n"
                             "    severity: ERROR\n    message: m\n    pattern: eval($X)\n", encoding="utf-8")
            env = {k: v for k, v in os.environ.items() if k not in ("VIBESEC_PROJECT_ROOT", FLAG)}
            env.update({NESTED: "1", "VIBESEC_PROJECT_ROOT": str(tree), FLAG: "1"})
            r = subprocess.run([sys.executable, "-X", "utf8", "-I", str(VALIDATE)], cwd=tree, capture_output=True, text=True,
                               encoding="utf-8", env=env, timeout=600)
            out = r.stdout + r.stderr
            self.assertIn("vibesec.g3.code-injection-js 缺正例反例", out, out[-1500:])
            self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main()
