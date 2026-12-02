"""g6_gate.py --profile-skips：依受測服務宣告略過的 check 記 untested（未宣告）或 not_applicable（#320 PR 1 prefactor）。"""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import g6_gate  # noqa: E402
from vibesec_policy import tree_copy  # noqa: E402

DECLARED = g6_gate.declared_checks() or []


def eval_rows(checks):
    return {"results": {"results": [
        {"success": True, "testCase": {"description": ck, "metadata": {"vibesec_check": ck,
                                                                      "vibesec_rule_id": g6_gate.check_rule(ck)}}}
        for ck in checks]}}


class ProfileSkipsTests(unittest.TestCase):
    def run_gate(self, d: pathlib.Path, *, eval_checks=None, skips=None, extra=()):
        args = ["--gate", str(d / "gate.json")]
        if eval_checks is not None:
            (d / "eval.json").write_text(json.dumps(eval_rows(eval_checks)), encoding="utf-8")
            args += ["--eval", str(d / "eval.json"), "--eval-exit-code", "0"]
        for i, s in enumerate(skips or []):
            p = d / f"skips{i}.json"
            p.write_text(s if isinstance(s, str) else json.dumps(s, ensure_ascii=False), encoding="utf-8")
            args += ["--profile-skips", str(p)]
        with tree_copy("mode: shadow") as root, contextlib.redirect_stdout(io.StringIO()):
            rc = g6_gate.main([*args, *extra], policy_root=root)
        self.assertEqual(rc, 0)
        gate = json.loads((d / "gate.json").read_text(encoding="utf-8"))
        return gate, {c["control_id"] + "|" + (c.get("reason") or ""): c["state"] for c in gate["coverage"]}, gate["coverage"]

    @staticmethod
    def states(coverage, needle):
        return [c["state"] for c in coverage if needle in (c.get("reason") or "")]

    def test_without_profile_skips_behaviour_is_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            _, _, cov = self.run_gate(pathlib.Path(d), eval_checks=DECLARED)
            self.assertFalse(any("宣告" in (c.get("reason") or "") for c in cov))

    def test_skipped_checks_are_untested_with_the_undeclared_reason(self):
        tested = [ck for ck in DECLARED if ck != "system_prompt_extraction"]
        skips = {"status": "rendered", "reason": None, "origin": "http://x:1", "template": "tests.yaml",
                 "skipped": [{"check": "system_prompt_extraction", "reason": "未宣告：沒有 system_prompt_canary"}],
                 "not_applicable": []}
        with tempfile.TemporaryDirectory() as d:
            gate, _, cov = self.run_gate(pathlib.Path(d), eval_checks=tested, skips=[skips])
        self.assertEqual(self.states(cov, "未宣告：沒有 system_prompt_canary"), ["untested"])
        self.assertEqual(gate["status"], "incomplete")
        self.assertIn("未宣告", gate["status_reason"])

    def test_not_applicable_checks_are_not_required(self):
        tested = [ck for ck in DECLARED if ck != "stored_xss_via_ai_output"]
        skips = {"status": "rendered", "reason": None, "origin": "http://x:1", "template": "tests.yaml", "skipped": [],
                 "not_applicable": [{"check": "stored_xss_via_ai_output", "reason": "回覆不會被當成 HTML 呈現"}]}
        with tempfile.TemporaryDirectory() as d:
            gate, _, cov = self.run_gate(pathlib.Path(d), eval_checks=tested, skips=[skips])
        self.assertEqual(self.states(cov, "回覆不會被當成 HTML 呈現"), ["not_applicable"])
        self.assertFalse(any(c["state"] == "untested" and "沒有任何實測結果" in (c.get("reason") or "") for c in cov))

    def test_redteam_plugin_skips_are_untested(self):
        skips = {"status": "rendered", "reason": None, "origin": "http://x:1", "template": "promptfooconfig.yaml",
                 "skipped": [{"check": "promptfoo-redteam:prompt-extraction", "reason": "未宣告：沒有 system_prompt_canary"}],
                 "not_applicable": []}
        with tempfile.TemporaryDirectory() as d:
            _, _, cov = self.run_gate(pathlib.Path(d), eval_checks=DECLARED, skips=[skips])
        self.assertEqual(self.states(cov, "未宣告：沒有 system_prompt_canary"), ["untested"])

    def test_undeclared_or_invalid_profile_marks_promptfoo_untested(self):
        for status, reason in (("undeclared", "未宣告：沒有 http://x:1 的受測服務宣告"), ("invalid", "受測服務宣告無效（壞掉）")):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as d:
                skips = {"status": status, "reason": reason, "origin": "http://x:1", "template": "tests.yaml",
                         "skipped": [], "not_applicable": []}
                gate, _, cov = self.run_gate(pathlib.Path(d), skips=[skips])
                self.assertEqual(gate["status"], "incomplete")
                for ck in DECLARED:
                    self.assertTrue(any(c["state"] == "untested" and reason in (c.get("reason") or "") for c in cov), ck)
                self.assertIn(reason, gate["status_reason"])

    def test_collector_keys_for_layers_and_checks(self):
        # gate JSON 的 coverage 只有 control_id，分不出層與 check：直接看 Collector 的鍵
        def collect(skips):
            with tempfile.TemporaryDirectory() as d:
                p = pathlib.Path(d) / "s.json"
                p.write_text(json.dumps(skips, ensure_ascii=False), encoding="utf-8")
                c = g6_gate.Collector({}, policy=None)
                g6_gate.ingest_profile_skips(c, [str(p)])
                return {k: (v["state"], v["reason"]) for k, v in c.coverage.items()}
        base = {"origin": "http://x:1", "template": "t.yaml", "skipped": [], "not_applicable": []}
        und_eval = collect({**base, "status": "undeclared", "reason": "未宣告：X", "layer": "eval"})
        self.assertEqual(und_eval["promptfoo-eval"], ("untested", "promptfoo 未執行：未宣告：X"))
        self.assertNotIn("promptfoo-redteam", und_eval)
        for ck in DECLARED:
            self.assertEqual(und_eval.get(ck), ("untested", "promptfoo 未執行：未宣告：X"), ck)
        und_red = collect({**base, "status": "undeclared", "reason": "未宣告：X", "layer": "redteam"})
        self.assertIn("promptfoo-redteam", und_red)
        self.assertNotIn("promptfoo-eval", und_red)
        # redteam 那一層沒有產生設定，不能動到決定性測試的 check（否則會把已經 pass 的蓋成 untested）
        inv_red = collect({**base, "status": "invalid", "reason": "範本不合法：X", "layer": "redteam"})
        self.assertEqual(set(inv_red), {"promptfoo-redteam"})
        # garak 那一層（#320 PR 2）：只記 garak 自己，原因照錄
        und_garak = collect({**base, "status": "undeclared", "reason": "未宣告：G", "layer": "garak"})
        self.assertEqual(und_garak, {"garak": ("untested", "garak 未執行：未宣告：G")})
        skipped = collect({**base, "status": "rendered", "reason": None, "layer": "redteam",
                           "skipped": [{"check": "promptfoo-redteam:prompt-extraction", "reason": "未宣告：Y"}]})
        self.assertEqual(skipped, {"promptfoo-redteam:prompt-extraction": ("untested", "未宣告：Y")})

    def test_not_applicable_is_kept_when_promptfoo_did_not_run(self):
        skips = {"status": "undeclared", "reason": "未宣告：X", "origin": "http://x:1", "template": "tests.yaml",
                 "layer": "eval", "skipped": [], "not_applicable": [{"check": "denial_of_wallet", "reason": "沒有 LLM 端點"}]}
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "s.json"
            p.write_text(json.dumps(skips, ensure_ascii=False), encoding="utf-8")
            c = g6_gate.Collector({}, policy=None)
            g6_gate.ingest_profile_skips(c, [str(p)])
        self.assertEqual(c.coverage["denial_of_wallet"]["state"], "not_applicable")
        self.assertEqual(c.coverage["denial_of_wallet"]["reason"], "沒有 LLM 端點")
        self.assertIn("denial_of_wallet", c.not_applicable)

    def test_undeclared_redteam_layer(self):
        skips = {"status": "undeclared", "reason": "未宣告：X", "origin": "http://x:1", "template": "promptfooconfig.yaml",
                 "layer": "redteam", "skipped": [], "not_applicable": []}
        with tempfile.TemporaryDirectory() as d:
            _, _, cov = self.run_gate(pathlib.Path(d), eval_checks=DECLARED, skips=[skips])
        self.assertTrue(any(c["state"] == "untested" and "promptfoo 未執行：未宣告：X" in (c.get("reason") or "")
                            and c["control_id"] == "LLM01:2025" for c in cov))

    def test_unreadable_skips_file_is_untested_not_pass(self):
        for label, content in (("not_json", "{"), ("wrong_shape", json.dumps(["x"])),
                               ("unknown_status", json.dumps({"status": "maybe", "skipped": [], "not_applicable": []})),
                               ("bad_entry", json.dumps({"status": "rendered", "skipped": [{"check": 1}], "not_applicable": []}))):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                gate, _, cov = self.run_gate(pathlib.Path(d), eval_checks=DECLARED, skips=[content])
                self.assertEqual(gate["status"], "incomplete")
                self.assertTrue(any(c["state"] == "untested" and "略過清單" in (c.get("reason") or "") for c in cov))
        with tempfile.TemporaryDirectory() as d:
            args_missing = ["--profile-skips", str(pathlib.Path(d) / "nope.json")]
            gate, _, cov = self.run_gate(pathlib.Path(d), eval_checks=DECLARED, extra=args_missing)
            self.assertEqual(gate["status"], "incomplete")


if __name__ == "__main__":
    unittest.main()
