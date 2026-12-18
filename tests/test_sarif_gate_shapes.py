"""sarif_gate：工具升版後可能出現的 SARIF 形狀（#584）。每一種都要解析出規則，或讓閘門記 incomplete（AGENTS.md 規則 2），
不得靜默變成 advisory 或 pass。"""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_reports  # noqa: E402
import sarif_gate  # noqa: E402
import sarif_notifications  # noqa: E402
from vibesec_policy import load_policy, mode_policy_root  # noqa: E402

SQLI = "config.semgrep.vibesec.g3.sql-string-concat"   # 對到 vibesec.g3.sql-string-concat（blocking）
LOC = [{"physicalLocation": {"artifactLocation": {"uri": "app/x.py"}, "region": {"startLine": 3}}}]


def doc(results, *, rules=None, invocations=None) -> dict:
    run = {"tool": {"driver": {"name": "t", "rules": rules or []}}, "results": results}
    if invocations is not None:
        run["invocations"] = invocations
    return {"version": "2.1.0", "runs": [run]}


CLEAN = doc([])


class ShapesTestCase(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(mode_policy_root("mode: shadow"))   # 沒有政策例外、mode 固定
        policy, problem = load_policy(root, project_root=None)
        self.assertIsNone(problem)
        self.policy, self.pol = policy, sarif_gate.load_context(policy)
        self.dir = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))

    def g3(self, semgrep) -> dict:
        """semgrep 給指定的 SARIF，checkov、trivy 是乾淨的掃描。回傳 G3 的閘門結果。"""
        tools = {}
        for name, content in (("semgrep", semgrep), ("checkov", CLEAN), ("trivy", CLEAN)):
            tools[name] = self.dir / f"{name}.sarif"
            tools[name].write_text(json.dumps(content), encoding="utf-8")
        return sarif_gate.derive("G3", tools, None, self.pol, self.policy.for_project(self.policy.root, scope="full"))

    def state(self, gate: dict, control: str) -> str:
        return next(c["state"] for c in gate["coverage"] if c["control_id"] == control)


class RuleReferenceTest(ShapesTestCase):
    """形狀一：結果沒有 ruleId，只有 ruleIndex 或 rule（reportingDescriptorReference）。"""

    def assert_blocking_sqli(self, gate):
        self.assertEqual((gate["status"], gate["findings_count"]), ("fail", {"blocking": 1, "advisory": 0}))

    def test_baseline_rule_id_is_blocking(self):
        self.assert_blocking_sqli(self.g3(doc([{"ruleId": SQLI, "locations": LOC}])))

    def test_rule_index_only(self):
        self.assert_blocking_sqli(self.g3(doc([{"ruleIndex": 1, "locations": LOC}], rules=[{"id": "other"}, {"id": SQLI}])))

    def test_rule_object_id_only(self):
        self.assert_blocking_sqli(self.g3(doc([{"rule": {"id": SQLI}, "locations": LOC}])))

    def test_rule_object_index_only(self):
        self.assert_blocking_sqli(self.g3(doc([{"rule": {"index": 0}, "locations": LOC}], rules=[{"id": SQLI}])))

    def test_result_without_any_resolvable_rule_is_incomplete(self):
        for label, result in (("沒有任何規則參照", {"locations": LOC}), ("ruleIndex 超出範圍", {"ruleIndex": 5, "locations": LOC}),
                              ("ruleId 不是字串", {"ruleId": 7, "locations": LOC})):
            with self.subTest(label):
                gate = self.g3(doc([result], rules=[{"id": SQLI}]))
                self.assertEqual(gate["status"], "incomplete")
                self.assertIn("規則", gate["status_reason"] or "")
                self.assertEqual(self.state(gate, "ASVS5-V1.2"), "untested")

    def test_report_aggregation_resolves_the_same_rule(self):
        """報告彙整的發現與遮罩和閘門用同一份解析：只有 ruleIndex 的結果，findings.json 的 rule_id 也是對到的規則。"""
        path = self.dir / "semgrep.sarif"
        raw = doc([{"ruleIndex": 0, "message": {"text": "m"}, "locations": LOC}], rules=[{"id": SQLI}])
        path.write_text(json.dumps(raw), encoding="utf-8")
        results, error = sarif_gate.read_sarif(path)
        self.assertIsNone(error)
        ctx = build_reports.context(self.policy, project_root=self.policy.root, scope="full")
        gate = {"gate": "G3", "commit": "0" * 40, "finished_at": "2026-12-03T04:05:06+00:00"}
        out = build_reports.build({"gates": {"G3": gate}, "sarif": [
            {"gate": "G3", "tool": "semgrep", "path": str(path), "version": None, "results": results, "error": None, "doc": raw}]}, ctx)
        self.assertEqual([(f["rule_id"], f["policy_tier"]) for f in out["findings"]["findings"]],
                         [("vibesec.g3.sql-string-concat", "blocking")])

    def test_report_redaction_resolves_the_same_rule(self):
        """vibesec.sarif 的遮罩（AGENTS.md 規則 7）：G3 的 run 裡只有 ruleIndex 的結果指到祕密類規則，message 也要改成固定文字。"""
        secret = "FAKE-REDACTED-SNIPPET-584"   # 測試用的假字串（不是金鑰格式）
        rule = "config.semgrep.vibesec.g2.hardcoded-llm-key"
        raw = doc([{"ruleIndex": 0, "message": {"text": "found " + secret}, "locations": LOC}], rules=[{"id": rule}])
        path = self.dir / "semgrep.sarif"
        path.write_text(json.dumps(raw), encoding="utf-8")
        results, _ = sarif_gate.read_sarif(path)
        ctx = build_reports.context(self.policy, project_root=self.policy.root, scope="full")
        gate = {"gate": "G3", "commit": "0" * 40, "finished_at": "2026-12-03T04:05:06+00:00"}
        out = build_reports.build({"gates": {"G3": gate}, "sarif": [
            {"gate": "G3", "tool": "semgrep", "path": str(path), "version": None, "results": results, "error": None, "doc": raw}]}, ctx)
        self.assertNotIn(secret, json.dumps(out["sarif"], ensure_ascii=False))
        self.assertEqual(out["sarif"]["runs"][0]["results"][0]["message"], {"text": rule + "（原文已移除，AGENTS.md 規則 7）"})


class ConfigurationNotificationTest(ShapesTestCase):
    """形狀二：toolConfigurationNotifications（規則檔載入失敗這類設定問題）和 toolExecutionNotifications 一樣列入判定。"""

    def inv(self, level):
        return [{"executionSuccessful": True, "toolConfigurationNotifications": [
            {"level": level, "descriptor": {"id": "rule-load-failure"}, "message": {"text": "could not load rule pack"}}]}]

    def test_error_and_warning_are_incomplete(self):
        for level in ("error", "warning"):
            with self.subTest(level):
                gate = self.g3(doc([], invocations=self.inv(level)))
                self.assertEqual(gate["status"], "incomplete")
                self.assertIn("rule-load-failure", gate["status_reason"] or "")
                self.assertEqual(self.state(gate, "ASVS5-V1.2"), "untested")

    def test_note_is_not_counted(self):
        self.assertEqual(self.g3(doc([], invocations=self.inv("note")))["status"], "pass")

    def test_listed_like_execution_notifications(self):
        got = sarif_notifications.incomplete_notifications(doc([], invocations=self.inv("error")))
        self.assertEqual(got, [sarif_notifications.Notification("error", "rule-load-failure", "", "")])

    def test_configuration_notification_without_descriptor_has_its_own_kind(self):
        got = sarif_notifications.incomplete_notifications(doc([], invocations=[
            {"toolConfigurationNotifications": [{"level": "error", "message": {"text": "bad config"}}]}]))
        self.assertEqual(got, [sarif_notifications.Notification("error", "工具設定通知", "", "")])

    def test_invocation_that_is_not_an_object_counts(self):
        got = sarif_notifications.incomplete_notifications(doc([], invocations=["oops"]))
        self.assertEqual(got, [sarif_notifications.Notification("warning", "其他通知", "", "")])
        self.assertEqual(self.g3(doc([], invocations=["oops"]))["status"], "incomplete")


class ExitCodeTest(ShapesTestCase):
    """形狀三：invocation 只有 exitCode、沒有 executionSuccessful。"""

    def test_nonzero_exit_code_without_execution_successful_is_incomplete(self):
        gate = self.g3(doc([], invocations=[{"exitCode": 2}]))
        self.assertEqual(gate["status"], "incomplete")
        self.assertIn("exitCode=2", gate["status_reason"] or "")
        self.assertEqual(self.state(gate, "ASVS5-V1.2"), "untested")

    def test_zero_exit_code_is_pass(self):
        self.assertEqual(self.g3(doc([], invocations=[{"exitCode": 0}]))["status"], "pass")

    def test_explicit_success_wins_over_exit_code(self):
        """工具明說執行成功時採信它（有些工具「有發現」就以非 0 結束）。"""
        self.assertEqual(self.g3(doc([], invocations=[{"executionSuccessful": True, "exitCode": 1}]))["status"], "pass")

    def test_malformed_fields_are_incomplete(self):
        for label, inv in (("exitCode 不是整數", {"exitCode": "2"}), ("executionSuccessful 不是布林值", {"executionSuccessful": "false"})):
            with self.subTest(label):
                self.assertEqual(self.g3(doc([], invocations=[inv]))["status"], "incomplete")


class NonObjectResultTest(ShapesTestCase):
    """形狀四：results 內有不是物件的項目。"""

    def test_non_object_result_is_incomplete_and_other_results_still_count(self):
        gate = self.g3(doc(["oops", None]))
        self.assertEqual(gate["status"], "incomplete")
        self.assertIn("不是物件", gate["status_reason"] or "")
        self.assertEqual(self.state(gate, "ASVS5-V1.2"), "untested")
        gate = self.g3(doc(["oops", {"ruleId": SQLI, "locations": LOC}]))
        self.assertEqual((gate["status"], gate["findings_count"]["blocking"]), ("fail", 1))
        self.assertIn("不是物件", gate["status_reason"] or "")


if __name__ == "__main__":
    unittest.main()
