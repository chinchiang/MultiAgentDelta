"""報告彙整（scripts/build_reports.py，#318）：純函式 build() 的行為。預期值寫成字面值，不從程式推導。"""
from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import build_reports  # noqa: E402
import gate_result  # noqa: E402
from vibesec_policy import load_policy, temp_policy_root  # noqa: E402

COMMIT = "0123456789abcdef0123456789abcdef01234567"
FINISHED = "2026-12-03T04:05:06+00:00"


def gate_json(gate: str, **over) -> dict:
    g = {"gate": gate, "status": "pass", "status_reason": None, "mode": "shadow", "risk_tier": "L3", "scope": "diff",
         "diff_base": None, "commit": COMMIT, "started_at": "2026-12-03T04:00:00+00:00", "finished_at": FINISHED,
         "tools": [], "findings_count": {"blocking": 0, "advisory": 0}, "coverage": []}
    g.update(over)
    return g


def sarif_result(rule_id: str, path: str, line: int) -> dict:
    return {"ruleId": rule_id, "_vibesec_rule_id": None, "message": {"text": "m"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": line}}}]}


class BuildFindingsTest(unittest.TestCase):
    def setUp(self):
        self._root = temp_policy_root()   # 沒有任何政策例外，不依賴 repo 現有的例外與到期日
        root = self._root.__enter__()
        policy, problem = load_policy(root)
        self.assertIsNone(problem)
        self.ctx = build_reports.context(policy, project_root=root, scope="diff")

    def tearDown(self):
        self._root.__exit__(None, None, None)

    def test_one_sarif_result_becomes_one_finding(self):
        inputs = {
            "gates": {"G3": gate_json("G3")},
            "sarif": [{"gate": "G3", "tool": "semgrep", "path": "reports/semgrep.sarif", "version": "1.179.0",
                       "results": [sarif_result("vibesec.g3.actions-curl-pipe-shell", ".github/workflows/ci.yml", 8)],
                       "error": None}],
        }
        doc = build_reports.build(inputs, self.ctx)["findings"]
        self.assertEqual(doc.get("commit"), COMMIT)
        self.assertEqual(doc.get("generated_at"), FINISHED)   # 最晚的 finished_at，不是執行當下的時間
        findings = doc.get("findings") or []
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0], {
            "id": "VS-20261203-3ecca4c0",
            "gate": "G3",
            "rule_id": "vibesec.g3.actions-curl-pipe-shell",
            "title": "GitHub Actions 的 run 把下載內容直接交給直譯器執行（curl | sh，供應鏈竄改風險）",
            "control_id": "ASVS5-V15.1", "cwe": "CWE-829", "cve": None,
            "severity": None, "cvss_version": None, "cvss_vector": None, "cvss_score": None,
            "epss": None, "epss_date": None, "kev": None, "kev_date": None,
            "evidence_grade": "E1", "validation_status": "pending", "policy_tier": "advisory",
            "priority": None, "owner": None, "due_date": None,
            "location": {"kind": "code", "path": ".github/workflows/ci.yml", "start_line": 8},
            "evidence_refs": [{"kind": "tool_output", "ref": "reports/semgrep.sarif"}],
            "review": None, "retest_result": None,
            "sources": {"tool": "semgrep", "tool_version": "1.179.0"},
            "created_at": FINISHED,
            "notes": "severity：SARIF 沒有文字型的嚴重度，填 null（數值型 security-severity 與 level 不換算，AGENTS.md 規則 4）",
        })

        validator = gate_result._finding_validator()
        self.assertEqual([e.message for e in validator.iter_errors(findings[0])], [])

    def test_generated_at_is_latest_finished_at(self):
        """generated_at 取所有 gate JSON 中最晚的 finished_at（#318 的決定 a），與輸入順序無關。"""
        inputs = {"gates": {"G2": gate_json("G2", finished_at="2026-12-03T09:00:00+00:00"),
                            "G3": gate_json("G3", finished_at="2026-12-03T01:00:00+00:00")}, "sarif": []}
        doc = build_reports.build(inputs, self.ctx)["findings"]
        self.assertEqual(doc.get("generated_at"), "2026-12-03T09:00:00+00:00")

    def test_generated_at_is_null_without_gates(self):
        doc = build_reports.build({"gates": {}, "sarif": []}, self.ctx)["findings"]
        self.assertIsNone(doc.get("generated_at"))



class IncompleteGatesTest(unittest.TestCase):
    """缺 gate JSON、gate JSON 無法解析、SARIF 損壞、閘門沒有提供輸入 → 該閘門記 incomplete（不能略過）。
    enabled: true 的閘門每一個都要列出（#318 brief；#350 的 --not-included-reason）。"""

    def setUp(self):
        self._root = temp_policy_root()
        root = self._root.__enter__()
        policy, problem = load_policy(root)
        self.assertIsNone(problem)
        self.ctx = build_reports.context(policy, project_root=root, scope="diff")

    def tearDown(self):
        self._root.__exit__(None, None, None)

    def sarif(self, results, error=None):
        return {"gate": "G3", "tool": "semgrep", "path": "reports/semgrep.sarif", "version": "1.179.0",
                "results": results, "error": error}

    def test_all_seven_gates_are_enabled_in_this_repo(self):
        self.assertEqual(self.ctx.get("enabled_gates"), ["G0", "G1", "G2", "G3", "G4", "G5", "G6"])

    def test_gate_json_that_could_not_be_read_is_incomplete(self):
        out = build_reports.build({"gates": {"G3": gate_json("G3")}, "sarif": [],
                                   "gate_problems": {"G2": "reports/g2-gate.json 無法解析（JSONDecodeError）"}}, self.ctx)
        self.assertEqual((out.get("incomplete") or {}).get("G2"), ["reports/g2-gate.json 無法解析（JSONDecodeError）"])

    def test_sarif_without_gate_json_is_not_output_and_gate_is_incomplete(self):
        result = sarif_result("vibesec.g3.actions-curl-pipe-shell", ".github/workflows/ci.yml", 8)
        out = build_reports.build({"gates": {}, "sarif": [self.sarif([result])],
                                   "gate_problems": {"G3": "reports/g3-gate.json 不存在"}}, self.ctx)
        self.assertEqual(out["findings"].get("findings"), [])
        self.assertEqual((out.get("incomplete") or {}).get("G3"),
                         ["reports/g3-gate.json 不存在", "缺 gate JSON，無法決定 created_at：semgrep 的 SARIF 發現不輸出"])

    def test_unreadable_sarif_is_incomplete(self):
        out = build_reports.build({"gates": {"G3": gate_json("G3")},
                                   "sarif": [self.sarif(None, "semgrep.sarif 不存在")]}, self.ctx)
        self.assertEqual((out.get("incomplete") or {}).get("G3"), ["semgrep：semgrep.sarif 不存在"])

    def test_enabled_gate_without_input_uses_default_reason(self):
        out = build_reports.build({"gates": {"G3": gate_json("G3")}, "sarif": []}, self.ctx)
        self.assertEqual(out.get("incomplete"), {g: ["本次執行未納入"] for g in ("G0", "G1", "G2", "G4", "G5", "G6")})

    def test_not_included_reason_applies_only_to_gates_without_input(self):
        out = build_reports.build({"gates": {"G3": gate_json("G3")}, "sarif": [],
                                   "gate_problems": {"G2": "reports/g2-gate.json 不存在"},
                                   "not_included_reason": "nightly 不執行此閘門"}, self.ctx)
        self.assertEqual(out.get("incomplete"), {
            "G0": ["nightly 不執行此閘門"], "G1": ["nightly 不執行此閘門"], "G2": ["reports/g2-gate.json 不存在"],
            "G4": ["nightly 不執行此閘門"], "G5": ["nightly 不執行此閘門"], "G6": ["nightly 不執行此閘門"]})


    def test_only_gates_with_enabled_true_are_listed(self):
        cfg = {"gates": {"g5_dast_api": {"enabled": False}, "g1_supply_chain": {"enabled": True},
                         "g6_ai_red_team": {}, "g0_threat_model": {"enabled": "true"}, "notes": {"enabled": True}}}
        self.assertEqual(build_reports.enabled_gates(cfg), ["G1"])

    def test_incomplete_is_ordered_by_gate(self):
        out = build_reports.build({"gates": {}, "sarif": [self.sarif(None, "x")],
                                   "gate_problems": {"G5": "a", "G1": "b"}}, self.ctx)
        self.assertEqual(list(out.get("incomplete") or {}), ["G0", "G1", "G2", "G3", "G4", "G5", "G6"])



class TierAndExceptionTest(unittest.TestCase):
    """tier 只來自 sarif_gate.to_findings（與阻擋判定同一個來源）：政策例外讓 tier 和 cwe-map 的 policy_tier 不同時，
    以 to_findings 為準，命中的例外原樣帶進發現（#318 brief：不另寫 tier 邏輯）。"""
    EXC = {"rule_id": "vibesec.g3.sql-string-concat", "path_glob": "app/legacy/**", "reason": "舊程式，排程重寫",
           "approved_by": "appsec-lead@example.com", "expires": "2099-12-31"}

    def setUp(self):
        self._root = temp_policy_root(exceptions=[self.EXC])
        root = self._root.__enter__()
        policy, problem = load_policy(root)
        self.assertIsNone(problem)
        self.ctx = build_reports.context(policy, project_root=root, scope="diff")

    def tearDown(self):
        self._root.__exit__(None, None, None)

    def test_exception_lowers_tier_and_is_carried_into_the_finding(self):
        inputs = {"gates": {"G3": gate_json("G3")},
                  "sarif": [{"gate": "G3", "tool": "semgrep", "path": "reports/semgrep.sarif", "version": "1.179.0",
                             "results": [sarif_result("vibesec.g3.sql-string-concat", "app/legacy/db.py", 12),
                                         sarif_result("vibesec.g3.sql-string-concat", "app/db.py", 3)],
                             "error": None}]}
        by_path = {f["location"]["path"]: f for f in build_reports.build(inputs, self.ctx)["findings"].get("findings") or []}
        self.assertEqual(sorted(by_path), ["app/db.py", "app/legacy/db.py"])
        legacy, other = by_path["app/legacy/db.py"], by_path["app/db.py"]
        self.assertEqual(legacy["policy_tier"], "advisory")   # cwe-map 寫 blocking；例外降為 advisory
        self.assertEqual(legacy.get("exception"), {"path_glob": "app/legacy/**", "reason": "舊程式，排程重寫",
                                                   "approved_by": "appsec-lead@example.com", "expires": "2099-12-31",
                                                   "agent_id": None})
        self.assertEqual(other["policy_tier"], "blocking")
        self.assertNotIn("exception", other)
        validator = gate_result._finding_validator()
        for f in (legacy, other):
            self.assertEqual([e.message for e in validator.iter_errors(f)], [])


    def test_g2_path_exception_only_applies_to_full_scope(self):
        """diff 範圍的 G1／G2 不套用路徑型例外（#163）：scope 要照呼叫端給的值傳下去。"""
        exc = {"rule_id": "vibesec.g2.hardcoded-secret", "path_glob": "fixtures/**", "reason": "測試用的假金鑰",
               "approved_by": "appsec-lead@example.com", "expires": "2099-12-31"}
        tiers = {}
        for scope in ("diff", "full"):
            with temp_policy_root(exceptions=[exc]) as root:
                policy, problem = load_policy(root)
                self.assertIsNone(problem)
                ctx = build_reports.context(policy, project_root=root, scope=scope)
                inputs = {"gates": {"G2": gate_json("G2", scope=scope)},
                          "sarif": [{"gate": "G2", "tool": "gitleaks", "path": "reports/gitleaks.sarif", "version": "8.28.0",
                                     "results": [sarif_result("generic-api-key", "fixtures/k.py", 1)], "error": None}]}
                f = (build_reports.build(inputs, ctx)["findings"].get("findings") or [{}])[0]
                tiers[scope] = (f.get("rule_id"), f.get("policy_tier"), "exception" in f)
        self.assertEqual(tiers, {"diff": ("vibesec.g2.hardcoded-secret", "blocking", False),
                                 "full": ("vibesec.g2.hardcoded-secret", "advisory", True)})


if __name__ == "__main__":
    unittest.main()
