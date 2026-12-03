"""報告彙整（scripts/build_reports.py，#318）：純函式 build() 的行為。預期值寫成字面值，不從程式推導。"""
from __future__ import annotations

import json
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



SECRET_TEXT = "AKIA-FAKE-REDACTED-SNIPPET"   # 測試用的假字串（不是金鑰格式）：用來確認原文沒有被複製


def raw_run(tool: str, results: list, **props) -> dict:
    run = {"tool": {"driver": {"name": tool, "version": "1"}}, "results": results}
    if props:
        run["properties"] = dict(props)
    return run


def g2_result() -> dict:
    region = {"startLine": 1, "snippet": {"text": SECRET_TEXT}}
    return {"ruleId": "generic-api-key", "message": {"text": "found " + SECRET_TEXT},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "fixtures/k.py"}, "region": region,
                                                "contextRegion": {"startLine": 1, "snippet": {"text": SECRET_TEXT}}}}],
            "relatedLocations": [{"physicalLocation": {"artifactLocation": {"uri": "fixtures/k.py"},
                                                       "region": {"startLine": 2, "snippet": {"text": SECRET_TEXT}}}}]}


class MergedSarifTest(unittest.TestCase):
    """vibesec.sarif：各工具 SARIF 的 runs[] 原樣串接，依閘門與工具名稱排序，每個 run 的 properties 加上 vibesec_gate；
    G2 的 run 移除所有 snippet 與 contextRegion（規則 7）。findings.json 的 G2 發現不含 message 與 snippet 原文。"""

    def setUp(self):
        self._root = temp_policy_root()
        root = self._root.__enter__()
        policy, problem = load_policy(root)
        self.assertIsNone(problem)
        self.ctx = build_reports.context(policy, project_root=root, scope="diff")

    def tearDown(self):
        self._root.__exit__(None, None, None)

    def inputs(self):
        g3_result = sarif_result("vibesec.g3.actions-curl-pipe-shell", ".github/workflows/ci.yml", 8)
        g3_result["locations"][0]["physicalLocation"]["region"]["snippet"] = {"text": "curl x | sh"}
        g3_doc = {"version": "2.1.0", "runs": [raw_run("semgrep", [g3_result], keep="me")]}
        g2_doc = {"version": "2.1.0", "runs": [raw_run("gitleaks", [g2_result()])]}
        return {"gates": {"G2": gate_json("G2"), "G3": gate_json("G3")},
                "sarif": [{"gate": "G3", "tool": "semgrep", "path": "reports/semgrep.sarif", "version": "1",
                           "results": [g3_result], "error": None, "doc": g3_doc},
                          {"gate": "G2", "tool": "gitleaks", "path": "reports/gitleaks.sarif", "version": "1",
                           "results": [g2_result()], "error": None, "doc": g2_doc},
                          {"gate": "G3", "tool": "checkov", "path": "reports/checkov.sarif", "version": None,
                           "results": None, "error": "checkov.sarif 不存在", "doc": None}]}

    def test_runs_are_concatenated_in_gate_and_tool_order_with_vibesec_gate(self):
        doc = build_reports.build(self.inputs(), self.ctx).get("sarif") or {}
        self.assertEqual(doc.get("version"), "2.1.0")
        self.assertEqual(doc.get("$schema"), gate_result.SARIF_SCHEMA)
        runs = doc.get("runs") or []
        self.assertEqual([(r["tool"]["driver"]["name"], r.get("properties")) for r in runs],
                         [("gitleaks", {"vibesec_gate": "G2"}), ("semgrep", {"keep": "me", "vibesec_gate": "G3"})])

    def test_g2_runs_have_no_snippet_or_context_region(self):
        runs = (build_reports.build(self.inputs(), self.ctx).get("sarif") or {}).get("runs") or []
        g2 = json.dumps([r for r in runs if (r.get("properties") or {}).get("vibesec_gate") == "G2"])
        self.assertNotIn('"snippet"', g2)
        self.assertNotIn('"contextRegion"', g2)
        self.assertIn('"startLine": 2', g2)   # 只拿掉 snippet，relatedLocations 的位置保留
        g3 = json.dumps([r for r in runs if (r.get("properties") or {}).get("vibesec_gate") == "G3"])
        self.assertIn("curl x | sh", g3)   # G2 以外照原樣

    def test_inputs_are_not_modified(self):
        inputs = self.inputs()
        before = json.dumps(inputs, sort_keys=True)
        build_reports.build(inputs, self.ctx)
        self.assertEqual(json.dumps(inputs, sort_keys=True), before)

    def test_g2_findings_do_not_copy_message_or_snippet(self):
        findings = build_reports.build(self.inputs(), self.ctx)["findings"].get("findings") or []
        g2 = [f for f in findings if f["gate"] == "G2"]
        self.assertEqual(len(g2), 1)
        self.assertNotIn(SECRET_TEXT, json.dumps(g2, ensure_ascii=False))



class OrderAndDuplicatesTest(unittest.TestCase):
    """發現依閘門、rule_id、path、start_line 排序；發現 ID 重複（不同工具在同一個位置命中同一條規則）只輸出一筆，
    取排序最前面的那筆，其他來源的工具與版本寫進 notes（#318 brief）。"""

    def setUp(self):
        self._root = temp_policy_root()
        root = self._root.__enter__()
        policy, problem = load_policy(root)
        self.assertIsNone(problem)
        self.ctx = build_reports.context(policy, project_root=root, scope="diff")

    def tearDown(self):
        self._root.__exit__(None, None, None)

    @staticmethod
    def entry(gate, tool, version, results):
        return {"gate": gate, "tool": tool, "path": f"reports/{tool}.sarif", "version": version, "results": results,
                "error": None, "doc": None}

    def test_same_rule_at_same_location_from_two_tools_is_one_finding(self):
        r = lambda: sarif_result("vibesec.g3.sql-string-concat", "app/db.py", 3)
        inputs = {"gates": {"G3": gate_json("G3")},
                  "sarif": [self.entry("G3", "semgrep", "1.179.0", [r()]), self.entry("G3", "checkov", "3.2.0", [r()])]}
        findings = build_reports.build(inputs, self.ctx)["findings"].get("findings") or []
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["sources"], {"tool": "checkov", "tool_version": "3.2.0"})   # 工具名稱排序最前面
        self.assertEqual(findings[0]["notes"], build_reports.SEVERITY_NOTE + "；其他來源：semgrep 1.179.0")

    def test_findings_are_sorted_by_gate_rule_path_and_line(self):
        g3 = [sarif_result("vibesec.g3.sql-string-concat", "b.py", 9), sarif_result("vibesec.g3.sql-string-concat", "b.py", 2),
              sarif_result("vibesec.g3.command-injection", "z.py", 1), sarif_result("vibesec.g3.sql-string-concat", "a.py", 5),
              {"ruleId": "vibesec.g3.sql-string-concat", "message": {"text": "m"}, "locations": []}]
        g2 = [sarif_result("generic-api-key", "k.py", 1)]
        inputs = {"gates": {"G2": gate_json("G2"), "G3": gate_json("G3")},
                  "sarif": [self.entry("G3", "semgrep", "1", g3), self.entry("G2", "gitleaks", "8", g2)]}
        got = [(f["gate"], f["rule_id"], f["location"]["path"], f["location"]["start_line"])
               for f in build_reports.build(inputs, self.ctx)["findings"].get("findings") or []]
        self.assertEqual(got, [
            ("G2", "vibesec.g2.hardcoded-secret", "k.py", 1),
            ("G3", "vibesec.g3.command-injection", "z.py", 1),
            ("G3", "vibesec.g3.sql-string-concat", None, None),
            ("G3", "vibesec.g3.sql-string-concat", "a.py", 5),
            ("G3", "vibesec.g3.sql-string-concat", "b.py", 2),
            ("G3", "vibesec.g3.sql-string-concat", "b.py", 9),
        ])


if __name__ == "__main__":
    unittest.main()
