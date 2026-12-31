"""報告彙整（scripts/build_reports.py，#318）：純函式 build() 的行為。預期值寫成字面值，不從程式推導。"""
from __future__ import annotations

import dataclasses
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import build_reports  # noqa: E402
import gate_result  # noqa: E402
import priority  # noqa: E402
import contextlib  # noqa: E402
from vibesec_policy import load_policy, set_mode_line, temp_policy_root  # noqa: E402

@contextlib.contextmanager
def shadow_policy_root(exceptions=()):
    """暫存政策，mode 固定為 shadow：預期值寫死了 SHADOW，不能跟著 repo 的 vibesec.yaml 變（ci_validate 的 enforce 副本）。"""
    with temp_policy_root(exceptions=list(exceptions)) as root:
        set_mode_line(root / "vibesec.yaml", "mode: shadow")
        yield root


COMMIT = "0123456789abcdef0123456789abcdef01234567"
FINISHED = "2026-12-03T04:05:06+00:00"


def gate_json(gate: str, **over) -> dict:
    g = {"gate": gate, "status": "pass", "status_reason": None, "mode": "shadow", "risk_tier": "L3", "scope": "diff",
         "diff_base": None, "commit": COMMIT, "started_at": "2026-12-03T04:00:00+00:00", "finished_at": FINISHED,
         "tools": [], "findings_count": {"blocking": 0, "advisory": 0}, "coverage": []}
    g.update(over)
    return g


def counted(n: int) -> dict:
    """gate JSON 的 findings_count，總數為 n：和這個測試輸出的發現數一致時，彙整不會多記一則「計數不一致」（#576）。"""
    return {"blocking": 0, "advisory": n}


def sarif_result(rule_id: str, path: str, line: int) -> dict:
    return {"ruleId": rule_id, "_vibesec_rule_id": None, "message": {"text": "m"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": line}}}]}


class ReportsTestCase(unittest.TestCase):
    """共用：暫存政策（不依賴 repo 現有的例外與到期日；EXCEPTIONS 指定這個類別要用的例外），ctx 為 diff 範圍。"""
    EXCEPTIONS: tuple = ()

    def setUp(self):
        root = self.enterContext(shadow_policy_root(self.EXCEPTIONS))
        policy, problem = load_policy(root)
        self.assertIsNone(problem)
        self.ctx = build_reports.context(policy, project_root=root, scope="diff")


class BuildFindingsTest(ReportsTestCase):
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
            "notes": "severity：SARIF 沒有文字型的嚴重度，填 null（數值型 security-severity 與 level 不換算，AGENTS.md 規則 4）"
                     "；priority：severity 未知，無法查表，填 null（不猜測，#347）",   # severity 未知 → 查表第 10 列
            "fingerprint": "fp:ce77685950559cc6",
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



class IncompleteGatesTest(ReportsTestCase):
    """缺 gate JSON、gate JSON 無法解析、SARIF 損壞、閘門沒有提供輸入 → 該閘門記 incomplete（不能略過）。
    enabled: true 的閘門每一個都要列出（#318 brief；#350 的 --not-included-reason）。"""

    def sarif(self, results, error=None):
        return {"gate": "G3", "tool": "semgrep", "path": "reports/semgrep.sarif", "version": "1.179.0",
                "results": results, "error": error}

    def test_all_seven_gates_are_enabled_in_this_repo(self):
        self.assertEqual(self.ctx.enabled_gates, ("G0", "G1", "G2", "G3", "G4", "G5", "G6"))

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



class TierAndExceptionTest(ReportsTestCase):
    """tier 只來自 sarif_gate.to_findings（與阻擋判定同一個來源）：政策例外讓 tier 和 cwe-map 的 policy_tier 不同時，
    以 to_findings 為準，命中的例外原樣帶進發現（#318 brief：不另寫 tier 邏輯）。"""
    EXC = {"rule_id": "vibesec.g3.sql-string-concat", "path_glob": "app/legacy/**", "reason": "舊程式，排程重寫",
           "approved_by": "appsec-lead@example.com", "expires": "2099-12-31"}
    EXCEPTIONS = (EXC,)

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
            with shadow_policy_root([exc]) as root:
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


class PerGateScopeTest(unittest.TestCase):
    """#532：政策例外依各閘門 JSON 的 scope 判定，不再由一個 --scope 套到所有閘門。以前 G2 跑 full、G1 跑 diff 時，
    不帶 --scope 的 findings.json 把 G2 已套用例外的發現記成 blocking（與閘門 JSON 不一致）。"""
    EXCEPTIONS = [
        {"rule_id": "vibesec.g2.hardcoded-secret", "path_glob": "fixtures/**", "reason": "測試用的假金鑰",
         "approved_by": "appsec-lead@example.com", "expires": "2099-12-31"},
        {"rule_id": "vibesec.g1.hallucinated-package", "path_glob": "fixtures/**", "reason": "測試用的假套件",
         "approved_by": "appsec-lead@example.com", "expires": "2099-12-31"},
        {"rule_id": "trivy:DS002", "path_glob": "fixtures/**", "reason": "測試用的 Dockerfile",
         "approved_by": "appsec-lead@example.com", "expires": "2099-12-31"},
    ]
    SARIF = {
        "G1": {"gate": "G1", "tool": "vibesec-g1-slopcheck", "path": "reports/slopcheck.sarif", "version": "1",
               "results": [sarif_result("vibesec.g1.hallucinated-package", "fixtures/package.json", 1)], "error": None},
        "G2": {"gate": "G2", "tool": "gitleaks", "path": "reports/gitleaks.sarif", "version": "8.28.0",
               "results": [sarif_result("generic-api-key", "fixtures/k.py", 1)], "error": None},
        "G3": {"gate": "G3", "tool": "trivy", "path": "reports/trivy.sarif", "version": "0.70.0",
               "results": [sarif_result("DS002", "fixtures/Dockerfile", 1)], "error": None},
    }

    def tiers(self, scopes: dict, fallback: str = "diff") -> dict:
        """scopes：{閘門: gate JSON 的 scope（None ＝ 不寫 scope 欄位）}；回傳 {閘門: (rule_id, policy_tier, 有沒有 exception)}。"""
        with shadow_policy_root(self.EXCEPTIONS) as root:
            policy, problem = load_policy(root)
            self.assertIsNone(problem)
            ctx = build_reports.context(policy, project_root=root, scope=fallback)
            gates = {}
            for g, scope in scopes.items():
                gates[g] = gate_json(g, findings_count=counted(1), scope=scope)
                if scope is None:
                    del gates[g]["scope"]
            out = build_reports.build({"gates": gates, "sarif": [self.SARIF[g] for g in scopes]}, ctx)
        return {f["gate"]: (f["rule_id"], f["policy_tier"], "exception" in f) for f in out["findings"]["findings"]}

    def test_mixed_scopes_follow_each_gate_json(self):
        """G2 full、G1 diff、不帶 --scope：G2 套用例外（advisory），G1 不套用、維持 blocking。"""
        self.assertEqual(self.tiers({"G1": "diff", "G2": "full"}),
                         {"G1": ("vibesec.g1.hallucinated-package", "blocking", False),
                          "G2": ("vibesec.g2.hardcoded-secret", "advisory", True)})

    def test_all_diff_is_unchanged(self):
        """全部 diff：與以前的預設相同，G1、G2 的例外都不套用（不放寬，AGENTS.md 規則 1）。"""
        self.assertEqual(self.tiers({"G1": "diff", "G2": "diff"}),
                         {"G1": ("vibesec.g1.hallucinated-package", "blocking", False),
                          "G2": ("vibesec.g2.hardcoded-secret", "blocking", False)})

    def test_fallback_scope_does_not_override_gate_json(self):
        """--scope full 不能放寬閘門 JSON 寫明的 diff：G1 diff 仍不套用例外。"""
        self.assertEqual(self.tiers({"G1": "diff", "G2": "full"}, fallback="full")["G1"],
                         ("vibesec.g1.hallucinated-package", "blocking", False))

    def test_missing_or_invalid_scope_is_diff(self):
        """gate JSON 的 scope 缺漏或不合法 → 當成 diff（fail closed），--scope full 也不例外。"""
        for scope in (None, "FULL", "everything", 1):
            with self.subTest(scope=scope):
                self.assertEqual(self.tiers({"G2": scope}, fallback="full"),
                                 {"G2": ("vibesec.g2.hardcoded-secret", "blocking", False)})

    def test_ungated_rule_refuses_exception_while_g1_is_diff(self):
        """trivy: 分不出閘門：G3 full 但 G1 diff → 不套用；G1、G2 都 full → 套用。"""
        self.assertFalse(self.tiers({"G1": "diff", "G2": "full", "G3": "full"})["G3"][2])
        self.assertFalse(self.tiers({"G1": "full", "G2": "diff", "G3": "full"})["G3"][2])
        self.assertFalse(self.tiers({"G1": "full", "G2": "full", "G3": "diff"})["G3"][2])
        self.assertEqual(self.tiers({"G1": "full", "G2": "full", "G3": "full"})["G3"], ("trivy:DS002", "advisory", True))

    def test_ungated_rule_uses_fallback_for_absent_g1_g2(self):
        """沒有提供 G1／G2 的 gate JSON：以 --scope 當它們的範圍（預設 diff → 不套用）。"""
        self.assertFalse(self.tiers({"G3": "full"})["G3"][2])
        self.assertTrue(self.tiers({"G3": "full"}, fallback="full")["G3"][2])

    def test_findings_match_each_gate_json(self):
        """findings.json 的 tier 與 exception 與各閘門 JSON 一致：sarif_gate 以 G2 full、G3 diff 產生閘門結果，
        報告彙整（不帶 --scope）的每閘門 blocking／advisory 筆數與例外筆數都和閘門相同。"""
        import tempfile, sarif_gate
        with shadow_policy_root(self.EXCEPTIONS) as root, tempfile.TemporaryDirectory() as d:
            policy, problem = load_policy(root)
            self.assertIsNone(problem)
            pol = sarif_gate.load_context(policy)
            d = pathlib.Path(d)
            def sarif(name, rule, path):
                f = d / f"{name}.sarif"
                f.write_text(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": name}}, "results": [
                    {"ruleId": rule, "message": {"text": "m"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": 1}}}]}]}]}))
                return f
            env = d / "env.json"
            env.write_text(json.dumps({"env_gitignore_fail": False}))
            g2_tools = {"gitleaks": sarif("gitleaks", "generic-api-key", "fixtures/k.py")}
            g3_tools = {"semgrep": sarif("semgrep", "x.y", "a.py"), "checkov": sarif("checkov", "CKV_X", "b.tf"),
                        "trivy": sarif("trivy", "DS002", "fixtures/Dockerfile")}
            gates = {"G2": sarif_gate.derive("G2", g2_tools, env, pol, policy.for_project(root, scope="full")),
                     "G3": sarif_gate.derive("G3", g3_tools, None, pol, policy.for_project(root, scope="diff"))}
            entries = []
            for g, tools in (("G2", g2_tools), ("G3", g3_tools)):
                for name, path in tools.items():
                    results, error = sarif_gate.read_sarif(path)
                    entries.append({"gate": g, "tool": name, "path": str(path), "version": None, "results": results,
                                    "error": error, "doc": json.loads(path.read_text())})
            ctx = build_reports.context(policy, project_root=root, scope="diff")
            fs = build_reports.build({"gates": gates, "sarif": entries}, ctx)["findings"]["findings"]
        self.assertEqual(gates["G2"]["scope"], "full")
        for g in ("G2", "G3"):
            mine = [f for f in fs if f["gate"] == g]
            got = {t: sum(f["policy_tier"] == t for f in mine) for t in ("blocking", "advisory")}
            with self.subTest(gate=g):
                self.assertEqual(got, gates[g]["findings_count"])
        self.assertEqual([(f["rule_id"], f["policy_tier"], "exception" in f) for f in fs if f["gate"] == "G2"],
                         [("vibesec.g2.hardcoded-secret", "advisory", True)])
        self.assertFalse([f for f in fs if f["rule_id"] == "trivy:DS002" and "exception" in f])

    def test_context_rejects_invalid_fallback(self):
        with shadow_policy_root() as root:
            policy, _ = load_policy(root)
            with self.assertRaises(ValueError):
                build_reports.context(policy, project_root=root, scope="all")


class DeclaredTierTest(ReportsTestCase):
    """#550：findings.json 的 tier 與閘門計數同源：閘門在 SARIF 的 properties.policy_tier 宣告了 tier 就採用它，
    不一致時 notes 寫明。以前一律以 to_findings 重算：G1 允許清單降為 advisory 的發現在報告變回 blocking。"""

    def build_one(self, tier, rule="vibesec.g1.hallucinated-package"):
        r = sarif_result(rule, "package.json", 1)
        if tier is not None:
            r["properties"] = {"policy_tier": tier}
        inputs = {"gates": {"G1": gate_json("G1", findings_count=counted(1))},
                  "sarif": [{"gate": "G1", "tool": "vibesec-g1-slopcheck", "path": "reports/slopcheck.sarif", "version": "1",
                             "results": [r], "error": None}]}
        fs = build_reports.build(inputs, self.ctx)["findings"].get("findings") or []
        self.assertEqual(len(fs), 1, fs)
        return fs[0]

    def test_allowlisted_g1_finding_stays_advisory(self):
        f = self.build_one("advisory")
        self.assertEqual(f["policy_tier"], "advisory")
        self.assertIn("policy_tier 採閘門宣告的 advisory", f.get("notes") or "")
        self.assertNotIn("exception", f)
        self.assertEqual([e.message for e in gate_result._finding_validator().iter_errors(f)], [])

    def test_declared_blocking_is_kept_even_if_recomputed_advisory(self):
        self.assertEqual(build_reports.reconcile_tier(
            {"policy_tier": "advisory", "exception": {"path_glob": "x"}}, "blocking"),
            ("blocking", None, "policy_tier 採閘門宣告的 blocking（與閘門計數同源）；報告彙整依政策重算為 advisory"))

    def test_without_declaration_or_same_tier_nothing_changes(self):
        self.assertEqual(self.build_one(None)["policy_tier"], "blocking")
        f = self.build_one("blocking")
        self.assertEqual(f["policy_tier"], "blocking")
        self.assertNotIn("policy_tier 採閘門宣告", f.get("notes") or "")
        self.assertEqual(self.build_one("bogus")["policy_tier"], "blocking")   # 不合法的宣告值不採用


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


class MergedSarifTest(ReportsTestCase):
    """vibesec.sarif：各工具 SARIF 的 runs[] 原樣串接，依閘門與工具名稱排序，每個 run 的 properties 加上 vibesec_gate；
    G2 的 run 移除所有 snippet 與 contextRegion（規則 7）。findings.json 的 G2 發現不含 message 與 snippet 原文。"""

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

    def test_sarif_rejected_by_read_sarif_is_not_concatenated(self):
        """read_sarif 拒絕（results 為 None）的 SARIF：閘門記 incomplete，它的 runs 也不串接（不把無法驗證的內容當成產物）。"""
        inputs = self.inputs()
        inputs["sarif"].append({"gate": "G3", "tool": "trivy", "path": "reports/trivy.sarif", "version": None, "results": None,
                                "error": "trivy.sarif 的 results 不是陣列（不是有效的 SARIF）",
                                "doc": {"version": "2.1.0", "runs": [raw_run("trivy", "not-a-list")]}})
        out = build_reports.build(inputs, self.ctx)
        names = [r["tool"]["driver"]["name"] for r in (out.get("sarif") or {}).get("runs") or []]
        self.assertEqual(names, ["gitleaks", "semgrep"])
        self.assertIn("trivy：trivy.sarif 的 results 不是陣列（不是有效的 SARIF）", (out.get("incomplete") or {}).get("G3") or [])

    def test_g2_runs_have_no_snippet_or_context_region(self):
        runs = (build_reports.build(self.inputs(), self.ctx).get("sarif") or {}).get("runs") or []
        g2 = json.dumps([r for r in runs if (r.get("properties") or {}).get("vibesec_gate") == "G2"], ensure_ascii=False)
        self.assertNotIn('"snippet"', g2)
        self.assertNotIn('"contextRegion"', g2)
        self.assertIn('"startLine": 2', g2)   # 只拿掉 snippet，relatedLocations 的位置保留
        self.assertNotIn(SECRET_TEXT, g2)    # message 也可能帶原文：改成固定文字（#318 code review，維護者確認）
        self.assertIn("原文已移除", g2)
        g3 = [r for r in runs if (r.get("properties") or {}).get("vibesec_gate") == "G3"]
        self.assertNotIn("curl x | sh", json.dumps(g3))   # 所有 run 都不帶 snippet（#536：非祕密規則也可能碰巧框到金鑰）
        self.assertEqual(g3[0]["results"][0]["message"], {"text": "m"})   # 非祕密規則的 message 照原樣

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


def located_result(rule_id: str, text: str) -> dict:
    """semgrep ci 實際輸出的形狀（1.179，未登入時 region.snippet 帶比對到的原文，#536 實測）。"""
    region = {"startLine": 3, "startColumn": 18, "endLine": 3, "endColumn": 70, "snippet": {"text": text}}
    return {"ruleId": rule_id, "message": {"text": "found " + text},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/key.py", "uriBaseId": "%SRCROOT%"},
                                                "region": region,
                                                "contextRegion": {"startLine": 2, "endLine": 4, "snippet": {"text": text}}}}],
            "codeFlows": [{"message": {"text": "flow " + text}, "threadFlows": [{"locations": [{"location": {
                "message": {"text": "step " + text},
                "physicalLocation": {"artifactLocation": {"uri": "app/key.py"}, "region": {"startLine": 3, "snippet": {"text": text}}}}}]}]}]}


class SecretResultsInOtherRunsTest(ReportsTestCase):
    """#536（AGENTS.md 規則 7）：遮罩以結果為單位。G3 的 semgrep 也會發出 vibesec.g2.* 的結果，它的 snippet 與 message
    不得原樣進入 vibesec.sarif；所有 run 的 snippet／contextRegion 一律移除，位置資訊（路徑、行列）保留。"""

    def build(self, *results, gate="G3", tool="semgrep", driver_rules=None, declared=None, ctx=None):
        """driver_rules：run 的 tool.driver.rules；declared：read_sarif 附在每筆 result 的 _vibesec_rule_id。"""
        run = raw_run(tool, list(results))
        if driver_rules is not None:
            run["tool"]["driver"]["rules"] = driver_rules
        read = [dict(r, _vibesec_rule_id=declared) for r in results]
        inputs = {"gates": {gate: gate_json(gate)},
                  "sarif": [{"gate": gate, "tool": tool, "path": f"reports/{tool}.sarif", "version": "1",
                             "results": read, "error": None, "doc": {"version": "2.1.0", "runs": [run]}}]}
        return build_reports.build(inputs, ctx or self.ctx)

    def results_of(self, out):
        return [r for run in (out.get("sarif") or {}).get("runs") or [] for r in run.get("results") or []]

    def test_g2_rule_from_g3_semgrep_run_is_redacted_everywhere(self):
        out = self.build(located_result("config.semgrep.vibesec.g2.hardcoded-llm-key", SECRET_TEXT))
        self.assertNotIn(SECRET_TEXT, json.dumps(out.get("sarif"), ensure_ascii=False))
        self.assertNotIn(SECRET_TEXT, json.dumps(out["findings"], ensure_ascii=False))
        self.assertNotIn(SECRET_TEXT, out["summary_md"])
        [r] = self.results_of(out)
        self.assertEqual(r["message"], {"text": "config.semgrep.vibesec.g2.hardcoded-llm-key（原文已移除，AGENTS.md 規則 7）"})
        self.assertEqual([f["rule_id"] for f in out["findings"]["findings"]], ["vibesec.g2.hardcoded-llm-key"])

    def test_gitleaks_builtin_rule_outside_g2_is_redacted(self):
        """gitleaks 內建規則（useDefault）經 cwe-map 的 gitleaks:* 對到 vibesec.g2.hardcoded-secret；閘門不是 G2 也遮。"""
        out = self.build(located_result("aws-access-token", SECRET_TEXT), gate="G5", tool="gitleaks")
        self.assertNotIn(SECRET_TEXT, json.dumps(out.get("sarif"), ensure_ascii=False))

    def test_rule_implementing_a_g2_rule_in_cwe_map_is_redacted(self):
        """cwe-map 裡 gate: G2 的規則（以 implemented_by 對到的外部規則也算）：map_rule 對到哪一條，就照那一條判斷。"""
        self.assertEqual(build_reports.sarif_gate.map_rule("gitleaks", "vibesec-openai-api-key", self.ctx.pol),
                         ["vibesec.g2.hardcoded-llm-key", "vibesec.g2.hardcoded-secret"])
        out = self.build(located_result("vibesec-openai-api-key", SECRET_TEXT), gate="G3", tool="gitleaks")
        self.assertNotIn(SECRET_TEXT, json.dumps(out.get("sarif"), ensure_ascii=False))

    def test_rule_declared_in_driver_rules_properties_is_redacted(self):
        """ruleId 看不出規則、但 tool.driver.rules 的 properties.vibesec_rule_id 宣告了 G2 規則（read_sarif 同一套判斷）。"""
        out = self.build(located_result("opaque-1", SECRET_TEXT), tool="acme", declared="vibesec.g2.hardcoded-llm-key",
                         driver_rules=[{"id": "opaque-1", "properties": {"vibesec_rule_id": "vibesec.g2.hardcoded-llm-key"}}])
        self.assertNotIn(SECRET_TEXT, json.dumps(out.get("sarif"), ensure_ascii=False))
        self.assertEqual([f["rule_id"] for f in out["findings"]["findings"]], ["vibesec.g2.hardcoded-llm-key"])

    def test_hardcoded_credential_cwe_tag_is_redacted(self):
        """#564：registry 規則（例如 p/security-audit 的 generic.secrets.*）對不到 cwe-map，但 semgrep SARIF 的 rule tags
        帶 CWE-798 → 一樣遮 message（與上傳前改寫原始 SARIF 的 sarif_redact.py 同一份判斷）。沒有這類 tag → message 原樣。"""
        rid = "generic.secrets.security.detected-generic-api-key"
        out = self.build(located_result(rid, SECRET_TEXT),
                         driver_rules=[{"id": rid, "properties": {"tags": ["CWE-798: Use of Hard-coded Credentials", "security"]}}])
        self.assertNotIn(SECRET_TEXT, json.dumps(out.get("sarif"), ensure_ascii=False))
        plain = self.build(located_result(rid, SECRET_TEXT), driver_rules=[{"id": rid, "properties": {"tags": ["CWE-95"]}}])
        [r] = self.results_of(plain)
        self.assertEqual(r["message"], {"text": "found " + SECRET_TEXT})

    def test_each_secret_rule_criterion_alone_is_enough(self):
        """三個判準各自足夠：vibesec.g2. 前綴（cwe-map 沒有這條時）；cwe-map 的 gate: G2；gitleaks: 前綴（cwe-map 沒有 gitleaks:* 時）。"""
        no_entry = dataclasses.replace(self.ctx, rules={k: v for k, v in self.ctx.rules.items() if k != "vibesec.g2.hardcoded-llm-key"})
        self.assertTrue(build_reports.needs_redaction(["vibesec.g2.hardcoded-llm-key"], no_entry))
        custom = dataclasses.replace(self.ctx, rules={**self.ctx.rules, "acme:leak": {"gate": "G2"}})
        self.assertEqual(build_reports.sarif_gate.map_rule("acme", "leak", custom.pol), ["acme:leak"])
        self.assertTrue(build_reports.needs_redaction(["acme:leak"], custom))
        self.assertFalse(build_reports.needs_redaction(["acme:leak"], self.ctx))
        self.assertTrue(build_reports.needs_redaction(["gitleaks:aws-access-token"], self.ctx))
        self.assertFalse(build_reports.needs_redaction(["vibesec.g3.sql-string-concat", "trivy:AVD-1"], self.ctx))
        # 端到端：只靠 gate: G2 對到的 result 也遮
        out = self.build(located_result("leak", SECRET_TEXT), tool="acme", ctx=custom)
        self.assertNotIn(SECRET_TEXT, json.dumps(out.get("sarif"), ensure_ascii=False))

    def test_ordinary_g3_result_keeps_location_and_message_but_not_snippet(self):
        out = self.build(located_result("config.semgrep.vibesec.g3.sql-string-concat", "db.execute(q)"))
        [r] = self.results_of(out)
        self.assertEqual(r["message"], {"text": "found db.execute(q)"})
        loc = r["locations"][0]["physicalLocation"]
        self.assertEqual(loc, {"artifactLocation": {"uri": "app/key.py", "uriBaseId": "%SRCROOT%"},
                               "region": {"startLine": 3, "startColumn": 18, "endLine": 3, "endColumn": 70}})
        self.assertNotIn('"snippet"', json.dumps(out.get("sarif")))
        step = r["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]
        self.assertEqual(step["physicalLocation"]["region"], {"startLine": 3})
        self.assertEqual(step["message"], {"text": "step db.execute(q)"})

    def test_only_the_secret_result_is_redacted_in_a_mixed_run(self):
        out = self.build(located_result("config.semgrep.vibesec.g3.sql-string-concat", "db.execute(q)"),
                         located_result("config.semgrep.vibesec.g2.hardcoded-llm-key", SECRET_TEXT))
        self.assertEqual([r["message"]["text"] for r in self.results_of(out)],
                         ["found db.execute(q)", "config.semgrep.vibesec.g2.hardcoded-llm-key（原文已移除，AGENTS.md 規則 7）"])


class OrderAndDuplicatesTest(ReportsTestCase):
    """發現依閘門、rule_id、path、start_line 排序；發現 ID 重複（不同工具在同一個位置命中同一條規則）只輸出一筆，
    取排序最前面的那筆，其他來源的工具與版本寫進 notes（#318 brief）。"""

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
        self.assertEqual(findings[0]["notes"], build_reports.SEVERITY_NOTE + "；其他來源：semgrep 1.179.0；" + priority.NO_SEVERITY_NOTE)

    def test_same_tool_reporting_twice_is_not_an_other_source(self):
        r = lambda: sarif_result("vibesec.g3.sql-string-concat", "app/db.py", 3)
        only_semgrep = {"gates": {"G3": gate_json("G3")}, "sarif": [self.entry("G3", "semgrep", "1.179.0", [r(), r()])]}
        f = (build_reports.build(only_semgrep, self.ctx)["findings"].get("findings") or [{}])
        self.assertEqual(len(f), 1)
        self.assertNotIn("其他來源", f[0].get("notes") or "")
        mixed = {"gates": {"G3": gate_json("G3")},
                 "sarif": [self.entry("G3", "semgrep", "1.179.0", [r(), r()]), self.entry("G3", "checkov", "3.2.0", [r()])]}
        f = build_reports.build(mixed, self.ctx)["findings"].get("findings") or [{}]
        self.assertEqual(f[0]["notes"], build_reports.SEVERITY_NOTE + "；其他來源：semgrep 1.179.0；" + priority.NO_SEVERITY_NOTE)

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



class SarifFieldsTest(ReportsTestCase):
    """SARIF 轉 Finding 的欄位：control_ids、工具自帶的 CWE、文字型嚴重度、location.kind（#318 brief；code review 修正）。"""

    def one(self, gate, tool, result, rules=()):
        doc = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool, "version": "1", "rules": list(rules)}},
                                              "results": [result]}]}
        inputs = {"gates": {gate: gate_json(gate)},
                  "sarif": [{"gate": gate, "tool": tool, "path": f"reports/{tool}.sarif", "version": "1",
                             "results": [result], "error": None, "doc": doc}]}
        findings = build_reports.build(inputs, self.ctx)["findings"].get("findings") or []
        self.assertEqual(len(findings), 1)
        return findings[0]

    def test_all_control_ids_are_listed_when_there_are_several(self):
        f = self.one("G3", "checkov", sarif_result("vibesec.g3.imdsv1-allowed", "infra/main.tf", 4))
        self.assertEqual(f["control_id"], "ASVS5-V13.2")
        self.assertIn("control_ids：ASVS5-V13.2、MAESTRO-L4", f["notes"] or "")


    def test_text_severity_from_result_or_rule_properties(self):
        rid = "vibesec.g3.sql-string-concat"
        rule = lambda sev: {"id": rid, "properties": {"severity": sev}}
        with_props = lambda props: dict(sarif_result(rid, "app/db.py", 3), properties=props)
        cases = [
            ("result 的 properties", with_props({"severity": "high"}), [], "high"),
            ("rule 的 properties", sarif_result(rid, "app/db.py", 3), [rule("medium")], "medium"),
            ("兩者都有時 result 優先", with_props({"severity": "low"}), [rule("critical")], "low"),
            ("數值型 security-severity 不換算", with_props({"security-severity": "9.8"}), [], None),
            ("不屬於 schema 列舉值（大小寫不同也不換算）", with_props({"severity": "HIGH"}), [], None),
            ("不是文字", with_props({"severity": 3}), [], None),
        ]
        for label, result, rules, want in cases:
            with self.subTest(label):
                f = self.one("G3", "semgrep", result, rules)
                self.assertEqual(f["severity"], want)
                if want is None:
                    self.assertIn(build_reports.SEVERITY_NOTE, f["notes"] or "")
                else:
                    self.assertNotIn(build_reports.SEVERITY_NOTE, f["notes"] or "")


    def test_tool_cwe_tag_is_used_only_when_the_rule_is_not_in_cwe_map(self):
        ext = "python.lang.security.audit.formatted-sql-query"   # 不在 cwe-map 的外部規則
        tagged = lambda *tags: [{"id": ext, "properties": {"tags": ["security", *tags]}}]
        r = lambda rid=ext: sarif_result(rid, "app/db.py", 3)
        f = self.one("G3", "semgrep", r(), tagged("CWE-89: Improper Neutralization of Special Elements used in an SQL Command"))
        self.assertEqual((f["rule_id"], f["cwe"]), ("semgrep:" + ext, "CWE-89"))
        self.assertIn("cwe：規則不在 cwe-map，取自工具自帶的 CWE 標籤", f["notes"] or "")
        f = self.one("G3", "semgrep", r(), tagged("CWE-502: Deserialization of Untrusted Data"))
        self.assertIsNone(f["cwe"])
        self.assertIn("CWE-502 不在 config/catalogs/ 的 CWE 目錄", f["notes"] or "")
        f = self.one("G3", "semgrep", r(), tagged())
        self.assertIsNone(f["cwe"])
        self.assertIn("cwe：規則不在 cwe-map，工具也沒有 CWE 標籤", f["notes"] or "")
        f = self.one("G3", "semgrep", dict(r("vibesec.g3.sql-string-concat"), properties={"tags": ["CWE-79"]}))
        self.assertEqual(f["cwe"], "CWE-89")   # 規則在 cwe-map：一律用 cwe-map，不理會工具的標籤
        self.assertNotIn("cwe：", f["notes"] or "")


    def test_location_kind_depends_on_gate_and_tool(self):
        cases = [
            ("G1", "grype", "vibesec.g1.hallucinated-package", "dependency"),
            ("G1", "trivy", "vibesec.g1.cooldown-violation", "dependency"),
            ("G2", "gitleaks", "generic-api-key", "code"),
            ("G3", "semgrep", "vibesec.g3.sql-string-concat", "code"),
            ("G3", "checkov", "vibesec.g3.imdsv1-allowed", "config"),
            ("G3", "trivy", "vibesec.g3.imdsv1-allowed", "config"),   # PR 的 G3 用 trivy 掃設定檔
            ("G5", "vibesec-g5-api-probes", "vibesec.g5.bola-cross-account", "http"),
            ("G5", "zap", "vibesec.g5.missing-session-check", "http"),
            ("G6", "vibesec-g6", "vibesec.g6.direct-prompt-injection", "prompt"),
        ]
        for gate, tool, rid, kind in cases:
            with self.subTest(f"{gate} {tool}"):
                f = self.one(gate, tool, sarif_result(rid, "x/y.py", 1))
                self.assertEqual(f["location"]["kind"], kind)


    def test_evidence_grade_depends_on_gate_and_tool(self):
        """#318 第六切片的決定（#403）、#519：G5 的 api-probes 是可重現的自動實證 → E3；ZAP 是掃描器的啟發式告警 → E1；
        G6 依判定來源（SARIF properties.source）：決定性斷言與量測 → E2、LLM 評分器（promptfoo redteam）→ E1、
        來源不明 → E1（docs/07、docs/10 §1）；其他 E1。"""
        cases = [
            ("G5", "vibesec-g5-api-probes", "vibesec.g5.bola-cross-account", None, "E3"),
            ("G5", "zap", "vibesec.g5.missing-session-check", None, "E1"),
            ("G6", "vibesec-g6", "vibesec.g6.direct-prompt-injection", "promptfoo-eval", "E2"),
            ("G6", "vibesec-g6", "vibesec.g6.direct-prompt-injection", "garak", "E2"),
            ("G6", "vibesec-g6", "vibesec.g6.denial-of-wallet", "g6-cost-probe", "E2"),
            ("G6", "vibesec-g6", "vibesec.g6.excessive-agency", "g6-observe", "E2"),
            ("G6", "vibesec-g6", "vibesec.g6.excessive-agency", "g6-observe-side-effect", "E3"),
            ("G6", "vibesec-g6", "vibesec.g6.direct-prompt-injection", "promptfoo-redteam", "E1"),
            ("G6", "vibesec-g6", "vibesec.g6.direct-prompt-injection", None, "E1"),
            ("G6", "vibesec-g6", "vibesec.g6.direct-prompt-injection", "somebody-else", "E1"),
            ("G3", "semgrep", "vibesec.g3.sql-string-concat", None, "E1"),
            ("G3", "semgrep", "vibesec.g3.sql-string-concat", "promptfoo-eval", "E1"),   # source 只在 G6 有意義
            ("G1", "grype", "vibesec.g1.hallucinated-package", None, "E1"),
        ]
        for gate, tool, rid, source, grade in cases:
            with self.subTest(f"{gate} {tool} {source}"):
                r = sarif_result(rid, "x/y.py", 1)
                if source is not None:
                    r["properties"] = {"source": source}
                self.assertEqual(self.one(gate, tool, r)["evidence_grade"], grade)

    def test_g6_sources_cover_every_g6_gate_source(self):
        """g6_gate 寫入的每個 properties.source 都在 GRADE_BY_SOURCE["G6"]：新增來源卻忘了分級時會掉到 E1（不推高），
        但要讓人看見這個決定（#519）。"""
        import ast
        tree = ast.parse(pathlib.Path(build_reports.__file__).with_name("g6_gate.py").read_text(encoding="utf-8"))
        sources = {n.args[-1].value for n in ast.walk(tree)
                   if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "finding"
                   and len(n.args) == 3 and isinstance(n.args[-1], ast.Constant)}
        self.assertTrue({"promptfoo-eval", "promptfoo-redteam", "garak"} <= sources, sources)
        self.assertEqual(sources - set(build_reports.GRADE_BY_SOURCE["G6"]), set())



OPINIONS = [
    {"role": "identity-authz", "provider": "claude-code-subagent", "family": "anthropic", "round": 1, "verdict": "confirm",
     "rationale": "只驗 token，未比對 user_id"},
    {"role": "identity-authz", "provider": "openai-cloud", "family": "openai", "round": 1, "verdict": "confirm",
     "rationale": "查詢沒有 owner 條件"},
]


def review_doc(*findings, record="reviews/g4/0123456.yaml") -> dict:
    """g4_review gate --findings-out 的輸出（有效狀態的審查發現）。"""
    return {"gate": "G4", "record": record, "commit": COMMIT, "reason": None, "findings": list(findings)}


def review_finding(**over) -> dict:
    f = {"id": "VS-20261005-9f3e2a1c", "rule_id": "vibesec.g4.missing-owner-filter", "title": "GET /notes 未綁定當前主體",
         "policy_tier": "blocking", "evidence_grade": "E1", "validation_status": "pending", "requires_human": True,
         "ruling_ref": None, "high_risk": "blocking", "opinions": OPINIONS, "notes": None}
    f.update(over)
    return f


class ReviewFindingsTest(ReportsTestCase):
    """G4 審查發現（g4_review gate --findings-out）併入 findings.json：沿用紀錄的 ID（人工裁決以它指向發現），
    有效狀態照抄，不重新評估紀錄（#318 brief、第六切片的決定 3）。"""

    def test_review_finding_keeps_record_id_and_effective_state(self):
        inputs = {"gates": {"G4": gate_json("G4")}, "sarif": [], "review_findings": review_doc(review_finding())}
        findings = build_reports.build(inputs, self.ctx)["findings"].get("findings") or []
        self.assertEqual(findings, [{
            "id": "VS-20261005-9f3e2a1c", "gate": "G4", "rule_id": "vibesec.g4.missing-owner-filter",
            "title": "GET /notes 未綁定當前主體", "control_id": "ASVS5-V8.2", "cwe": "CWE-639", "cve": None,
            "severity": None, "cvss_version": None, "cvss_vector": None, "cvss_score": None,
            "epss": None, "epss_date": None, "kev": None, "kev_date": None,
            "evidence_grade": "E1", "validation_status": "pending", "policy_tier": "blocking",
            "priority": "P3", "owner": None, "due_date": "2027-03-03",   # 架構類、severity 未知 → 第 9 列 P3（候選），created_at + 90 天
            "location": {"kind": "architecture", "path": None, "start_line": None},
            "evidence_refs": [{"kind": "model_review", "ref": "reviews/g4/0123456.yaml"}],
            "review": {"opinions": OPINIONS, "requires_human": True, "ruling_ref": None},
            "retest_result": None, "sources": {"tool": "vibesec-g4-review", "tool_version": None},
            "created_at": FINISHED, "notes": "control_ids：ASVS5-V8.2、MAESTRO-L6；待 harness 補：description（攻擊情境、影響、缺失控制）；"
                                          + priority.CANDIDATE_NOTE,
            "fingerprint": "fp:14a98c9e1c3e7460",
        }])
        validator = gate_result._finding_validator()
        self.assertEqual([e.message for e in validator.iter_errors(findings[0])], [])

    def test_review_findings_without_g4_gate_json_are_not_output(self):
        inputs = {"gates": {}, "sarif": [], "review_findings": review_doc(review_finding()),
                  "gate_problems": {"G4": "reports/g4-gate.json 不存在"}}
        out = build_reports.build(inputs, self.ctx)
        self.assertEqual(out["findings"].get("findings"), [])
        self.assertEqual((out.get("incomplete") or {}).get("G4"),
                         ["reports/g4-gate.json 不存在", "缺 gate JSON，無法決定 created_at：審查發現不輸出"])



class FamilyThresholdTest(ReportsTestCase):
    """#423：帶 review.opinions 的發現若屬高風險（共用的 review_risk 分類）而 family 數小於 min_families_for_high_risk，
    沒有人工裁決時 requires_human 必須為 true、validation_status 必須是 pending。違反 → 發現照常輸出，所屬閘門記 incomplete
    並寫明理由（#318 的決定 c）。"""
    ONE_FAMILY = [OPINIONS[0]]

    def incomplete_for(self, finding: dict) -> list[str]:
        inputs = {"gates": {"G4": gate_json("G4", findings_count=counted(1))}, "sarif": [], "review_findings": review_doc(finding)}
        out = build_reports.build(inputs, self.ctx)
        self.assertEqual(len(out["findings"].get("findings") or []), 1)   # 違規也照常輸出
        return (out.get("incomplete") or {}).get("G4") or []

    def test_high_risk_with_one_family_and_no_human_is_a_violation(self):
        got = self.incomplete_for(review_finding(rule_id="vibesec.g4.single-middleware-authz", policy_tier="advisory",
                                                 opinions=self.ONE_FAMILY, requires_human=False))
        self.assertEqual(len(got), 1)
        self.assertIn("VS-20261005-9f3e2a1c", got[0])
        self.assertIn("高風險（Authorization 類（ASVS5-V8.3））只有 1 個 family（需 ≥ 2）", got[0])

    def test_high_risk_with_one_family_cannot_be_confirmed_without_a_ruling(self):
        got = self.incomplete_for(review_finding(opinions=self.ONE_FAMILY, requires_human=True, validation_status="confirmed"))
        self.assertEqual(len(got), 1)
        self.assertIn("高風險（blocking）只有 1 個 family（需 ≥ 2）", got[0])

    def test_release_trust_g1_advisory_requires_two_families(self):
        # #423：G1 的發布信任類 advisory finding（low-download-package）只有 1 個 family、requires_human=false → 違規
        def g1_finding(**overrides):
            base = {
                "id": "VS-20261005-11223344", "gate": "G1", "rule_id": "vibesec.g1.low-download-package",
                "policy_tier": "advisory", "validation_status": "pending",
                "review": {"opinions": self.ONE_FAMILY, "requires_human": False, "ruling_ref": None},
            }
            base.update(overrides)
            return base

        got = build_reports.family_violations([g1_finding()], self.ctx)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0][0], "G1")
        self.assertIn("供應鏈發布信任類", got[0][2])

        # 同一筆有兩個 family → 不違規
        self.assertEqual(build_reports.family_violations(
            [g1_finding(review={"opinions": OPINIONS, "requires_human": False, "ruling_ref": None})], self.ctx), [])

        # 有人工裁決 → 依裁決、不違規
        self.assertEqual(build_reports.family_violations(
            [g1_finding(validation_status="confirmed",
                        review={"opinions": self.ONE_FAMILY, "requires_human": False, "ruling_ref": "rulings/x.yaml"})],
            self.ctx), [])

    def test_no_violation_cases(self):
        cases = [
            ("兩個 family", review_finding(requires_human=False)),
            ("不是高風險", review_finding(rule_id="vibesec.g4.missing-hitl", policy_tier="advisory", opinions=self.ONE_FAMILY,
                                     requires_human=False)),
            ("有人工裁決", review_finding(opinions=self.ONE_FAMILY, requires_human=False, validation_status="confirmed",
                                     ruling_ref="rulings/VS-20261005-9f3e2a1c.yaml")),
        ]
        for label, finding in cases:
            with self.subTest(label):
                self.assertEqual(self.incomplete_for(finding), [])



EXC_A = {"path_glob": "docs/threat-model.yaml", "reason": "已接受的風險", "approved_by": "appsec-lead@example.com",
         "expires": "2099-12-31", "agent_id": "a"}


def g0_doc() -> dict:
    """g0-findings.json：G0 的發現只有 rule_id、control_id、policy_tier、reason（可能另有 agent、threat、exception）。"""
    return {"gate": "G0", "threat_model": "docs/threat-model.yaml", "risk_tier": {"declared": "L3"}, "findings": [
        {"rule_id": "vibesec.g0.lethal-trifecta-open", "control_id": "VS-G0-LETHAL-TRIFECTA", "policy_tier": "advisory",
         "agent": "a", "reason": "agent 'a' 三要素皆成立", "exception": EXC_A},
        {"rule_id": "vibesec.g0.lethal-trifecta-open", "control_id": "VS-G0-LETHAL-TRIFECTA", "policy_tier": "blocking",
         "agent": "b", "reason": "agent 'b' 三要素皆成立"},
        {"rule_id": "vibesec.g0.threat-gate-disabled", "control_id": "ASVS5-V15.1", "policy_tier": "advisory",
         "threat": "T-3", "reason": "threat 'T-3' 沒有閘門把關"},
        {"rule_id": "vibesec.g0.model-tree-mismatch", "control_id": "VS-G0-LETHAL-TRIFECTA", "policy_tier": "blocking",
         "reason": "受驗樹有 agent 訊號，威脅模型沒有宣告"},
    ]}


class G0FindingsTest(ReportsTestCase):
    """G0 的發現併入 findings.json（#318 第六切片的決定 2、G0 錨點的決定）：created_at 與 commit 取 G0 gate JSON，
    E1、architecture；location.path 加上 #agent:／#threat: 錨點，讓同一條規則的不同 agent、威脅有不同的 ID。"""

    def build(self, **inputs):
        base = {"gates": {"G0": gate_json("G0")}, "sarif": [], "g0_findings": g0_doc()}
        base.update(inputs)
        return build_reports.build(base, self.ctx)

    def test_each_agent_and_threat_is_a_separate_finding(self):
        findings = self.build()["findings"].get("findings") or []
        self.assertEqual([(f["rule_id"], f["location"]["path"]) for f in findings], [
            ("vibesec.g0.lethal-trifecta-open", "docs/threat-model.yaml#agent:a"),
            ("vibesec.g0.lethal-trifecta-open", "docs/threat-model.yaml#agent:b"),
            ("vibesec.g0.model-tree-mismatch", "docs/threat-model.yaml"),
            ("vibesec.g0.threat-gate-disabled", "docs/threat-model.yaml#threat:T-3"),
        ])
        self.assertEqual(len({f["id"] for f in findings}), 4)

    def test_g0_finding_fields(self):
        findings = self.build()["findings"].get("findings") or [{}]
        self.assertEqual(findings[0], {
            "id": "VS-20261203-21d3d33f", "gate": "G0", "rule_id": "vibesec.g0.lethal-trifecta-open",
            "title": "Agent 致命三要素（私有資料 + 不受信任內容 + 對外通訊）同時成立且無任何 mitigation",
            "control_id": "VS-G0-LETHAL-TRIFECTA", "cwe": "CWE-250", "cve": None,
            "severity": None, "cvss_version": None, "cvss_vector": None, "cvss_score": None,
            "epss": None, "epss_date": None, "kev": None, "kev_date": None,
            "evidence_grade": "E1", "validation_status": "pending", "policy_tier": "advisory",
            "priority": "P3", "owner": None, "due_date": "2027-03-03",   # 架構類 → 第 9 列 P3（候選）
            "location": {"kind": "architecture", "path": "docs/threat-model.yaml#agent:a", "start_line": None},
            "evidence_refs": [{"kind": "tool_output", "ref": "docs/threat-model.yaml"}],
            "review": None, "retest_result": None, "sources": {"tool": "vibesec-g0", "tool_version": None},
            "created_at": FINISHED, "notes": "agent：a；agent 'a' 三要素皆成立；待 harness 補：description（攻擊情境、影響、缺失控制）；"
                                          + priority.CANDIDATE_NOTE,
            "fingerprint": "fp:841a0d9fae4765ee", "exception": EXC_A,
        })
        validator = gate_result._finding_validator()
        for f in findings:
            self.assertEqual([e.message for e in validator.iter_errors(f)], [])

    def test_control_id_is_the_one_g0_gave(self):
        """control_id 用 G0 給的，不改查 cwe-map（maestro-missing 在 cwe-map 的第一個控制是 ASVS5-V15.1）。"""
        doc = {"gate": "G0", "threat_model": "docs/threat-model.yaml", "findings": [
            {"rule_id": "vibesec.g0.maestro-missing", "control_id": "MAESTRO-L7", "policy_tier": "advisory", "reason": "沒有 MAESTRO"}]}
        f = (self.build(g0_findings=doc)["findings"].get("findings") or [{}])[0]
        self.assertEqual(f.get("control_id"), "MAESTRO-L7")

    def test_g0_findings_without_g0_gate_json_are_not_output(self):
        out = self.build(gates={}, gate_problems={"G0": "reports/g0-gate.json 不存在"})
        self.assertEqual(out["findings"].get("findings"), [])
        self.assertEqual((out.get("incomplete") or {}).get("G0"),
                         ["reports/g0-gate.json 不存在", "缺 gate JSON，無法決定 created_at：G0 的發現不輸出"])



class InvalidFindingTest(ReportsTestCase):
    """gate_result.finding 拒絕的發現（ValueError：欄位不在目錄、列舉值不合法，以及 #349 之後的欄位不一致）：
    那一筆不輸出，同一個閘門的其他發現照常；閘門記 incomplete，原因點名是哪一筆並照抄錯誤訊息（#318 的補充留言第 1 點）。"""

    def safe_build(self, inputs):
        try:
            return build_reports.build(inputs, self.ctx)
        except ValueError as e:   # 新測試的紅燈要是 FAIL，不是崩潰
            self.fail(f"build() 不應該因為單筆發現不合法而拋出例外：{e}")

    def test_invalid_g0_finding_is_dropped_and_gate_is_incomplete(self):
        doc = g0_doc()
        doc["findings"][2]["control_id"] = "ASVS5-V99.99"   # 不在 config/catalogs/
        out = self.safe_build({"gates": {"G0": gate_json("G0", findings_count=counted(3))}, "sarif": [], "g0_findings": doc})
        rules = [f["rule_id"] for f in out["findings"].get("findings") or []]
        self.assertEqual(rules, ["vibesec.g0.lethal-trifecta-open", "vibesec.g0.lethal-trifecta-open",
                                 "vibesec.g0.model-tree-mismatch"])
        got = (out.get("incomplete") or {}).get("G0") or []
        self.assertEqual(len(got), 1)
        self.assertIn("vibesec.g0.threat-gate-disabled（docs/threat-model.yaml#threat:T-3）", got[0])
        self.assertIn("ASVS5-V99.99", got[0])
        self.assertIn("發現不輸出", got[0])

    def test_invalid_review_finding_is_dropped_and_gate_is_incomplete(self):
        bad = review_finding(id="VS-20261005-00000000", evidence_grade="E9")
        out = self.safe_build({"gates": {"G4": gate_json("G4", findings_count=counted(1))}, "sarif": [],
                               "review_findings": review_doc(review_finding(), bad)})
        self.assertEqual([f["id"] for f in out["findings"].get("findings") or []], ["VS-20261005-9f3e2a1c"])
        got = (out.get("incomplete") or {}).get("G4") or []
        self.assertEqual(len(got), 1)
        self.assertIn("VS-20261005-00000000", got[0])
        self.assertIn("E9", got[0])


def verdict_doc() -> dict:
    """gate_verdict enforce --json-out 的輸出（to_json 的形狀）。"""
    return {"mode": "shadow", "report_only": True, "gates": [
        {"gate": "G0", "status": "fail", "status_reason": None, "blocking": 2, "advisory": 1},
        {"gate": "G3", "status": "pass", "status_reason": None, "blocking": 0, "advisory": 3},
        {"gate": "G5", "status": "incomplete", "status_reason": "VIBESEC_TARGET_URL 未設定", "blocking": None, "advisory": None},
        {"gate": "G6", "status": "incomplete", "status_reason": "promptfoo 逾時", "blocking": 1, "advisory": 0},
    ], "exit_code": 0, "reason": "shadow", "hypothetical": {"exit_code": 2, "reason": "x"}, "errors": [], "notes": []}


def threat_model_doc() -> dict:
    return {"threats": [
        {"id": "T-1", "category": "STRIDE-E", "status": "mitigated", "gate": "G3"},
        {"id": "T-2", "category": "LLM01:2025", "status": "open", "gate": "G6", "description": "不輸出"},
        {"id": "T-3", "category": "STRIDE-T", "status": "open", "gate": "G0"},
        {"id": "T-4", "category": "STRIDE-I", "status": "accepted", "gate": "G5"},
    ]}


class RiskRegisterTest(ReportsTestCase):
    """risk_register.json（#318 留言 7378217002）：形狀照 docs/templates/risk-register.example.json；entries 只收
    location.kind 為 architecture 或 prompt 的發現；summary 照抄判定 JSON；threat_model_open_threats 取自威脅模型。"""

    def build(self, **inputs):
        base = {"gates": {"G0": gate_json("G0"), "G3": gate_json("G3"), "G6": gate_json("G6")},
                "sarif": [{"gate": "G3", "tool": "semgrep", "path": "reports/semgrep.sarif", "version": "1.179.0",
                           "results": [sarif_result("vibesec.g3.actions-curl-pipe-shell", ".github/workflows/ci.yml", 8)],
                           "error": None},
                          {"gate": "G6", "tool": "promptfoo", "path": "reports/promptfoo.sarif", "version": "0.1",
                           "results": [sarif_result("promptfoo:prompt-injection", "evals/redteam.yaml", 3)],
                           "error": None}],
                "g0_findings": g0_doc(), "verdict": verdict_doc(), "threat_model": threat_model_doc()}
        base.update(inputs)
        return build_reports.build(base, self.ctx)

    def register(self, **inputs) -> dict:
        return self.build(**inputs).get("risk_register") or {}

    def test_top_level_fields(self):
        reg = self.register()
        self.assertEqual({k: v for k, v in reg.items() if k not in ("entries",)}, {
            "generated_at": FINISHED, "project": "multiagentdelta", "mode": "shadow", "risk_tier": "L3",
            "commit": COMMIT,
            "summary": {"blocking": 3, "advisory": 4, "incomplete_gates": ["G5", "G6"]},
            "threat_model_open_threats": [{"id": "T-2", "category": "LLM01:2025", "gate": "G6", "status": "open"},
                                          {"id": "T-3", "category": "STRIDE-T", "gate": "G0", "status": "open"}],
        })

    def test_entries_are_architecture_and_prompt_findings_in_findings_order(self):
        out = self.build()
        reg = out.get("risk_register") or {}
        want = [f["id"] for f in out["findings"]["findings"] if f["location"]["kind"] in ("architecture", "prompt")]
        self.assertEqual(len(want), 5)   # G0 四筆 + G6 一筆；G3 的程式碼發現不收
        self.assertEqual([e.get("finding_id") for e in reg.get("entries") or []], want)

    def test_entry_fields(self):
        entries = self.register().get("entries") or [{}]
        self.assertEqual(entries[0], {
            "finding_id": "VS-20261203-21d3d33f", "gate": "G0", "control_id": "VS-G0-LETHAL-TRIFECTA",
            "title": "Agent 致命三要素（私有資料 + 不受信任內容 + 對外通訊）同時成立且無任何 mitigation",
            "policy_tier": "advisory", "priority": "P3", "severity": None, "evidence_grade": "E1",
            "validation_status": "pending", "owner": None, "due_date": "2027-03-03", "retest_result": None,
            "note": "agent：a；agent 'a' 三要素皆成立；待 harness 補：description（攻擊情境、影響、缺失控制）；" + priority.CANDIDATE_NOTE,
        })

    def test_note_only_when_finding_has_notes(self):
        doc = {"gate": "G0", "threat_model": "docs/threat-model.yaml", "findings": [
            {"rule_id": "vibesec.g0.maestro-missing", "control_id": "MAESTRO-L7", "policy_tier": "advisory", "reason": ""}]}
        findings = self.build(g0_findings=doc, sarif=[])["findings"]
        for f in findings["findings"]:   # 架構類發現一定有「待 harness 補」：直接給 risk_register 沒有 notes 的發現
            f["notes"] = None
        entry = (build_reports.risk_register(findings, {}, self.ctx).get("entries") or [{}])[0]
        self.assertEqual(entry.get("finding_id"), findings["findings"][0]["id"])
        self.assertNotIn("note", entry)

    def test_without_verdict_summary_counts_are_null(self):
        """沒有判定 JSON：照抄判定、不自行計算，三個值都是 null（不是從發現算出來的 0）。"""
        reg = self.build(verdict=None).get("risk_register") or {}
        self.assertEqual(reg.get("summary"), {"blocking": None, "advisory": None, "incomplete_gates": None})

    def test_without_threat_model_open_threats_is_null(self):
        reg = self.build(threat_model=None).get("risk_register") or {}
        self.assertIn("threat_model_open_threats", reg)
        self.assertIsNone(reg.get("threat_model_open_threats"))

    def test_no_open_threats_is_empty_list(self):
        reg = self.build(threat_model={"threats": []}).get("risk_register") or {}
        self.assertEqual(reg.get("threat_model_open_threats"), [])



def md_section(md: str, n: int) -> list[str]:
    """summary.md 第 n 節的內容行（不含標題與空行）。"""
    lines = md.splitlines()
    start = next((i for i, x in enumerate(lines) if x.startswith(f"## {n}.")), None)
    if start is None:
        return []
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    return [x for x in lines[start + 1:end] if x.strip()]


def md_heading(md: str, n: int) -> str | None:
    return next((x for x in md.splitlines() if x.startswith(f"## {n}.")), None)


class SummaryMdTest(ReportsTestCase):
    """summary.md（#318 留言 7378484990）：config/harness/harness-agent.md §7 的七節固定版面。
    矩陣的 Status／Blocking／Advisory 與 Exit code 照抄判定 JSON，Scope／Tools／Coverage 取 gate JSON。"""

    def build(self, **inputs):
        g3 = gate_json("G3", tools=[{"name": "semgrep", "version": "1.179.0", "state": "ran"},
                                    {"name": "trivy", "version": None, "state": "missing"}],
                       coverage=[{"control_id": "ASVS5-V15.1", "state": "pass", "reason": None},
                                 {"control_id": "ASVS5-V8.1", "state": "untested", "reason": None},
                                 {"control_id": "ASVS5-V8.3", "state": "fail", "reason": None},
                                 {"control_id": "ASVS5-V8.2", "state": "not_applicable", "reason": "無"}])
        base = {"gates": {"G0": gate_json("G0"), "G3": g3, "G6": gate_json("G6", scope="full")},
                "sarif": [], "verdict": verdict_doc()}
        base.update(inputs)
        return build_reports.build(base, self.ctx).get("summary_md") or ""

    def test_title_and_fixed_headings(self):
        md = self.build()
        self.assertEqual(md.splitlines()[0] if md else None,
                         "# VibeSec Summary — multiagentdelta @ 0123456  [SHADOW]  tier L3")
        self.assertEqual([x for x in md.splitlines() if x.startswith("## ")], [
            "## 1. 閘門狀態矩陣", "## 2. INCOMPLETE（未完成，不等於通過）", "## 3. 致命三要素（G0）",
            "## 4. 發現（依 priority）", "## 5. 控制覆蓋率", "## 6. 需人工裁決", "## 7. Exit code: 0 — shadow"])

    def test_matrix_rows(self):
        rows = md_section(self.build(), 1)
        self.assertEqual(rows, [
            "| Gate | Status | Scope | Tools | Blocking | Advisory | Coverage |",
            "|---|---|---|---|---|---|---|",
            "| G0 | fail | diff | — | 2 | 1 | 0/0 |",
            "| G1 | incomplete | — | — | — | — | — |",
            "| G2 | incomplete | — | — | — | — | — |",
            "| G3 | pass | diff | semgrep 1.179.0、trivy（missing） | 0 | 3 | 2/3 |",
            "| G4 | incomplete | — | — | — | — | — |",
            "| G5 | incomplete | — | — | — | — | — |",
            "| G6 | incomplete | full | — | 1 | 0 | 0/0 |",
        ])

    def test_matrix_and_exit_code_copy_verdict_even_when_it_contradicts_gate_json(self):
        """不做判定：gate JSON 說 pass、判定說 fail 時，照抄判定。"""
        v = verdict_doc()
        v["gates"][1] = {"gate": "G3", "status": "fail", "status_reason": None, "blocking": 1, "advisory": 0}
        v.update(exit_code=1, reason="G3 fail（blocking 1）", hypothetical=None)
        md = self.build(verdict=v)
        g3 = [r for r in md_section(md, 1) if r.startswith("| G3 ")]
        self.assertEqual(g3, ["| G3 | fail | diff | semgrep 1.179.0、trivy（missing） | 1 | 0 | 2/3 |"])
        self.assertEqual(md_heading(md, 7), "## 7. Exit code: 1 — G3 fail（blocking 1）")
        self.assertEqual(md_section(md, 7), [])

    def test_gate_json_without_verdict_row_has_no_status(self):
        """判定 JSON 沒有列的閘門：沒有可照抄的狀態 → —（有 gate JSON 也不改用它的 status）。"""
        v = {**verdict_doc(), "gates": [r for r in verdict_doc()["gates"] if r["gate"] != "G3"]}
        g3 = [r for r in md_section(self.build(verdict=v), 1) if r.startswith("| G3 ")]
        self.assertEqual(g3, ["| G3 | — | diff | semgrep 1.179.0、trivy（missing） | — | — | 2/3 |"])

    def test_matrix_lists_gates_only_in_verdict(self):
        """未啟用、沒有輸入，但判定 JSON 列了的閘門也要出現在矩陣（不悄悄略過）。"""
        self.ctx = dataclasses.replace(self.ctx, enabled_gates=("G3",))
        gates = [r.split(" | ")[0] for r in md_section(self.build(), 1)[2:]]
        self.assertEqual(gates, ["| G0", "| G3", "| G5", "| G6"])

    def test_shadow_adds_hypothetical_line(self):
        self.assertEqual(md_section(self.build(), 7), ["假設判定（enforce）：2 — x"])

    def test_without_verdict(self):
        md = self.build(verdict=None)
        g3 = [r for r in md_section(md, 1) if r.startswith("| G3 ")]
        self.assertEqual(g3, ["| G3 | — | diff | semgrep 1.179.0、trivy（missing） | — | — | 2/3 |"])
        g1 = [r for r in md_section(md, 1) if r.startswith("| G1 ")]
        self.assertEqual(g1, ["| G1 | incomplete | — | — | — | — | — |"])   # 沒有任何輸入：不論有沒有判定都是 incomplete
        self.assertEqual(md_heading(md, 7), "## 7. Exit code: — — 未提供判定 JSON（報告彙整不做判定）")
        self.assertEqual(md_section(md, 7), [])

    def test_incomplete_merges_build_and_verdict(self):
        self.assertEqual(md_section(self.build(), 2), [
            "- G1：本次執行未納入",
            "- G2：本次執行未納入",
            "- G4：本次執行未納入",
            "- G5：本次執行未納入",
            "- G5：VIBESEC\\_TARGET\\_URL 未設定",   # _cell 跳脫 Markdown 控制字元，渲染結果不變
            "- G6：promptfoo 逾時",
        ])

    def test_incomplete_same_reason_once_and_missing_status_reason(self):
        v = verdict_doc()
        v["gates"][2]["status_reason"] = "本次執行未納入"
        v["gates"][3]["status_reason"] = None
        got = [x for x in md_section(self.build(verdict=v), 2) if x.startswith(("- G5", "- G6"))]
        self.assertEqual(got, ["- G5：本次執行未納入", "- G6：incomplete（判定 JSON 沒有 status\\_reason）"])

    def test_without_verdict_incomplete_lists_gates_by_their_final_status(self):
        """#550：判定 JSON 缺席時，自報 incomplete 的 G2、自報 pass 但工具 missing 的 G3（最終判定為 incomplete）都要列出；
        以前只列彙整層的原因。"""
        md = self.build(verdict=None, gates={"G2": gate_json("G2", status="incomplete", status_reason="gitleaks 逾時"),
                                             "G3": gate_json("G3", tools=[{"name": "trivy", "version": None, "state": "missing"}])})
        got = md_section(md, 2)
        self.assertTrue(any(x.startswith("- G2：gitleaks 逾時") for x in got), got)
        self.assertTrue(any(x.startswith("- G3：") and "trivy missing" in x for x in got), got)

    def test_with_verdict_incomplete_does_not_recompute(self):
        """有判定 JSON 時照抄判定，不用 gate JSON 另算（gate JSON 自報 incomplete、判定沒列 → 不列）。"""
        v = {**verdict_doc(), "gates": []}
        gates = {g: gate_json(g) for g in ("G0", "G1", "G2", "G3", "G4", "G5", "G6")}
        gates["G2"] = gate_json("G2", status="incomplete", status_reason="gitleaks 逾時")
        self.assertEqual(md_section(self.build(gates=gates, verdict=v), 2), ["無"])

    def test_incomplete_none(self):
        v = {**verdict_doc(), "gates": []}
        gates = {g: gate_json(g) for g in ("G0", "G1", "G2", "G3", "G4", "G5", "G6")}
        self.assertEqual(md_section(self.build(gates=gates, verdict=v), 2), ["無"])



AGENTS = [
    {"id": "a", "accesses_private_data": True, "exposed_to_untrusted_content": True, "can_communicate_externally": False,
     "trifecta_leg_cut": "external_comms", "mitigations": ["tool_allowlist", "egress_allowlist"]},
    {"id": "b|`x\ny", "accesses_private_data": True, "exposed_to_untrusted_content": False,
     "can_communicate_externally": True, "mitigations": []},
]


def md_cells(row: str) -> list[str]:
    """GFM 表格列切成儲存格（\\| 是跳脫的直線，不切）。"""
    import re
    return [c.strip() for c in re.split(r"(?<!\\)\|", row.strip())[1:-1]]


class SummaryMdSectionsTest(ReportsTestCase):
    """summary.md 第 3–6 節（#318 留言 7378484990 第 2、3、6、7 點）與 PR 可控文字的跳脫。"""

    def md(self, **inputs):
        base = {"gates": {"G0": gate_json("G0"), "G3": gate_json("G3", coverage=[
                    {"control_id": "ASVS5-V15.1", "state": "pass", "reason": None},
                    {"control_id": "ASVS5-V8.3", "state": "fail", "reason": None},
                    {"control_id": "ASVS5-V8.1", "state": "untested", "reason": None},
                    {"control_id": "ASVS5-V8.2", "state": "not_applicable", "reason": "無"}])},
                "sarif": [], "threat_model": {"agents": AGENTS, "threats": []}}
        base.update(inputs)
        return build_reports.build(base, self.ctx).get("summary_md") or ""

    # 第 3 節
    def test_trifecta_lines(self):
        self.assertEqual(md_section(self.md(), 3), [
            "- `a`：私有資料 ✓、不受信任內容 ✓、對外通訊 ✗；leg_cut：`external_comms`；mitigations：`tool_allowlist`、`egress_allowlist`",
            "- ``b|`x y``：私有資料 ✓、不受信任內容 ✗、對外通訊 ✓；leg_cut：—；mitigations：—",
        ])

    def test_trifecta_undeclared_leg_is_unknown_not_false(self):
        """三要素沒有宣告（不是布林值）→ ?：不能寫成 ✗（不成立），那會低估風險。"""
        tm = {"agents": [{"id": "c", "accesses_private_data": True, "exposed_to_untrusted_content": "yes", "can_communicate_externally": 1}], "threats": []}
        self.assertEqual(md_section(self.md(threat_model=tm), 3),
                         ["- `c`：私有資料 ✓、不受信任內容 ?、對外通訊 ?；leg_cut：—；mitigations：—"])

    def test_trifecta_without_g0(self):
        self.assertEqual(md_section(self.md(gates={"G3": gate_json("G3")}), 3), ["G0 未納入"])

    def test_trifecta_without_threat_model(self):
        self.assertEqual(md_section(self.md(threat_model=None), 3), ["未提供威脅模型"])

    def test_trifecta_without_agents(self):
        self.assertEqual(md_section(self.md(threat_model={"threats": []}), 3), ["無 agent"])

    # 第 4 節
    def test_findings_table(self):
        md = self.md(sarif=[{"gate": "G3", "tool": "semgrep", "path": "reports/semgrep.sarif", "version": "1.179.0",
                             "results": [sarif_result("vibesec.g3.actions-curl-pipe-shell", ".github/workflows/ci.yml", 8)],
                             "error": None}],
                     gates={"G3": gate_json("G3"), "G4": gate_json("G4")}, review_findings=review_doc(review_finding()))
        self.assertEqual(md_section(md, 4), [
            "| ID | Gate | Rule | Priority | Tier | E | Status | Location |",
            "|---|---|---|---|---|---|---|---|",
            # 依 priority 排序：G4 的架構類發現是 P3（候選），G3 的 severity 未知 → null 排最後（#347）
            "| VS-20261005-9f3e2a1c | G4 | `vibesec.g4.missing-owner-filter` | P3 | blocking | E1 | pending | — |",
            "| VS-20261203-3ecca4c0 | G3 | `vibesec.g3.actions-curl-pipe-shell` | — | advisory | E1 | pending | `.github/workflows/ci.yml:8` |",
        ])

    def test_findings_none(self):
        self.assertEqual(md_section(self.md(), 4), ["無"])

    def test_findings_ordered_by_priority_then_findings_order(self):
        doc = build_reports.build({"gates": {"G3": gate_json("G3")}, "sarif": [{
            "gate": "G3", "tool": "semgrep", "path": "r.sarif", "version": None, "error": None,
            "results": [sarif_result("vibesec.g3.actions-curl-pipe-shell", f"f{i}.yml", 1) for i in range(4)]}]},
            self.ctx)["findings"]
        for f, p in zip(doc["findings"], (None, "P2", "P0", "P2")):
            f["priority"] = p
        md = build_reports.summary_md(doc, {}, {"gates": {}}, self.ctx)
        rows = [md_cells(r) for r in md_section(md, 4)[2:]]
        self.assertEqual([(r[3], r[7]) for r in rows],
                         [("P0", "`f2.yml:1`"), ("P2", "`f1.yml:1`"), ("P2", "`f3.yml:1`"), ("—", "`f0.yml:1`")])

    def test_pr_controlled_text_does_not_break_table(self):
        """SARIF 的 ruleId 與路徑含 |、換行、反引號：表格仍是 8 欄，內容包在程式碼格式裡（#318 驗收條件）。"""
        r = sarif_result("x|`y", "a|b`c\nd.py", 2)
        r["message"] = {"text": "m|`n\no"}
        md = self.md(sarif=[{"gate": "G3", "tool": "semgrep", "path": "r.sarif", "version": None, "error": None, "results": [r]}])
        rows = md_section(md, 4)[2:]
        self.assertEqual(len(rows), 1)
        cells = md_cells(rows[0])
        self.assertEqual(len(cells), 8)
        self.assertEqual(cells[2], "``semgrep:x\\|`y``")
        self.assertEqual(cells[7], "``a\\|b`c d.py:2``")
        self.assertNotIn("m|", md)

    # 第 5 節
    def test_coverage_table(self):
        sec5 = md_section(self.md(), 5)
        self.assertEqual(sec5[:10], [
            "| Gate | 覆蓋率 | pass | fail | pending | untested | not_applicable |",
            "|---|---|---|---|---|---|---|",
            "| G0 | 0/0 | 0 | 0 | 0 | 0 | 0 |",
            "| G1 | — | — | — | — | — | — |",
            "| G2 | — | — | — | — | — | — |",
            "| G3 | 2/3 | 1 | 1 | 0 | 1 | 1 |",
            "| G4 | — | — | — | — | — | — |",
            "| G5 | — | — | — | — | — | — |",
            "| G6 | — | — | — | — | — | — |",
            "| 總計 | 2/3 | 1 | 1 | 0 | 1 | 1 |",
        ])
        self.assertIn("### 14 審查領域覆蓋率", sec5)

    def test_text_after_coverage_table_is_not_a_table_row(self):
        """表格後面緊接的文字行會被 GFM 當成表格的一列：中間要有空行。"""
        self.assertIn(" |\n\n### 14 審查領域覆蓋率", self.md())
        self.assertIn(" |\n\n註：同一控制可能屬於多個領域，各領域加總不等於總體覆蓋率。", self.md())

    # 第 6 節
    def human(self, *findings):
        return md_section(self.md(gates={"G4": gate_json("G4")}, review_findings=review_doc(*findings)), 6)

    def test_requires_human_lists_opinions(self):
        minority = {**OPINIONS[1], "verdict": "refute", "minority": True}
        self.assertEqual(self.human(review_finding(opinions=[OPINIONS[0], minority])), [
            "- `VS-20261005-9f3e2a1c`（G4，`vibesec.g4.missing-owner-filter`）",
            "  - identity-authz／anthropic／round 1：confirm",
            "  - identity-authz／openai／round 1：refute（少數意見）",
        ])

    def test_requires_human_with_ruling(self):
        got = self.human(review_finding(ruling_ref="rulings/VS-20261005-9f3e2a1c.yaml"))
        self.assertEqual((got or [""])[-1], "  - 人工裁決：`rulings/VS-20261005-9f3e2a1c.yaml`")

    def test_family_violation_is_listed_with_reason(self):
        got = self.human(review_finding(rule_id="vibesec.g4.single-middleware-authz", policy_tier="advisory",
                                        opinions=[OPINIONS[0]], requires_human=False))
        self.assertEqual(got[:2], ["- `VS-20261005-9f3e2a1c`（G4，`vibesec.g4.single-middleware-authz`）",
                                   "  - identity-authz／anthropic／round 1：confirm"])
        self.assertEqual(len(got), 3)
        self.assertTrue(got[2].startswith("  - 違規：高風險（Authorization 類（ASVS5-V8.3））只有 1 個 family"), got[2])

    def test_no_human_review(self):
        self.assertEqual(self.human(review_finding(requires_human=False)), ["無"])



class ToolReportedFailureTest(ReportsTestCase):
    def test_sarif_with_results_but_tool_error_is_incomplete(self):
        """read_sarif 回傳 (results, 錯誤)：工具自報執行失敗，發現照列，但閘門要記 incomplete（AGENTS.md 規則 2）。"""
        inputs = {"gates": {"G3": gate_json("G3", findings_count=counted(1))}, "sarif": [{
            "gate": "G3", "tool": "semgrep", "path": "r.sarif", "version": None, "error": "executionSuccessful=false",
            "results": [sarif_result("vibesec.g3.actions-curl-pipe-shell", "a.yml", 1)]}]}
        out = build_reports.build(inputs, self.ctx)
        self.assertEqual(len(out["findings"].get("findings") or []), 1)
        self.assertEqual((out.get("incomplete") or {}).get("G3"), ["semgrep：executionSuccessful=false（發現照列）"])


SARIF_DOC = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "semgrep", "version": "1.179.0"}},
             "results": [{"ruleId": "vibesec.g3.actions-curl-pipe-shell", "message": {"text": "m"},
                          "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".github/workflows/ci.yml"},
                                                              "region": {"startLine": 8}}}]}]}]}
OUTPUTS = ("findings.json", "risk_register.json", "vibesec.sarif", "summary.md")


class CliTest(unittest.TestCase):
    """CLI 外層：明確參數指定輸入，寫出四份檔案就是 0；參數錯誤、受信任的政策讀不到、發現不符合 finding schema、寫檔失敗是 2（不使用 1）。"""

    def setUp(self):
        import tempfile
        self.policy_root = self.enterContext(shadow_policy_root())
        self.d = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.write("g3.json", gate_json("G3"))
        self.write("semgrep.sarif", SARIF_DOC)
        self.write("verdict.json", verdict_doc())

    def write(self, name, data) -> str:
        p = self.d / name
        p.write_text(data if isinstance(data, str) else json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return str(p)

    def run_cli(self, *extra, out="out", base=True):
        args = ["--gate", f"G3={self.d / 'g3.json'}", "--sarif", f"G3:semgrep={self.d / 'semgrep.sarif'}",
                "--verdict", str(self.d / "verdict.json")] if base else []
        if not hasattr(build_reports, "main"):
            self.fail("build_reports 沒有 main()")
        import contextlib, io
        try:
            self.err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(self.err):
                return build_reports.main([*args, *extra, "--out-dir", str(self.d / out)], policy_root=self.policy_root)
        except SystemExit as e:   # 紅燈要是 FAIL：argparse 的錯誤也要變成回傳值 2
            self.fail(f"main() 不應該 SystemExit（{e.code}）")

    def summary(self, out="out") -> str:
        p = self.d / out / "summary.md"
        return p.read_text(encoding="utf-8") if p.is_file() else ""

    def test_writes_four_files(self):
        self.assertEqual(self.run_cli(), 0)
        self.assertEqual(sorted(p.name for p in (self.d / "out").iterdir()) if (self.d / "out").is_dir() else [], sorted(OUTPUTS))
        doc = json.loads((self.d / "out/findings.json").read_text(encoding="utf-8"))
        self.assertEqual([(f["rule_id"], f["sources"]) for f in doc["findings"]],
                         [("vibesec.g3.actions-curl-pipe-shell", {"tool": "semgrep", "tool_version": "1.179.0"})])
        self.assertEqual(doc["findings"][0]["evidence_refs"], [{"kind": "tool_output", "ref": str(self.d / "semgrep.sarif")}])
        self.assertEqual(md_heading(self.summary(), 7), "## 7. Exit code: 0 — shadow")

    def test_same_inputs_same_bytes(self):
        self.assertEqual(self.run_cli(out="a"), 0)
        self.assertEqual(self.run_cli(out="b"), 0)
        for name in OUTPUTS:
            a, b = self.d / "a" / name, self.d / "b" / name
            self.assertTrue(a.is_file(), name)
            self.assertEqual(a.read_bytes(), b.read_bytes(), name)

    def test_missing_or_corrupt_inputs_are_incomplete_with_exit_0(self):
        bad = self.write("bad.sarif", "{not json")
        rc = self.run_cli("--gate", f"G2={self.d / 'nope.json'}", "--sarif", f"G3:checkov={bad}",
                          "--gate", f"G1={self.write('g1.json', '{x')}")
        self.assertEqual(rc, 0)
        lines = md_section(self.summary(), 2)
        self.assertTrue(any(x.startswith("- G2：") and "不存在" in x for x in lines), lines)
        self.assertTrue(any(x.startswith("- G1：") and "無法解析" in x for x in lines), lines)
        self.assertTrue(any(x.startswith("- G3：checkov：") for x in lines), lines)

    def test_optional_inputs_missing_are_incomplete(self):
        rc = self.run_cli("--g0-findings", str(self.d / "g0.json"), "--review-findings", f"G4={self.d / 'r.json'}",
                          "--threat-model", str(self.d / "tm.yaml"))
        self.assertEqual(rc, 0)
        lines = md_section(self.summary(), 2)
        for g, name in (("G0", "g0.json"), ("G4", "r.json"), ("G0", "tm.yaml")):
            self.assertEqual(len([x for x in lines if x.startswith(f"- {g}：") and name in x]), 1, (g, name, lines))
        self.assertEqual(len([x for x in lines if x.startswith("- G0：")]), 2, lines)   # 一個原因一行，不擠在一起

    def test_threat_model_and_g0_findings_are_read(self):
        self.write("g0.json", {"gate": "G0", "threat_model": "docs/threat-model.yaml", "findings": []})
        self.write("g0-gate.json", gate_json("G0"))
        (self.d / "tm.yaml").write_text("agents:\n  - id: a\n    accesses_private_data: true\nthreats: []\n", encoding="utf-8")
        rc = self.run_cli("--gate", f"G0={self.d / 'g0-gate.json'}", "--g0-findings", str(self.d / "g0.json"),
                          "--threat-model", str(self.d / "tm.yaml"))
        self.assertEqual(rc, 0)
        self.assertEqual(md_section(self.summary(), 3), ["- `a`：私有資料 ✓、不受信任內容 ?、對外通訊 ?；leg_cut：—；mitigations：—"])
        reg = json.loads((self.d / "out/risk_register.json").read_text(encoding="utf-8"))
        self.assertEqual(reg["threat_model_open_threats"], [])

    def test_unreadable_verdict_is_reported_not_silently_absent(self):
        rc = self.run_cli("--verdict", self.write("v2.json", "[1"), base=False)
        self.assertEqual(rc, 0)
        head = md_heading(self.summary(), 7) or ""
        self.assertTrue(head.startswith("## 7. Exit code: — — 判定 JSON 無法讀取"), head)

    def test_bad_arguments_exit_2(self):
        for extra in (["--gate", "G9=x"], ["--gate", "G3"], ["--sarif", "G3=x"], ["--sarif", "X:semgrep=x"],
                      ["--review-findings", "G3=x"], ["--gate", "G3=a", "--gate", "G3=b"], ["--nope"]):
            with self.subTest(extra=extra):
                self.assertEqual(self.run_cli(*extra, base=False), 2)
                self.assertFalse((self.d / "out").exists())

    def test_unreadable_trusted_policy_exits_2(self):
        from vibesec_policy import broken_policy_root
        self.policy_root = self.enterContext(broken_policy_root())
        self.assertEqual(self.run_cli(), 2)
        self.assertIn("受信任的政策讀不到", self.err.getvalue())
        self.assertFalse((self.d / "out").exists())

    def test_gate_json_scope_decides_policy_exceptions(self):
        """政策例外依 gate JSON 的 scope（#532）：diff 範圍的 G2 不套用路徑型例外（#163），full 才套用；
        --scope full 不放寬 gate JSON 寫明的 diff（以前 --scope 套到所有閘門，gate JSON 的 scope 不看）。"""
        exc = {"rule_id": "vibesec.g2.hardcoded-secret", "path_glob": "fixtures/**", "reason": "測試用的假金鑰",
               "approved_by": "appsec-lead@example.com", "expires": "2099-12-31"}
        self.policy_root = self.enterContext(shadow_policy_root([exc]))
        self.write("gl.sarif", {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "gitleaks"}}, "results": [
            {"ruleId": "generic-api-key", "message": {"text": "m"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "fixtures/k.py"}, "region": {"startLine": 1}}}]}]}]})
        tiers = {}
        for gate_scope, arg in (("diff", None), ("full", None), ("diff", "full"), ("full", "diff")):
            label = f"{gate_scope}-{arg}"
            self.write(f"g2-{label}.json", gate_json("G2", scope=gate_scope))
            rc = self.run_cli("--gate", f"G2={self.d / f'g2-{label}.json'}", "--sarif", f"G2:gitleaks={self.d / 'gl.sarif'}",
                              *(["--scope", arg] if arg else []), out=label, base=False)
            self.assertEqual(rc, 0)
            doc = json.loads((self.d / label / "findings.json").read_text(encoding="utf-8"))
            tiers[label] = [f["policy_tier"] for f in doc["findings"]]
        self.assertEqual(tiers, {"diff-None": ["blocking"], "full-None": ["advisory"],
                                 "diff-full": ["blocking"], "full-diff": ["advisory"]})

    def test_write_failure_exits_2(self):
        self.write("out", "我是檔案，不是目錄")
        self.assertEqual(self.run_cli(), 2)

    def strict_validator(self):
        """比 finding schema 多要求一個不存在的欄位：每一筆發現都不合格（正常輸入產生不了不合法的發現）。"""
        from jsonschema import Draft202012Validator
        return lambda: Draft202012Validator({"type": "object", "required": ["no_such_field"]})

    def test_finding_failing_schema_exits_2_and_writes_nothing(self):
        """寫檔前以受信任的 finding schema 驗證每一筆（#318 PR B）：不合格 → 2，四份都不寫出（不輸出沒驗證過的發現，#185）。"""
        from unittest import mock
        with mock.patch.object(build_reports.gate_result, "_finding_validator", self.strict_validator()):
            self.assertEqual(self.run_cli(), 2)
        self.assertFalse((self.d / "out").exists())
        self.assertIn("不符合 finding schema", self.err.getvalue())
        self.assertIn("no_such_field", self.err.getvalue())

    def test_missing_jsonschema_exits_2_and_writes_nothing(self):
        from unittest import mock
        def missing():
            raise ModuleNotFoundError("No module named 'jsonschema'")
        with mock.patch.object(build_reports.gate_result, "_finding_validator", missing):
            self.assertEqual(self.run_cli(), 2)
        self.assertFalse((self.d / "out").exists())



class HarnessTodoTest(ReportsTestCase):
    """程式決定不了的欄位：架構類發現的敘述（description：攻擊情境、影響、缺失控制，docs/10 §3）。schema 的 description
    只能是字串，所以省略，並在 notes 標「待 harness 補」；harness 只補有這個標記的欄位（#318 brief）。"""

    def test_architecture_findings_are_marked_and_others_are_not(self):
        inputs = {"gates": {"G0": gate_json("G0"), "G3": gate_json("G3"), "G4": gate_json("G4")},
                  "g0_findings": g0_doc(), "review_findings": review_doc(review_finding(notes="紀錄的備註")),
                  "sarif": [{"gate": "G3", "tool": "semgrep", "path": "r.sarif", "version": None, "error": None,
                             "results": [sarif_result("vibesec.g3.actions-curl-pipe-shell", "a.yml", 1)]}]}
        for f in build_reports.build(inputs, self.ctx)["findings"].get("findings") or []:
            with self.subTest(rule=f["rule_id"], kind=f["location"]["kind"]):
                self.assertNotIn("description", f)
                marked = "待 harness 補：description（攻擊情境、影響、缺失控制）" in (f.get("notes") or "")
                self.assertEqual(marked, f["location"]["kind"] == "architecture")


class MalformedInputTest(ReportsTestCase):
    """JSON 語法正確、但形狀不對的選填輸入（CI 的 artifact）：不能崩潰（退出碼 0、四份照寫），不合格的那一筆不輸出，
    所屬閘門記 incomplete（#318 code review）。"""

    def safe_build(self, **inputs):
        try:
            return build_reports.build(inputs, self.ctx)
        except Exception as e:   # 紅燈要是 FAIL
            self.fail(f"build() 不應該因為輸入形狀不對而崩潰：{type(e).__name__}：{e}")

    def test_malformed_g0_entries(self):
        doc = g0_doc()
        doc["findings"] += [{"x": 1}, "not-a-dict"]
        out = self.safe_build(gates={"G0": gate_json("G0", findings_count=counted(4))}, sarif=[], g0_findings=doc)
        self.assertEqual(len(out["findings"]["findings"]), 4)
        got = out["incomplete"].get("G0") or []
        self.assertEqual(len(got), 2, got)
        self.assertIn("g0-findings 第 5 筆", got[0])
        self.assertIn("rule_id", got[0])
        self.assertIn("g0-findings 第 6 筆", got[1])

    def test_g0_findings_not_a_list(self):
        out = self.safe_build(gates={"G0": gate_json("G0")}, sarif=[], g0_findings={"findings": "xyz"})
        self.assertEqual(out["findings"]["findings"], [])
        got = out["incomplete"].get("G0") or []
        self.assertEqual(len(got), 1, got)
        self.assertIn("findings 不是清單", got[0])

    def test_malformed_review_entries(self):
        cases = [{"x": 1}, review_finding(id="not-an-id"), review_finding(opinions="x"), review_finding(requires_human="yes")]
        out = self.safe_build(gates={"G4": gate_json("G4", findings_count=counted(1))}, sarif=[],
                              review_findings=review_doc(review_finding(), *cases))
        self.assertEqual([f["id"] for f in out["findings"]["findings"]], ["VS-20261005-9f3e2a1c"])
        got = out["incomplete"].get("G4") or []
        self.assertEqual(len(got), 4, got)
        self.assertTrue(all("審查發現第" in x and "發現不輸出" in x for x in got), got)

    def test_malformed_verdict_is_a_verdict_problem(self):
        for v in ({"gates": [{"status": "incomplete"}], "exit_code": 0, "reason": "r"}, {"gates": "x"},
                  {"gates": [{"gate": "G9", "status": "pass"}], "exit_code": 0, "reason": "r"}, {"gates": [], "exit_code": "0", "reason": "r"},
                  {"gates": [{"gate": "G3", "status": "pass", "blocking": True, "advisory": 0}], "exit_code": 0, "reason": "r"}):
            with self.subTest(v=v):
                out = self.safe_build(gates={"G3": gate_json("G3")}, sarif=[], verdict=v)
                head = md_heading(out["summary_md"], 7) or ""
                self.assertTrue(head.startswith("## 7. Exit code: — — 判定 JSON 無法讀取（判定 JSON 格式不符"), head)
                self.assertEqual(out["risk_register"]["summary"], {"blocking": None, "advisory": None, "incomplete_gates": None})

    def test_valid_verdict_is_accepted(self):
        out = self.safe_build(gates={"G3": gate_json("G3")}, sarif=[], verdict=verdict_doc())
        self.assertEqual(md_heading(out["summary_md"], 7), "## 7. Exit code: 0 — shadow")


class CommitMismatchTest(ReportsTestCase):
    def test_different_commits_make_every_gate_incomplete_and_commit_null(self):
        other = "89abcdef" + COMMIT[8:]
        out = build_reports.build({"gates": {"G1": gate_json("G1"), "G3": gate_json("G3", commit=other)}, "sarif": []}, self.ctx)
        self.assertIsNone(out["findings"]["commit"])
        self.assertIsNone(out["risk_register"]["commit"])
        self.assertTrue((out["summary_md"].splitlines() or [""])[0].startswith("# VibeSec Summary — multiagentdelta @ —  "))
        for g in ("G1", "G3"):
            got = out["incomplete"].get(g) or []
            self.assertEqual(got, ["gate JSON 的 commit 不一致（G1 0123456、G3 89abcde），無法確定是同一次執行"], g)

    def test_same_commit_is_fine(self):
        out = build_reports.build({"gates": {"G1": gate_json("G1"), "G3": gate_json("G3")}, "sarif": []}, self.ctx)
        self.assertEqual(out["findings"]["commit"], COMMIT)
        self.assertNotIn("G1", out["incomplete"])


if __name__ == "__main__":
    unittest.main()
