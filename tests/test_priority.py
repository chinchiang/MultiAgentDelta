"""#347：docs/10 §5 的 P0–P3 查表與 due_date（scripts/priority.py），以及 build_reports 的接線。

查表每一列至少一個「成立」與一個「剛好不成立」的案例；docs/10 §5 的範例逐列照抄；
risk_class 以注入的分類驗證查表沒有另寫一份清單；priority_sla_days 讀不到時不套預設值。"""
from __future__ import annotations

import dataclasses
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import build_reports  # noqa: E402
import gate_result  # noqa: E402
import review_risk  # noqa: E402
try:   # 沒有查表模組時，測試以斷言失敗（FAIL）呈現，不是匯入錯誤（ERROR）
    import priority  # noqa: E402
except ImportError:
    priority = None
from test_build_reports import FINISHED, ReportsTestCase, gate_json, sarif_result, shadow_policy_root  # noqa: E402
from vibesec_policy import load_policy  # noqa: E402


class Implemented(unittest.TestCase):
    """前置斷言：查表模組、review_risk.risk_class 與 build_reports 的接線都在（#347）。"""

    def setUp(self):
        super().setUp()
        self.assertIsNotNone(priority, "scripts/priority.py 不存在：docs/10 §5 的查表未實作（#347）")
        self.assertTrue(hasattr(review_risk, "risk_class"), "review_risk.risk_class 不存在（#347）")
        self.assertTrue(hasattr(build_reports, "assign_priority"), "build_reports 沒有呼叫查表（#347）")


def f(**kw) -> dict:
    """查表只讀的欄位；預設是 pending、severity 未知的一般程式碼規則。"""
    base = {"validation_status": "pending", "severity": None, "kev": None, "rule_id": "vibesec.g3.sql-string-concat",
            "location": {"kind": "code"}}
    base.update(kw)
    return base


def p(finding, exposure="internal", risk_class=None):
    return priority.priority_for(finding, exposure, risk_class)[0]


class LookupRowsTest(Implemented):
    """docs/10 §5 的十列：由上往下第一個符合的決定 priority。"""

    def test_row1_refuted_is_null_before_everything(self):
        self.assertIsNone(p(f(validation_status="refuted", rule_id="vibesec.g2.hardcoded-secret", kev=True, severity="critical"),
                            "public", "authorization"))
        # 剛好不成立：同樣的祕密，pending → 第 2 列
        self.assertEqual(p(f(rule_id="vibesec.g2.hardcoded-secret")), "P0")

    def test_row2_incident_confirmed_escalates_to_official_p0(self):
        """#473：confirmed + review.incident_confirmed=True → 正式 P0（無候選字樣、只升不降）。"""
        got, notes = priority.priority_for(
            f(validation_status="confirmed", severity="low", review={"incident_confirmed": True}), "internal", None)
        self.assertEqual((got, notes), ("P0", [priority.INCIDENT_NOTE]))
        self.assertNotIn(priority.CANDIDATE_NOTE, notes)
        # 即使同時命中祕密規則，已確認入侵時直接升為正式 P0（無候選與 secret_live 字樣）
        got_s, notes_s = priority.priority_for(
            f(validation_status="confirmed", rule_id="vibesec.g2.hardcoded-secret", review={"incident_confirmed": True}),
            "public", None)
        self.assertEqual((got_s, notes_s), ("P0", [priority.INCIDENT_NOTE]))
        # 剛好不成立：refuted 仍在第 1 列（null）；pending 不得升為正式 P0；incident_confirmed=False 不降級
        self.assertIsNone(p(f(validation_status="refuted", review={"incident_confirmed": True}), "public", None))
        self.assertEqual(p(f(validation_status="pending", severity="low", review={"incident_confirmed": True}), "internal", None), "P3")
        self.assertEqual(p(f(validation_status="confirmed", severity="high", review={"incident_confirmed": False}), "internal", None), "P1")
        self.assertEqual(p(f(validation_status="confirmed", rule_id="vibesec.g2.hardcoded-secret",
                             review={"incident_confirmed": False}), "internal", None), "P0")

    def test_row2_both_secret_rules_are_p0_whatever_the_status(self):
        for rule in sorted(priority.SECRET_RULES):
            for status in ("pending", "confirmed"):
                with self.subTest(rule=rule, status=status):
                    got, notes = priority.priority_for(f(rule_id=rule, validation_status=status), "internal", None)
                    self.assertEqual(got, "P0")
                    self.assertIn(priority.SECRET_NOTE, notes)
                    self.assertEqual(priority.CANDIDATE_NOTE in notes, status == "pending")

    def test_row2_env_rules_are_not_p0(self):
        """.env 的兩條規則照一般查表：high、pending → 第 6 列 P1；severity 未知 → 第 10 列 null。"""
        for rule in ("vibesec.g2.env-committed", "vibesec.g2.env-not-ignored"):
            with self.subTest(rule=rule):
                self.assertEqual(p(f(rule_id=rule, severity="high")), "P1")
                self.assertIsNone(p(f(rule_id=rule)))

    def test_row3_kev_on_public_or_partner(self):
        for exposure in ("public", "partner"):
            for status in ("pending", "confirmed"):
                with self.subTest(exposure=exposure, status=status):
                    self.assertEqual(p(f(kev=True, severity="low", validation_status=status), exposure), "P1")
        # 剛好不成立：internal 往下查（low → 第 9 列 P3）；kev false 也往下查
        self.assertEqual(p(f(kev=True, severity="low", validation_status="confirmed"), "internal"), "P3")
        self.assertEqual(p(f(kev=False, severity="low"), "public"), "P3")

    def test_row4_confirmed_critical_or_high(self):
        for sev in ("critical", "high"):
            self.assertEqual(priority.priority_for(f(validation_status="confirmed", severity=sev), "internal", None), ("P1", []))
        self.assertEqual(p(f(validation_status="confirmed", severity="medium")), "P2")

    def test_row4_confirmed_high_architecture_is_p1_not_p3(self):
        self.assertEqual(p(f(validation_status="confirmed", severity="high", location={"kind": "architecture"})), "P1")

    def test_row5_confirmed_authorization_or_release_trust(self):
        for cls in ("authorization", "release_trust"):
            with self.subTest(cls=cls):
                self.assertEqual(p(f(validation_status="confirmed", severity="low"), "internal", cls), "P1")
                # 剛好不成立：pending 不直接得 P1（low → 第 9 列 P3 候選）
                self.assertEqual(p(f(severity="low"), "internal", cls), "P3")
        self.assertEqual(p(f(validation_status="confirmed", severity="low"), "internal", None), "P3")

    def test_row6_pending_critical_or_high_is_candidate_p1(self):
        for sev in ("critical", "high"):
            got, notes = priority.priority_for(f(severity=sev), "internal", None)
            self.assertEqual((got, notes), ("P1", [priority.CANDIDATE_NOTE]))
        self.assertEqual(p(f(severity="medium")), "P2")

    def test_row6_does_not_include_kev(self):
        """#517：pending、internal、KEV、medium → P2（候選），不是 P1；同一組輸入下 pending 不比 confirmed 高。"""
        self.assertEqual(p(f(kev=True, severity="medium"), "internal"), "P2")
        self.assertEqual(p(f(kev=True, severity="medium", validation_status="confirmed"), "internal"), "P2")

    def test_row7_confirmed_medium(self):
        self.assertEqual(priority.priority_for(f(validation_status="confirmed", severity="medium"), "internal", None), ("P2", []))
        self.assertEqual(p(f(validation_status="confirmed", severity="low")), "P3")

    def test_row8_pending_medium(self):
        self.assertEqual(priority.priority_for(f(severity="medium"), "internal", None), ("P2", [priority.CANDIDATE_NOTE]))
        self.assertEqual(p(f(severity="low")), "P3")

    def test_row9_low_info_or_architecture(self):
        for kw in ({"severity": "low"}, {"severity": "info"}, {"location": {"kind": "architecture"}}):
            with self.subTest(**{k: str(v) for k, v in kw.items()}):
                self.assertEqual(p(f(validation_status="confirmed", **kw)), "P3")
        # 剛好不成立：prompt 類（不是 architecture）、severity 未知 → 第 10 列
        self.assertIsNone(p(f(location={"kind": "prompt"})))

    def test_row10_unknown_severity_is_null_with_reason(self):
        got, notes = priority.priority_for(f(), "public", None)
        self.assertEqual((got, notes), (None, [priority.NO_SEVERITY_NOTE]))
        self.assertIn("severity 未知", priority.NO_SEVERITY_NOTE)
        # 剛好不成立：有 severity 就落在前面的列
        self.assertEqual(p(f(severity="info")), "P3")

    def test_candidate_note_only_for_pending_with_a_priority(self):
        self.assertNotIn(priority.CANDIDATE_NOTE, priority.priority_for(f(), "public", None)[1])
        self.assertNotIn(priority.CANDIDATE_NOTE, priority.priority_for(f(validation_status="confirmed", severity="low"), "public", None)[1])
        self.assertIn(priority.CANDIDATE_NOTE, priority.priority_for(f(severity="low"), "public", None)[1])


class DocsExamplesTest(Implemented):
    """docs/10 §5 的範例表逐列照抄（改文件就要改這裡）。"""

    def test_examples(self):
        rows = [
            (f(validation_status="refuted", rule_id="vibesec.g2.hardcoded-secret", kev=True, severity="critical"), "public", None, None),
            (f(validation_status="confirmed", severity="low", review={"incident_confirmed": True}), "internal", None, "P0"),
            (f(kev=True, severity="medium"), "public", None, "P1"),
            (f(validation_status="confirmed", kev=True, severity="medium"), "internal", None, "P2"),
            (f(kev=True, severity="medium"), "internal", None, "P2"),
            (f(severity="high"), "internal", None, "P1"),
            (f(validation_status="confirmed", rule_id="vibesec.g1.hallucinated-package", severity="low"), "internal", "release_trust", "P1"),
            (f(rule_id="vibesec.g1.hallucinated-package", severity="low"), "internal", "release_trust", "P3"),
            (f(validation_status="confirmed", severity="high", location={"kind": "architecture"}), "internal", None, "P1"),
            (f(), "internal", None, None),
        ]
        for i, (finding, exposure, cls, want) in enumerate(rows, 1):
            with self.subTest(row=i):
                self.assertEqual(p(finding, exposure, cls), want)

    def test_fixed_note_strings_are_in_docs(self):
        doc = (pathlib.Path(__file__).resolve().parents[1] / "docs/10-evidence-scoring-and-findings.md").read_text(encoding="utf-8")
        for note in (priority.CANDIDATE_NOTE, priority.INCIDENT_NOTE, priority.SECRET_NOTE, priority.EXPOSURE_DEFAULT_NOTE, priority.NO_SEVERITY_NOTE):
            self.assertIn(note, doc)


class RiskClassInjectionTest(Implemented):
    """授權類與發布信任類用 review_risk 的分類：改分類的輸入，查表結果跟著變（查表沒有另寫一份清單）。"""

    def test_authorization_follows_controls_by_rule(self):
        rule = "vibesec.g3.sql-string-concat"
        finding = f(validation_status="confirmed", rule_id=rule, severity="low")
        self.assertIsNone(review_risk.risk_class(rule, {rule: {"ASVS5-V1.2"}}))
        self.assertEqual(p(finding, "internal", review_risk.risk_class(rule, {rule: {"ASVS5-V1.2"}})), "P3")
        self.assertEqual(review_risk.risk_class(rule, {rule: {"ASVS5-V8.2"}}), "authorization")
        self.assertEqual(p(finding, "internal", review_risk.risk_class(rule, {rule: {"ASVS5-V8.2"}})), "P1")

    def test_release_trust_follows_the_rule_list(self):
        rule = "vibesec.g1.hallucinated-package"
        self.assertIn(rule, review_risk.RELEASE_TRUST_RULES)
        self.assertEqual(review_risk.risk_class(rule, {}), "release_trust")
        self.assertIsNone(review_risk.risk_class("vibesec.g1.not-in-the-list", {}))

    def test_high_risk_reason_still_uses_the_same_classes(self):
        """review_risk 改成共用 risk_class 之後，高風險判斷的結果不變。"""
        controls = {"r.authz": {"ASVS5-V8.2"}, "r.plain": {"ASVS5-V1.2"}}
        self.assertIsNotNone(review_risk.high_risk_reason("r.authz", "advisory", controls))
        self.assertIsNotNone(review_risk.high_risk_reason("vibesec.g1.hallucinated-package", "advisory", controls))
        self.assertIsNone(review_risk.high_risk_reason("r.plain", "advisory", controls))
        self.assertIsNotNone(review_risk.high_risk_reason("r.plain", "blocking", controls))


class ExposureAndSlaTest(Implemented):
    def test_exposure_from_threat_model(self):
        for v in ("public", "partner", "internal"):
            self.assertEqual(priority.exposure_of({"system": {"exposure": v}}), (v, None))

    def test_missing_or_invalid_exposure_is_public_with_note(self):
        for tm in (None, {}, {"system": {}}, {"system": {"exposure": "intranet"}}, {"system": "x"}, []):
            with self.subTest(tm=tm):
                self.assertEqual(priority.exposure_of(tm), ("public", priority.EXPOSURE_DEFAULT_NOTE))

    def test_sla_days_reads_all_four(self):
        sla = {"P0": 0, "P1": 7, "P2": 30, "P3": 90}
        self.assertEqual(priority.sla_days({"scoring": {"priority_sla_days": sla}}), (sla, None))

    def test_sla_days_rejects_without_default(self):
        good = {"P0": 0, "P1": 7, "P2": 30, "P3": 90}
        for cfg in (None, {}, {"scoring": None}, {"scoring": {}}, {"scoring": {"priority_sla_days": None}},
                    {"scoring": {"priority_sla_days": {k: v for k, v in good.items() if k != "P2"}}},
                    {"scoring": {"priority_sla_days": {**good, "P1": -1}}},
                    {"scoring": {"priority_sla_days": {**good, "P1": 7.0}}},
                    {"scoring": {"priority_sla_days": {**good, "P1": True}}},
                    {"scoring": {"priority_sla_days": {**good, "P4": 1}}}):
            with self.subTest(cfg=cfg):
                sla, problem = priority.sla_days(cfg)
                self.assertIsNone(sla)
                self.assertTrue(problem)

    def test_due_date_is_utc_date_plus_days(self):
        sla = {"P0": 0, "P1": 7, "P2": 30, "P3": 90}
        self.assertEqual(priority.due_date("2026-12-03T04:05:06+00:00", "P0", sla), "2026-12-03")
        self.assertEqual(priority.due_date("2026-12-03T04:05:06+00:00", "P3", sla), "2027-03-03")
        # 台北 12/4 凌晨 ＝ UTC 12/3：取 UTC 日期
        self.assertEqual(priority.due_date("2026-12-04T02:00:00+08:00", "P1", sla), "2026-12-10")
        self.assertEqual(priority.due_date("2026-12-03T04:05:06Z", "P1", sla), "2026-12-10")
        self.assertIsNone(priority.due_date("2026-12-03T04:05:06+00:00", None, sla))
        self.assertIsNone(priority.due_date("2026-12-03T04:05:06+00:00", "P1", None))
        with self.assertRaises(ValueError):
            priority.due_date("2026-12-03T04:05:06", "P1", sla)

    def test_selftest(self):
        self.assertEqual(priority.selftest(), [])


class BuildReportsPriorityTest(Implemented, ReportsTestCase):
    """build_reports 對每筆發現呼叫查表：priority、due_date 與 notes 的固定字樣。"""

    def g2(self, rule, tool="gitleaks"):
        return {"gate": "G2", "tool": tool, "path": f"reports/{tool}.sarif", "version": "8.28.0", "error": None,
                "results": [sarif_result(rule, "app/settings.py", 3)]}

    def build(self, sarif, ctx=None, **inputs):
        gates = {e["gate"]: gate_json(e["gate"]) for e in sarif}
        return build_reports.build({"gates": gates, "sarif": sarif, **inputs}, ctx or self.ctx)

    def test_gitleaks_builtin_rule_maps_to_secret_and_is_p0(self):
        """gitleaks:*（useDefault 的內建規則）經 cwe-map 對到 vibesec.g2.hardcoded-secret → P0 候選，due_date ＝ created_at 當天。"""
        out = self.build([self.g2("aws-access-token")])
        found = out["findings"]["findings"]
        self.assertTrue(found)
        for x in found:
            with self.subTest(rule=x["rule_id"]):
                self.assertIn(x["rule_id"], priority.SECRET_RULES)
                self.assertEqual((x["priority"], x["due_date"]), ("P0", "2026-12-03"))
                self.assertIn(priority.SECRET_NOTE, x["notes"])
                self.assertIn(priority.CANDIDATE_NOTE, x["notes"])
                self.assertEqual([e.message for e in gate_result._finding_validator().iter_errors(x)], [])

    def test_unknown_severity_is_null_with_reason(self):
        x = self.build([self.g2("vibesec.g3.sql-string-concat", tool="semgrep") | {"gate": "G3"}])["findings"]["findings"][0]
        self.assertEqual((x["priority"], x["due_date"]), (None, None))
        self.assertTrue(x["notes"].endswith(priority.NO_SEVERITY_NOTE))

    def test_architecture_finding_gets_candidate_p3(self):
        doc = {"gate": "G0", "threat_model": "docs/threat-model.yaml", "findings": [
            {"rule_id": "vibesec.g0.maestro-missing", "control_id": "MAESTRO-L7", "policy_tier": "advisory", "reason": "沒有 MAESTRO"}]}
        x = build_reports.build({"gates": {"G0": gate_json("G0")}, "sarif": [], "g0_findings": doc}, self.ctx)["findings"]["findings"][0]
        self.assertEqual((x["priority"], x["due_date"]), ("P3", "2027-03-03"))
        self.assertTrue(x["notes"].endswith(priority.CANDIDATE_NOTE))

    def test_missing_sla_gives_null_and_reason_without_default(self):
        """priority_sla_days 讀不到（受信任樹的 vibesec.yaml 沒有這個鍵）→ priority、due_date 都是 null，notes 與 summary 寫明。"""
        with shadow_policy_root() as root:
            cfg = root / "vibesec.yaml"
            text = cfg.read_text(encoding="utf-8")
            self.assertIn("priority_sla_days:", text)
            cfg.write_text("\n".join(l for l in text.splitlines() if "priority_sla_days" not in l) + "\n", encoding="utf-8")
            policy, problem = load_policy(root)
            self.assertIsNone(problem)
            ctx = build_reports.context(policy, project_root=root, scope="diff")
        self.assertIsNone(ctx.sla_days)
        out = self.build([self.g2("aws-access-token")], ctx)
        x = out["findings"]["findings"][0]
        self.assertEqual((x["priority"], x["due_date"]), (None, None))
        self.assertIn("沒有 scoring.priority_sla_days，不套用預設值，priority 與 due_date 填 null（#347）", x["notes"])
        self.assertNotIn(priority.SECRET_NOTE, x["notes"])
        self.assertIn("priority／due_date 無法計算：vibesec.yaml 沒有 scoring.priority_sla_days", out["summary_md"])
        # 對照：讀得到時，同一筆是 P0
        self.assertEqual(self.build([self.g2("aws-access-token")])["findings"]["findings"][0]["priority"], "P0")

    def test_kev_exposure_from_threat_model(self):
        """KEV 命中、威脅模型 internal → 不走第 3 列；沒有威脅模型 → 視為 public（第 3 列 P1），notes 寫明。"""
        ctx = self.ctx
        finding = {**f(kev=True, severity=None), "created_at": FINISHED, "notes": None, "rule_id": "vibesec.g1.kev-hit"}
        for tm, want, note in (({"system": {"exposure": "internal"}}, None, False), (None, "P1", True),
                               ({"system": {"exposure": "partner"}}, "P1", False)):
            with self.subTest(tm=tm):
                one = [dict(finding)]
                build_reports.assign_priority(one, tm, ctx)
                self.assertEqual(one[0]["priority"], want)
                self.assertEqual(priority.EXPOSURE_DEFAULT_NOTE in (one[0]["notes"] or ""), note)

    def test_exposure_note_only_on_kev_findings(self):
        out = self.build([self.g2("vibesec.g3.sql-string-concat", tool="semgrep") | {"gate": "G3"}], threat_model=None)
        self.assertNotIn(priority.EXPOSURE_DEFAULT_NOTE, out["findings"]["findings"][0]["notes"])

    def test_same_inputs_give_byte_identical_output(self):
        sarif = [self.g2("aws-access-token"), self.g2("vibesec.g3.sql-string-concat", tool="semgrep") | {"gate": "G3"}]
        a = json.dumps(self.build(sarif), ensure_ascii=False, sort_keys=True)
        b = json.dumps(self.build(sarif), ensure_ascii=False, sort_keys=True)
        self.assertEqual(a, b)

    def test_ctx_without_sla_fields_is_treated_as_missing(self):
        """Context 的 sla_days 預設是 None：沒經過 context() 建立的 ctx 也不會套預設值。"""
        ctx = dataclasses.replace(self.ctx, sla_days=None, sla_problem="測試：沒有 SLA")
        x = self.build([self.g2("aws-access-token")], ctx)["findings"]["findings"][0]
        self.assertEqual((x["priority"], x["due_date"]), (None, None))

    def test_review_finding_incident_confirmed_propagates_to_official_p0(self):
        """#473：G4 審查發現帶 incident_confirmed=True → build_reports 寫入 review.incident_confirmed，
        priority 升為正式 P0（0 天 SLA，無候選字樣），並通過 finding schema 驗證；未設時維持原本 P1（只升不降）。"""
        op = [{"role": "identity-authz", "provider": "anthropic-cloud", "family": "anthropic",
               "round": 1, "verdict": "confirm"}]
        for inc, want_p, want_due in ((True, "P0", "2026-12-03"), (False, "P1", "2026-12-10"), (None, "P1", "2026-12-10")):
            with self.subTest(incident_confirmed=inc):
                entry = {"id": "VS-20261203-1234abcd", "rule_id": "vibesec.g4.missing-owner-filter",
                         "title": "缺 owner 過濾", "evidence_grade": "E3", "policy_tier": "blocking",
                         "validation_status": "confirmed", "opinions": op, "requires_human": False,
                         "ruling_ref": "rulings/VS-20261203-1234abcd.yaml"}
                if inc is not None:
                    entry["incident_confirmed"] = inc
                rf = {"gate": "G4", "record": "reviews/g4/abc.yaml", "commit": "a" * 40, "reason": None, "findings": [entry]}
                out = build_reports.build({"gates": {"G4": gate_json("G4")}, "sarif": [], "review_findings": rf}, self.ctx)
                x = out["findings"]["findings"][0]
                self.assertEqual((x["priority"], x["due_date"]), (want_p, want_due))
                self.assertEqual((x.get("review") or {}).get("incident_confirmed") is True, inc is True)
                self.assertEqual(priority.INCIDENT_NOTE in (x.get("notes") or ""), inc is True)
                self.assertNotIn(priority.CANDIDATE_NOTE, x.get("notes") or "")
                self.assertEqual([e.message for e in gate_result._finding_validator().iter_errors(x)], [])

    def test_g4_evaluate_to_build_reports_incident_confirmed(self):
        """#473 端到端：human-ruling.yaml (incident_confirmed: true) → g4_review.evaluate() → findings_out() → build_reports → 正式 P0。"""
        import copy, datetime, yaml
        import g4_review
        rec = copy.deepcopy(g4_review._example())
        f0 = rec["findings"][0]
        ruling_ref = f"rulings/{f0['id']}.yaml"
        f0["ruling_ref"] = ruling_ref
        ruling = yaml.safe_load((pathlib.Path(__file__).resolve().parents[1] / "docs/templates/human-ruling.example.yaml").read_text(encoding="utf-8"))
        ruling["finding_id"] = f0["id"]
        ruling["rule_id"] = f0["rule_id"]
        ruling["commit"] = rec["commit"]
        ruling["decision"] = "confirm"
        ruling["incident_confirmed"] = True
        ruling["minority_acknowledged"] = [
            {"role": o["role"], "provider": o["provider"], "response": "rejected", "comment": "人工重現確認"}
            for o in f0["opinions"] if o["verdict"] != "confirm"
        ]
        policy, problem = load_policy(pathlib.Path(__file__).resolve().parents[1])
        self.assertIsNone(problem)
        now = datetime.datetime(2026, 10, 10, tzinfo=datetime.timezone.utc)
        ev = g4_review.evaluate(rec, g4_review.load_cfg(),
                                ruling_loader=lambda ref: ruling if ref == ruling_ref else None,
                                policy_load=(policy, problem), now=now)
        self.assertEqual(ev["errors"], [])
        rf = g4_review.findings_out(rec, ev, "reviews/g4/example.yaml", None)
        self.assertTrue(rf["findings"][0]["incident_confirmed"])
        out = build_reports.build({"gates": {"G4": gate_json("G4")}, "sarif": [], "review_findings": rf}, self.ctx)
        x = out["findings"]["findings"][0]
        self.assertEqual((x["priority"], x["due_date"]), ("P0", "2026-12-03"))
        self.assertTrue((x.get("review") or {}).get("incident_confirmed"))
        self.assertIn(priority.INCIDENT_NOTE, x.get("notes") or "")
        self.assertNotIn(priority.CANDIDATE_NOTE, x.get("notes") or "")
        self.assertEqual([e.message for e in gate_result._finding_validator().iter_errors(x)], [])


if __name__ == "__main__":
    unittest.main()
