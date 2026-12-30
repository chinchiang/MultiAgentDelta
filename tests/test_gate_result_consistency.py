"""#349：gate_result.finding() 的欄位一致性檢查（CVSS 版本／向量語法／分數、KEV、EPSS、CVE、priority 與 due_date）。

規則 1–8 每一條至少一個「違反」與一個「剛好成立」；CVSS v4.0 與 v3.1 各自的語法案例；多條同時違反時列出全部；
issue 本文的兩個例子仍然通過（分數與向量的一致性是 #474，KEV 與 priority 是 #347）。
違反時 finding() 拋 ValueError；測試一律以 assertRaises／assertEqual 斷言，未實作時是 FAIL 而不是 ERROR。"""
from __future__ import annotations

import io
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import gate_result  # noqa: E402

CVE = "CVE-2021-44228"
V4_ALL_HIGH = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
V4_BASE = V4_ALL_HIGH
V31_BASE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def make(**over) -> dict:
    kw = {"gate": "G1", "rule_id": "vibesec.g1.kev-hit", "title": "t", "evidence_grade": "E1", "policy_tier": "advisory",
          "sources": {"tool": "t", "tool_version": None}, "location": {"kind": "dependency", "path": "package-lock.json"},
          "commit": "0" * 40, "created_at": "2026-12-03T04:05:06+00:00"}
    kw.update(over)
    return gate_result.finding(**kw)


class ConsistencyTestCase(unittest.TestCase):
    def ok(self, **over):
        try:
            return make(**over)
        except ValueError as e:   # 合法的組合被拒：以斷言失敗呈現
            self.fail(f"應該接受 {over}，卻被拒絕：{e}")

    def bad(self, *expect: str, **over) -> str:
        with self.assertRaises(ValueError, msg=f"應該拒絕 {over}") as cm:
            make(**over)
        msg = str(cm.exception)
        for e in expect:
            self.assertIn(e, msg)
        return msg


class Rule1VersionAndVectorTest(ConsistencyTestCase):
    def test_both_or_neither(self):
        self.ok()
        self.ok(cvss_version="4.0", cvss_vector=V4_BASE)
        self.bad("cvss_version 與 cvss_vector 要同時有值或同時是 null", cvss_version="4.0")
        self.bad("cvss_version 與 cvss_vector 要同時有值或同時是 null", cvss_vector=V4_BASE)

    def test_prefix_matches_version(self):
        """issue 的 Current behavior 表第 5 列：cvss_version 3.1 配 CVSS:4.0/ 的向量。"""
        self.ok(cvss_version="3.1", cvss_vector=V31_BASE)
        self.bad("cvss_vector 的開頭要和 cvss_version 一致", cvss_version="3.1", cvss_vector=V4_BASE)
        self.bad("cvss_vector 的開頭要和 cvss_version 一致", cvss_version="4.0", cvss_vector=V31_BASE)


class Rule2Cvss4SyntaxTest(ConsistencyTestCase):
    def v4(self, vector, *expect):
        if expect:
            return self.bad(*expect, cvss_version="4.0", cvss_vector=vector)
        return self.ok(cvss_version="4.0", cvss_vector=vector)

    def test_all_base_metrics_in_order(self):
        self.v4(V4_BASE)

    def test_missing_base_metric(self):
        self.v4(V4_BASE.replace("/AT:N", ""), "AT")

    def test_base_metrics_out_of_order(self):
        self.v4("CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", "順序")

    def test_invalid_value(self):
        self.v4(V4_BASE.replace("AV:N", "AV:X"), "AV")

    def test_duplicate_metric(self):
        self.v4(V4_BASE + "/SA:H", "SA")

    def test_unknown_metric(self):
        self.v4(V4_BASE + "/ZZ:H", "ZZ")

    def test_valid_optional_metrics(self):
        self.v4(V4_BASE + "/E:A/CR:H/MAV:L/MSI:S/S:P/U:Amber")

    def test_invalid_optional_value(self):
        self.v4(V4_BASE + "/E:F", "E")

    def test_optional_metrics_out_of_order(self):
        """v4.0 規格：選填 metric 也要依規格的順序（Threat → Environmental → Supplemental）。"""
        self.v4(V4_BASE + "/U:Red/E:A", "順序")

    def test_not_a_vector(self):
        self.v4("CVSS:4.0/", "AV")
        self.v4("CVSS:4.0/AV:N/AC", "AC")


class Rule2Cvss31SyntaxTest(ConsistencyTestCase):
    def v31(self, vector, *expect):
        if expect:
            return self.bad(*expect, cvss_version="3.1", cvss_vector=vector)
        return self.ok(cvss_version="3.1", cvss_vector=vector)

    def test_all_base_metrics_in_order(self):
        self.v31(V31_BASE)

    def test_missing_base_metric(self):
        self.v31(V31_BASE.replace("/S:U", ""), "S")

    def test_base_metrics_out_of_order(self):
        self.v31("CVSS:3.1/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H", "順序")

    def test_invalid_value(self):
        self.v31(V31_BASE.replace("UI:N", "UI:P"), "UI")   # UI:P 是 v4.0 的值，v3.1 沒有

    def test_duplicate_metric(self):
        self.v31(V31_BASE + "/E:P/E:F", "E")

    def test_unknown_metric(self):
        self.v31(V31_BASE + "/AT:N", "AT")   # AT 是 v4.0 的 metric

    def test_valid_optional_metrics(self):
        self.v31(V31_BASE + "/E:P/RL:O/RC:C/CR:H/MAV:L/MS:C")

    def test_optional_metrics_may_be_in_any_order(self):
        """v3.1 規格只要求 Base 在前且依序；Temporal／Environmental 的順序不限。"""
        self.v31(V31_BASE + "/MS:C/E:P")


class Rule3ScoreNeedsVectorTest(ConsistencyTestCase):
    def test_score_without_vector(self):
        self.bad("有 cvss_score 就必須有 cvss_vector", cvss_score=5.0)

    def test_vector_without_score_is_fine(self):
        self.ok(cvss_version="4.0", cvss_vector=V4_BASE)
        self.ok(cvss_version="4.0", cvss_vector=V4_BASE, cvss_score=10.0)


class Rule4KevTest(ConsistencyTestCase):
    def test_kev_needs_date(self):
        """issue 的 Current behavior 表第 3 列：kev true、kev_date null。"""
        self.bad("kev 不是 null 時 kev_date 必須有值", cve=CVE, kev=True)
        self.bad("kev 不是 null 時 kev_date 必須有值", cve=CVE, kev=False)

    def test_date_needs_kev(self):
        self.bad("kev 是 null 時 kev_date 必須是 null", cve=CVE, kev_date="2021-12-10")

    def test_paired(self):
        self.ok(cve=CVE, kev=True, kev_date="2021-12-10")
        self.ok(cve=CVE, kev=False, kev_date="2026-12-03")   # false：查詢日
        self.ok(cve=CVE)


class Rule5EpssTest(ConsistencyTestCase):
    def test_epss_needs_date(self):
        """issue 的 Current behavior 表第 4 列：epss 0.5、epss_date null。"""
        self.bad("epss 與 epss_date 要同時有值或同時是 null", cve=CVE, epss=0.5)
        self.bad("epss 與 epss_date 要同時有值或同時是 null", cve=CVE, epss_date="2026-12-03")

    def test_paired(self):
        self.ok(cve=CVE, epss=0.5, epss_date="2026-12-03")


class Rule6CveTest(ConsistencyTestCase):
    def test_kev_or_epss_needs_cve(self):
        self.bad("epss 或 kev 有值時 cve 必須有值", kev=True, kev_date="2021-12-10")
        self.bad("epss 或 kev 有值時 cve 必須有值", epss=0.5, epss_date="2026-12-03")

    def test_cve_without_kev_or_epss_is_fine(self):
        self.ok(cve=CVE)


class Rule7PriorityTest(ConsistencyTestCase):
    def test_both_or_neither(self):
        self.bad("priority 與 due_date 要同時有值或同時是 null", priority="P1")
        self.bad("priority 與 due_date 要同時有值或同時是 null", due_date="2026-12-10")
        self.ok(priority="P1", due_date="2026-12-10")

    def test_refuted_has_neither(self):
        self.bad("validation_status 是 refuted 時 priority 與 due_date 都必須是 null",
                 validation_status="refuted", priority="P1", due_date="2026-12-10")
        self.ok(validation_status="refuted")
        self.ok(validation_status="confirmed", priority="P1", due_date="2026-12-10")


class Rule8ScoreRangeTest(ConsistencyTestCase):
    def test_out_of_range(self):
        for score in (-0.1, 10.1, True, "9.0"):
            with self.subTest(score=score):
                self.bad("cvss_score 要在 0.0–10.0", cvss_version="4.0", cvss_vector=V4_BASE, cvss_score=score)

    def test_bounds(self):
        v4_zero = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
        for vec, score in ((v4_zero, 0.0), (v4_zero, 0), (V4_ALL_HIGH, 10.0), (V4_ALL_HIGH, 10)):
            with self.subTest(vec=vec, score=score):
                self.ok(cvss_version="4.0", cvss_vector=vec, cvss_score=score)


class IssueExamplesStillPassTest(ConsistencyTestCase):
    def test_example1_all_high_vector_with_low_score_is_now_rejected(self):
        """#474：全部 High 的 v4.0 向量（計算結果 10.0）配 0.1 分現在會被拒絕。"""
        self.bad("cvss_score（0.1）與 cvss_vector 計算結果（10.0）不符",
                 cvss_version="4.0", cvss_vector=V4_ALL_HIGH, cvss_score=0.1)

    def test_example2_kev_with_p3(self):
        """例 2：KEV 配 P3 仍然通過：KEV 對應到 P1 要看威脅模型的 exposure（internal 時本來就不是 P1），由 #347 的查表負責。"""
        self.ok(cve=CVE, kev=True, kev_date="2021-12-10", priority="P3", due_date="2027-03-03")


class AllViolationsListedTest(ConsistencyTestCase):
    def test_message_lists_every_rule(self):
        msg = self.bad("欄位不一致（#349）",
                       "cvss_version 與 cvss_vector 要同時有值或同時是 null",
                       "kev 不是 null 時 kev_date 必須有值",
                       "epss 與 epss_date 要同時有值或同時是 null",
                       "epss 或 kev 有值時 cve 必須有值",
                       "priority 與 due_date 要同時有值或同時是 null",
                       cvss_version="4.0", kev=True, epss=0.5, priority="P1")
        self.assertGreaterEqual(msg.count("；"), 4)

    def test_function_returns_every_violation(self):
        errs = getattr(gate_result, "consistency_errors", None)
        self.assertIsNotNone(errs, "gate_result.consistency_errors 不存在（#349）")
        f = {"cvss_score": 11, "kev": True, "epss": 0.1, "validation_status": "refuted", "priority": "P1"}
        # 規則 3、8（分數沒有向量、超出範圍）、4、5、6，加上規則 7 的兩條（不成對、refuted 時要 null）＝ 7 條
        self.assertEqual(len(errs(f)), 7, errs(f))
        self.assertEqual(errs({}), [])


class CliTest(unittest.TestCase):
    """gate_result.py finding 子指令：違反一致性 → exit 2、stderr 寫明原因；合法 → exit 0。"""

    def run_cli(self, fields: dict) -> tuple[int, str, str]:
        base = {"gate": "G1", "rule_id": "vibesec.g1.kev-hit", "title": "t", "evidence_grade": "E1", "policy_tier": "advisory",
                "sources": {"tool": "t", "tool_version": None}, "location": {"kind": "dependency", "path": "package-lock.json"},
                "commit": "0" * 40, "created_at": "2026-12-03T04:05:06+00:00"}
        out, err = io.StringIO(), io.StringIO()
        code = gate_result.finding_cli(io.StringIO(json.dumps({**base, **fields})), out, err)
        return code, out.getvalue(), err.getvalue()

    def test_current_behavior_rows_3_to_5_exit_2(self):
        for fields in ({"cve": CVE, "kev": True}, {"cve": CVE, "epss": 0.5},
                       {"cvss_version": "3.1", "cvss_vector": V4_BASE}):
            with self.subTest(fields=fields):
                code, out, err = self.run_cli(fields)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("欄位不一致（#349）", err)

    def test_examples_1_and_2_cli(self):
        # #474：例 1（全 High 配 0.1）現在拒絕（exit 2）；全 High 配 10.0 與例 2（KEV 配 P3）通過（exit 0）
        code, out, err = self.run_cli({"cvss_version": "4.0", "cvss_vector": V4_ALL_HIGH, "cvss_score": 0.1})
        self.assertEqual((code, out), (2, ""))
        self.assertIn("cvss_score（0.1）與 cvss_vector 計算結果（10.0）不符", err)
        for fields in ({"cvss_version": "4.0", "cvss_vector": V4_ALL_HIGH, "cvss_score": 10.0},
                       {"cve": CVE, "kev": True, "kev_date": "2021-12-10", "priority": "P3", "due_date": "2027-03-03"}):
            with self.subTest(fields=fields):
                code, out, err = self.run_cli(fields)
                self.assertEqual(code, 0, err)
                self.assertTrue(json.loads(out)["id"].startswith("VS-20261203-"))


if __name__ == "__main__":
    unittest.main()
