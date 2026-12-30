"""#474：純 stdlib CVSS v4.0／v3.1 Base 計算器（scripts/cvss.py）與 gate_result.consistency_errors() 接線測試。

涵蓋：
  - FIRST 官方 CVSS v4.0 測試向量（Base、Threat、Environmental、Safety MSI:S／MSA:S、Supplemental、零衝擊、全 High）
  - FIRST 官方 CVSS v3.1 Base 測試向量（S:U、S:C、零衝擊、Roundup 邊界）
  - v3.1 Temporal／Environmental 明確回報 UnsupportedCVSSError（不猜算、不靜默忽略）
  - gate_result.consistency_errors() 精確比對（不容許 ±0.1 誤差、cvss_score=None 不自動回填）
  - 突變測試（改動查表／插值／不檢查分數皆 FAIL）
"""
from __future__ import annotations

import pathlib
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import cvss  # noqa: E402
import gate_result  # noqa: E402


def _base_finding(**kw) -> dict:
    base = {
        "gate": "G1", "rule_id": "vibesec.g1.kev-hit", "title": "t",
        "evidence_grade": "E1", "policy_tier": "advisory",
        "sources": {"tool": "grype", "tool_version": "0.80.0"},
        "location": {"kind": "dependency", "path": "package-lock.json"},
        "commit": "0" * 40, "created_at": "2026-12-30T00:00:00+00:00",
    }
    base.update(kw)
    return base


class CvssV40VectorsTest(unittest.TestCase):
    """FIRST 官方 CVSS v4.0 測試向量（差異必須為 0.0）。"""

    CASES = [
        # Base
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 7.1),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
        ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.6),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.3),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:L/SC:N/SI:H/SA:L", 9.2),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:H/SI:N/SA:L", 7.8),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:L/SA:H", 7.9),
        ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1.0),
        # Threat (E)
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A", 9.3),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P", 8.9),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", 8.1),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X", 9.3),
        # Environmental (CR/IR/AR + Modified Base + Safety MSI:S/MSA:S + Supplemental)
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:L/IR:L/AR:L", 8.9),
        ("CVSS:4.0/AV:N/AC:H/AT:P/PR:H/UI:N/VC:H/VI:N/VA:H/SC:N/SI:H/SA:N/E:A/CR:H/IR:H/AR:L/MAV:L/MAC:H/MAT:P/MPR:L/MUI:A/MVC:N/MVI:H/MVA:N/MSC:H/MSI:N/MSA:N/S:P/AU:Y/R:A/V:D/RE:M/U:Green", 5.5),
        ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:L/SA:L/E:U/CR:L/IR:L/AR:M/MAV:L/MAC:L/MAT:P/MPR:N/MUI:A/MVC:H/MVI:H/MVA:N/MSC:N/MSI:S/MSA:N/S:P/AU:Y/R:I/V:D/RE:H/U:Amber", 5.8),
        ("CVSS:4.0/AV:P/AC:H/AT:N/PR:N/UI:A/VC:L/VI:H/VA:L/SC:H/SI:L/SA:L/E:U/CR:L/IR:H/AR:M/MAV:L/MAC:H/MAT:N/MPR:H/MUI:A/MVC:N/MVI:H/MVA:H/MSC:N/MSI:L/MSA:L/S:N/AU:Y/R:I/V:D/RE:H/U:Green", 0.5),
    ]

    def test_exact_scores(self):
        for vec, want in self.CASES:
            with self.subTest(vec=vec):
                self.assertEqual(cvss.score(vec), want)

    def test_supplemental_metrics_do_not_change_score(self):
        base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
        with_sup = base + "/S:P/AU:Y/R:A/V:C/RE:H/U:Red"
        self.assertEqual(cvss.score(base), 7.1)
        self.assertEqual(cvss.score(with_sup), 7.1)


class CvssV31BaseVectorsTest(unittest.TestCase):
    """FIRST 官方 CVSS v3.1 Base 測試向量（差異必須為 0.0）。"""

    CASES = [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:L", 9.9),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N", 9.3),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", 8.6),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N", 0.0),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
        ("CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H", 6.7),
    ]

    def test_exact_scores(self):
        for vec, want in self.CASES:
            with self.subTest(vec=vec):
                self.assertEqual(cvss.score(vec), want)

    def test_v31_temporal_and_environmental_explicitly_rejected(self):
        for suffix in ("E:P", "RL:O", "RC:C", "CR:H", "MAV:L", "E:X"):
            vec = f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/{suffix}"
            with self.subTest(suffix=suffix):
                with self.assertRaises(cvss.UnsupportedCVSSError):
                    cvss.score(vec)


class GateResultConsistencyWiringTest(unittest.TestCase):
    """#474：gate_result.consistency_errors() 與 finding() 的精確檢查與不自動回填。"""

    V4_HIGH = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    V4_BOLA = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
    V31_CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    def test_exact_match_no_tolerance(self):
        # 正確分數通過
        self.assertEqual(gate_result.consistency_errors(
            {"cvss_version": "4.0", "cvss_vector": self.V4_BOLA, "cvss_score": 7.1}), [])
        self.assertEqual(gate_result.consistency_errors(
            {"cvss_version": "3.1", "cvss_vector": self.V31_CRIT, "cvss_score": 9.8}), [])
        # 差 0.1 或多小數位都必須拒絕（不容許誤差）
        for bad_score in (7.0, 7.2, 7.14, 0.1):
            with self.subTest(bad_score=bad_score):
                errs = gate_result.consistency_errors(
                    {"cvss_version": "4.0", "cvss_vector": self.V4_BOLA, "cvss_score": bad_score})
                self.assertTrue(any("不符" in e for e in errs), errs)

    def test_null_score_with_valid_vector_is_pure_check_no_autofill(self):
        finding = gate_result.finding(**_base_finding(cvss_version="4.0", cvss_vector=self.V4_BOLA, cvss_score=None))
        self.assertIsNone(finding["cvss_score"])

    def test_v31_temporal_with_score_reports_unsupported(self):
        vec = self.V31_CRIT + "/E:P"
        errs = gate_result.consistency_errors({"cvss_version": "3.1", "cvss_vector": vec, "cvss_score": 9.2})
        self.assertTrue(any("僅支援 Base metrics" in e for e in errs), errs)

    def test_mutation_lookup_tampering_breaks_score(self):
        """突變測試：改動 CVSS4_LOOKUP 查表值會讓正確向量算錯。"""
        mv = cvss.macro_vector({"AV": "N", "AC": "L", "AT": "N", "PR": "L", "UI": "N",
                                "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"})
        with mock.patch.dict(cvss.CVSS4_LOOKUP, {mv: 1.0}):
            self.assertNotEqual(cvss.score(self.V4_BOLA), 7.1)

    def test_selftest_passes(self):
        self.assertEqual(cvss.selftest(), [])


if __name__ == "__main__":
    unittest.main()
