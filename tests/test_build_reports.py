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


if __name__ == "__main__":
    unittest.main()
