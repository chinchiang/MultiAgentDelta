"""報告彙整：同一次執行內發現 ID 相同的結果不得無聲無息地合併（#576）。

發現 ID 是 sha256(rule_id, path, start_line, commit)。G1 的結果只有清單檔路徑、沒有行號：同一個清單檔上同一條規則的
多筆發現（不同套件、不同 CVE）以前 ID 相同，findings.json 只留一筆，而 gate JSON 的計數是全部。
現在 G1 的 location.path 加上套件錨點（比照 G0 的 #agent:），其餘仍然撞 ID 的情況在報告寫明。"""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_reports  # noqa: E402
import g1_kev  # noqa: E402
import gate_result  # noqa: E402
import sarif_gate  # noqa: E402
from vibesec_policy import load_policy, mode_policy_root  # noqa: E402

COMMIT = "0123456789abcdef0123456789abcdef01234567"
FINISHED = "2026-12-03T04:05:06+00:00"
KEV_RULE = "vibesec.g1.kev-hit"
# CVE 取自 config/catalogs/cve-references.yaml（AGENTS.md 規則 3）；套件名稱只是測試資料
IN_CATALOG = ("CVE-2021-44228", "CVE-2021-44832", "CVE-2022-23812")
NOT_IN_CATALOG = "CVE-2021-23337"


def gate_json(gate: str, blocking=0, advisory=0, **over) -> dict:
    g = {"gate": gate, "status": "fail" if blocking else "pass", "status_reason": None, "mode": "shadow", "risk_tier": "L2",
         "scope": "full", "diff_base": None, "commit": COMMIT, "started_at": "2026-12-03T04:00:00+00:00", "finished_at": FINISHED,
         "tools": [], "findings_count": {"blocking": blocking, "advisory": advisory}, "coverage": []}
    g.update(over)
    return g


def kev_hit(package, version, cve, uri="package-lock.json", kev_date="2021-12-10") -> dict:
    """g1_kev.find_hits 的一筆命中。"""
    return {"cve": cve, "kev": True, "kev_date": kev_date, "package": package, "version": version, "ecosystem": "npm",
            "fixed_versions": [], "uri": uri}


class CollisionTestCase(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(mode_policy_root("mode: shadow"))   # 沒有政策例外
        policy, problem = load_policy(root, project_root=None)
        self.assertIsNone(problem)
        self.policy = policy
        self.ctx = build_reports.context(policy, project_root=root, scope="full")
        self.dir = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))

    def entry(self, gate: str, tool: str, doc: dict) -> dict:
        """和命令列相同的讀法：SARIF 寫成檔案，results 由 sarif_gate.read_sarif 讀出。"""
        path = self.dir / f"{gate}-{tool}.sarif"
        path.write_text(json.dumps(doc), encoding="utf-8")
        results, error = sarif_gate.read_sarif(path)
        self.assertIsNone(error)
        return {"gate": gate, "tool": tool, "path": f"reports/{tool}.sarif", "version": "1", "results": results, "error": None, "doc": doc}

    def build(self, gates: dict, *entries) -> dict:
        return build_reports.build({"gates": gates, "sarif": list(entries)}, self.ctx)

    @staticmethod
    def mismatches(out: dict, gate: str | None = None) -> list[str]:
        """報告寫明的「發現數與 gate JSON 的計數不一致」（其他未完成原因，例如沒有納入的閘門，不算）。"""
        return [w for g, whys in out["incomplete"].items() if gate in (None, g) for w in whys if "findings.json 有" in w]

    def kev_entry(self, hits, vulns=()):
        return self.entry("G1", "vibesec-g1-kev", g1_kev.to_sarif(list(hits), list(vulns), self.policy))


class G1PackageAnchorTest(CollisionTestCase):
    HITS = [kev_hit("lodash", "4.17.20", IN_CATALOG[0]), kev_hit("log4js", "6.3.0", IN_CATALOG[1]),
            kev_hit("minimist", "1.2.5", IN_CATALOG[2])]

    def test_three_kev_hits_on_one_lockfile_are_three_findings(self):
        """#576 的重現：package-lock.json 上三筆 vibesec.g1.kev-hit（三個套件、三個 CVE）→ 3 筆，各自帶套件與 CVE。"""
        out = self.build({"G1": gate_json("G1", blocking=3)}, self.kev_entry(self.HITS))
        findings = out["findings"]["findings"]
        self.assertEqual(len(findings), 3)
        self.assertEqual(len({f["id"] for f in findings}), 3)
        self.assertEqual(sorted((f["rule_id"], f["policy_tier"], f["location"].get("package"), f["location"].get("version"), f["cve"])
                                for f in findings),
                         [(KEV_RULE, "blocking", "lodash", "4.17.20", IN_CATALOG[0]),
                          (KEV_RULE, "blocking", "log4js", "6.3.0", IN_CATALOG[1]),
                          (KEV_RULE, "blocking", "minimist", "1.2.5", IN_CATALOG[2])])
        self.assertEqual(self.mismatches(out), [])   # 筆數與 gate JSON 的計數相同：沒有需要寫明的不一致

    def test_fields_of_a_kev_finding(self):
        out = self.build({"G1": gate_json("G1", blocking=1)}, self.kev_entry(self.HITS[:1]))
        [f] = out["findings"]["findings"]
        self.assertEqual(f["location"], {"kind": "dependency", "path": f"package-lock.json#pkg:lodash@4.17.20;vuln:{IN_CATALOG[0]}",
                                         "start_line": None, "package": "lodash", "version": "4.17.20"})
        self.assertEqual((f["cve"], f["kev"], f["kev_date"]), (IN_CATALOG[0], True, "2021-12-10"))
        self.assertRegex(f["id"], r"^VS-20261203-[0-9a-f]{8}$")
        self.assertEqual([e.message for e in gate_result._finding_validator().iter_errors(f)], [])
        self.assertIn(f"`package-lock.json#pkg:lodash@4.17.20;vuln:{IN_CATALOG[0]}`", out["summary_md"])

    def test_same_package_with_two_cves_is_two_findings(self):
        hits = [kev_hit("lodash", "4.17.20", IN_CATALOG[0]), kev_hit("lodash", "4.17.20", IN_CATALOG[1])]
        findings = self.build({"G1": gate_json("G1", blocking=2)}, self.kev_entry(hits))["findings"]["findings"]
        self.assertEqual(sorted(f["cve"] for f in findings), [IN_CATALOG[0], IN_CATALOG[1]])

    def test_same_package_in_two_manifests_is_two_findings(self):
        hits = [kev_hit("lodash", "4.17.20", IN_CATALOG[0]), kev_hit("lodash", "4.17.20", IN_CATALOG[0], uri="web/package-lock.json")]
        findings = self.build({"G1": gate_json("G1", blocking=2)}, self.kev_entry(hits))["findings"]["findings"]
        self.assertEqual(len(findings), 2)

    def test_cve_outside_the_catalog_is_null_with_a_note_and_still_separate(self):
        """AGENTS.md 規則 3：cve 欄位只能放目錄裡的 ID；查不到填 null、在 notes 寫明工具回報了什麼。ID 仍然各自不同。"""
        hits = [kev_hit("lodash", "4.17.20", NOT_IN_CATALOG), kev_hit("lodash", "4.17.20", IN_CATALOG[0])]
        out = self.build({"G1": gate_json("G1", blocking=2)}, self.kev_entry(hits))
        by_cve = {f["cve"]: f for f in out["findings"]["findings"]}
        self.assertEqual(sorted(by_cve, key=str), [IN_CATALOG[0], None])
        self.assertIn(NOT_IN_CATALOG, by_cve[None]["notes"])
        self.assertIn("規則 3", by_cve[None]["notes"])
        # #349 規則 6：kev 有值就要有 cve。cve 不在目錄 → kev、kev_date 填 null，工具回報的 true 寫進 notes（KEV 命中仍由 rule_id 表達）
        self.assertEqual((by_cve[None]["kev"], by_cve[None]["kev_date"]), (None, None))
        self.assertIn("kev：工具回報 true，但沒有 cve（不在 CVE 目錄）", by_cve[None]["notes"])
        self.assertEqual((by_cve[IN_CATALOG[0]]["kev"], by_cve[IN_CATALOG[0]]["kev_date"]), (True, "2021-12-10"))
        self.assertEqual(self.mismatches(out), [])

    def test_known_vulnerability_results_take_the_first_catalogued_cve(self):
        """vibesec.g1.vulnerable-dependency 的 properties 是 vuln_id 與 cves（清單）：錨點用 vuln_id，cve 取目錄裡有的第一個。"""
        vuln = lambda vid, cves, pkg: {"id": vid, "cves": cves, "severity": "High", "cvss": None, "package": pkg, "version": "1.0.0",
                                       "ecosystem": "npm", "fixed_versions": [], "uri": "package-lock.json"}
        out = self.build({"G1": gate_json("G1", advisory=2)},
                         self.kev_entry([], [vuln("GHSA-aaaa-bbbb-cccc", [NOT_IN_CATALOG, IN_CATALOG[2]], "a"),
                                             vuln("GHSA-dddd-eeee-ffff", [], "a")]))
        got = sorted((f["location"]["path"], f["cve"], f["kev"]) for f in out["findings"]["findings"])
        # #349 規則 4：kev 是 false 時 kev_date 要是查詢日。g1_kev 的已知漏洞結果只給 kev: false、沒有日期 → kev 填 null，原因寫進 notes
        self.assertEqual(got, [("package-lock.json#pkg:a@1.0.0;vuln:GHSA-aaaa-bbbb-cccc", IN_CATALOG[2], None),
                               ("package-lock.json#pkg:a@1.0.0;vuln:GHSA-dddd-eeee-ffff", None, None)])
        notes = {f["location"]["path"]: f["notes"] for f in out["findings"]["findings"]}
        self.assertIn("kev：工具回報 false，但沒有查詢日", notes["package-lock.json#pkg:a@1.0.0;vuln:GHSA-aaaa-bbbb-cccc"])
        self.assertIn("kev：工具回報 false，但沒有 cve（不在 CVE 目錄）", notes["package-lock.json#pkg:a@1.0.0;vuln:GHSA-dddd-eeee-ffff"])
        self.assertEqual(self.mismatches(out), [])

    def test_slopcheck_findings_on_one_manifest_are_separate(self):
        """g1_screen 的 SARIF：properties 有 package、version、ecosystem，沒有 CVE。"""
        res = lambda pkg, ver: {"ruleId": "vibesec.g1.hallucinated-package", "level": "error", "message": {"text": pkg},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "requirements.txt"}}}],
                                "properties": {"package": pkg, "ecosystem": "pypi", "version": ver, "policy_tier": "blocking"}}
        doc = gate_result.sarif({"name": "vibesec-slopcheck", "version": "1"}, [], [res("reqeusts", "1.0"), res("numpyy", None)])
        out = self.build({"G1": gate_json("G1", blocking=2)}, self.entry("G1", "vibesec-slopcheck", doc))
        self.assertEqual(sorted((f["location"]["path"], f["location"].get("package"), f["location"].get("version"))
                                for f in out["findings"]["findings"]),
                         [("requirements.txt#pkg:numpyy", "numpyy", None), ("requirements.txt#pkg:reqeusts@1.0", "reqeusts", "1.0")])

    def test_purl_is_used_when_there_is_no_package_property(self):
        """g1_maintenance 的 SARIF 只有 purl。"""
        res = lambda purl: {"ruleId": "vibesec.g1.unmaintained-dependency", "level": "warning", "message": {"text": purl},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "package-lock.json"}}}],
                            "properties": {"purl": purl, "policy_tier": "advisory"}}
        doc = gate_result.sarif({"name": "vibesec-g1-maintenance", "version": "1"}, [], [res("pkg:npm/a@1.0.0"), res("pkg:npm/b@2.0.0")])
        out = self.build({"G1": gate_json("G1", advisory=2)}, self.entry("G1", "vibesec-g1-maintenance", doc))
        self.assertEqual(sorted(f["location"]["path"] for f in out["findings"]["findings"]),
                         ["package-lock.json#pkg:npm/a@1.0.0", "package-lock.json#pkg:npm/b@2.0.0"])

    def test_policy_exception_still_matches_the_manifest_path(self):
        """錨點只加在發現的 location.path；政策例外仍以清單檔的路徑比對（sarif_gate.to_findings 不變）。
        #550 之後 tier 採閘門宣告的值：g1_kev 以不含例外的 policy.tier 寫 blocking（閘門也以 blocking 計數），報告跟著是
        blocking；例外照樣以清單檔的路徑比對到（notes 寫明「重算為 advisory」），只是不採用、不帶進發現。"""
        with mode_policy_root("mode: shadow") as root:
            from vibesec_policy import write_exceptions
            write_exceptions(root, [{"rule_id": KEV_RULE, "path_glob": "lab/**", "reason": "靶場", "approved_by": "@o", "expires": "2099-01-01"}])
            policy, _ = load_policy(root, project_root=None)
            ctx = build_reports.context(policy, project_root=root, scope="full")
            entry = self.kev_entry([kev_hit("lodash", "4.17.20", IN_CATALOG[0], uri="lab/package-lock.json")])
            [f] = build_reports.build({"gates": {"G1": gate_json("G1", blocking=1)}, "sarif": [entry]}, ctx)["findings"]["findings"]
        self.assertEqual((f["policy_tier"], f.get("exception")), ("blocking", None))
        self.assertIn("報告彙整依政策重算為 advisory", f.get("notes") or "")   # 例外仍以 lab/package-lock.json 比對到

    def test_g1_result_without_package_keeps_the_plain_path(self):
        """g1_sbom、g1_provenance 的結果沒有套件：路徑不加錨點（和以前相同）。"""
        doc = gate_result.sarif({"name": "vibesec-g1-sbom", "version": "1"}, [], [
            {"ruleId": "vibesec.g1.sbom-incomplete", "level": "warning", "message": {"text": "m"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "requirements.txt"}}}],
             "properties": {"policy_tier": "advisory", "missing": 1, "pinned": 2}}])
        [f] = self.build({"G1": gate_json("G1", advisory=1)}, self.entry("G1", "vibesec-g1-sbom", doc))["findings"]["findings"]
        self.assertEqual(f["location"], {"kind": "dependency", "path": "requirements.txt", "start_line": None})

    def test_other_gates_are_not_anchored(self):
        doc = gate_result.sarif({"name": "semgrep", "version": "1"}, [], [
            {"ruleId": "vibesec.g3.sql-string-concat", "message": {"text": "m"}, "properties": {"package": "x", "version": "1"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 3}}}]}])
        [f] = self.build({"G3": gate_json("G3", blocking=1)}, self.entry("G3", "semgrep", doc))["findings"]["findings"]
        self.assertEqual(f["location"], {"kind": "code", "path": "app/db.py", "start_line": 3})


class CountMismatchTest(CollisionTestCase):
    """仍然撞 ID 的情況（例如同一行兩筆同規則的 gitleaks 命中）：findings.json 只有一筆，報告要寫明和 gate JSON 的計數不一致。"""

    @staticmethod
    def gitleaks(*columns) -> dict:
        res = lambda col: {"ruleId": "aws-access-token", "message": {"text": "m"}, "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "app/cfg.py"}, "region": {"startLine": 7, "startColumn": col}}}]}
        return gate_result.sarif({"name": "gitleaks", "version": "8.28.0"}, [], [res(c) for c in columns])

    def test_two_gitleaks_hits_on_one_line_are_reported_as_a_mismatch(self):
        out = self.build({"G2": gate_json("G2", blocking=2)}, self.entry("G2", "gitleaks", self.gitleaks(5, 60)))
        [f] = out["findings"]["findings"]
        why = "；".join(self.mismatches(out, "G2"))
        self.assertEqual(len(self.mismatches(out, "G2")), 1)
        self.assertIn("findings.json 有 1 筆", why)
        self.assertIn("gate JSON 計 2 筆", why)
        self.assertIn(f"{f['id']}（2 筆", why)
        self.assertIn("- G2：" + build_reports._cell(why), out["summary_md"])   # 寫進 summary.md 的 INCOMPLETE 節

    def test_no_mismatch_no_line(self):
        out = self.build({"G2": gate_json("G2", blocking=1)}, self.entry("G2", "gitleaks", self.gitleaks(5)))
        self.assertEqual(self.mismatches(out), [])

    def test_same_rule_from_two_tools_is_named_as_merged(self):
        """不同工具在同一個位置命中同一條規則：本來就合併成一筆（notes 的「其他來源」）；計數不同一樣寫明，並說明是合併。"""
        res = {"ruleId": "vibesec.g3.sql-string-concat", "message": {"text": "m"},
               "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 3}}}]}
        mk = lambda tool: self.entry("G3", tool, gate_result.sarif({"name": tool, "version": "1"}, [], [res]))
        out = self.build({"G3": gate_json("G3", blocking=2)}, mk("semgrep"), mk("checkov"))
        why = "；".join(self.mismatches(out, "G3"))
        self.assertEqual(len(self.mismatches(out, "G3")), 1)
        self.assertIn("findings.json 有 1 筆", why)
        self.assertIn("發現 ID 相同", why)

    def test_gate_counting_findings_the_report_does_not_have(self):
        """gate JSON 計了 3 筆，彙整只拿到 1 筆的來源（沒有撞 ID）：一樣寫明，但不說成合併。"""
        out = self.build({"G2": gate_json("G2", blocking=3)}, self.entry("G2", "gitleaks", self.gitleaks(5)))
        why = "；".join(self.mismatches(out, "G2"))
        self.assertEqual(len(self.mismatches(out, "G2")), 1)
        self.assertIn("findings.json 有 1 筆", why)
        self.assertIn("gate JSON 計 3 筆", why)
        self.assertNotIn("發現 ID 相同", why)

    def test_report_having_more_findings_than_the_gate_counted(self):
        out = self.build({"G2": gate_json("G2", blocking=0)}, self.entry("G2", "gitleaks", self.gitleaks(5)))
        why = "；".join(self.mismatches(out, "G2"))
        self.assertEqual(len(self.mismatches(out, "G2")), 1)
        self.assertIn("findings.json 有 1 筆", why)
        self.assertIn("gate JSON 計 0 筆", why)

    def test_refuted_review_findings_are_not_counted(self):
        """G4 的閘門計數不含被 refute 的審查發現（g4_review），比對時也不算。"""
        review = lambda fid, status: {"id": fid, "rule_id": "vibesec.g4.missing-owner-filter", "title": "t", "evidence_grade": "E2",
                                      "policy_tier": "advisory", "validation_status": status, "requires_human": False,
                                      "ruling_ref": None, "opinions": [{"role": "identity-authz", "family": "a", "round": 1, "verdict": "x"},
                                                                       {"role": "identity-authz", "family": "b", "round": 1, "verdict": "x"}]}
        doc = {"gate": "G4", "record": "reviews/g4/x.yaml", "findings": [review("VS-20261203-00000001", "pending"),
                                                                        review("VS-20261203-00000002", "refuted")]}
        out = build_reports.build({"gates": {"G4": gate_json("G4", advisory=1)}, "sarif": [], "review_findings": doc}, self.ctx)
        self.assertEqual(len(out["findings"]["findings"]), 2)
        self.assertEqual(self.mismatches(out), [])

    def test_gate_without_a_gate_json_is_not_compared(self):
        out = self.build({}, self.entry("G2", "gitleaks", self.gitleaks(5)))
        self.assertEqual(self.mismatches(out), [])
        self.assertIn("缺 gate JSON", "；".join(out["incomplete"].get("G2", [])))


if __name__ == "__main__":
    unittest.main()
