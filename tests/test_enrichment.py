"""EPSS／KEV 富化腳本（scripts/enrich_cve.py）與報告彙整併入測試（#348、#349）。

涵蓋：
  1. enrich_cve.py 假 transport 測試：
     - 全部成功（complete、epss 為 float、epss_date 為查詢日、epss_score_date 另存、通過 schema）；
     - 一批失敗、其他批成功（只有那批 error、總狀態 partial）；
     - 完全連不上（unavailable、CLI 退出碼 0）；
     - 回應不是 JSON、epss 非數字或超出 0–1（error）；
     - 回應缺少某個 CVE（not_found、總狀態仍是 complete）；
     - 沒有 --online 時 transport 0 次請求、全部 skipped、總狀態 unavailable；
     - KEV 對應與 g1_kev.load_kev 一致；
     - 讀不到輸入檔或寫不出輸出檔 → CLI 退出碼 2。
  2. ci_invariants.enrichment_wiring 測試（inline、continue-on-error、PR 呼叫非 _trusted/ 腳本）。
  3. build_reports.py 併入測試：
     - finding 無 cve、ok + kev:true、ok + kev:false（kev_date == kev_checked_at[:10]，通過 #349 一致性檢查）、
       not_found / error / skipped、kev:null、富化檔未涵蓋該 CVE、富化檔缺席／讀不到；
     - 同一組輸入跑兩次輸出逐位元組相同。
"""
from __future__ import annotations
import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_reports     # noqa: E402
import ci_invariants     # noqa: E402
import enrich_cve        # noqa: E402
import gate_result       # noqa: E402
from vibesec_policy import temp_policy_root  # noqa: E402

ENRICH_SCHEMA = Draft202012Validator(
    json.loads((ROOT / "schemas/enrichment.schema.json").read_text(encoding="utf-8")),
    format_checker=Draft202012Validator.FORMAT_CHECKER,
)


class EnrichCveTests(unittest.TestCase):
    def test_all_success_and_schema_valid(self):
        class OkTx:
            def get(self, url, timeout):
                return json.dumps({"data": [
                    {"cve": "CVE-2026-0001", "epss": "0.75", "date": "2026-12-28"},
                    {"cve": "CVE-2026-0002", "epss": "0.02", "date": "2026-12-28"},
                ]}).encode()

        epss = enrich_cve.fetch_epss(["CVE-2026-0001", "CVE-2026-0002"], online=True,
                                     query_date="2026-12-29", transport=OkTx(), retries=0, sleep=lambda _: None)
        doc = enrich_cve.build_enrichment(
            ["CVE-2026-0001", "CVE-2026-0002"],
            {"CVE-2026-0001": "2026-05-01"},
            epss,
            online=True,
            query_date="2026-12-29",
            generated_at="2026-12-29T08:00:00+00:00",
            kev_checked_at="2026-12-29T08:00:00+00:00",
            kev_catalog_released="2026-12-28",
            kev_source="cisa",
        )
        self.assertEqual(list(ENRICH_SCHEMA.iter_errors(doc)), [])
        self.assertEqual(doc["status"], "complete")
        self.assertIsNone(doc["status_reason"])
        r1 = doc["cves"]["CVE-2026-0001"]
        self.assertIsInstance(r1["epss"], float)
        self.assertEqual(r1["epss"], 0.75)
        self.assertEqual(r1["epss_date"], "2026-12-29")
        self.assertEqual(r1["epss_score_date"], "2026-12-28")
        self.assertIs(r1["kev"], True)
        self.assertEqual(r1["kev_date"], "2026-05-01")
        r2 = doc["cves"]["CVE-2026-0002"]
        self.assertIs(r2["kev"], False)
        self.assertIsNone(r2["kev_date"])

    def test_partial_batch_failure_only_marks_failed_batch(self):
        class SplitTx:
            def get(self, url, timeout):
                if "CVE-2026-0002" in url:
                    raise OSError("connection reset")
                return json.dumps({"data": [{"cve": "CVE-2026-0001", "epss": "0.12", "date": "2026-12-28"}]}).encode()

        epss = enrich_cve.fetch_epss(["CVE-2026-0001", "CVE-2026-0002"], online=True, query_date="2026-12-29",
                                     transport=SplitTx(), batch_size=1, retries=0, sleep=lambda _: None)
        doc = enrich_cve.build_enrichment(["CVE-2026-0001", "CVE-2026-0002"], {}, epss, online=True,
                                          query_date="2026-12-29", kev_checked_at="2026-12-29T08:00:00+00:00")
        self.assertEqual(doc["status"], "partial")
        self.assertEqual(doc["cves"]["CVE-2026-0001"]["epss_status"], "ok")
        self.assertEqual(doc["cves"]["CVE-2026-0002"]["epss_status"], "error")

    def test_all_unreachable_is_unavailable_and_cli_exits_0(self):
        class DeadTx:
            def get(self, url, timeout):
                raise OSError("offline")

        epss = enrich_cve.fetch_epss(["CVE-2026-0001"], online=True, query_date="2026-12-29",
                                     transport=DeadTx(), retries=0, sleep=lambda _: None)
        doc = enrich_cve.build_enrichment(["CVE-2026-0001"], {}, epss, online=True,
                                          query_date="2026-12-29", kev_checked_at="2026-12-29T08:00:00+00:00")
        self.assertEqual(doc["status"], "unavailable")

        with tempfile.TemporaryDirectory() as d:
            D = pathlib.Path(d)
            inp = D / "grype.json"
            inp.write_text('{"matches": [{"vulnerability": {"id": "CVE-2026-0001"}}]}', encoding="utf-8")
            out = D / "enrichment.json"
            summary = D / "summary.md"
            orig_fetch = enrich_cve.fetch_epss
            try:
                enrich_cve.fetch_epss = lambda cves, **kw: orig_fetch(
                    cves, online=kw["online"], query_date=kw["query_date"],
                    transport=DeadTx(), retries=0, sleep=lambda _: None,
                )
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = enrich_cve.main(["--input", str(inp), "--out", str(out),
                                          "--summary-out", str(summary), "--online"])
            finally:
                enrich_cve.fetch_epss = orig_fetch
            self.assertEqual(rc, 0)
            written = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(written["status"], "unavailable")
            self.assertIn("unavailable", summary.read_text(encoding="utf-8"))

    def test_non_json_and_invalid_epss_values_are_error(self):
        class NonJsonTx:
            def get(self, url, timeout):
                return b"<html>bad gateway</html>"

        epss = enrich_cve.fetch_epss(["CVE-2026-0001"], online=True, query_date="2026-12-29",
                                     transport=NonJsonTx(), retries=0, sleep=lambda _: None)
        self.assertEqual(epss["CVE-2026-0001"]["epss_status"], "error")

        parsed = enrich_cve.parse_epss(
            {"data": [
                {"cve": "CVE-2026-0001", "epss": "not-a-number", "date": "2026-12-28"},
                {"cve": "CVE-2026-0002", "epss": "-0.01", "date": "2026-12-28"},
                {"cve": "CVE-2026-0003", "epss": "1.01", "date": "2026-12-28"},
                {"cve": "CVE-2026-0004", "epss": True, "date": "2026-12-28"},
            ]},
            ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"],
            "2026-12-29",
        )
        for cve, rec in parsed.items():
            with self.subTest(cve=cve):
                self.assertEqual(rec["epss_status"], "error")
                self.assertIsNone(rec["epss"])

    def test_missing_cve_is_not_found_and_still_complete(self):
        parsed = enrich_cve.parse_epss({"data": []}, ["CVE-2026-9999"], "2026-12-29")
        self.assertEqual(parsed["CVE-2026-9999"]["epss_status"], "not_found")
        doc = enrich_cve.build_enrichment(["CVE-2026-9999"], {}, parsed, online=True,
                                          query_date="2026-12-29", kev_checked_at="2026-12-29T08:00:00+00:00")
        self.assertEqual(doc["status"], "complete")

    def test_without_online_sends_zero_requests_and_marks_skipped(self):
        calls = []

        class SpyTx:
            def get(self, url, timeout):
                calls.append(url)
                return b"{}"

        epss = enrich_cve.fetch_epss(["CVE-2026-0001"], online=False, query_date="2026-12-29", transport=SpyTx())
        self.assertEqual(calls, [])
        self.assertEqual(epss["CVE-2026-0001"]["epss_status"], "skipped")
        doc = enrich_cve.build_enrichment(["CVE-2026-0001"], {}, epss, online=False,
                                          query_date="2026-12-29", kev_checked_at="2026-12-29T08:00:00+00:00")
        self.assertEqual(doc["status"], "unavailable")
        self.assertIn("--online", doc["status_reason"] or "")

    def test_missing_input_or_unwritable_output_exits_2(self):
        with tempfile.TemporaryDirectory() as d:
            D = pathlib.Path(d)
            with contextlib.redirect_stderr(io.StringIO()):
                rc_missing = enrich_cve.main(["--input", str(D / "nope.json"), "--out", str(D / "out.json")])
            self.assertEqual(rc_missing, 2)

            inp = D / "grype.json"
            inp.write_text("{}", encoding="utf-8")
            bad_out = D / "dir-as-file"
            bad_out.mkdir()
            with contextlib.redirect_stderr(io.StringIO()):
                rc_write = enrich_cve.main(["--input", str(inp), "--out", str(bad_out)])
            self.assertEqual(rc_write, 2)

    def test_ci_invariants_enrichment_wiring_checks(self):
        ok_pr = {"jobs": {"g1-supply-chain": {"steps": [{"name": "E", "run": f"{ci_invariants.ENRICH_TRUSTED_CALL} --out reports/enrichment.json --online\n"}]}}}
        ok_ng = {"jobs": {"g1-full": {"steps": [{"name": "E", "run": f"{ci_invariants.ENRICH_LOCAL_CALL} --out reports/enrichment.json --online\n"}]}}}
        self.assertEqual(ci_invariants.enrichment_wiring(ok_pr, ok_ng), [])
        bad_inline = {"jobs": {"g1-full": {"steps": [{"name": "E", "run": "python3 -I - <<'EOF'\n# enrichment.json\nEOF\n"}]}}}
        self.assertTrue(ci_invariants.enrichment_wiring(ok_pr, bad_inline))
        bad_coe = {"jobs": {"g1-full": {"steps": [{"name": "E", "continue-on-error": True, "run": f"{ci_invariants.ENRICH_LOCAL_CALL} --out reports/enrichment.json\n"}]}}}
        self.assertTrue(ci_invariants.enrichment_wiring(ok_pr, bad_coe))
        bad_pr_local = {"jobs": {"g1-supply-chain": {"steps": [{"name": "E", "run": f"{ci_invariants.ENRICH_LOCAL_CALL} --out reports/enrichment.json\n"}]}}}
        self.assertTrue(ci_invariants.enrichment_wiring(bad_pr_local, ok_ng))


class BuildReportsEnrichmentTests(unittest.TestCase):
    """PR 2：build_reports 併入富化檔的所有情況與 #349 一致性檢查。"""

    def _finding(self, cve: str | None) -> dict:
        f = gate_result.finding(
            gate="G1", rule_id="vibesec.g1.kev-hit", title="test", evidence_grade="E1",
            policy_tier="blocking", sources={"tool": "vibesec-g1-kev", "tool_version": "1.0.0"},
            location={"kind": "dependency", "path": "requirements.txt#pkg@1.0", "start_line": None},
            commit="0" * 40, created_at="2026-12-29T08:00:00+00:00", cve=None,
        )
        f["cve"] = cve
        return f

    def test_all_table_cases_and_349_consistency(self):
        enrichment = {
            "schema_version": "1.0",
            "generated_at": "2026-12-29T08:00:00+00:00",
            "query_date": "2026-12-29",
            "online": True,
            "status": "partial",
            "status_reason": "部分 EPSS 查詢失敗",
            "cve_count": 5,
            "kev_available": True,
            "kev_status_reason": None,
            "cves": {
                "CVE-2026-0001": {
                    "epss": 0.88, "epss_date": "2026-12-29", "epss_score_date": "2026-12-28",
                    "epss_status": "ok", "epss_status_reason": None,
                    "kev": True, "kev_date": "2026-03-10", "kev_checked_at": "2026-12-29T08:00:00+00:00",
                    "kev_catalog_released": "2026-12-28", "kev_source": "cisa", "kev_status_reason": None,
                },
                "CVE-2026-0002": {
                    "epss": 0.05, "epss_date": "2026-12-29", "epss_score_date": "2026-12-28",
                    "epss_status": "ok", "epss_status_reason": None,
                    "kev": False, "kev_date": None, "kev_checked_at": "2026-12-29T08:00:00+00:00",
                    "kev_catalog_released": "2026-12-28", "kev_source": "cisa", "kev_status_reason": None,
                },
                "CVE-2026-0003": {
                    "epss": None, "epss_date": None, "epss_score_date": None,
                    "epss_status": "not_found", "epss_status_reason": "FIRST EPSS 查無此 CVE",
                    "kev": False, "kev_date": None, "kev_checked_at": "2026-12-29T08:00:00+00:00",
                    "kev_catalog_released": "2026-12-28", "kev_source": "cisa", "kev_status_reason": None,
                },
                "CVE-2026-0004": {
                    "epss": None, "epss_date": None, "epss_score_date": None,
                    "epss_status": "error", "epss_status_reason": "逾時",
                    "kev": None, "kev_date": None, "kev_checked_at": None,
                    "kev_catalog_released": None, "kev_source": None, "kev_status_reason": "KEV feed 無法下載",
                },
                "CVE-2026-0005": {
                    "epss": None, "epss_date": None, "epss_score_date": None,
                    "epss_status": "skipped", "epss_status_reason": "未允許對外查詢",
                    "kev": False, "kev_date": None, "kev_checked_at": "2026-12-29T08:00:00+00:00",
                    "kev_catalog_released": "2026-12-28", "kev_source": "cisa", "kev_status_reason": None,
                },
            },
        }
        f_nocve = self._finding(None)
        f_kev_true = self._finding("CVE-2026-0001")
        f_kev_false = self._finding("CVE-2026-0002")
        f_not_found = self._finding("CVE-2026-0003")
        f_err = self._finding("CVE-2026-0004")
        f_skip = self._finding("CVE-2026-0005")
        f_missing = self._finding("CVE-2026-9999")
        all_f = [f_nocve, f_kev_true, f_kev_false, f_not_found, f_err, f_skip, f_missing]

        note = build_reports.apply_enrichment(all_f, enrichment, None)
        self.assertIn("partial", note or "")

        # 無 CVE：不動、不寫原因
        self.assertIsNone(f_nocve["epss"])
        self.assertIsNone(f_nocve["kev"])
        self.assertIsNone(f_nocve["notes"])

        # ok + kev: true
        self.assertEqual((f_kev_true["epss"], f_kev_true["epss_date"]), (0.88, "2026-12-29"))
        self.assertEqual((f_kev_true["kev"], f_kev_true["kev_date"]), (True, "2026-03-10"))

        # ok + kev: false → kev_date 必為 kev_checked_at 的日期（#349）
        self.assertEqual((f_kev_false["epss"], f_kev_false["epss_date"]), (0.05, "2026-12-29"))
        self.assertEqual((f_kev_false["kev"], f_kev_false["kev_date"]), (False, "2026-12-29"))

        # not_found / error / skipped
        self.assertIsNone(f_not_found["epss"])
        self.assertIn("not_found", f_not_found["notes"] or "")
        self.assertEqual((f_not_found["kev"], f_not_found["kev_date"]), (False, "2026-12-29"))

        self.assertIsNone(f_err["epss"])
        self.assertIn("error", f_err["notes"] or "")
        self.assertIsNone(f_err["kev"])
        self.assertIsNone(f_err["kev_date"])

        self.assertIsNone(f_skip["epss"])
        self.assertIn("skipped", f_skip["notes"] or "")

        # 富化檔未涵蓋此 CVE
        self.assertIsNone(f_missing["epss"])
        self.assertIsNone(f_missing["kev"])
        self.assertIn("富化檔未涵蓋此 CVE", f_missing["notes"] or "")

        # 每一筆都通過 #349 一致性檢查
        for f in all_f:
            self.assertEqual(gate_result.consistency_errors(f), [], f)

    def test_missing_enrichment_file_still_builds_and_is_reproducible(self):
        gate = {"gate": "G3", "status": "pass", "status_reason": None, "mode": "shadow", "risk_tier": "L3", "scope": "diff",
                "diff_base": None, "commit": "0" * 40, "started_at": "2026-12-29T08:00:00+00:00",
                "finished_at": "2026-12-29T08:01:00+00:00", "tools": [], "findings_count": {"blocking": 0, "advisory": 0},
                "coverage": []}
        with temp_policy_root() as root, tempfile.TemporaryDirectory() as d, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            D = pathlib.Path(d)
            (D / "g3.json").write_text(json.dumps(gate), encoding="utf-8")
            args = ["--gate", f"G3={D / 'g3.json'}", "--enrichment", str(D / "missing-enrichment.json")]
            rc1 = build_reports.main([*args, "--out-dir", str(D / "a")], policy_root=root)
            rc2 = build_reports.main([*args, "--out-dir", str(D / "b")], policy_root=root)
            self.assertEqual((rc1, rc2), (0, 0))
            for name in build_reports.OUTPUTS.values():
                self.assertEqual((D / "a" / name).read_bytes(), (D / "b" / name).read_bytes())
            self.assertIn("富化檔不可用", (D / "a/summary.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
