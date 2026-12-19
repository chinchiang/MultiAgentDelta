"""scripts/artifact_guard.py（#478）：同一個 run 裡同名的 artifact 不只一份時，不採用任何一份。預期值寫成字面值。"""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest
import urllib.error

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import artifact_guard  # noqa: E402

SENTINEL = "sentinel-value-for-tests-only-0001"   # 假的 GITHUB_TOKEN 值：只用來確認它不會出現在任何輸出
ENV = {"GITHUB_TOKEN": SENTINEL, "GITHUB_API_URL": "https://api.example.invalid"}


def art(id_, name, expired=False):
    return {"id": id_, "name": name, "expired": expired, "created_at": "2026-12-03T22:46:00Z"}


class FakeTransport:
    """依 page 參數回應；pages 的元素是 dict（JSON 本文）或 Exception（丟出）。記下每次的 URL。"""

    def __init__(self, pages):
        self.pages, self.urls = pages, []

    def get(self, url, timeout):
        self.urls.append(url)
        page = int(url.rsplit("page=", 1)[1].split("&")[0]) if "page=" in url else 1
        item = self.pages[min(page, len(self.pages)) - 1]
        if isinstance(item, Exception):
            raise item
        return json.dumps(item).encode()


def http_error(code):
    return urllib.error.HTTPError("https://api.example.invalid/x", code, "err", {}, io.BytesIO(b"{}"))


class PlanTest(unittest.TestCase):
    NAMES = ("vibesec-g1-reports", "vibesec-g2-reports", "vibesec-g4-reports")

    def setUp(self):
        self.d = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))

    def plan(self, pages, *, env=ENV, names=NAMES, extra=()):
        self.transport = FakeTransport(pages)
        (self.d / "gh-output").unlink(missing_ok=True)   # 每次執行各自一份 GITHUB_OUTPUT（實際的 Actions 是附加寫入）
        args = ["plan", "--repo", "o/r", "--run-id", "123", *[a for n in names for a in ("--name", n)],
                "--out", str(self.d / "plan.json"), "--github-output", str(self.d / "gh-output"), *extra]
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = artifact_guard.main(args, env=env, transport=self.transport, sleep=lambda s: None)
        except Exception as e:   # 紅燈要是 FAIL（含 SystemExit 以外的崩潰）
            self.fail(f"main() 不應該拋出 {type(e).__name__}（{e}）")
        except SystemExit as e:
            self.fail(f"main() 不應該 SystemExit（{e.code}）")
        self.stdout, self.stderr = out.getvalue(), err.getvalue()
        return rc

    def read_plan(self) -> dict:
        p = self.d / "plan.json"
        self.assertTrue(p.is_file(), "沒有寫出 plan.json")
        return json.loads(p.read_text(encoding="utf-8"))

    def outputs(self) -> list[str]:
        p = self.d / "gh-output"
        return p.read_text(encoding="utf-8").splitlines() if p.is_file() else []

    def test_duplicate_name_is_blocked_even_when_larger_id_is_older(self):
        # #478 的實例：第 1 次嘗試的 ID 比第 2 次的大；download-artifact 會挑 ID 最大（較舊）的那份
        pages = [{"total_count": 4, "artifacts": [
            art(900, "vibesec-g1-reports"), art(500, "vibesec-g2-reports"),
            art(870, "vibesec-g4-reports"), art(910, "vibesec-g4-reports")]}]
        self.assertEqual(self.plan(pages), 0)
        plan = self.read_plan()["artifacts"]
        self.assertEqual(plan["vibesec-g1-reports"], {"id": 900, "count": 1, "reason": None})
        self.assertEqual(plan["vibesec-g4-reports"]["id"], None)
        self.assertEqual(plan["vibesec-g4-reports"]["count"], 2)
        reason = plan["vibesec-g4-reports"]["reason"] or ""
        self.assertIn("同名 artifact vibesec-g4-reports 有 2 份（來自不同的嘗試）", reason)
        self.assertIn("不要只重跑單一 job", reason)
        self.assertEqual(self.outputs(), ["id_vibesec_g1_reports=900", "id_vibesec_g2_reports=500",
                                          "id_vibesec_g4_reports="])
        self.assertIn("::error::", self.stdout)
        self.assertIn("vibesec-g4-reports", self.stdout)

    def test_absent_name_keeps_current_behaviour(self):
        pages = [{"total_count": 1, "artifacts": [art(1, "vibesec-g1-reports")]}]
        self.assertEqual(self.plan(pages), 0)
        plan = self.read_plan()["artifacts"]
        self.assertEqual(plan["vibesec-g2-reports"], {"id": None, "count": 0, "reason": None})
        self.assertIn("id_vibesec_g2_reports=", self.outputs())

    def test_other_names_in_the_run_are_ignored(self):
        pages = [{"total_count": 3, "artifacts": [art(1, "vibesec-g1-reports"), art(2, "x"), art(3, "x")]}]
        self.assertEqual(self.plan(pages, names=("vibesec-g1-reports",)), 0)
        self.assertEqual(self.read_plan()["artifacts"], {"vibesec-g1-reports": {"id": 1, "count": 1, "reason": None}})

    def test_expired_copies_still_count(self):
        pages = [{"total_count": 2, "artifacts": [art(1, "vibesec-g1-reports", expired=True), art(2, "vibesec-g1-reports")]}]
        self.assertEqual(self.plan(pages, names=("vibesec-g1-reports",)), 0)
        self.assertIsNone(self.read_plan()["artifacts"]["vibesec-g1-reports"]["id"])

    def test_pagination_collects_all_pages(self):
        first = [art(i, f"other-{i}") for i in range(1, 101)]
        pages = [{"total_count": 102, "artifacts": first},
                 {"total_count": 102, "artifacts": [art(200, "vibesec-g1-reports"), art(201, "vibesec-g1-reports")]}]
        self.assertEqual(self.plan(pages, names=("vibesec-g1-reports",)), 0)
        self.assertEqual(self.read_plan()["artifacts"]["vibesec-g1-reports"]["count"], 2)
        self.assertEqual(len(self.transport.urls), 2)
        self.assertTrue(all("per_page=100" in u for u in self.transport.urls), self.transport.urls)
        self.assertTrue(self.transport.urls[0].startswith(
            "https://api.example.invalid/repos/o/r/actions/runs/123/artifacts?"), self.transport.urls[0])

    def assert_all_blocked(self, contains):
        plan = self.read_plan()
        self.assertTrue(plan["list_problem"] and contains in plan["list_problem"], plan["list_problem"])
        for name in self.NAMES:
            entry = plan["artifacts"][name]
            self.assertIsNone(entry["id"], name)
            self.assertIn("無法判定", entry["reason"] or "", name)
        self.assertEqual(self.outputs(), [f"id_{n.replace('-', '_')}=" for n in self.NAMES])

    def test_http_403_blocks_every_name(self):
        self.assertEqual(self.plan([http_error(403)]), 0)
        self.assert_all_blocked("403")

    def test_5xx_is_retried_then_blocks_every_name(self):
        self.assertEqual(self.plan([http_error(502)]), 0)
        self.assert_all_blocked("502")
        self.assertGreater(len(self.transport.urls), 1, "5xx 要重試")

    def test_5xx_then_success_is_used(self):
        pages = [http_error(502), {"total_count": 1, "artifacts": [art(7, "vibesec-g1-reports")]}]

        class Flaky(FakeTransport):
            def get(self, url, timeout):
                self.urls.append(url)
                item = self.pages.pop(0) if len(self.pages) > 1 else self.pages[0]
                if isinstance(item, Exception):
                    raise item
                return json.dumps(item).encode()
        self.transport = Flaky(pages)
        with contextlib.redirect_stdout(io.StringIO()):
            rc = artifact_guard.main(["plan", "--repo", "o/r", "--run-id", "1", "--name", "vibesec-g1-reports",
                                      "--out", str(self.d / "plan.json")], env=ENV, transport=self.transport,
                                     sleep=lambda s: None)
        self.assertEqual(rc, 0)
        self.assertEqual(self.read_plan()["artifacts"]["vibesec-g1-reports"]["id"], 7)

    def test_truncated_transfer_blocks_every_name(self):
        """http.client.HTTPException（例如 IncompleteRead）重試用完後也要寫出 plan，不能 traceback（code review）。"""
        import http.client
        self.assertEqual(self.plan([http.client.IncompleteRead(b"{")]), 0)
        self.assert_all_blocked("IncompleteRead")

    def test_names_mapping_to_the_same_output_key_exit_2(self):
        """a-b 與 a.b 都對到 id_a_b：GITHUB_OUTPUT 會互相覆蓋，參數錯誤（code review）。"""
        self.assertEqual(self.plan([{"total_count": 0, "artifacts": []}], names=("a-b", "a.b")), 2)
        self.assertFalse((self.d / "plan.json").exists())

    def test_malformed_response_blocks_every_name(self):
        for body in ({"artifacts": "x"}, {"total_count": 1, "artifacts": [{"id": "1", "name": "vibesec-g1-reports"}]},
                     {"total_count": 1, "artifacts": [{"id": 1}]}, [1, 2]):
            with self.subTest(body=body):
                self.assertEqual(self.plan([body]), 0)
                self.assert_all_blocked("形狀")

    def test_fewer_artifacts_than_total_count_blocks_every_name(self):
        pages = [{"total_count": 5, "artifacts": [art(1, "vibesec-g1-reports")]}, {"total_count": 5, "artifacts": []}]
        self.assertEqual(self.plan(pages), 0)
        self.assert_all_blocked("total_count")

    def test_missing_token_blocks_every_name_without_calling_the_api(self):
        self.assertEqual(self.plan([{"total_count": 0, "artifacts": []}], env={}), 0)
        self.assert_all_blocked("GITHUB_TOKEN")
        self.assertEqual(self.transport.urls, [])

    def test_token_is_sent_but_never_written(self):
        # 生產轉接器（make_transport）要帶 Authorization；輸出裡不能有 token
        t = artifact_guard.make_transport(ENV)
        if t is None:
            self.fail("make_transport() 有 GITHUB_TOKEN 時應回傳轉接器")
        self.assertEqual(t._headers.get("Authorization"), f"Bearer {SENTINEL}")
        for pages in ([{"total_count": 2, "artifacts": [art(1, "vibesec-g1-reports"), art(2, "vibesec-g1-reports")]}],
                      [http_error(401)]):
            self.plan(pages)
            for label, text in (("stdout", self.stdout), ("stderr", self.stderr),
                                ("plan.json", (self.d / "plan.json").read_text(encoding="utf-8")),
                                ("GITHUB_OUTPUT", "\n".join(self.outputs()))):
                self.assertNotIn(SENTINEL, text, label)

    def test_bad_arguments_exit_2_and_write_nothing(self):
        for extra in (["--repo", "o/r;x"], ["--run-id", "12a"], ["--name", "a b"], ["--name", ""]):
            with self.subTest(extra=extra):
                args = {"--repo": "o/r", "--run-id": "1", "--name": "vibesec-g1-reports"}
                args[extra[0]] = extra[1]
                argv = ["plan", *[x for k, v in args.items() for x in (k, v)], "--out", str(self.d / "p.json")]
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    try:
                        rc = artifact_guard.main(argv, env=ENV, transport=FakeTransport([{}]), sleep=lambda s: None)
                    except SystemExit as e:
                        self.fail(f"main() 不應該 SystemExit（{e.code}）")
                self.assertEqual(rc, 2)
                self.assertFalse((self.d / "p.json").exists())

    def test_insecure_api_url_blocks_every_name(self):
        env = {**ENV, "GITHUB_API_URL": "http://api.example.invalid"}
        self.assertEqual(self.plan([{"total_count": 0, "artifacts": []}], env=env), 0)
        self.assert_all_blocked("https")
        self.assertEqual(self.transport.urls, [])



D1, D2 = "1" * 64, "2" * 64   # 假的 SHA-256（hex）


def dart(id_, name, digest):
    return {**art(id_, name), **({} if digest is None else {"digest": digest})}


class DigestPlanTest(PlanTest):
    """plan --expect-digest（#579）：只採用 digest 等於「上傳它的 job 以 outputs 傳出的值」的那一份。
    同一個 run 裡執行 PR 程式的 job 可以搶先上傳同名的 artifact；名稱相同不代表是閘門 job 上傳的。"""

    G1, G2, G4 = PlanTest.NAMES

    def expect(self, **digests):
        return [a for name, d in digests.items() for a in ("--expect-digest", f"{getattr(self, name)}={d}")]

    def entries(self, pages, **digests):
        self.assertEqual(self.plan(pages, extra=self.expect(**digests)), 0, self.stderr)
        return self.read_plan()["artifacts"]

    def listing(self, *arts):
        return [{"total_count": len(arts), "artifacts": list(arts)}]

    def test_matching_digest_is_used(self):
        got = self.entries(self.listing(dart(11, self.G1, f"sha256:{D1}"), dart(12, self.G2, f"sha256:{D2}")), G1=D1, G2=D2)
        self.assertEqual((got[self.G1]["id"], got[self.G1]["reason"]), (11, None))
        self.assertEqual((got[self.G2]["id"], got[self.G2]["reason"]), (12, None))
        self.assertIn(f"id_vibesec_g1_reports=11", self.outputs())

    def test_expected_digest_may_carry_the_sha256_prefix_and_upper_case(self):
        got = self.entries(self.listing(dart(11, self.G1, f"sha256:{D1}")), G1=f"sha256:{D1.upper()}")
        self.assertEqual(got[self.G1]["id"], 11)

    def test_digest_mismatch_blocks_that_name_only(self):
        got = self.entries(self.listing(dart(11, self.G1, f"sha256:{D2}"), dart(12, self.G2, f"sha256:{D2}")), G1=D1, G2=D2)
        self.assertIsNone(got[self.G1]["id"])
        self.assertIn("digest 不符", got[self.G1]["reason"])
        self.assertEqual((got[self.G2]["id"], got[self.G2]["reason"]), (12, None))
        self.assertIn("id_vibesec_g1_reports=", self.outputs())
        self.assertIn("::error::", self.stdout)

    def test_artifact_present_but_job_reported_no_digest_is_blocked(self):
        """閘門 job 的上傳步驟沒有成功（沒有輸出），卻有同名的 artifact：不是那個 job 上傳的。"""
        got = self.entries(self.listing(dart(11, self.G1, f"sha256:{D1}")), G1="")
        self.assertIsNone(got[self.G1]["id"])
        self.assertIn("沒有傳出", got[self.G1]["reason"])

    def test_listing_without_a_digest_is_blocked(self):
        for listed in (None, "", "md5:abc", 123):
            with self.subTest(listed=listed):
                got = self.entries(self.listing(dart(11, self.G1, listed)), G1=D1)
                self.assertIsNone(got[self.G1]["id"])
                self.assertIn("digest", got[self.G1]["reason"])

    def test_malformed_expected_digest_is_blocked(self):
        got = self.entries(self.listing(dart(11, self.G1, f"sha256:{D1}")), G1="not-a-digest")
        self.assertIsNone(got[self.G1]["id"])
        self.assertIn("格式", got[self.G1]["reason"])

    def test_job_reported_a_digest_but_the_artifact_is_not_listed(self):
        got = self.entries(self.listing(), G1=D1)
        self.assertEqual((got[self.G1]["id"], got[self.G1]["count"]), (None, 0))
        self.assertIn("列不到", got[self.G1]["reason"])

    def test_absent_artifact_and_no_digest_keeps_current_behaviour(self):
        got = self.entries(self.listing(), G1="")
        self.assertEqual(got[self.G1], {"id": None, "count": 0, "reason": None})

    def test_duplicates_are_still_blocked_even_when_one_copy_matches(self):
        got = self.entries(self.listing(dart(11, self.G1, f"sha256:{D1}"), dart(12, self.G1, f"sha256:{D2}")), G1=D1)
        self.assertIsNone(got[self.G1]["id"])
        self.assertIn("有 2 份", got[self.G1]["reason"])

    def test_names_without_an_expectation_are_decided_by_count_only(self):
        got = self.entries(self.listing(dart(11, self.G1, None), dart(14, self.G4, f"sha256:{D2}")), G4=D2)
        self.assertEqual((got[self.G1]["id"], got[self.G1]["reason"]), (11, None))
        self.assertEqual(got[self.G4]["id"], 14)

    def test_tamper_flag_only_for_a_single_copy_that_fails_the_digest_check(self):
        """#598：剛好一份、digest 核對不過（不符、job 沒傳出、API 沒列出）才標 tamper；其他原因不標。"""
        cases = (("digest 不符", self.listing(dart(11, self.G1, f"sha256:{D2}")), D1, True),
                 ("job 沒傳出", self.listing(dart(11, self.G1, f"sha256:{D1}")), "", True),
                 ("API 沒列出", self.listing(dart(11, self.G1, None)), D1, True),
                 ("相符", self.listing(dart(11, self.G1, f"sha256:{D1}")), D1, False),
                 ("預期值格式不對", self.listing(dart(11, self.G1, f"sha256:{D1}")), "xyz", False),
                 ("零份、job 說有上傳", self.listing(), D1, False),
                 ("同名多份", self.listing(dart(11, self.G1, f"sha256:{D1}"), dart(12, self.G1, f"sha256:{D2}")), D1, False))
        for label, pages, exp, want in cases:
            with self.subTest(label=label):
                self.setUp()
                got = self.entries(pages, G1=exp)
                self.assertIs(got[self.G1].get("tamper", False), want)

    def test_bad_expectations_exit_2(self):
        for extra in (["--expect-digest", f"vibesec-other={D1}"],                       # 不在 --name 裡
                      ["--expect-digest", "no-equals-sign"],
                      ["--expect-digest", f"{self.G1}={D1}", "--expect-digest", f"{self.G1}={D2}"]):   # 重複
            with self.subTest(extra=extra):
                self.assertEqual(self.plan(self.listing(dart(11, self.G1, f"sha256:{D1}")), extra=extra), 2)
                self.assertFalse((self.d / "plan.json").exists())
                (self.d / "plan.json").unlink(missing_ok=True)


class ApplyCase(unittest.TestCase):
    """apply 測試的共用設定（沒有測試）：暫存政策、reports/ 裡四份佔位的 gate JSON、寫 plan、執行 apply。"""

    COMMIT = "0123456789abcdef0123456789abcdef01234567"

    def setUp(self):
        from vibesec_policy import temp_policy_root
        self.policy_root = self.enterContext(temp_policy_root())
        self.d = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.reports = self.d / "reports"
        self.reports.mkdir()
        self.original = {}
        for g in ("g1", "g2", "g3", "g4"):
            body = json.dumps({"gate": g.upper(), "status": "pass", "placeholder": True})
            (self.reports / f"{g}-gate.json").write_text(body, encoding="utf-8")
            self.original[g] = body

    def write_plan(self, artifacts, list_problem=None):
        doc = {"run_id": 1, "list_problem": list_problem, "artifacts": artifacts}
        (self.d / "plan.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")

    def apply(self, *extra, plan=None, policy_root=None):
        args = ["apply", "--plan", str(plan or self.d / "plan.json"),
                "--gate", "G1=vibesec-g1-reports", "--gate", "G2=vibesec-g2-reports",
                "--gate", "G3=vibesec-g3-semgrep-reports,vibesec-g3-iac-reports", "--gate", "G4=vibesec-g4-reports",
                "--reports-dir", str(self.reports), "--commit", self.COMMIT, *extra]
        self.err = io.StringIO()
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(self.err):
                return artifact_guard.main(args, env={}, policy_root=policy_root or self.policy_root)
        except (SystemExit, Exception) as e:   # 紅燈要是 FAIL
            self.fail(f"main(apply) 不應該 {type(e).__name__}（{e}）")

    def gate(self, g) -> dict:
        return json.loads((self.reports / f"{g}-gate.json").read_text(encoding="utf-8"))

    def verdict(self) -> dict:
        import gate_verdict
        import shutil
        from vibesec_policy import set_mode_line
        out = self.d / "verdict.json"
        repo = pathlib.Path(artifact_guard.__file__).resolve().parent.parent
        root = self.policy_root   # 不依賴 repo 的 vibesec.yaml：mode 固定 shadow，schema 取自本 repo
        set_mode_line(root / "vibesec.yaml", "mode: shadow")
        shutil.copytree(repo / "schemas", root / "schemas", dirs_exist_ok=True)
        with contextlib.redirect_stdout(io.StringIO()):
            gate_verdict.main(["enforce", "--trusted-root", str(root),
                               *[a for g in ("g1", "g4") for a in ("--gate", f"{g.upper()}={self.reports / f'{g}-gate.json'}")],
                               "--json-out", str(out)])
        return {r["gate"]: r for r in json.loads(out.read_text(encoding="utf-8"))["gates"]}

    OK = {"id": 1, "count": 1, "reason": None}

    def plan_with_g4_duplicate(self):
        dup = artifact_guard.dup_reason("vibesec-g4-reports", 2)
        self.write_plan({"vibesec-g1-reports": self.OK, "vibesec-g2-reports": self.OK,
                         "vibesec-g3-semgrep-reports": self.OK, "vibesec-g3-iac-reports": self.OK,
                         "vibesec-g4-reports": {"id": None, "count": 2, "reason": dup}})
        return dup



class ApplyTest(ApplyCase):
    """apply：依賴的 artifact 有原因（同名多份、列不出）或 plan 讀不到的閘門，gate JSON 改寫成 incomplete 並寫明原因；
    其他閘門不動。gate_verdict 讀到的狀態與原因要照這份。"""

    def test_duplicate_makes_only_dependent_gate_incomplete(self):
        dup = self.plan_with_g4_duplicate()
        self.assertEqual(self.apply(), 0)
        g4 = self.gate("g4")
        self.assertEqual((g4["gate"], g4["status"]), ("G4", "incomplete"))
        self.assertIn(dup, g4["status_reason"])
        self.assertEqual(g4["commit"], self.COMMIT)
        for g in ("g1", "g2", "g3"):
            self.assertEqual((self.reports / f"{g}-gate.json").read_text(encoding="utf-8"), self.original[g], g)

    def test_written_gate_json_passes_schema_and_verdict_reads_the_reason(self):
        from jsonschema import Draft202012Validator
        dup = self.plan_with_g4_duplicate()
        self.assertEqual(self.apply(), 0)
        root = pathlib.Path(artifact_guard.__file__).resolve().parent.parent
        schema = json.loads((root / "schemas/gate-result.schema.json").read_text(encoding="utf-8"))
        self.assertEqual([e.message for e in Draft202012Validator(schema).iter_errors(self.gate("g4"))], [])
        v = self.verdict()
        self.assertEqual(v["G4"]["status"], "incomplete")
        self.assertIn(dup, v["G4"]["status_reason"])

    def test_one_of_two_artifacts_blocked_makes_the_gate_incomplete(self):
        self.write_plan({"vibesec-g1-reports": self.OK, "vibesec-g2-reports": self.OK, "vibesec-g4-reports": self.OK,
                         "vibesec-g3-semgrep-reports": self.OK,
                         "vibesec-g3-iac-reports": {"id": None, "count": 3, "reason": "同名 x 有 3 份"}})
        self.assertEqual(self.apply(), 0)
        self.assertEqual(self.gate("g3")["status"], "incomplete")
        self.assertIn("同名 x 有 3 份", self.gate("g3")["status_reason"])
        self.assertEqual((self.reports / "g4-gate.json").read_text(encoding="utf-8"), self.original["g4"])

    def test_absent_artifact_is_left_to_current_behaviour(self):
        self.write_plan({"vibesec-g1-reports": {"id": None, "count": 0, "reason": None}, "vibesec-g2-reports": self.OK,
                         "vibesec-g3-semgrep-reports": self.OK, "vibesec-g3-iac-reports": self.OK,
                         "vibesec-g4-reports": self.OK})
        self.assertEqual(self.apply(), 0)
        self.assertEqual((self.reports / "g1-gate.json").read_text(encoding="utf-8"), self.original["g1"])

    def test_list_failure_makes_every_gate_incomplete(self):
        reason = artifact_guard.list_reason("HTTP 403")
        self.write_plan({n: {"id": None, "count": None, "reason": reason} for n in (
            "vibesec-g1-reports", "vibesec-g2-reports", "vibesec-g3-semgrep-reports", "vibesec-g3-iac-reports",
            "vibesec-g4-reports")}, list_problem="HTTP 403")
        self.assertEqual(self.apply(), 0)
        for g in ("g1", "g2", "g3", "g4"):
            self.assertEqual(self.gate(g)["status"], "incomplete", g)
            self.assertIn("HTTP 403", self.gate(g)["status_reason"], g)

    def test_same_reason_from_two_artifacts_is_written_once(self):
        """列不出 artifact 時，G3 的兩個 artifact 原因相同：只寫一次（#478 PR B 模擬時發現）。"""
        reason = artifact_guard.list_reason("HTTP 401")
        self.write_plan({n: {"id": None, "count": None, "reason": reason} for n in (
            "vibesec-g1-reports", "vibesec-g2-reports", "vibesec-g3-semgrep-reports", "vibesec-g3-iac-reports",
            "vibesec-g4-reports")}, list_problem="HTTP 401")
        self.assertEqual(self.apply(), 0)
        self.assertEqual(self.gate("g3")["status_reason"].count("HTTP 401"), 1, self.gate("g3")["status_reason"])

    def test_unreadable_or_malformed_plan_makes_every_gate_incomplete(self):
        for label, body in (("缺席", None), ("無法解析", "{x"), ("形狀不對", json.dumps({"artifacts": []})),
                            ("缺名稱", json.dumps({"artifacts": {"vibesec-g1-reports": self.OK}}))):
            with self.subTest(label=label):
                for g in ("g1", "g2", "g3", "g4"):
                    (self.reports / f"{g}-gate.json").write_text(self.original[g], encoding="utf-8")
                p = self.d / "plan.json"
                p.unlink(missing_ok=True)
                if body is not None:
                    p.write_text(body, encoding="utf-8")
                self.assertEqual(self.apply(), 0)
                for g in ("g2", "g3", "g4"):
                    self.assertEqual(self.gate(g)["status"], "incomplete", (label, g))
                    self.assertIn("artifact 檢查", self.gate(g)["status_reason"], (label, g))

    def test_bad_arguments_exit_2_and_touch_nothing(self):
        self.plan_with_g4_duplicate()
        for extra in (["--gate", "G9=x"], ["--gate", "G4"], ["--gate", "G4=a b"], ["--gate", "G4=vibesec-g4-reports"],
                      ["--commit", "abc"]):
            with self.subTest(extra=extra):
                self.assertEqual(self.apply(*extra), 2)
                self.assertEqual((self.reports / "g4-gate.json").read_text(encoding="utf-8"), self.original["g4"])

    def test_unreadable_trusted_policy_exits_2(self):
        from vibesec_policy import broken_policy_root
        self.plan_with_g4_duplicate()
        root = self.enterContext(broken_policy_root())
        self.assertEqual(self.apply(policy_root=root), 2)
        self.assertEqual((self.reports / "g4-gate.json").read_text(encoding="utf-8"), self.original["g4"])


class ApplyScopeTest(ApplyCase):
    """--full-scope：全樹掃描的閘門（PR 上的 G4）改寫後仍是 full；其他閘門是 diff。"""

    def test_full_scope_gate_keeps_full_and_others_are_diff(self):
        self.write_plan({n: {"id": None, "count": 2, "reason": "同名兩份"} for n in (
            "vibesec-g1-reports", "vibesec-g2-reports", "vibesec-g3-semgrep-reports", "vibesec-g3-iac-reports",
            "vibesec-g4-reports")})
        self.assertEqual(self.apply("--full-scope", "G4"), 0)
        self.assertEqual({g: self.gate(g).get("scope") for g in ("g1", "g2", "g3", "g4")},
                         {"g1": "diff", "g2": "diff", "g3": "diff", "g4": "full"})

    def test_full_scope_without_gate_exits_2(self):
        self.plan_with_g4_duplicate()
        self.assertEqual(self.apply("--full-scope", "G5"), 2)


class DigestMismatchMakesTheGateIncomplete(ApplyCase):
    """驗收（#579）：digest 不符 → 該閘門 incomplete，原因寫明；其他閘門不動。plan 的輸出直接交給 apply。"""

    def test_plan_then_apply(self):
        names = ["vibesec-g1-reports", "vibesec-g2-reports", "vibesec-g3-semgrep-reports", "vibesec-g3-iac-reports",
                 "vibesec-g4-reports"]
        listing = {"total_count": 5, "artifacts": [dart(100 + i, n, f"sha256:{D1}") for i, n in enumerate(names)]}
        args = ["plan", "--repo", "o/r", "--run-id", "1", "--out", str(self.d / "plan.json")]
        for n in names:   # G4 的 artifact 不是 g4 job 上傳的那一份（job 傳出的是 D2）
            args += ["--name", n, "--expect-digest", f"{n}={D2 if n == 'vibesec-g4-reports' else D1}"]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = artifact_guard.main(args, env=ENV, transport=FakeTransport([listing]), sleep=lambda s: None)
        self.assertEqual(rc, 0)
        self.assertEqual(self.apply(), 0)
        g4 = self.gate("g4")
        self.assertEqual(g4["status"], "incomplete")
        self.assertIn("digest 不符", g4["status_reason"])
        for g in ("g1", "g2", "g3"):
            self.assertEqual((self.reports / f"{g}-gate.json").read_text(encoding="utf-8"), self.original[g], g)
        self.assertEqual(self.verdict()["G4"]["status"], "incomplete")


class TamperBlocksInEnforce(ApplyCase):
    """#598：同名 artifact 被搶先上傳（剛好一份、digest 核對不過）→ apply 在原因前加 TAMPER_MARK →
    gate_verdict 在 enforce 下不看 incomplete_gate_is_blocking_in_enforce（G4 不在清單），一律 exit 2；
    shadow 的實際退出碼不變、假設判定為 2。重跑單一 job 留下的同名多份照政策清單處理（G4 只報告）。"""

    NAMES = ["vibesec-g1-reports", "vibesec-g2-reports", "vibesec-g3-semgrep-reports", "vibesec-g3-iac-reports",
             "vibesec-g4-reports"]

    def plan_g4(self, *g4_copies, g4_expect=D1):
        listing = [dart(100 + i, n, f"sha256:{D1}") for i, n in enumerate(self.NAMES[:-1])] + list(g4_copies)
        args = ["plan", "--repo", "o/r", "--run-id", "1", "--out", str(self.d / "plan.json")]
        for n in self.NAMES:
            args += ["--name", n, "--expect-digest", f"{n}={g4_expect if n == 'vibesec-g4-reports' else D1}"]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = artifact_guard.main(args, env=ENV, transport=FakeTransport([{"total_count": len(listing),
                                                                               "artifacts": listing}]),
                                     sleep=lambda s: None)
        self.assertEqual(rc, 0)
        self.assertEqual(self.apply(), 0)

    def decide(self, mode):
        """只判定 G4（G1、G2 不放進來，避免佔位的 gate JSON 觸發政策清單；以 --partial 明示，#551）。回傳 (退出碼, 判定 JSON)。"""
        import gate_verdict
        import shutil
        from vibesec_policy import set_mode_line
        out = self.d / f"verdict-{mode}.json"
        repo = pathlib.Path(artifact_guard.__file__).resolve().parent.parent
        set_mode_line(self.policy_root / "vibesec.yaml", f"mode: {mode}")
        shutil.copytree(repo / "schemas", self.policy_root / "schemas", dirs_exist_ok=True)
        with contextlib.redirect_stdout(io.StringIO()):
            rc = gate_verdict.main(["enforce", "--trusted-root", str(self.policy_root),
                                    "--gate", f"G4={self.reports / 'g4-gate.json'}", "--json-out", str(out),
                                    "--partial", "測試只判定 G4（#551）"])
        return rc, json.loads(out.read_text(encoding="utf-8"))

    def test_preempted_upload_blocks_in_enforce_regardless_of_policy_list(self):
        import gate_verdict
        for label, copies, exp in (("digest 不符", [dart(200, "vibesec-g4-reports", f"sha256:{D2}")], D1),
                                   ("job 沒傳出 digest", [dart(200, "vibesec-g4-reports", f"sha256:{D2}")], ""),
                                   ("API 沒列出 digest", [dart(200, "vibesec-g4-reports", None)], D1)):
            with self.subTest(label=label):
                self.plan_g4(*copies, g4_expect=exp)
                g4 = self.gate("g4")
                self.assertEqual(g4["status"], "incomplete")
                self.assertTrue(g4["status_reason"].startswith(gate_verdict.TAMPER_MARK), g4["status_reason"])
                rc, v = self.decide("enforce")
                self.assertEqual((rc, v["exit_code"]), (2, 2), v)
                self.assertTrue(any("artifact 完整性失敗" in b for b in v.get("block", [])) or
                                "artifact 完整性失敗" in (v.get("reason") or ""), v)
                rc, v = self.decide("shadow")
                self.assertEqual(rc, 0)
                self.assertEqual((v.get("hypothetical") or {}).get("exit_code"), 2, v)

    def test_rerun_duplicates_still_follow_the_policy_list(self):
        import gate_verdict
        self.plan_g4(dart(200, "vibesec-g4-reports", f"sha256:{D1}"), dart(201, "vibesec-g4-reports", f"sha256:{D1}"))
        g4 = self.gate("g4")
        self.assertEqual(g4["status"], "incomplete")
        self.assertNotIn(gate_verdict.TAMPER_MARK, g4["status_reason"])
        rc, v = self.decide("enforce")
        self.assertEqual(rc, 0, v)   # G4 不在 incomplete_gate_is_blocking_in_enforce：只報告（與 #598 之前相同）

    def test_tamper_flag_of_the_wrong_type_makes_the_plan_unreadable(self):
        self.write_plan({n: dict(self.OK) for n in self.NAMES[:-1]} |
                        {"vibesec-g4-reports": {"id": None, "count": 1, "reason": "r", "tamper": "yes"}})
        self.assertEqual(self.apply(), 0)
        self.assertIn("形狀不對", self.gate("g4")["status_reason"])


if __name__ == "__main__":
    unittest.main()
