"""CI 比對工具契約測試（scripts/compare_ci.py）：gh CLI 最低版本檢查（#274）；G3 工具剖析失敗的清單解析與和 nightly 比對（#456）。"""
import contextlib
import io
import json
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import compare_ci as cc  # noqa: E402


def _minimal_api_responder(args: list[str]) -> str:
    path = next(a for a in args if a.startswith("repos/{owner}/{repo}"))
    if m := re.search(r"/pulls/(\d+)$", path):
        return ("a" * 40 if m[1] == "250" else "b" * 40) + "\n"
    if "/check-runs" in path:
        return "\n".join(
            json.dumps({"name": n, "app": "github-actions", "status": "completed", "conclusion": "success"})
            for n in ("VibeSec Summary", "倉庫驗證（validate.py）", "G1 供應鏈與 Slopsquatting")
        )
    if "/status?" in path:
        return ""
    if m := re.search(r"head_sha=(\w)", path):
        run_id = 1 if m[1] == "a" else 2
        return json.dumps({
            "id": run_id,
            "name": "VibeSec PR Gates",
            "path": ".github/workflows/pr-gates.yml",
            "event": "pull_request",
            "status": "completed",
            "created_at": "2026-11-20T09:00:00Z",
        })
    if m := re.search(r"/runs/(\d+)/jobs", path):
        rid = int(m[1])
        if rid == 9:   # nightly：G1 全量與 semgrep 全量（#456）
            return "\n".join(json.dumps(j) for j in ({"id": 9, "name": "G1 全量供應鏈掃描", "status": "completed"},
                                                      {"id": 8, "name": "Semgrep 全量（無 baseline）", "status": "completed"}))
        base_id = 10 * rid
        return "\n".join(
            json.dumps({"id": base_id + i, "name": n, "status": "completed"})
            for i, n in enumerate(("VibeSec Summary", "倉庫驗證（validate.py）", "G1 供應鏈與 Slopsquatting"), 1)
        )
    if "nightly-full.yml" in path:
        return json.dumps({"id": 9, "created_at": "2026-11-20T02:00:00Z", "status": "completed"})
    if m := re.search(r"/jobs/(\d+)/logs", path):
        jid = int(m[1])
        if jid == 9:
            return "2026-11-20T02:01:00Z 已知漏洞（非 KEV，advisory）：10 筆\n"
        if jid == 8:
            return "2026-11-20T02:01:00Z 工具通知清單\tsemgrep\t0\n"
        slot = jid % 10
        if slot == 1:
            return (
                "2026-11-20T09:00:59Z 工具通知清單\tsemgrep\t0\n"
                "2026-11-20T09:01:00Z | 閘門 | 狀態 | blocking | advisory | 說明 |\n"
                "2026-11-20T09:01:01Z |---|---|---|---|---|\n"
                "2026-11-20T09:01:02Z | G1 | `pass` | 0 | 10 |  |\n"
            )
        if slot == 2:
            return "\n".join(
                f"2026-11-20T09:01:0{i}Z 通過 391 項；警告 0；錯誤 0" for i in range(3)
            )
        if slot == 3:
            return (
                "2026-11-20T09:01:00Z G1 slopcheck：無相依清單或規則檔變更，略過。\n"
                "2026-11-20T09:01:01Z 已知漏洞（非 KEV，advisory）：10 筆\n"
                "2026-11-20T09:01:02Z KEV：檢查 20 筆 grype 結果，命中 0 筆\n"
            )
    raise AssertionError(f"未預期的 gh 呼叫：{args}")


def _gh_stub(version_out: str | Exception, calls: list[list[str]]):
    def gh(args: list[str]) -> str:
        calls.append(list(args))
        if args == ["--version"]:
            if isinstance(version_out, Exception):
                raise version_out
            return version_out
        return _minimal_api_responder(args)

    return gh


class CompareCiGhVersionTests(unittest.TestCase):
    def _run_main(self, argv: list[str], gh) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cc.main(argv, gh=gh)
        return rc, out.getvalue(), err.getvalue()

    def test_parse_gh_version_orders_semver_prerelease_build_metadata_and_rejects_invalid(self):
        if not hasattr(cc, "parse_gh_version"):
            self.fail("compare_ci 尚未定義 parse_gh_version")
        v_104 = cc.parse_gh_version(
            "gh version 2.104.0 (2026-11-12)\nhttps://github.com/cli/cli/releases/tag/v2.104.0\n"
        )
        self.assertEqual((v_104.major, v_104.minor, v_104.patch, v_104.is_release), (2, 104, 0, True))
        v_exact = cc.parse_gh_version("gh version 2.97.0 (2026-07-31)\n")
        v_build = cc.parse_gh_version("gh version 2.97.0+dfsg1 (2026-07-31)\n")
        v_rc = cc.parse_gh_version("gh version 2.97.0-rc1 (2026-07-30)\n")
        self.assertEqual(v_exact, v_build, "SemVer 建置中繼資料（+dfsg1）應與正式版等序")
        self.assertLess(v_rc, v_exact, "SemVer 預發佈版（2.97.0-rc1）應低於正式版 2.97.0")
        self.assertEqual(v_rc.raw, "2.97.0-rc1")

        for invalid in (
            "",
            "2.104.0",
            "gh version unknown",
            "git version 2.47.0",
            "wrapper banner\ngh version 2.104.0 (2026-11-12)\n",
        ):
            with self.subTest(raw=invalid):
                with self.assertRaises(cc.InputError):
                    cc.parse_gh_version(invalid)

    def test_old_prerelease_or_unparseable_gh_exits_2_with_upgrade_message_before_any_api_call(self):
        for label, ver_out, expected_token in (
            ("回報案例 2.62.0", "gh version 2.62.0 (2024-11-14)\n", "2.62.0"),
            ("緊鄰門檻下界 2.96.9", "gh version 2.96.9 (2026-07-02)\n", "2.96.9"),
            ("預發佈版 2.97.0-rc1", "gh version 2.97.0-rc1 (2026-07-30)\n", "2.97.0-rc1"),
            ("主版本過舊 1.99.0", "gh version 1.99.0 (2021-08-01)\n", "1.99.0"),
            ("輸出無法判讀", "gh version custom-dev-build\n", "2.97.0"),
            ("首行非 gh version 之多行輸出", "noise\ngh version 2.104.0 (2026-11-12)\n", "noise"),
        ):
            with self.subTest(case=label):
                calls: list[list[str]] = []
                rc, out, _err = self._run_main(["250", "--baseline", "249"], _gh_stub(ver_out, calls))
                self.assertEqual(rc, 2, f"{label}：out={out!r}")
                self.assertEqual(calls, [["--version"]], f"{label}：只查 --version，不得發出任何 gh api 請求")
                self.assertIn("無法比對：", out)
                self.assertIn(expected_token, out)
                self.assertIn("2.97.0", out)
                self.assertIn("升級", out)

    def test_missing_gh_binary_exits_2_and_bad_cli_args_still_exit_4_without_calling_gh(self):
        calls: list[list[str]] = []
        missing = cc.InputError("無法執行 gh：FileNotFoundError: [Errno 2] No such file or directory: 'gh'")
        rc, out, _err = self._run_main(["250", "--baseline", "249"], _gh_stub(missing, calls))
        self.assertEqual(rc, 2)
        self.assertIn("無法比對：", out)
        self.assertEqual(calls, [["--version"]])

        bad_calls: list[list[str]] = []
        rc_bad, _out, _err = self._run_main(["250"], _gh_stub("gh version 2.104.0\n", bad_calls))
        self.assertEqual(rc_bad, 4)
        self.assertEqual(bad_calls, [], "用法錯誤時不應呼叫 gh")

    def test_minimum_build_metadata_and_newer_gh_versions_check_version_first_and_proceed(self):
        for ver in ("2.97.0", "2.97.0+dfsg1", "2.98.0-rc1", "2.104.0", "3.0.0"):
            with self.subTest(version=ver):
                calls: list[list[str]] = []
                rc, out, _err = self._run_main(
                    ["250", "--baseline", "249"],
                    _gh_stub(f"gh version {ver} (2026-11-12)\n", calls),
                )
                self.assertEqual(rc, 0, out)
                self.assertEqual(calls[0], ["--version"], "啟動時應先檢查 gh --version")
                self.assertGreater(len(calls), 1)
                self.assertIn("## 結論", out)




TAB = "\t"
RULE = "__w._temp.semgrep-rules.yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell"
SHORT = "yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell"


def note_lines(tool="semgrep", rows=(), count=None):
    """sarif_notifications 的清單格式（工具通知清單／工具通知，tab 分隔）；和 selftest 共用 cc._fx_notes。"""
    return cc._fx_notes(tool, rows, count)


class ParseToolNotificationsTests(unittest.TestCase):
    """#456 PR 2：從 job log 讀出工具通知清單（PR 的 summary job、nightly 的 semgrep 全量 job）。"""

    def parse(self, text, tool="semgrep"):
        return cc.parse_tool_notifications(text, tool)

    def test_rows_are_counted_by_kind_rule_file_and_rule_prefix_is_removed(self):
        rows = [("Internal matching error", RULE, ".github/workflows/pr-gates.yml")] * 2 + \
               [("Other syntax error", "", "docs/threat-model.yaml")]
        log = cc._fx_log("##[group]Run sarif_gate", *note_lines("gitleaks"), *note_lines(rows=rows), *note_lines("checkov"))
        got = self.parse(log)
        self.assertEqual(dict(got), {("Internal matching error", SHORT, ".github/workflows/pr-gates.yml"): 2,
                                     ("Other syntax error", "", "docs/threat-model.yaml"): 1})

    def test_custom_rule_config_path_prefix_is_removed(self):
        """PR 以 _trusted/config/semgrep/…、nightly 以 config/semgrep/… 傳自訂規則：兩邊的規則 ID 要對得上（code review）。"""
        pr = self.parse(cc._fx_log(*note_lines(rows=[("Syntax error", "_trusted.config.semgrep.vibesec.g3.x", "a.yml")])))
        nightly = self.parse(cc._fx_log(*note_lines(rows=[("Syntax error", "config.semgrep.vibesec.g3.x", "a.yml")])))
        self.assertEqual(pr, nightly)
        self.assertEqual(list(pr), [("Syntax error", "vibesec.g3.x", "a.yml")])

    def test_zero_notifications_is_an_empty_list(self):
        self.assertEqual(dict(self.parse(cc._fx_log(*note_lines()))), {})

    def test_unreadable_missing_duplicated_or_miscounted_list_raises(self):
        bad = {
            "無法讀取": cc._fx_log(TAB.join(("工具通知清單", "semgrep", "無法讀取（SARIF 不存在）"))),
            "缺表頭": cc._fx_log(*note_lines("gitleaks")),
            "表頭兩次": cc._fx_log(*note_lines(), *note_lines()),
            "則數不符": cc._fx_log(*note_lines(rows=[("Syntax error", RULE, "a.yml")], count=2)),
            "欄位不足": cc._fx_log(TAB.join(("工具通知清單", "semgrep", "1")), TAB.join(("工具通知", "semgrep", "warning"))),
        }
        for label, log in bad.items():
            with self.subTest(label=label):
                try:
                    self.parse(log)
                except cc.InputError:
                    continue
                except Exception as e:   # 紅燈要是 FAIL：讀不到要是 InputError（exit 2），不能崩潰
                    self.fail(f"應丟出 InputError，得到 {type(e).__name__}：{e}")
                self.fail("應丟出 InputError，結果沒有例外")


PR_GATES_ROWS = [("Internal matching error", RULE, ".github/workflows/pr-gates.yml")] * 4 + \
                [("Syntax error", RULE, ".github/workflows/pr-gates.yml")]
CTRL = "；ASVS5-V1.2 未實測（負責工具未完成：semgrep）；ASVS5-V1.1 未實測（負責工具未完成：semgrep）"


def g3_incomplete(n=5, parse=None, extra=""):
    """sarif_gate 對 semgrep 工具通知寫的 G3 列（status_reason 的格式照 #483 的實際輸出）。"""
    body = "Internal matching error 4：.github/workflows/pr-gates.yml；Syntax error 1：.github/workflows/pr-gates.yml"
    return (f"`incomplete` | 0 | 0 | semgrep：semgrep.sarif 回報工具執行未成功：{n} 則工具執行通知（{body}）；"
            f"其中 {n if parse is None else parse} 則是工具剖析失敗{CTRL}{extra} ")


class CompareG3ParseFailuresTests(unittest.TestCase):
    """#456 PR 2：G3 的工具剖析失敗和 main nightly 的全量清單比對（多重集合）。"""

    def run_compare(self, pr_g3=None, pr_rows=(), base_g3=None, base_rows=(), nightly_rows=PR_GATES_ROWS * 1, nightly=None):
        pr = cc._fx_side(250, summary=cc._fx_summary(g3=pr_g3, notes=pr_rows) if pr_g3 else cc._fx_summary(notes=pr_rows))
        base = cc._fx_side(249, summary=cc._fx_summary(g3=base_g3, notes=base_rows) if base_g3 else cc._fx_summary(notes=base_rows))
        n = nightly if nightly is not None else cc._fx_nightly(notes=nightly_rows)
        return cc.compare(pr, base, n)

    def test_g3_row_explained_by_notifications_in_nightly_is_expected(self):
        rep = self.run_compare(pr_g3=g3_incomplete(), pr_rows=PR_GATES_ROWS)
        self.assertFalse([x for x in rep.unexplained if "G3" in x], rep.unexplained)
        self.assertTrue(any("G3" in x and "nightly" in x for x in rep.expected), rep.expected)

    def test_one_more_notification_than_nightly_is_unexplained_and_listed(self):
        rows = PR_GATES_ROWS + [("Internal matching error", RULE, ".github/workflows/pr-gates.yml")]
        rep = self.run_compare(pr_g3=g3_incomplete(n=6), pr_rows=rows)
        listed = [x for x in rep.unexplained if "不在 nightly 裡" in x]
        self.assertEqual(len(listed), 1, rep.unexplained)
        self.assertIn("5", listed[0])   # nightly 有 4 則、PR 有 5 則：寫出兩邊的則數
        self.assertTrue(any(x.startswith("閘門 G3 的列不同") for x in rep.unexplained), rep.unexplained)

    def test_notification_not_in_nightly_at_all_is_unexplained(self):
        rows = PR_GATES_ROWS + [("Other syntax error", "", "config/new.yaml")]
        rep = self.run_compare(pr_g3=g3_incomplete(n=6), pr_rows=rows)
        self.assertTrue(any("config/new.yaml" in x for x in rep.unexplained), rep.unexplained)

    def test_base_notification_not_in_nightly_keeps_the_row_unexplained(self):
        """G3 列的差異要兩邊都由 nightly 裡的工具剖析失敗解釋：基準有一則不在 nightly 裡 → 需要說明。"""
        base_rows = [("Other syntax error", "", "config/gone.yaml")]
        rep = self.run_compare(pr_g3=g3_incomplete(), pr_rows=PR_GATES_ROWS,
                               base_g3=g3_incomplete(n=1).replace("4：", "0：", 1), base_rows=base_rows)
        self.assertTrue(any(x.startswith("閘門 G3 的列不同") for x in rep.unexplained), rep.unexplained)

    def test_timeout_or_other_reasons_in_the_row_stay_unexplained(self):
        for label, row in (("有不是剖析失敗的通知（Timeout）", g3_incomplete(parse=4)),
                           ("說明有其他原因", g3_incomplete(extra="；checkov：results_sarif.sarif 不存在")),
                           ("blocking 不同", g3_incomplete().replace("`incomplete` | 0 |", "`incomplete` | 1 |"))):
            with self.subTest(label=label):
                rep = self.run_compare(pr_g3=row, pr_rows=PR_GATES_ROWS)
                self.assertTrue(any(x.startswith("閘門 G3 的列不同") for x in rep.unexplained), rep.unexplained)

    def test_row_count_must_match_the_list(self):
        rep = self.run_compare(pr_g3=g3_incomplete(n=5), pr_rows=PR_GATES_ROWS[:4])
        self.assertTrue(any(x.startswith("閘門 G3 的列不同") for x in rep.unexplained), rep.unexplained)

    def test_unreadable_nightly_or_pr_list_raises(self):
        broken = dict(cc._fx_nightly(), semgrep_log=cc._fx_log("沒有清單"))
        with self.assertRaises(cc.InputError):
            self.run_compare(pr_g3=g3_incomplete(), pr_rows=PR_GATES_ROWS, nightly=broken)
        pr = cc._fx_side(250, summary=cc._fx_log("| G3 | `pass` | 0 | 0 |  |"))
        with self.assertRaises(cc.InputError):
            cc.compare(pr, cc._fx_side(249), cc._fx_nightly())

    def test_notification_without_a_file_is_never_expected(self):
        """沒有檔案的通知（其他通知、沒有 location）不能靠 nightly 裡另一則沒有檔案的通知配對成預期內（code review）。"""
        rows = [("其他通知", "", "")]
        row = g3_incomplete(n=1, parse=0)
        rep = self.run_compare(pr_g3=row, pr_rows=rows, nightly_rows=PR_GATES_ROWS + rows)
        self.assertTrue(any("不在 nightly 裡" in x or "沒有檔案" in x for x in rep.unexplained), rep.unexplained)
        self.assertFalse([x for x in rep.expected if "G3" in x], rep.expected)

    def test_unreadable_base_list_reason_is_printed(self):
        base = cc._fx_side(249, summary=cc._fx_log("| G3 | `pass` | 0 | 0 |  |"))
        pr = cc._fx_side(250, summary=cc._fx_summary(g3=g3_incomplete(), notes=PR_GATES_ROWS))
        rep = cc.compare(pr, base, cc._fx_nightly(notes=PR_GATES_ROWS))
        self.assertTrue(any("#249" in ln and "讀不到" in ln for ln in rep.lines), rep.lines)
        self.assertTrue(any(x.startswith("閘門 G3 的列不同") for x in rep.unexplained), rep.unexplained)

    G3_CLAUSE = "；G3 incomplete 依政策只報告（不在 incomplete\\_gate\\_is\\_blocking\\_in\\_enforce）"
    HYPO = "**假設為 enforce**：exit 0（沒有 blocking 發現{g3}；G4 incomplete 依政策只報告（不在 incomplete\\_gate\\_is\\_blocking\\_in\\_enforce））"

    def hypo_compare(self, base_hypo, pr_hypo, base_rows=PR_GATES_ROWS, nightly_rows=PR_GATES_ROWS):
        pr = cc._fx_side(250, summary=cc._fx_summary(hypo=pr_hypo))
        base = cc._fx_side(249, summary=cc._fx_summary(g3=g3_incomplete(n=len(base_rows)), notes=base_rows, hypo=base_hypo))
        return cc.compare(pr, base, cc._fx_nightly(notes=nightly_rows))

    def test_hypothetical_differing_only_by_the_explained_g3_clause_is_expected(self):
        """#484 的實例：G3 從 incomplete 變成 pass，假設判定只少了 G3 那一句 → 和 G3 列是同一件事（code review 後補上）。"""
        rep = self.hypo_compare(self.HYPO.format(g3=self.G3_CLAUSE), self.HYPO.format(g3=""))
        self.assertFalse([x for x in rep.unexplained if "假設判定" in x], rep.unexplained)
        self.assertTrue(any("假設判定" in x and "G3" in x for x in rep.expected), rep.expected)

    def test_hypothetical_with_another_difference_stays_unexplained(self):
        pr_hypo = self.HYPO.format(g3="").replace("exit 0（", "exit 2（")
        rep = self.hypo_compare(self.HYPO.format(g3=self.G3_CLAUSE), pr_hypo)
        self.assertTrue(any(x.startswith("假設判定不同") for x in rep.unexplained), rep.unexplained)

    def test_hypothetical_g3_clause_is_not_excused_when_the_g3_row_is_not_explained(self):
        extra = PR_GATES_ROWS + [("Other syntax error", "", "config/new.yaml")]   # 基準的清單超出 nightly
        rep = self.hypo_compare(self.HYPO.format(g3=self.G3_CLAUSE), self.HYPO.format(g3=""), base_rows=extra)
        self.assertTrue(any(x.startswith("假設判定不同") for x in rep.unexplained), rep.unexplained)

    def test_identical_rows_without_notifications_add_nothing(self):
        rep = self.run_compare()
        self.assertFalse([x for x in rep.unexplained + rep.expected if "G3" in x], (rep.unexplained, rep.expected))


if __name__ == "__main__":
    unittest.main()
