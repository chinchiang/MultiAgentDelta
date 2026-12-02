"""sarif_notifications：哪些工具執行通知代表工具沒有跑完，以及取出的種類、規則、檔案（#456）。
通知文字取自 semgrep 1.179.0 在本 repo CI 的實際輸出（#459、nightly run 46710011137），只截取開頭。"""
import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import sarif_notifications as sn  # noqa: E402

RULE = "__w._temp.semgrep-rules.yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell"
IME_QUOTING_TIMEOUT = (
    f"Internal matching error when running {RULE} on .github/workflows/staging-blackbox.yml:\n"
    " An error occurred while invoking the Semgrep engine. Please help us fix this by creating an issue at "
    "https://github.com/semgrep/semgrep\n\nrule …: 'set +e\ntimeout 1800 npx --yes \"promptfoo@${V}\" redteam run'")


def sarif(*notifications):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep OSS"}}, "results": [],
                                          "invocations": [{"executionSuccessful": True,
                                                           "toolExecutionNotifications": list(notifications)}]}]}


def note(text, level="warning", kind=None):
    n = {"level": level, "message": {"text": text}}
    if kind:
        n["descriptor"] = {"id": kind}
    return n


class IncompleteNotificationsTests(unittest.TestCase):
    def test_internal_matching_error_quoting_timeout_is_not_a_timeout(self):
        got = sn.incomplete_notifications(sarif(note(IME_QUOTING_TIMEOUT, kind="Internal matching error")))
        self.assertEqual(got, [sn.Notification("warning", "Internal matching error", RULE,
                                               ".github/workflows/staging-blackbox.yml")])

    def test_syntax_error_takes_file_without_line_and_rule_from_text(self):
        text = (".github/workflows/staging-blackbox.yml:457:\n When parsing a snippet as Bash for metavariable-pattern "
                f"in rule '{RULE}', `gate` was not parsed")
        got = sn.incomplete_notifications(sarif(note("Syntax error at line " + text, kind="Syntax error")))
        self.assertEqual(got, [sn.Notification("warning", "Syntax error", RULE, ".github/workflows/staging-blackbox.yml")])

    def test_whole_file_yaml_parse_failure_has_file_but_no_rule(self):
        text = ("Other syntax error at line config/promptfoo/tests.yaml:73:\n (approximate error location; error nearby "
                "after) error calling parser: did not find expected hexdecimal number character 0 position 0 returned: 0")
        got = sn.incomplete_notifications(sarif(note(text, kind="Other syntax error")))
        self.assertEqual(got, [sn.Notification("warning", "Other syntax error", "", "config/promptfoo/tests.yaml")])

    def test_warning_and_above_count_note_does_not_missing_level_is_warning(self):
        timeout = f"Timeout when running {RULE} on big.py"
        doc = sarif(note(timeout, level="note"), note(timeout, level="none"), note(timeout, level="error"),
                    {"message": {"text": timeout}})   # SARIF 2.1.0 §3.58.6：notification 的 level 預設是 warning
        self.assertEqual(sn.incomplete_notifications(doc), [sn.Notification("error", "Timeout", RULE, "big.py"),
                                                           sn.Notification("warning", "Timeout", RULE, "big.py")])

    def test_file_falls_back_to_the_notification_locations_when_the_text_has_none(self):
        n = note("Something went wrong")
        n["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": "app/big.py"}}}]
        self.assertEqual(sn.incomplete_notifications(sarif(n)), [sn.Notification("warning", "其他通知", "", "app/big.py")])

    def test_unrecognised_notification_still_counts_and_keeps_its_text(self):
        got = sn.incomplete_notifications(sarif(note("Something new happened\nwith details")))
        self.assertEqual(got, [sn.Notification("warning", "其他通知", "", "")])
        self.assertEqual(got[0].text, "Something new happened\nwith details")

    def test_malformed_notifications_count_as_other_instead_of_being_dropped(self):
        got = sn.incomplete_notifications(sarif("oops", {"level": "warning"}, {"message": "not an object"},
                                                {"level": 3, "message": {"text": None}}))
        self.assertEqual(got, [sn.Notification("warning", "其他通知", "", "")] * 4)


def run_cli(*argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = sn.main(list(argv))
    return rc, buf.getvalue().splitlines()


class ListCliTests(unittest.TestCase):
    """nightly 與 compare_ci（#456 PR 2）讀的格式：每個工具一行表頭，之後每則通知一行，欄位以 tab 分隔。"""

    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp())

    def write(self, name, doc):
        p = self.d / name
        p.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
        return p

    def test_lists_header_then_one_tab_separated_line_per_notification(self):
        p = self.write("s.sarif", sarif(note(IME_QUOTING_TIMEOUT, kind="Internal matching error"),
                                        note("Timeout when running r.x on big.py", level="error")))
        rc, lines = run_cli("list", "--tool", f"semgrep={p}")
        self.assertEqual(rc, 0)
        self.assertEqual(lines, ["工具通知清單\tsemgrep\t2",
                                 f"工具通知\tsemgrep\twarning\tInternal matching error\t{RULE}\t.github/workflows/staging-blackbox.yml",
                                 "工具通知\tsemgrep\terror\tTimeout\tr.x\tbig.py"])

    def test_tabs_and_newlines_inside_a_field_never_break_one_notification_per_line(self):
        p = self.write("s.sarif", sarif(note("weird", kind="Odd\tkind\nsplit")))
        self.assertEqual(run_cli("list", "--tool", f"semgrep={p}"),
                         (0, ["工具通知清單\tsemgrep\t1", "工具通知\tsemgrep\twarning\tOdd kind split\t\t"]))

    def test_zero_notifications_still_prints_the_header(self):
        p = self.write("s.sarif", sarif(note("x", level="note")))
        self.assertEqual(run_cli("list", "--tool", f"semgrep={p}"), (0, ["工具通知清單\tsemgrep\t0"]))

    def test_unreadable_sarif_is_reported_in_the_header_and_exits_2(self):
        for name, doc in (("missing.sarif", None), ("bad.sarif", "{not json"), ("noruns.sarif", {"version": "2.1.0"}),
                          ("emptyruns.sarif", {"version": "2.1.0", "runs": []})):   # 和閘門一致：runs 為空 = 沒有分析
            with self.subTest(name=name):
                p = self.d / name if doc is None else self.write(name, doc)
                rc, lines = run_cli("list", "--tool", f"semgrep={p}")
                self.assertEqual(rc, 2)
                self.assertEqual(len(lines), 1)
                self.assertTrue(lines[0].startswith("工具通知清單\tsemgrep\t無法讀取（"), lines)

    def test_sarif_gate_prints_the_same_list_after_the_gate_line(self):
        p = self.write("semgrep.sarif", sarif(note("Timeout when running r.x on big.py")))
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/sarif_gate.py"), "--gate", "G3",
                            "--tool", f"semgrep={p}", "--out", str(self.d / "g3.json")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("工具通知清單\tsemgrep\t1\n工具通知\tsemgrep\twarning\tTimeout\tr.x\tbig.py", r.stdout)


if __name__ == "__main__":
    unittest.main()
