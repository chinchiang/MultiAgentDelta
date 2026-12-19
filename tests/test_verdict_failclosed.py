"""判定核心的 fail-closed 防線（#583）：以下每一項都要產生端先有 bug、或政策檔寫錯才會發生；判定不能因此變成通過
（AGENTS.md 規則 2，#491：fail-closed 不靠產生端沒有 bug）。

  (a) finalize 對理由文字的去重只影響顯示，不影響判定
  (b) G2、G3 的必要控制缺席 → 視同未實測
  (c) blocking-policy.yaml 載入時以 schemas/blocking-policy.schema.json 驗證，不符 → 政策讀不到
  (d) gate_verdict 未預期的例外 → exit 2；--gate 的閘門 ID 要驗證；例外的 path_glob 不是字串不得讓 classify 崩潰
"""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import gate_verdict  # noqa: E402
import sarif_gate  # noqa: E402
import vibesec_policy  # noqa: E402
from vibesec_policy import POLICY_UNREADABLE, Policy, load_policy, mode_policy_root, tree_copy  # noqa: E402

SHA = "0" * 40
POLICY_FILE = "config/policy/blocking-policy.yaml"


def gate_json(gate: str, **over) -> dict:
    """符合 gate-result schema、所有必要控制都 pass 的閘門結果。"""
    controls = list(sarif_gate.GATE_CONTROLS.get(gate, {})) or list(gate_verdict.REQUIRED_CONTROLS.get(gate, ()))
    g = {"gate": gate, "status": "pass", "status_reason": None, "mode": "enforce", "scope": "diff", "commit": SHA,
         "started_at": "2026-12-14T00:00:00+00:00", "finished_at": "2026-12-14T00:00:01+00:00",
         "tools": [{"name": "t", "state": "ran"}], "findings_count": {"blocking": 0, "advisory": 0},
         "coverage": [{"control_id": c, "state": "pass", "reason": None} for c in controls]}
    g.update(over)
    return g


def untested(control: str, reason=None) -> dict:
    return {"control_id": control, "state": "untested", "reason": reason}


class EnforceCliCase(unittest.TestCase):
    """以受信任樹副本（mode: enforce）經命令列的 main() 判定；回傳 (退出碼, --json-out 的內容或 None, stderr)。"""

    def setUp(self):
        self.tree = self.enterContext(tree_copy("mode: enforce"))
        self.dir = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))

    def write(self, name: str, gate: dict) -> pathlib.Path:
        p = self.dir / name
        p.write_text(json.dumps(gate), encoding="utf-8")
        return p

    def enforce(self, *specs: str, extra=()):
        out = self.dir / "verdict.json"
        out.unlink(missing_ok=True)
        err = io.StringIO()
        argv = ["enforce", "--trusted-root", str(self.tree), "--json-out", str(out), *extra]
        for s in specs:
            argv += ["--gate", s]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            try:
                rc = gate_verdict.main(argv)
            except SystemExit as e:
                rc = e.code
        return rc, (json.loads(out.read_text(encoding="utf-8")) if out.exists() else None), err.getvalue()


class FinalizeDedupeTest(EnforceCliCase):
    """(a) 自報 pass、coverage 有 untested：不管 status_reason 剛好寫了什麼，都不得回 pass。"""

    def test_reason_text_matching_an_untested_control_does_not_hide_it(self):
        for label, reason in (("理由與未實測的文字完全相同", "ASVS5-V13.3 未實測"), ("理由包含未實測的文字", "備註：ASVS5-V13.3 未實測，稍後補"),
                              ("理由為 null（對照組）", None)):
            with self.subTest(label):
                g = gate_json("G2", status_reason=reason, coverage=[untested("ASVS5-V13.3")])
                f = gate_verdict.finalize(g)
                self.assertEqual(f["status"], "incomplete")
                self.assertIn("ASVS5-V13.3 未實測", f["status_reason"] or "")
                self.assertFalse(gate_verdict.is_clean(g))

    def test_dedupe_still_applies_to_the_text(self):
        """去重仍然作用在顯示文字：已寫在理由裡的那一句不重複附上。"""
        f = gate_verdict.finalize(gate_json("G2", status_reason="ASVS5-V13.3 未實測", coverage=[untested("ASVS5-V13.3")]))
        self.assertEqual((f["status_reason"] or "").count("ASVS5-V13.3 未實測"), 1)

    def test_enforce_exit_code_is_2_either_way(self):
        for reason in ("ASVS5-V13.3 未實測", None):
            with self.subTest(reason=reason):
                p = self.write("g2.json", gate_json("G2", status_reason=reason, coverage=[untested("ASVS5-V13.3")]))
                rc, verdict, _ = self.enforce(f"G2={p}")
                self.assertEqual(rc, 2)
                self.assertEqual(verdict["gates"][0]["status"], "incomplete")


class RequiredControlsTest(EnforceCliCase):
    """(b) G2、G3 的必要控制（sarif_gate.GATE_CONTROLS）缺席 → 視同未實測。"""

    def test_required_controls_match_sarif_gate(self):
        for gate, controls in sarif_gate.GATE_CONTROLS.items():
            with self.subTest(gate):
                self.assertEqual(sorted(gate_verdict.REQUIRED_CONTROLS.get(gate, ())), sorted(controls))

    def test_empty_g2_self_reporting_pass_is_incomplete_and_blocks_in_enforce(self):
        g = gate_json("G2", coverage=[], tools=[])
        f = gate_verdict.finalize(g)
        self.assertEqual(f["status"], "incomplete")
        self.assertIn("ASVS5-V13.3 缺席", f["status_reason"] or "")
        rc, verdict, _ = self.enforce(f"G2={self.write('g2.json', g)}")
        self.assertEqual(rc, 2)   # G2 在 incomplete_gate_is_blocking_in_enforce
        self.assertEqual(verdict["gates"][0]["status"], "incomplete")

    def test_g3_missing_one_control_is_incomplete(self):
        g = gate_json("G3")
        g["coverage"] = [c for c in g["coverage"] if c["control_id"] != "ASVS5-V13.2"]
        f = gate_verdict.finalize(g)
        self.assertEqual(f["status"], "incomplete")
        self.assertIn("ASVS5-V13.2 缺席", f["status_reason"] or "")
        self.assertNotIn("ASVS5-V1.2 缺席", f["status_reason"] or "")

    def test_complete_g2_and_g3_still_pass(self):
        for gate in ("G2", "G3"):
            with self.subTest(gate):
                self.assertEqual(gate_verdict.finalize(gate_json(gate))["status"], "pass")
        rc, _, _ = self.enforce(f"G2={self.write('g2.json', gate_json('G2'))}", f"G3={self.write('g3.json', gate_json('G3'))}",
                                f"G1={self.write('g1.json', gate_json('G1'))}")
        self.assertEqual(rc, 0)

    def test_fail_and_not_applicable_keep_their_status(self):
        self.assertEqual(gate_verdict.finalize(gate_json("G2", status="fail", coverage=[],
                                                         findings_count={"blocking": 1, "advisory": 0}))["status"], "fail")
        self.assertEqual(gate_verdict.finalize(gate_json("G3", status="not_applicable", status_reason="不適用",
                                                         coverage=[]))["status"], "not_applicable")

    def test_not_applicable_with_unfinished_work_is_incomplete(self):
        """#567：自報不適用，卻有待併入、未實測的控制或沒跑完的工具 → incomplete（以前 finalize 一律放行 not_applicable）。
        必要控制缺席不在此列（上一則：停用的閘門沒有 coverage）。"""
        na = dict(status="not_applicable", status_reason="不適用", coverage=[])
        for desc, extra in (("待併入", {"coverage": [{"control_id": "ASVS5-V1.2", "state": "pending", "reason": None}]}),
                            ("未實測", {"coverage": [{"control_id": "ASVS5-V1.2", "state": "untested", "reason": None}]}),
                            ("工具逾時", {"tools": [{"name": "semgrep", "state": "timeout"}]})):
            with self.subTest(desc):
                g = gate_json("G3", **{**na, **extra})
                self.assertEqual(gate_verdict.finalize(g)["status"], "incomplete")
                self.assertFalse(gate_verdict.is_clean(g))


class PolicySchemaTest(unittest.TestCase):
    """(c) 政策檔寫錯 → 載入失敗（政策讀不到，閘門 incomplete），不是悄悄變成 advisory。"""

    def setUp(self):
        self.root = self.enterContext(mode_policy_root("mode: enforce"))
        self.path = self.root / POLICY_FILE
        self.doc = yaml.safe_load(self.path.read_text(encoding="utf-8"))

    def load(self, doc):
        self.path.write_text(yaml.safe_dump(doc, allow_unicode=True) if not isinstance(doc, str) else doc, encoding="utf-8")
        return load_policy(self.root, project_root=None)

    def rename(self, old: str, new: str) -> dict:
        return {(new if k == old else k): v for k, v in self.doc.items()}

    def test_the_real_policy_file_passes(self):
        policy, problem = load_policy(ROOT, project_root=None)
        self.assertIsNone(problem)
        self.assertEqual(policy.tier("vibesec.g1.kev-hit"), "blocking")
        self.assertEqual(vibesec_policy.schema_problems(yaml.safe_load((ROOT / POLICY_FILE).read_text(encoding="utf-8"))), [])

    def test_unmodified_copy_loads(self):
        policy, problem = self.load(self.doc)
        self.assertIsNone(problem)
        self.assertEqual(policy.incomplete_blocking_gates, ["G1", "G2"])

    def assert_unreadable(self, doc, *mentions: str):
        policy, problem = self.load(doc)
        self.assertIsNone(policy, "政策檔不符 schema 卻載入成功")
        self.assertTrue((problem or "").startswith(POLICY_UNREADABLE), problem)
        for m in mentions:
            self.assertIn(m, problem)

    def test_blocking_written_as_a_list_of_strings(self):
        self.assert_unreadable({**self.doc, "blocking": [r["rule_id"] for r in self.doc["blocking"]]}, "blocking")

    def test_blocking_entry_with_a_misspelled_rule_id_key(self):
        bad = [{"rule-id": r["rule_id"], "why": r["why"]} for r in self.doc["blocking"]]
        self.assert_unreadable({**self.doc, "blocking": bad}, "rule_id")

    def test_misspelled_top_level_keys(self):
        for old, new in (("blocking", "blokcing"), ("incomplete_gate_is_blocking_in_enforce", "incomplete_gates_is_blocking_in_enforce"),
                         ("tier_overrides", "tier_override"), ("exceptions", "exception"), ("default_tier", "default-tier")):
            with self.subTest(new):
                self.assert_unreadable(self.rename(old, new), new)

    def test_promote_to_blocking_written_as_a_scalar(self):
        ov = {**self.doc["tier_overrides"], "L3": {**self.doc["tier_overrides"]["L3"], "promote_to_blocking": "vibesec.g4.missing-owner-filter"}}
        self.assert_unreadable({**self.doc, "tier_overrides": ov}, "promote_to_blocking")

    def test_misspelled_override_key(self):
        ov = {**self.doc["tier_overrides"], "L3": {"promote_to_blokcing": ["vibesec.g4.missing-owner-filter"]}}
        self.assert_unreadable({**self.doc, "tier_overrides": ov}, "promote_to_blokcing")

    def test_other_wrong_shapes(self):
        for label, doc in (("空檔", ""), ("最上層是清單", "- a\n"), ("default_tier 不合法", {**self.doc, "default_tier": "block"}),
                           ("incomplete 清單是字串", {**self.doc, "incomplete_gate_is_blocking_in_enforce": "G1"}),
                           ("advisory 是對映", {**self.doc, "advisory": {"rule_id": "x"}}),
                           ("exceptions 是對映", {**self.doc, "exceptions": {"rule_id": "x"}}),
                           ("缺 blocking", {k: v for k, v in self.doc.items() if k != "blocking"}),
                           ("缺 incomplete 清單", {k: v for k, v in self.doc.items() if k != "incomplete_gate_is_blocking_in_enforce"})):
            with self.subTest(label):
                self.assert_unreadable(doc)

    def test_missing_or_unusable_schema_is_unreadable(self):
        with mock.patch.object(vibesec_policy, "POLICY_SCHEMA", self.root / "schemas/none.schema.json"):
            self.assert_unreadable(self.doc, "schema")
        for label, body in (("壞 JSON", "{"), ("不支援的關鍵字", json.dumps({"type": "object", "patternProperties": {}})),
                            ("解析不了的 $ref", json.dumps({"$ref": "#/$defs/none"})), ("不支援的 type", json.dumps({"type": "tuple"}))):
            with self.subTest(label):
                bad = self.root / "bad.schema.json"
                bad.write_text(body, encoding="utf-8")
                with mock.patch.object(vibesec_policy, "POLICY_SCHEMA", bad):
                    self.assert_unreadable(self.doc, "schema")

    def test_validation_does_not_need_the_jsonschema_package(self):
        """CI 的 G4 靜態步驟在安裝 jsonschema 之前載入政策：驗證只用標準函式庫，缺 jsonschema 時照樣載入、照樣拒絕。"""
        with mock.patch.dict(sys.modules, {"jsonschema": None}):   # 模擬 jsonschema 未安裝
            policy, problem = self.load(self.doc)
            self.assertIsNone(problem)
            self.assertEqual(policy.tier("vibesec.g1.kev-hit"), "blocking")
            self.assert_unreadable(self.rename("blocking", "blokcing"), "blokcing")

    def test_builtin_validator_agrees_with_jsonschema(self):
        """schema_problems 是標準函式庫寫的子集驗證器：每一種情境的「合不合格」要和 jsonschema 相同，schema 本身也要合法。"""
        from jsonschema import Draft202012Validator
        schema = json.loads(vibesec_policy.POLICY_SCHEMA.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        reference = Draft202012Validator(schema)
        d, ov = self.doc, self.doc["tier_overrides"]
        cases = {
            "原樣": d, "空物件": {}, "null": None, "清單": [], "字串": "x",
            "只有必填鍵": {"default_tier": "advisory", "incomplete_gate_is_blocking_in_enforce": [], "blocking": []},
            "version 是字串": {**d, "version": "1"}, "version 是布林": {**d, "version": True}, "version 為 0": {**d, "version": 0},
            "default_tier 不合法": {**d, "default_tier": "block"}, "default_tier 是清單": {**d, "default_tier": ["advisory"]},
            "閘門重複": {**d, "incomplete_gate_is_blocking_in_enforce": ["G1", "G1"]},
            "閘門小寫": {**d, "incomplete_gate_is_blocking_in_enforce": ["g1"]},
            "閘門是字串": {**d, "incomplete_gate_is_blocking_in_enforce": "G1"},
            "blocking 是字串清單": {**d, "blocking": ["a"]}, "blocking 缺 rule_id": {**d, "blocking": [{"why": "x"}]},
            "blocking 的 rule_id 是空字串": {**d, "blocking": [{"rule_id": ""}]}, "blocking 的 why 是數字": {**d, "blocking": [{"rule_id": "a", "why": 1}]},
            "blocking 的項目多一個鍵": {**d, "blocking": [{"rule_id": "a", "since": "2026"}]},
            "advisory 是 null": {**d, "advisory": None}, "多一個最上層的鍵": {**d, "blokcing": []},
            "tier_overrides 有 L9": {**d, "tier_overrides": {**ov, "L9": {}}}, "tier_overrides 是清單": {**d, "tier_overrides": []},
            "override 多一個鍵": {**d, "tier_overrides": {"L3": {"promote": []}}},
            "promote 是純量": {**d, "tier_overrides": {"L3": {"promote_to_blocking": "a"}}},
            "promote 有數字": {**d, "tier_overrides": {"L3": {"promote_to_blocking": [1]}}},
            "applies_only_to_gates 有 G7": {**d, "tier_overrides": {"L1": {"applies_only_to_gates": ["G7"]}}},
            "exceptions 是對映": {**d, "exceptions": {}}, "exceptions 的項目形狀不拘": {**d, "exceptions": ["x", {"rule_id": 1}]},
        }
        for label, doc in cases.items():
            with self.subTest(label):
                self.assertEqual(vibesec_policy.schema_problems(doc) == [], reference.is_valid(doc))

    def test_gate_is_incomplete_when_the_policy_does_not_match_the_schema(self):
        """接到閘門：政策不符 schema → G2 incomplete、控制 untested，不分類任何發現（和壞 YAML 同一條路）。"""
        self.path.write_text(yaml.safe_dump(self.rename("blocking", "blokcing"), allow_unicode=True), encoding="utf-8")
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "g2.json"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = sarif_gate.main(["--gate", "G2", "--out", str(out)], policy_root=self.root)
            g = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual((rc, g["status"], {c["state"] for c in g["coverage"]}), (0, "incomplete", {"untested"}))
        self.assertIn("blokcing", g["status_reason"])


class PolicySchemaEnforceTest(EnforceCliCase):
    def test_enforce_exits_2_when_the_trusted_policy_does_not_match_the_schema(self):
        """阻擋判定：受信任樹的政策把 blocking 寫成字串清單 → 政策讀不到 → exit 2（不是照樣判定成沒有 blocking）。"""
        path = self.tree / POLICY_FILE
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        path.write_text(yaml.safe_dump({**doc, "blocking": [r["rule_id"] for r in doc["blocking"]]}, allow_unicode=True), encoding="utf-8")
        rc, verdict, _ = self.enforce(f"G3={self.write('g3.json', gate_json('G3'))}")
        self.assertEqual(rc, 2)
        self.assertTrue(any(POLICY_UNREADABLE in e for e in verdict["errors"]), verdict["errors"])


class UnexpectedErrorTest(EnforceCliCase):
    """(d) 未預期的例外 → exit 2（無法判定）。workflow 把 exit 1 解讀為「有 blocking 發現」。"""

    def test_exception_inside_the_verdict_is_exit_2(self):
        p = self.write("g3.json", gate_json("G3"))
        with mock.patch.object(gate_verdict, "enforce", side_effect=RuntimeError("boom")):
            rc, verdict, err = self.enforce(f"G3={p}")
        self.assertEqual(rc, 2)
        self.assertIsNone(verdict)
        self.assertIn("RuntimeError", err)
        self.assertIn("無法判定", err)

    def test_unwritable_output_from_the_command_line_is_exit_2(self):
        """真正的命令列（python3 -I，和 workflow 相同）：--markdown-out 指到不存在的目錄 → 以前是 traceback、exit 1。"""
        p = self.write("g3.json", gate_json("G3"))
        r = subprocess.run([sys.executable, "-X", "utf8", "-I", str(self.tree / "scripts/gate_verdict.py"), "enforce", "--trusted-root", str(self.tree),
                            "--gate", f"G3={p}", "--markdown-out", str(self.dir / "no-such-dir/summary.md")],
                           capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(r.returncode, 2, r.stderr[-400:])
        self.assertIn("無法判定", r.stderr)

    def test_blackbox_unexpected_error_is_exit_2(self):
        p = self.write("g5.json", gate_json("G5"))
        with mock.patch.object(gate_verdict, "blackbox_health", side_effect=RuntimeError("boom")), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = gate_verdict.main(["blackbox", "--trusted-root", str(self.tree), "--gate", f"G5={p}"])
        self.assertEqual(rc, 2)


class PolicyGatesNotPassedTest(EnforceCliCase):
    """#551：政策（incomplete_gate_is_blocking_in_enforce，G1、G2）列出、卻沒以 --gate 傳入的閘門視為缺席；
    只判定部分閘門的呼叫端以 --partial 明示。"""

    def test_policy_gates_not_passed_are_absent(self):
        """以前 enforce 下只傳 G3（pass）→ exit 0，政策列出的 G1、G2 根本沒被看。"""
        rc, verdict, _ = self.enforce(f"G3={self.write('g3.json', gate_json('G3'))}")
        self.assertEqual(rc, 2)
        self.assertEqual({r["gate"]: r["status"] for r in verdict["gates"]},
                         {"G3": "pass", "G1": "incomplete", "G2": "incomplete"})
        self.assertIn("G1 missing", verdict["reason"])

    def test_partial_judges_only_the_gates_passed_and_says_so(self):
        rc, verdict, _ = self.enforce(f"G3={self.write('g3.json', gate_json('G3'))}", extra=("--partial", "nightly G3 全量"))
        self.assertEqual(rc, 0)
        self.assertEqual([r["gate"] for r in verdict["gates"]], ["G3"])
        self.assertTrue(any("G1、G2 不在本次範圍" in n and "nightly G3 全量" in n for n in verdict["notes"]), verdict["notes"])

    def test_partial_needs_a_reason(self):
        rc, _, _ = self.enforce(f"G3={self.write('g3.json', gate_json('G3'))}", extra=("--partial", "  "))
        self.assertEqual(rc, 2)

    def test_abbreviated_partial_is_a_usage_error(self):
        """argparse 預設接受縮寫：--part 會被當成 --partial，繞過 pr-gates 對 --partial 的字面檢查。"""
        for flag in ("--part", "--parti"):
            with self.subTest(flag=flag):
                rc, verdict, err = self.enforce(f"G3={self.write('g3.json', gate_json('G3'))}", extra=(flag, "繞過"))
                self.assertEqual(rc, 2)
                self.assertIsNone(verdict)
                self.assertIn(flag, err)

    def test_self_reported_pass_with_blocking_is_fail(self):
        """自報 pass 卻有 blocking 計數：以前 is_clean 當成乾淨（nightly、外部目標通知漏報）。"""
        g = gate_json("G3", findings_count={"blocking": 1, "advisory": 0})
        self.assertEqual(gate_verdict.finalize(g)["status"], "fail")
        self.assertFalse(gate_verdict.is_clean(g))
        self.assertEqual(gate_verdict.blackbox_health({"G5": {**g, "gate": "G5"}}, lab=False, required_tools=None),
                         ["G5 為 `fail`（blocking 1）"])

    def test_lab_without_readable_settings_is_unhealthy(self):
        p = self.write("g6.json", gate_json("G6"))
        empty = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        out = self.dir / "gh.txt"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = gate_verdict.main(["blackbox", "--trusted-root", str(empty), "--gate", f"G6={p}", "--lab",
                                    "--github-output", str(out)])
        self.assertEqual(rc, 0)
        problems = json.loads(out.read_text(encoding="utf-8").strip().split("=", 1)[1])
        self.assertTrue(any("受信任設定讀不到" in x for x in problems), problems)


class GateIdTest(EnforceCliCase):
    """(d) --gate 的閘門 ID：小寫正規化後照常判定；不合法或重複 → 用法錯誤 exit 2。"""

    def test_lowercase_gate_id_is_judged_as_that_gate(self):
        """以前 g2 被當成另一個閘門：不在 incomplete_gate_is_blocking_in_enforce → enforce 下 exit 0。"""
        p = self.write("g2.json", gate_json("G2", coverage=[untested("ASVS5-V13.3", "gitleaks 缺席")], status="incomplete",
                                             status_reason="ASVS5-V13.3 未實測（gitleaks 缺席）"))
        rc, verdict, _ = self.enforce(f"g2={p}", extra=("--partial", "測試只判定傳入的閘門"))
        self.assertEqual(rc, 2)
        self.assertEqual([(r["gate"], r["status"]) for r in verdict["gates"]], [("G2", "incomplete")])

    def test_lowercase_gate_id_with_blocking_findings_exits_1(self):
        p = self.write("g3.json", gate_json("G3", status="fail", findings_count={"blocking": 1, "advisory": 0}))
        rc, verdict, _ = self.enforce(f"g3={p}", extra=("--partial", "測試只判定傳入的閘門"))
        self.assertEqual(rc, 1)
        self.assertEqual(verdict["gates"][0]["gate"], "G3")

    def test_invalid_or_duplicate_gate_ids_are_usage_errors(self):
        p = self.write("g2.json", gate_json("G2"))
        for label, specs in (("不是閘門", [f"G7={p}"]), ("任意字串", [f"gate2={p}"]), ("沒有等號", [str(p)]), ("空的 ID", [f"={p}"]),
                             ("沒有路徑", ["G2="]), ("重複", [f"G2={p}", f"G2={p}"]), ("大小寫不同的重複", [f"G2={p}", f"g2={p}"])):
            with self.subTest(label):
                rc, verdict, err = self.enforce(*specs)
                self.assertEqual(rc, 2)
                self.assertIsNone(verdict)
                self.assertIn("--gate", err)


class ExceptionShapeTest(unittest.TestCase):
    """(d) 例外的 rule_id／path_glob 不是字串：不套用並列入 ignored（fail-closed），classify 不得崩潰。"""

    def project(self, *exceptions):
        root = self.enterContext(vibesec_policy.temp_policy_root(exceptions=exceptions))
        vibesec_policy.set_mode_line(root / "vibesec.yaml", "mode: shadow")
        policy, problem = load_policy(root, project_root=None)
        self.assertIsNone(problem)
        return policy.for_project(root, scope="full", today=date(2026, 12, 1))

    def exception(self, **over) -> dict:
        return {"rule_id": "vibesec.g2.hardcoded-secret", "path_glob": "lab/**", "reason": "靶場", "approved_by": "@o",
                "expires": "2099-01-01", **over}

    def classify(self, pp, path="lab/app.py"):
        try:
            return pp.classify("vibesec.g2.hardcoded-secret", path)
        except Exception as e:   # noqa: BLE001  紅燈要是 FAIL，不是崩潰
            self.fail(f"classify 不應拋出例外：{type(e).__name__}: {e}")

    def test_well_formed_exception_applies(self):
        self.assertEqual(self.classify(self.project(self.exception()))["policy_tier"], "advisory")

    def test_non_string_path_glob_is_ignored_not_applied(self):
        for label, glob in (("清單", ["lab/**"]), ("數字", 7), ("對映", {"a": 1}), ("布林", True)):
            with self.subTest(label):
                pp = self.project(self.exception(path_glob=glob))
                self.assertEqual(self.classify(pp), {"policy_tier": "blocking", "exception": None})
                self.assertTrue(any("path_glob" in t and "字串" in t for t in pp.ignored), pp.ignored)
                self.assertIn("忽略的例外", "；".join(pp.report([], "G2")))

    def test_non_string_rule_id_is_ignored_and_listed_for_every_gate(self):
        pp = self.project(self.exception(rule_id=["vibesec.g2.hardcoded-secret"]))
        self.assertEqual(self.classify(pp), {"policy_tier": "blocking", "exception": None})
        for gate in ("G1", "G2", "G3"):
            self.assertTrue(any("rule_id" in n for n in pp.report([], gate)), gate)

    def test_non_string_agent_id_never_matches(self):
        root = self.enterContext(vibesec_policy.temp_policy_root(exceptions=[
            {"rule_id": "vibesec.g0.lethal-trifecta-open", "path_glob": "docs/threat-model.yaml", "agent_id": ["a"], "reason": "r",
             "approved_by": "@o", "expires": "2099-01-01"}]))
        policy, problem = load_policy(root, project_root=None)
        self.assertIsNone(problem)
        pp = policy.for_project(root, scope="full", today=date(2026, 12, 1))
        got = pp.classify("vibesec.g0.lethal-trifecta-open", "docs/threat-model.yaml", agent_id="a", agent={"id": "a"})
        self.assertIsNone(got["exception"])
        self.assertTrue(any("agent_id" in t for t in pp.ignored), pp.ignored)


if __name__ == "__main__":
    unittest.main()
