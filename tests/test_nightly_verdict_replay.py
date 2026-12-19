"""nightly-full.yml 判定步驟的重放（#582）：G3／G4 全量有 blocking 發現、或第三方掃描沒有跑完時，步驟要以非 0 結束
（job 轉紅 → notify 開追蹤 issue）。

測試直接解析 .github/workflows/nightly-full.yml，取出步驟的 run，在暫存工作區以 GitHub Actions 的 bash 預設
（bash -eo pipefail）執行；不另寫一份模擬，workflow 改了這裡就跟著測。工作區是受信任樹副本（scripts、config、schemas、
vibesec.yaml），mode 固定為 shadow：nightly 的判定不能因為 repo 還在 shadow 就不轉紅。
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import vibesec_policy  # noqa: E402

WORKFLOW = ROOT / ".github" / "workflows" / "nightly-full.yml"
EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
A = "_artifacts"
SEMGREP, CHECKOV, TRIVY = (f"{A}/vibesec-nightly-semgrep/semgrep-full.sarif", f"{A}/vibesec-nightly-g3-iac/results_sarif.sarif",
                           f"{A}/vibesec-nightly-g3-iac/trivy-config.sarif")


def step(job: str, name_prefix: str) -> dict:
    wf = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    hits = [s for s in wf["jobs"][job]["steps"] if str(s.get("name") or "").startswith(name_prefix)]
    assert len(hits) == 1, f"{job} 應恰有一個名稱以「{name_prefix}」開頭的步驟（得到 {len(hits)} 個）"
    return hits[0]


def sarif(tool="tool", results=(), notifications=()):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool}}, "results": list(results),
                                          "invocations": [{"executionSuccessful": True,
                                                           "toolExecutionNotifications": list(notifications)}]}]}


def finding(rule_id, path="src/app.py"):
    return {"ruleId": rule_id, "level": "error", "message": {"text": "x"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": 1}}}]}


class Workspace:
    """受信任樹副本（mode: shadow）當工作區；files：{相對路徑: 內容}。run(step, exprs) → (退出碼, 輸出)。"""

    def __init__(self, tc: unittest.TestCase, files: dict):
        self.tc = tc
        self.root = pathlib.Path(tc.enterContext(vibesec_policy.tree_copy("mode: shadow")))
        for rel, body in files.items():
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
        bin_dir = self.root / ".test-bin"
        bin_dir.mkdir()
        shim = bin_dir / "python3"
        shim.write_text(f'#!/bin/sh\nexec "{pathlib.Path(sys.executable).as_posix()}" -X utf8 "$@"\n', encoding="utf-8")
        shim.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"}
        self.env.pop("GITHUB_STEP_SUMMARY", None)
        self.env.pop("VIBESEC_PROJECT_ROOT", None)

    def run(self, st: dict, exprs: dict | None = None):
        env = dict(self.env)
        for k, v in (st.get("env") or {}).items():
            def value(m):
                self.tc.assertIn(m.group(1), exprs or {}, f"重放不認得的運算式 {m.group(0)}：請在測試補上它的值")
                return (exprs or {})[m.group(1)]
            env[k] = EXPR.sub(value, str(v))
        self.tc.assertNotIn("${{", st["run"], f"步驟「{st.get('name')}」的 run 內嵌運算式：請改用 env 傳入")
        r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", st["run"]], cwd=self.root, env=env,
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
        return r.returncode, r.stdout + r.stderr

    def json(self, rel):
        return json.loads((self.root / rel).read_text(encoding="utf-8"))


@unittest.skipIf(os.name == "nt", "重放需要 POSIX 的 bash")
class G3FullVerdict(unittest.TestCase):
    STEP = ("g3-full", "G3 全量判定")
    CLEAN = {SEMGREP: sarif("Semgrep OSS"), CHECKOV: sarif("checkov"), TRIVY: sarif("Trivy")}

    def verdict(self, files):
        ws = Workspace(self, files)
        rc, out = ws.run(step(*self.STEP))
        return rc, out, ws

    def test_clean_scans_pass(self):
        rc, out, ws = self.verdict(self.CLEAN)
        self.assertEqual(rc, 0, out)
        g = ws.json("reports/g3-full-gate.json")
        self.assertEqual((g["status"], g["scope"]), ("pass", "full"), g)

    def test_a_blocking_semgrep_finding_turns_the_job_red_even_in_shadow(self):
        """驗收（#582）：Semgrep 全量有 blocking 發現 → 退出碼 1；repo 的 mode 是 shadow 也一樣。"""
        files = {**self.CLEAN, SEMGREP: sarif("Semgrep OSS", [finding("config.semgrep.vibesec.g3.command-injection")])}
        rc, out, ws = self.verdict(files)
        self.assertEqual(rc, 1, out)
        self.assertEqual(ws.json("reports/g3-full-gate.json")["findings_count"]["blocking"], 1)
        self.assertIn("mode: shadow", (ws.root / "vibesec.yaml").read_text(encoding="utf-8"), "判定不得改動 vibesec.yaml")

    def test_a_blocking_iac_finding_turns_the_job_red(self):
        files = {**self.CLEAN, SEMGREP: sarif("Semgrep OSS"),
                 CHECKOV: sarif("checkov", [finding("vibesec.g3.imdsv1-allowed", "infra/main.tf")])}
        rc, out, _ = self.verdict(files)
        self.assertEqual(rc, 1, out)

    def test_advisory_only_findings_do_not_turn_the_job_red(self):
        files = {**self.CLEAN, SEMGREP: sarif("Semgrep OSS", [finding("python.lang.security.audit.some-registry-rule")])}
        rc, out, ws = self.verdict(files)
        self.assertEqual(rc, 0, out)
        self.assertEqual(ws.json("reports/g3-full-gate.json")["findings_count"], {"blocking": 0, "advisory": 1})

    def test_tool_notifications_are_reported_as_incomplete_but_do_not_turn_the_job_red(self):
        """semgrep 剖析不了部分檔案（#457、#461）：G3 照實記 incomplete；G3 不在政策的 incomplete 也擋清單，不轉紅。"""
        note = {"level": "warning", "message": {"text": "Other syntax error at line config/x.yaml:1:\n ..."}}
        rc, out, ws = self.verdict({**self.CLEAN, SEMGREP: sarif("Semgrep OSS", notifications=[note])})
        self.assertEqual(rc, 0, out)
        self.assertEqual(ws.json("reports/g3-full-gate.json")["status"], "incomplete")
        self.assertEqual(ws.json("reports/g3-full-verdict.json")["gates"][0]["status"], "incomplete")

    def test_a_missing_sarif_turns_the_job_red(self):
        for gone in (SEMGREP, CHECKOV, TRIVY):
            with self.subTest(gone=gone):
                rc, out, ws = self.verdict({k: v for k, v in self.CLEAN.items() if k != gone})
                self.assertEqual(rc, 2, out)
                self.assertEqual(ws.json("reports/g3-full-gate.json")["status"], "incomplete")

    def test_blocking_wins_over_a_missing_sarif(self):
        files = {SEMGREP: sarif("Semgrep OSS", [finding("config.semgrep.vibesec.g3.command-injection")]), CHECKOV: sarif("checkov")}
        rc, out, _ = self.verdict(files)
        self.assertEqual(rc, 1, out)


@unittest.skipIf(os.name == "nt", "重放需要 POSIX 的 bash")
class G4StaticVerdict(unittest.TestCase):
    STEP = ("g4-static-full", "G4 靜態判定")

    def gate(self, blocking=0):
        """g4_static.py 的閘門結果的形狀：靜態控制有結果，LLM 審查待併入（CI 不執行）。"""
        return {"gate": "G4", "status": "fail" if blocking else "incomplete", "status_reason": "LLM 審查未執行",
                "mode": "shadow", "scope": "full", "commit": "0" * 40,
                "started_at": "2026-12-18T00:00:00Z", "finished_at": "2026-12-18T00:00:01Z",
                "tools": [{"name": "vibesec-g4-static", "state": "ran"}],
                "findings_count": {"blocking": blocking, "advisory": 0},
                "coverage": [{"control_id": "VS-G4-LLM-REVIEW", "state": "pending", "reason": "待 LLM 審查"}]}

    def verdict(self, files):
        ws = Workspace(self, files)
        return (*ws.run(step(*self.STEP)), ws)

    def test_no_blocking_is_green_although_g4_is_incomplete(self):
        rc, out, ws = self.verdict({"reports/g4-gate.json": self.gate()})
        self.assertEqual(rc, 0, out)
        self.assertEqual(ws.json("reports/g4-full-verdict.json")["gates"][0]["status"], "incomplete")

    def test_a_blocking_finding_turns_the_job_red_even_in_shadow(self):
        rc, out, _ = self.verdict({"reports/g4-gate.json": self.gate(blocking=2)})
        self.assertEqual(rc, 1, out)

    def test_a_missing_gate_file_turns_the_job_red(self):
        rc, out, _ = self.verdict({})
        self.assertEqual(rc, 2, out)

    def test_the_real_static_check_output_is_accepted(self):
        """g4_static.py 對工作區（受信任樹副本）實際跑一次，再交給判定步驟：兩個步驟接得起來。"""
        ws = Workspace(self, {})
        rc, out = ws.run(step("g4-static-full", "G4 靜態檢查"), {"github.sha": "0" * 40})
        self.assertEqual(rc, 0, out)
        rc, out = ws.run(step(*self.STEP))
        self.assertEqual(rc, 0, out)
        self.assertEqual(ws.json("reports/g4-full-verdict.json")["gates"][0]["gate"], "G4")


@unittest.skipIf(os.name == "nt", "重放需要 POSIX 的 bash")
class ThirdPartyScanCompletion(unittest.TestCase):
    """驗收（#582）：Trivy 步驟失敗時 nightly 轉紅（步驟是 continue-on-error，由檢查步驟以非 0 結束）。"""

    def check(self, job, prefix, files, exprs):
        ws = Workspace(self, files)
        return ws.run(step(job, prefix), exprs)

    def test_trivy_full_step_failure_fails_the_check(self):
        ok = {"reports/trivy-full.sarif": sarif("Trivy")}
        rc, out = self.check("g1-full", "Trivy 全量結果檢查", ok, {"steps.trivy-full.outcome": "failure"})
        self.assertEqual(rc, 2, out)
        self.assertIn("::error::trivy：", out)
        rc, out = self.check("g1-full", "Trivy 全量結果檢查", ok, {"steps.trivy-full.outcome": "success"})
        self.assertEqual(rc, 0, out)

    def test_trivy_full_without_output_fails_the_check(self):
        rc, out = self.check("g1-full", "Trivy 全量結果檢查", {}, {"steps.trivy-full.outcome": "success"})
        self.assertEqual(rc, 2, out)

    def test_iac_tools_are_both_required(self):
        ok = {"reports/results_sarif.sarif": sarif("checkov"), "reports/trivy-config.sarif": sarif("Trivy")}
        good = {"steps.checkov.outcome": "success", "steps.trivy-config.outcome": "success"}
        self.assertEqual(self.check("g3-iac-full", "IaC 工具結果檢查", ok, good)[0], 0)
        for bad in ({**good, "steps.checkov.outcome": "failure"}, {**good, "steps.trivy-config.outcome": "failure"}):
            with self.subTest(bad=bad):
                self.assertEqual(self.check("g3-iac-full", "IaC 工具結果檢查", ok, bad)[0], 2)
        for gone in ok:
            with self.subTest(gone=gone):
                self.assertEqual(self.check("g3-iac-full", "IaC 工具結果檢查", {k: v for k, v in ok.items() if k != gone}, good)[0], 2)


if __name__ == "__main__":
    unittest.main()


EXPECTED = ROOT / "config" / "nightly" / "expected-incomplete.yaml"


def parse_failure(rule: str, path: str, kind: str = "Internal matching error") -> dict:
    """semgrep 實際的工具剖析失敗訊息格式（sarif_notifications 的兩種寫法）；規則帶 runner 的暫存路徑前綴。"""
    full = f"__w._temp.semgrep-rules.{rule}"
    if kind == "Internal matching error":
        text = f"Internal matching error when running {full} on {path}:\n An error occurred"
    elif rule:
        text = f"Syntax error at line {path}:12:\n When parsing a snippet as Bash in rule '{full}'"
    else:
        text = f"Other syntax error at line {path}:1:\n Invalid_argument"
    return {"level": "warning", "message": {"text": text}}


def known_parse_failures() -> list[dict]:
    """清單上每一筆都以 nightly 實際會出現的格式產生一則通知（有規則的交替用兩種種類）。"""
    doc = yaml.safe_load(EXPECTED.read_text(encoding="utf-8"))
    out = []
    for i, e in enumerate(doc["tool_notifications"]):
        kind = "Other syntax error" if not e["rule"] else ("Internal matching error", "Syntax error")[i % 2]
        out.append(parse_failure(e["rule"], e["file"], kind))
    return out


@unittest.skipIf(os.name == "nt", "重放需要 POSIX 的 bash")
class G3FullUnexpectedIncomplete(unittest.TestCase):
    """驗收（#597）：G3 全量因清單內的工具剖析失敗而 incomplete → 不轉紅；新的原因 → 轉紅。"""
    STEP = ("g3-full", "G3 全量的未完成原因比對")

    def run_both(self, semgrep_notes, **extra):
        files = {**G3FullVerdict.CLEAN, SEMGREP: sarif("Semgrep OSS", notifications=semgrep_notes), **extra}
        ws = Workspace(self, files)
        rc, out = ws.run(step(*G3FullVerdict.STEP))
        self.assertEqual(rc, 0, out)   # gate_verdict：G3 incomplete 不轉紅（#582 的行為不變）
        return ws.run(step(*self.STEP)) + (ws,)

    def test_known_parse_failures_stay_green(self):
        rc, out, ws = self.run_both(known_parse_failures())
        self.assertEqual(ws.json("reports/g3-full-gate.json")["status"], "incomplete")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("::error::", out)

    def test_a_new_file_that_fails_to_parse_turns_the_job_red(self):
        rc, out, _ = self.run_both(known_parse_failures() + [parse_failure("", "config/new-file.yaml", "Other syntax error")])
        self.assertEqual(rc, 1, out)
        self.assertIn("config/new-file.yaml", out)

    def test_the_2026_12_18_nightly_notification_is_expected(self):
        """main nightly 2026-12-18（run 50355725728，#608）轉紅的那一則：review-record-trust.yml 的內部比對錯誤（#457 同一類）。
        清單補上後，這一則與它連帶的「負責工具未完成：semgrep」控制都算預期內。"""
        rule = "yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell"
        tonight = parse_failure(rule, ".github/workflows/review-record-trust.yml")
        notes = [n for n in known_parse_failures() if "review-record-trust.yml" not in n["message"]["text"]] + [tonight]
        rc, out, _ = self.run_both(notes)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("::error::", out)

    def test_a_rule_timeout_on_a_known_file_turns_the_job_red(self):
        timeout = {"level": "warning", "message": {"text": "Timeout when running config.semgrep.vibesec.r on docs/threat-model.yaml:\n x"}}
        rc, out, _ = self.run_both(known_parse_failures() + [timeout])
        self.assertEqual(rc, 1, out)
        self.assertIn("Timeout", out)

    def test_a_checkov_self_reported_failure_turns_the_job_red(self):
        bad = sarif("checkov")
        bad["runs"][0]["invocations"][0] = {"executionSuccessful": False}
        rc, out, _ = self.run_both(known_parse_failures(), **{CHECKOV: bad})
        self.assertEqual(rc, 1, out)
        self.assertIn("checkov", out)

    def test_a_missing_gate_file_cannot_be_judged(self):
        ws = Workspace(self, {})
        rc, out = ws.run(step(*self.STEP))
        self.assertEqual(rc, 2, out)

    def test_a_vanished_known_failure_is_a_notice_not_red(self):
        rc, out, _ = self.run_both(known_parse_failures()[1:])
        self.assertEqual(rc, 0, out)
        self.assertIn("::notice::", out)


@unittest.skipIf(os.name == "nt", "重放需要 POSIX 的 bash")
class G4StaticUnexpectedIncomplete(unittest.TestCase):
    """驗收（#597）：G4 靜態控制變成 untested（#575 這類）不再被 LLM 審查的 incomplete 蓋住。"""
    STEP = ("g4-static-full", "G4 靜態的未完成原因比對")

    def test_the_real_static_check_output_is_expected(self):
        ws = Workspace(self, {})
        rc, out = ws.run(step("g4-static-full", "G4 靜態檢查"), {"github.sha": "0" * 40})
        self.assertEqual(rc, 0, out)
        rc, out = ws.run(step(*self.STEP))
        self.assertEqual(rc, 0, out)

    def test_an_untested_static_control_turns_the_job_red(self):
        gate = G4StaticVerdict.gate(None)
        gate["coverage"].append({"control_id": "VS-G4-AGENT-TOOL-ALLOWLIST", "state": "untested",
                                 "reason": "有 agent 訊號卻認不出工具註冊"})
        ws = Workspace(self, {"reports/g4-gate.json": gate})
        rc, out = ws.run(step(*G4StaticVerdict.STEP))
        self.assertEqual(rc, 0, out)   # gate_verdict 不轉紅：這正是 #597 的缺口
        rc, out = ws.run(step(*self.STEP))
        self.assertEqual(rc, 1, out)
        self.assertIn("VS-G4-AGENT-TOOL-ALLOWLIST", out)

    def test_only_the_llm_review_pending_stays_green(self):
        ws = Workspace(self, {"reports/g4-gate.json": G4StaticVerdict.gate(None)})
        rc, out = ws.run(step(*self.STEP))
        self.assertEqual(rc, 0, out)

    def test_a_missing_gate_file_cannot_be_judged(self):
        ws = Workspace(self, {})
        rc, out = ws.run(step(*self.STEP))
        self.assertEqual(rc, 2, out)
