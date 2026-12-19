"""pr-gates 與 nightly 的 semgrep 步驟（#564，AGENTS.md 規則 7）：直接取出 workflow 裡的 run 腳本，在暫存目錄執行。
semgrep 與 registry 下載以 bash 函式替換（不連網、不需要 semgrep）：假的 semgrep 照 1.179 的實測形狀輸出帶原文的
region.snippet。驗證 reports/（會上傳 code scanning 與 artifact 的目錄）裡沒有原文、SARIF 仍在且位置保留；
遮罩失敗時 reports/ 裡沒有 semgrep SARIF（incomplete），不改傳原始檔。預期值寫成字面值。"""
from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
FAKE = "sk-proj-" + "Qw7" * 16   # 假金鑰（測試用，不是真的）
STEPS = {
    # workflow, job, 步驟名稱前綴, 受信任腳本的目錄, 改寫後的 SARIF
    "pr-gates": (".github/workflows/pr-gates.yml", "g3-sast-iac", "Semgrep（", "_trusted/scripts", "reports/semgrep.sarif"),
    "nightly": (".github/workflows/nightly-full.yml", "semgrep-full", "Semgrep scan", "scripts", "reports/semgrep-full.sarif"),
}
RULE = "tmp.semgrep-rules.vibesec.g2.hardcoded-llm-key"


def step_script(which: str) -> str:
    path, job, prefix, _, _ = STEPS[which]
    wf = yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))
    steps = [s for s in wf["jobs"][job]["steps"] if str(s.get("name", "")).startswith(prefix)]
    if len(steps) != 1:
        raise AssertionError(f"{path} 的 {job} 找不到唯一的步驟「{prefix}…」")
    return steps[0]["run"]


def fake_sarif() -> dict:
    region = {"startLine": 1, "startColumn": 15, "endLine": 1, "endColumn": 71, "snippet": {"text": f'K = "{FAKE}"'}}
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Semgrep OSS", "rules": [{"id": RULE, "properties": {"tags": ["CWE-798", "security"]}}]}},
        "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": []}],
        "results": [{"ruleId": RULE, "message": {"text": f"found {FAKE}"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": region}}]}]}]}


def prelude(registry_script: str, sarif_text: str) -> str:
    """semgrep：把 SARIF 寫到 --output；registry 下載：印一個設定檔路徑；sarif_redact 以外的 python3 照常執行。"""
    return (
        f"python3() {{ if [ \"$2\" = {registry_script}/semgrep_registry.py ] && [ \"$3\" = fetch ]; then echo cfg.yaml; return 0; fi;\n"
        f"  if [ \"$2\" = {registry_script}/semgrep_registry.py ] && [ \"$3\" = annotate ]; then return 0; fi;\n"
        "  command python3 \"$@\"; }\n"
        "semgrep() { local out=; while [ $# -gt 0 ]; do [ \"$1\" = --output ] && out=$2; shift; done;\n"
        f"  printf '%s' {json.dumps(sarif_text)} > \"$out\"; return 0; }}\n"
    )


class SemgrepRedactionStepTests(unittest.TestCase):
    def run_step(self, which: str, sarif_text: str, redact_script: str | None = None):
        _, _, _, scripts, out = STEPS[which]
        work = pathlib.Path(tempfile.mkdtemp())
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work, True)
        self.addCleanup(shutil.rmtree, tmp, True)
        dst = work / scripts
        dst.mkdir(parents=True)
        for name in ("sarif_redact.py", "sarif_notifications.py"):
            shutil.copy(ROOT / "scripts" / name, dst / name)
        if redact_script is not None:
            (dst / "sarif_redact.py").write_text(redact_script, encoding="utf-8")
        env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp), "RUNNER_TEMP": str(tmp), "LC_ALL": "C.UTF-8"}
        p = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", prelude(scripts, sarif_text) + step_script(which)],
                           cwd=work, env=env, capture_output=True, timeout=60)
        reports = {f.relative_to(work).as_posix(): f.read_bytes() for f in (work / "reports").rglob("*") if f.is_file()}
        return p, reports, out

    def test_reports_hold_only_the_redacted_sarif(self):
        for which in STEPS:
            with self.subTest(workflow=which):
                p, reports, out = self.run_step(which, json.dumps(fake_sarif()))
                self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
                self.assertIn(out, reports, "改寫後的 SARIF 必須在 reports/（code scanning 與 artifact 讀它）")
                for name, data in reports.items():
                    self.assertNotIn(FAKE.encode(), data, f"{name} 不得含原文（AGENTS.md 規則 7）")
                doc = json.loads(reports[out])
                [r] = doc["runs"][0]["results"]
                self.assertEqual(r["message"], {"text": f"{RULE}（原文已移除，AGENTS.md 規則 7）"})
                self.assertEqual(r["locations"][0]["physicalLocation"]["region"],
                                 {"startLine": 1, "startColumn": 15, "endLine": 1, "endColumn": 71})

    def test_redaction_failure_leaves_no_sarif(self):
        broken = "import sys\nsys.exit(2)\n"   # 遮罩失敗（退出碼 2、沒有寫出 --out）
        for which in STEPS:
            with self.subTest(workflow=which):
                p, reports, out = self.run_step(which, json.dumps(fake_sarif()), redact_script=broken)
                self.assertNotIn(out, reports, "遮罩失敗不得改傳原始 SARIF")
                for name, data in reports.items():
                    self.assertNotIn(FAKE.encode(), data, f"{name} 不得含原文（AGENTS.md 規則 7）")
                if which == "nightly":
                    self.assertNotEqual(p.returncode, 0, "nightly：遮罩失敗 → job 變紅（incomplete）")


if __name__ == "__main__":
    unittest.main()
