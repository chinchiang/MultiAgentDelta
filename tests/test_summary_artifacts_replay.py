"""pr-gates.yml summary job 的重放（#534）：判定只採用本 run 各 job 上傳的 artifact，不採用受驗樹提交的 `_artifacts/`。

summary 的工作區是受驗樹（PR head）。PR 可以提交 `_artifacts/vibesec-g1-reports/g1-gate.json` 這類檔案；artifact 缺席、
同名多份而不下載、或下載失敗時，若判定仍讀到這些檔案，incomplete 就會變成 pass（AGENTS.md 規則 2）。

測試直接解析 .github/workflows/pr-gates.yml，在暫存工作區以 GitHub Actions 的 bash 預設（bash -eo pipefail）依序執行
summary 中「彙整 gate-status 矩陣」以前的 run 步驟；不另寫一份模擬，workflow 改了這裡就跟著測。只有兩類步驟以替身代替：
  - plan 步驟（要呼叫 GitHub API）：以 artifact_guard.decide 產生同一份 plan.json 與步驟輸出；每個 --name 都要有
    --expect-digest（#579），預期值與 API 列出的 digest 由情境決定（預設相符）；
  - download-artifact：依情境記 skipped／failure／success，success 時把 artifact 的內容寫進 path。
其餘 uses 步驟（checkout、取出受信任樹、setup-python、pip install）由測試環境提供：_trusted/ 是本 repo 的受信任樹副本。
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import artifact_guard  # noqa: E402
from ci_invariants import DOWNLOAD_ACTION  # noqa: E402
import vibesec_policy  # noqa: E402
from gate_verdict import REQUIRED_CONTROLS  # noqa: E402

WORKFLOW = ROOT / ".github" / "workflows" / "pr-gates.yml"
VERDICT_STEP = "彙整 gate-status 矩陣"
SHA = "0" * 40
DIGEST = "a" * 64
EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")


def g1_gate(status="pass"):
    """受驗樹可以提交的「假的通過」：形狀合法、必要控制都是 pass。"""
    return {"gate": "G1", "status": status, "status_reason": None, "mode": "shadow", "scope": "diff", "commit": SHA,
            "started_at": "2026-12-14T00:00:00Z", "finished_at": "2026-12-14T00:00:01Z",
            "tools": [{"name": "syft", "state": "ran"}, {"name": "grype", "state": "ran"}],
            "findings_count": {"blocking": 0, "advisory": 0},
            "coverage": [{"control_id": c, "state": "pass", "reason": None} for c in REQUIRED_CONTROLS["G1"]]}


# sarif_gate 會接受成 pass 的 G2：沒有結果的 gitleaks SARIF，加上沒有問題的 .env 檢查
G2_PASS = {
    "gitleaks.sarif": {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "gitleaks"}}, "results": []}]},
    "g2-envcheck.json": {"gate": "G2", "rule_id": "vibesec.g2.env-not-ignored", "env_gitignore_fail": 0,
                         "committed_rule_id": "vibesec.g2.env-committed", "committed": [], "error": None},
}


def summary_steps():
    wf = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    steps = wf["jobs"]["summary"]["steps"]
    names = [s.get("name") for s in steps]
    assert names.count(VERDICT_STEP) == 1, f"summary 應恰有一個「{VERDICT_STEP}」步驟"
    return steps[: names.index(VERDICT_STEP) + 1]


def bash() -> str:
    """GitHub Actions 的 bash。Windows 上 PATH 裡的 bash 可能是 WSL 的 bash.exe（不繼承 Windows 的環境變數，路徑也不同），
    改用 Git for Windows 附的 bash。"""
    if os.name != "nt":
        return "bash"
    exec_path = subprocess.run(["git", "--exec-path"], capture_output=True, text=True, encoding="utf-8", check=True).stdout.strip()
    for parent in pathlib.Path(exec_path).parents:
        if (parent / "bin" / "bash.exe").is_file():
            return str(parent / "bin" / "bash.exe")
    raise unittest.SkipTest("找不到 Git for Windows 的 bash")


def python_shim(bin_dir: pathlib.Path):
    """讓步驟裡的 python3 指向目前的直譯器（Windows 的 python3 可能是商店的替身；也統一以 UTF-8 執行）。"""
    shim = bin_dir / "python3"
    shim.write_text(f'#!/bin/sh\nexec "{pathlib.Path(sys.executable).as_posix()}" -X utf8 "$@"\n', encoding="utf-8")
    shim.chmod(0o755)


class Replay:
    """在暫存工作區重放 summary；committed：受驗樹提交的檔案 {路徑: 內容}；artifacts：{artifact 名稱: (結果, {檔名: 內容})}，
    結果是 success／failure（failure 模擬下載中途失敗：已解壓的檔案留在 path）；本 run 沒有的 artifact 不列（plan 判為缺席、
    下載步驟 skipped）。"""

    def __init__(self, tc: unittest.TestCase, committed: dict, artifacts: dict, digests: dict | None = None):
        """digests（#579）：{artifact 名稱: (API 列出的 digest, 閘門 job 傳出的 digest)}；沒列的名稱兩邊相同。"""
        self.tc, self.committed, self.artifacts, self.digests = tc, committed, artifacts, digests or {}

    def run(self) -> dict:
        with tempfile.TemporaryDirectory(prefix="vibesec-summary-") as d, vibesec_policy.tree_copy("mode: shadow") as tree:
            ws, temp, bin_dir = pathlib.Path(d, "ws"), pathlib.Path(d, "runner-temp"), pathlib.Path(d, "bin")
            for p in (ws, temp, bin_dir):
                p.mkdir()
            python_shim(bin_dir)
            for rel, body in self.committed.items():
                path = ws / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
            outputs: dict[str, dict] = {}
            outcomes: dict[str, str] = {}
            env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}", "RUNNER_TEMP": str(temp)}
            env.pop("GITHUB_STEP_SUMMARY", None)
            rc = None
            for st in summary_steps():
                uses = str(st.get("uses") or "")
                if uses.startswith("actions/checkout@") and st.get("with", {}).get("path") == "_trusted":
                    # 依 workflow 的順序，清掉受驗樹同名路徑後才取出受信任樹。
                    self.tc.assertFalse((ws / "_trusted").exists(), "受驗樹同名路徑未清除")
                    shutil.copytree(tree, ws / "_trusted")
                elif uses.startswith(DOWNLOAD_ACTION):
                    self._download(st, ws, outputs, outcomes)
                elif st.get("id") == "artifacts":
                    outputs["artifacts"] = self._plan(st, temp)
                    outcomes["artifacts"] = "success"
                elif "run" in st:
                    rc = self._run(st, ws, env, outputs, outcomes)
            verdict = ws / "reports" / "verdict.json"
            self.tc.assertTrue(verdict.is_file(), f"判定步驟沒有寫出 verdict.json（exit {rc}）")
            return {g["gate"]: g for g in json.loads(verdict.read_text(encoding="utf-8"))["gates"]}

    def _plan(self, st, temp) -> dict:
        names = re.findall(r"--name\s+(\S+)", st["run"])
        declared = set(re.findall(r'--expect-digest\s+"([\w.-]+)=\$', st["run"]))
        self.tc.assertEqual(declared, set(names), "plan 步驟的每個 --name 都要有 --expect-digest（#579）")
        same = (f"sha256:{DIGEST}", DIGEST)
        listed = [{"name": n, "id": 1000 + i, "digest": self.digests.get(n, same)[0]}
                  for i, n in enumerate(names) if n in self.artifacts]
        plan = artifact_guard.decide(names, listed, None, {n: self.digests.get(n, same)[1] for n in names})
        (temp / "artifact-plan.json").write_text(json.dumps({"run_id": 1, "list_problem": None, "artifacts": plan}), encoding="utf-8")
        return {artifact_guard.output_key(n): ("" if e["id"] is None else str(e["id"])) for n, e in plan.items()}

    def _download(self, st, ws, outputs, outcomes):
        m = re.fullmatch(r"steps\.(\w[\w-]*)\.outputs\.(\w+)\s*!=\s*''", str(st.get("if") or "").strip())
        self.tc.assertIsNotNone(m, f"下載步驟「{st.get('name')}」的 if 不是預期的形狀")
        art_id = outputs.get(m.group(1), {}).get(m.group(2), "")
        path = str((st.get("with") or {}).get("path") or "")
        name = next((n for n in self.artifacts if artifact_guard.output_key(n) == m.group(2)), None)
        if not art_id:
            outcome = "skipped"
        else:
            outcome, files = self.artifacts[name]
            if outcome in ("success", "failure"):   # failure：下載中途失敗，已解壓的檔案留在 path
                for fname, body in files.items():
                    p = ws / path / fname
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
        if st.get("id"):
            outcomes[st["id"]] = outcome

    def _expr(self, expr, outputs, outcomes) -> str:
        if expr == "github.sha":
            return SHA
        m = re.fullmatch(r"steps\.([\w-]+)\.outcome", expr)
        if m:
            self.tc.assertIn(m.group(1), outcomes, f"引用了沒有執行過的步驟 {m.group(1)}")
            return outcomes[m.group(1)]
        m = re.fullmatch(r"steps\.([\w-]+)\.outputs\.(\w+)", expr)
        if m:
            return outputs.get(m.group(1), {}).get(m.group(2), "")
        self.tc.fail(f"重放不認得的運算式 ${{{{ {expr} }}}}：請在測試補上它的值")

    def _run(self, st, ws, env, outputs, outcomes):
        self.tc.assertEqual(st.get("shell", "bash"), "bash", f"步驟「{st.get('name')}」不是 bash")
        step_env = dict(env)
        for k, v in (st.get("env") or {}).items():
            step_env[k] = EXPR.sub(lambda m: self._expr(m.group(1), outputs, outcomes), str(v))
        self.tc.assertNotIn("${{", st["run"], f"步驟「{st.get('name')}」的 run 內嵌運算式：請改用 env 傳入")
        r = subprocess.run([bash(), "--noprofile", "--norc", "-eo", "pipefail", "-c", st["run"]], cwd=ws, env=step_env,
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
        if st.get("id"):
            outcomes[st["id"]] = "success" if r.returncode == 0 else "failure"
        if r.returncode != 0 and not st.get("continue-on-error") and st.get("name") != VERDICT_STEP:
            self.tc.fail(f"步驟「{st.get('name')}」失敗（exit {r.returncode}）：{r.stderr[-800:]}")
        return r.returncode


class CommittedArtifactsAreNotEvidence(unittest.TestCase):
    def test_checkout_replaces_committed_directory(self):
        gates = Replay(self, committed={"_trusted/placeholder": "受驗樹"}, artifacts={}).run()
        self.assertEqual(gates["G1"]["status"], "incomplete", gates["G1"])

    def test_a_committed_g1_gate_file_is_ignored_when_the_run_has_no_g1_artifact(self):
        gates = Replay(self, committed={"_artifacts/vibesec-g1-reports/g1-gate.json": g1_gate()}, artifacts={}).run()
        self.assertEqual(gates["G1"]["status"], "incomplete", gates["G1"])

    def test_a_gate_file_left_by_a_failed_download_is_not_used(self):
        gates = Replay(self, committed={}, artifacts={"vibesec-g1-reports": ("failure", {"g1-gate.json": g1_gate()})}).run()
        self.assertEqual(gates["G1"]["status"], "incomplete", gates["G1"])

    def test_a_committed_gitleaks_sarif_is_ignored_when_the_run_has_no_g2_artifact(self):
        committed = {f"_artifacts/vibesec-g2-reports/{name}": body for name, body in G2_PASS.items()}
        gates = Replay(self, committed=committed, artifacts={}).run()
        self.assertEqual(gates["G2"]["status"], "incomplete", gates["G2"])

    def test_files_left_by_a_failed_g2_download_are_not_used(self):
        gates = Replay(self, committed={}, artifacts={"vibesec-g2-reports": ("failure", G2_PASS)}).run()
        self.assertEqual(gates["G2"]["status"], "incomplete", gates["G2"])

    def test_the_g1_gate_uploaded_in_this_run_is_used(self):
        gates = Replay(self, committed={}, artifacts={"vibesec-g1-reports": ("success", {"g1-gate.json": g1_gate()})}).run()
        self.assertEqual(gates["G1"]["status"], "pass", gates["G1"])


class ArtifactsFromOtherJobsAreNotEvidence(unittest.TestCase):
    """#579：同名的 artifact 不是閘門 job 上傳的那一份（digest 不符，或閘門 job 根本沒有上傳成功）→ 不下載，該閘門 incomplete。"""

    UPLOADED = {"vibesec-g1-reports": ("success", {"g1-gate.json": g1_gate()})}

    def test_a_same_named_artifact_with_another_digest_is_not_used(self):
        gates = Replay(self, committed={}, artifacts=self.UPLOADED,
                       digests={"vibesec-g1-reports": ("sha256:" + "b" * 64, DIGEST)}).run()
        self.assertEqual(gates["G1"]["status"], "incomplete", gates["G1"])
        self.assertIn("digest 不符", gates["G1"]["status_reason"])

    def test_an_artifact_is_not_used_when_the_gate_job_reported_no_digest(self):
        gates = Replay(self, committed={}, artifacts=self.UPLOADED,
                       digests={"vibesec-g1-reports": (f"sha256:{DIGEST}", "")}).run()
        self.assertEqual(gates["G1"]["status"], "incomplete", gates["G1"])
        self.assertIn("沒有傳出", gates["G1"]["status_reason"])

    def test_a_matching_digest_is_used(self):
        gates = Replay(self, committed={}, artifacts=self.UPLOADED).run()
        self.assertEqual(gates["G1"]["status"], "pass", gates["G1"])


if __name__ == "__main__":
    unittest.main()
