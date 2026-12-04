"""ci_invariants.artifact_apply_wiring（#478 PR B）：pr-gates 的 summary 在判定之前，以受信任樹的 artifact_guard.py apply
把同名多份的閘門記 incomplete；apply 的 --gate 要涵蓋 plan 檢查的每個 artifact。預期值寫成字面值。"""
from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import ci_invariants  # noqa: E402

CALL = "python3 -I _trusted/scripts/artifact_guard.py"
PLAN = {"name": "檢查 artifact 同名份數", "id": "artifacts", "continue-on-error": True,
        "run": f"{CALL} plan --repo r --run-id 1 \\\n  --name a-reports \\\n  --name b-reports --out p.json\n"}
APPLY_RUN = f"{CALL} apply --plan p.json --gate G1=a-reports --gate G4=b-reports --full-scope G4 --reports-dir reports --commit x\n"
VERDICT = {"name": "彙整 gate-status 矩陣", "run": "python3 _trusted/scripts/gate_verdict.py enforce\n"}


def wf(apply_run=APPLY_RUN, cond="always()", order=("plan", "apply", "verdict"), extra=()):
    steps = {"plan": PLAN, "verdict": VERDICT,
             "apply": {"name": "同名多份的閘門記 incomplete", "run": apply_run, "continue-on-error": True,
                       **({"if": cond} if cond else {})}}
    return {"jobs": {"summary": {"steps": [steps[k] for k in order] + list(extra)}}}


class ArtifactApplyWiringTest(unittest.TestCase):
    def problems(self, doc):
        try:
            return ci_invariants.artifact_apply_wiring(doc)
        except Exception as e:   # 規則不得因 workflow 的形狀而崩潰：回報成 FAIL
            self.fail(f"artifact_apply_wiring 拋出 {type(e).__name__}（{e}）")

    def test_apply_between_plan_and_verdict_passes(self):
        self.assertEqual(self.problems(wf()), [])

    def test_missing_apply_is_reported(self):
        self.assertEqual(len(self.problems(wf(order=("plan", "verdict")))), 1)

    def test_two_apply_steps_are_reported(self):
        dup = {"name": "再一次", "if": "always()", "run": APPLY_RUN}
        self.assertEqual(len(self.problems(wf(extra=(dup,)))), 1)

    def test_apply_after_verdict_or_before_plan_is_reported(self):
        for order in (("plan", "verdict", "apply"), ("apply", "plan", "verdict")):
            with self.subTest(order=order):
                self.assertEqual(len(self.problems(wf(order=order))), 1)

    def test_apply_without_always_is_reported(self):
        for cond in (None, "success()", "!always()"):
            with self.subTest(cond=cond):
                self.assertEqual(len(self.problems(wf(cond=cond))), 1)

    def test_apply_from_workspace_or_without_isolation_is_reported(self):
        for run in (APPLY_RUN.replace("_trusted/scripts/", "scripts/"), APPLY_RUN.replace("python3 -I ", "python3 ")):
            with self.subTest(run=run):
                got = self.problems(wf(apply_run=run))
                self.assertTrue(any("apply" in m for m in got), got)

    def test_artifact_checked_by_plan_but_not_applied_is_reported(self):
        got = self.problems(wf(apply_run=APPLY_RUN.replace(" --gate G4=b-reports", "")))
        self.assertEqual(len(got), 1, got)
        self.assertIn("b-reports", got[0])

    def test_gate_listing_several_artifacts_covers_them(self):
        run = APPLY_RUN.replace("--gate G1=a-reports --gate G4=b-reports", "--gate G3=a-reports,b-reports")
        self.assertEqual(self.problems(wf(apply_run=run)), [])

    def test_plan_or_apply_without_continue_on_error_is_reported(self):
        """plan 或 apply 失敗時，後面的判定仍要執行（code review：否則預設 success() 的判定步驟會被跳過）。"""
        for which in ("plan", "apply"):
            with self.subTest(step=which):
                doc = wf()
                step = next(st for st in doc["jobs"]["summary"]["steps"] if which in st["run"].split(".py ", 1)[1][:6])
                step = dict(step)
                step.pop("continue-on-error")
                doc["jobs"]["summary"]["steps"] = [step if which in st["run"].split(".py ", 1)[1][:6] else st
                                                   for st in doc["jobs"]["summary"]["steps"]]
                got = self.problems(doc)
                self.assertEqual(len(got), 1, got)
                self.assertIn("continue-on-error", got[0])

    def test_missing_plan_step_is_reported(self):
        got = self.problems(wf(order=("apply", "verdict")))
        self.assertEqual(len(got), 1, got)
        self.assertIn("不在 plan 步驟之後", got[0])

    def test_repo_pr_gates_workflow_passes(self):
        import yaml
        root = pathlib.Path(__file__).resolve().parents[1]
        doc = yaml.safe_load((root / ".github/workflows/pr-gates.yml").read_text(encoding="utf-8"))
        self.assertEqual(self.problems(doc), [])


if __name__ == "__main__":
    unittest.main()
