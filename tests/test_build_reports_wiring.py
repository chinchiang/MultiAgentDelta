"""ci_invariants.build_reports_wiring（#318 PR B）：pr-gates 的 summary job 必須在判定之後，以隔離模式執行受信任樹的
scripts/build_reports.py（diff 範圍、if: always()）。預期值寫成字面值。"""
from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import ci_invariants  # noqa: E402

VERDICT = {"name": "彙整 gate-status 矩陣", "run": "python3 _trusted/scripts/gate_verdict.py enforce --trusted-root _trusted\n"}
OK_RUN = ("python3 -I _trusted/scripts/build_reports.py --gate G1=reports/g1-gate.json \\\n"
          "  --verdict reports/verdict.json --scope diff --out-dir reports\n")


def wf(run=OK_RUN, cond="always()", order="after", job="summary", extra_jobs=None):
    step = {"name": "產生報告（scripts/build_reports.py）", "run": run, **({"if": cond} if cond else {})}
    steps = [VERDICT, step] if order == "after" else [step, VERDICT]
    jobs = {job: {"steps": steps}}
    jobs.update(extra_jobs or {})
    return {"jobs": jobs}


class BuildReportsWiringTest(unittest.TestCase):
    def problems(self, doc) -> list[str]:
        return ci_invariants.build_reports_wiring(doc)

    def test_trusted_isolated_call_after_verdict_passes(self):
        self.assertEqual(self.problems(wf()), [])

    def test_scope_omitted_passes(self):
        self.assertEqual(self.problems(wf(run=OK_RUN.replace(" --scope diff", ""))), [])

    def test_call_from_workspace_is_reported(self):
        for run in ("python3 -I scripts/build_reports.py --out-dir reports\n",
                    "python3 -I ./scripts/build_reports.py --out-dir reports\n"):
            with self.subTest(run=run):
                self.assertEqual(len(self.problems(wf(run=run))), 1, self.problems(wf(run=run)))

    def test_workspace_call_chained_after_trusted_call_is_reported(self):
        """同一行以 ;、&&、||、| 串接：每一段呼叫都要是受信任的寫法（code review）。"""
        for sep in ("; ", " && ", " || ", " | "):
            run = OK_RUN.rstrip("\n") + f"{sep}python3 scripts/build_reports.py --out-dir r\n"
            with self.subTest(sep=sep):
                got = self.problems(wf(run=run))
                self.assertEqual(len([m for m in got if "沒有以" in m]), 1, got)

    def test_call_without_isolation_flag_is_reported(self):
        got = self.problems(wf(run=OK_RUN.replace("python3 -I ", "python3 ")))
        self.assertEqual(len(got), 1, got)

    def test_non_diff_scope_is_reported(self):
        for s in ("full", "=full", '"$S"'):
            run = OK_RUN.replace("--scope diff", f"--scope{s}" if s.startswith("=") else f"--scope {s}")
            with self.subTest(scope=s):
                self.assertEqual(len(self.problems(wf(run=run))), 1, self.problems(wf(run=run)))

    def test_missing_step_is_reported(self):
        got = self.problems({"jobs": {"summary": {"steps": [VERDICT]}}})
        self.assertEqual(len(got), 1, got)

    def test_two_steps_in_summary_are_reported(self):
        doc = wf()
        doc["jobs"]["summary"]["steps"].append({"name": "再產生一次", "if": "always()", "run": OK_RUN})
        got = self.problems(doc)
        self.assertEqual(len(got), 1, got)

    def test_step_in_other_job_only_is_reported(self):
        got = self.problems(wf(job="other"))
        self.assertTrue(got)

    def test_extra_workspace_call_elsewhere_is_reported(self):
        other = {"steps": [{"name": "x", "run": "python3 scripts/build_reports.py --out-dir r\n"}]}
        got = self.problems(wf(extra_jobs={"g4": other}))
        self.assertEqual(len(got), 1, got)

    def test_step_not_always_is_reported(self):
        for cond in (None, "success()"):
            with self.subTest(cond=cond):
                self.assertEqual(len(self.problems(wf(cond=cond))), 1, self.problems(wf(cond=cond)))

    def test_step_before_verdict_is_reported(self):
        got = self.problems(wf(order="before"))
        self.assertEqual(len(got), 1, got)

    def test_inline_python_is_reported(self):
        got = self.problems(wf(run=OK_RUN + "python3 -I - <<'EOF'\nprint(1)\nEOF\n"))
        self.assertEqual(len(got), 1, got)

    def test_comment_lines_are_ignored(self):
        run = "# 舊寫法：python3 scripts/build_reports.py\n" + OK_RUN
        self.assertEqual(self.problems(wf(run=run)), [])

    def test_repo_workflow_passes(self):
        import yaml
        root = pathlib.Path(__file__).resolve().parents[1]
        doc = yaml.safe_load((root / ".github/workflows/pr-gates.yml").read_text(encoding="utf-8"))
        self.assertEqual(self.problems(doc), [])


if __name__ == "__main__":
    unittest.main()
