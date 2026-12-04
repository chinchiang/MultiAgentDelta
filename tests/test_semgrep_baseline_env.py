"""ci_invariants.semgrep_baseline_env（#480）：workflow 不得以環境變數設定 semgrep 的 baseline。

semgrep 1.179 的 --baseline-commit 會讀 SEMGREP_BASELINE_COMMIT、SEMGREP_BASELINE_REF（cli/src/semgrep/commands/ci.py:131）。
在 env 寫 `origin/${{ github.base_ref }}` 時，workflow_dispatch 沒有 base_ref，值變成 `origin/`，semgrep 失敗、G3 incomplete。
baseline 只能由 run 內有保護的 --baseline-commit 傳入。預期值寫成字面值。"""
from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import ci_invariants  # noqa: E402

OK_RUN = 'BASELINE=""\nif [ -n "${BASE_REF}" ]; then BASELINE="--baseline-commit origin/${BASE_REF}"; fi\nsemgrep ci ${BASELINE}\n'


def wf(wf_env=None, job_env=None, step_env=None, run=OK_RUN):
    step = {"name": "Semgrep", "run": run, **({"env": step_env} if step_env else {})}
    job = {"steps": [step], **({"env": job_env} if job_env else {})}
    return {"jobs": {"g3": job}, **({"env": wf_env} if wf_env else {})}


class SemgrepBaselineEnvTest(unittest.TestCase):
    def problems(self, doc):
        fn = getattr(ci_invariants, "semgrep_baseline_env", None)
        if fn is None:
            self.fail("ci_invariants 沒有 semgrep_baseline_env")
        try:
            return fn(doc)
        except Exception as e:   # 紅燈要是 FAIL
            self.fail(f"semgrep_baseline_env 拋出 {type(e).__name__}（{e}）")

    def test_baseline_only_via_guarded_flag_passes(self):
        self.assertEqual(self.problems(wf(step_env={"BASE_REF": "${{ github.base_ref }}"})), [])

    def test_env_at_every_level_is_reported(self):
        for name in ("SEMGREP_BASELINE_REF", "SEMGREP_BASELINE_COMMIT"):
            for level in ("wf_env", "job_env", "step_env"):
                with self.subTest(name=name, level=level):
                    got = self.problems(wf(**{level: {name: "origin/${{ github.base_ref }}"}}))
                    self.assertEqual(len(got), 1, got)
                    self.assertIn(name, got[0])

    def test_set_inside_run_is_reported(self):
        for run in ("SEMGREP_BASELINE_REF=origin/main semgrep ci\n",
                    'echo "SEMGREP_BASELINE_COMMIT=$X" >> "$GITHUB_ENV"\n',
                    "export SEMGREP_BASELINE_REF\n"):
            with self.subTest(run=run):
                self.assertEqual(len(self.problems(wf(run=run))), 1, self.problems(wf(run=run)))

    def test_comment_lines_are_ignored(self):
        run = "# 以前 env 有 SEMGREP_BASELINE_REF：workflow_dispatch 時變成 origin/（#480）\n" + OK_RUN
        self.assertEqual(self.problems(wf(run=run)), [])

    def test_repo_workflows_pass(self):
        import yaml
        root = pathlib.Path(__file__).resolve().parents[1]
        for p in sorted((root / ".github/workflows").glob("*.yml")):
            with self.subTest(workflow=p.name):
                self.assertEqual(self.problems(yaml.safe_load(p.read_text(encoding="utf-8")) or {}), [])


if __name__ == "__main__":
    unittest.main()
