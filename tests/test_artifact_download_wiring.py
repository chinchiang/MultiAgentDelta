"""ci_invariants.artifact_download_wiring（#478）：會下載 artifact 的 job 必須先以受信任的 artifact_guard.py plan 檢查同名份數，
再以 artifact-ids 逐一下載，並以 if 擋住空字串（download-artifact 的 artifact-ids 為空字串時會退回下載全部）。"""
from __future__ import annotations

import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import ci_invariants  # noqa: E402

CALL = ci_invariants.ARTIFACT_GUARD_LOCAL
DL = "actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c"


def job(**over):
    j = {"permissions": {"contents": "read", "actions": "read"}, "steps": [
        {"uses": "actions/checkout@abc"},
        {"name": "檢查 artifact 同名份數", "id": "artifacts",
         "run": f'{CALL} plan --repo "$REPO" --run-id "$RUN_ID" --name vibesec-nightly-g1 --out p.json --github-output "$GITHUB_OUTPUT"\n'},
        {"name": "下載", "if": "steps.artifacts.outputs.id_vibesec_nightly_g1 != ''", "continue-on-error": True, "uses": DL,
         "with": {"artifact-ids": "${{ steps.artifacts.outputs.id_vibesec_nightly_g1 }}", "path": "reports"}},
    ]}
    j.update(over)
    return j


def wf(j=None, **jobs):
    return {"jobs": {"g1-attest": j if j is not None else job(), **jobs}}


class ArtifactDownloadWiringTest(unittest.TestCase):
    def problems(self, doc):
        return ci_invariants.artifact_download_wiring(doc, CALL)

    def mutate(self, f):
        j = job()
        f(j)
        return self.problems(wf(j))

    def test_guarded_download_passes(self):
        self.assertEqual(self.problems(wf()), [])

    def test_jobs_without_downloads_are_not_checked(self):
        self.assertEqual(self.problems(wf(other={"steps": [{"run": "echo hi"}]})), [])

    def test_download_by_name_is_reported(self):
        def f(j):
            w = j["steps"][2]["with"]
            del w["artifact-ids"]
            w["name"] = "vibesec-nightly-g1"
        self.assertEqual(len(self.mutate(f)), 1)

    def test_download_all_is_reported(self):
        self.assertEqual(len(self.mutate(lambda j: j["steps"][2].update({"with": {"path": "_artifacts"}}))), 1)

    def test_pattern_is_reported(self):
        self.assertTrue(self.mutate(lambda j: j["steps"][2]["with"].update({"pattern": "vibesec-*"})))

    def test_ids_not_from_the_plan_step_are_reported(self):
        for ids in ("123", "${{ steps.other.outputs.id_vibesec_nightly_g1 }}", "${{ env.IDS }}"):
            with self.subTest(ids=ids):
                # if 也對到同一個（錯的）步驟：只有「artifact-ids 不是 plan 的輸出」這一項會回報
                cond = "steps.other.outputs.id_vibesec_nightly_g1 != ''"
                got = self.mutate(lambda j: j["steps"][2].update({"if": cond, "with": {"artifact-ids": ids, "path": "r"}}))
                self.assertEqual([m for m in got if "不是 artifact_guard plan 步驟的輸出" in m] != [], True, got)

    def test_missing_empty_guard_is_reported(self):
        for cond in (None, "always()", "steps.artifacts.outputs.id_other != ''"):
            with self.subTest(cond=cond):
                def f(j):
                    if cond is None:
                        j["steps"][2].pop("if")
                    else:
                        j["steps"][2]["if"] = cond
                self.assertEqual(len(self.mutate(f)), 1)

    def test_guard_bypassed_with_or_is_reported(self):
        """if 以 || 串接時，空的 artifact-ids 仍可能下載：守衛必須是 && 的一項（code review）。"""
        for cond in ("always() || steps.artifacts.outputs.id_vibesec_nightly_g1 != ''",
                     "steps.artifacts.outputs.id_vibesec_nightly_g1 != '' || true"):
            with self.subTest(cond=cond):
                self.assertEqual(len(self.mutate(lambda j: j["steps"][2].update({"if": cond}))), 1)

    def test_always_combined_with_guard_passes(self):
        cond = "always() && steps.artifacts.outputs.id_vibesec_nightly_g1 != ''"
        self.assertEqual(self.mutate(lambda j: j["steps"][2].update({"if": cond})), [])

    def test_missing_plan_step_is_reported(self):
        got = self.mutate(lambda j: j["steps"].pop(1))
        self.assertTrue(any("之前沒有" in m for m in got), got)

    def test_plan_from_workspace_or_without_isolation_is_reported(self):
        for run in ("python3 scripts/artifact_guard.py plan --name x\n", "python3 -I _x/artifact_guard.py plan\n"):
            with self.subTest(run=run):
                self.assertTrue(self.mutate(lambda j: j["steps"][1].update({"run": run})))

    def test_plan_after_download_is_reported(self):
        def f(j):
            j["steps"][1], j["steps"][2] = j["steps"][2], j["steps"][1]
        self.assertTrue(self.mutate(f))

    def test_missing_actions_read_is_reported(self):
        for perms in ({"contents": "read"}, None):
            with self.subTest(perms=perms):
                def f(j):
                    if perms is None:
                        j.pop("permissions")
                    else:
                        j["permissions"] = perms
                self.assertEqual(len(self.mutate(f)), 1)

    def test_every_download_step_in_the_job_is_checked(self):
        def f(j):
            extra = copy.deepcopy(j["steps"][2])
            extra["with"] = {"name": "vibesec-nightly-evals", "path": "_evals"}
            j["steps"].append(extra)
        self.assertEqual(len(self.mutate(f)), 1)

    def test_plan_name_without_download_step_is_reported(self):
        """plan 檢查的每個名稱都要有以它的 ID 下載的步驟（code review：名單寫在 plan、下載、apply 三處）。"""
        def f(j):
            j["steps"][1]["run"] = j["steps"][1]["run"].replace("--name vibesec-nightly-g1", "--name vibesec-nightly-g1 --name vibesec-extra")
        got = self.mutate(f)
        self.assertEqual(len(got), 1, got)
        self.assertIn("vibesec-extra", got[0])

    def test_repo_pr_gates_workflow_passes(self):
        """#478 PR B：pr-gates 的 summary 以受信任樹的副本執行 plan（_trusted/），再以 artifact-ids 逐一下載。"""
        import yaml
        root = pathlib.Path(__file__).resolve().parents[1]
        doc = yaml.safe_load((root / ".github/workflows/pr-gates.yml").read_text(encoding="utf-8"))
        self.assertEqual(ci_invariants.artifact_download_wiring(doc, ci_invariants.ARTIFACT_GUARD_TRUSTED), [])

    def test_repo_nightly_workflow_passes(self):
        import yaml
        root = pathlib.Path(__file__).resolve().parents[1]
        doc = yaml.safe_load((root / ".github/workflows/nightly-full.yml").read_text(encoding="utf-8"))
        self.assertEqual(self.problems(doc), [])


CLEAN = {"name": "清空下載目錄", "shell": "bash", "run": "rm -rf reports\n"}


class ArtifactDirsCleanedBeforeDownloadTest(unittest.TestCase):
    """ci_invariants.artifact_dirs_not_cleaned（#534）：工作區是受驗樹時，PR 可以預先提交下載目錄裡的檔案；download-artifact
    解壓到既有目錄，artifact 沒帶的檔案會留下來。所以下載目錄要在第一個下載步驟之前以 rm -rf 清除（或位於 $RUNNER_TEMP）。"""

    def problems(self, j):
        return ci_invariants.artifact_dirs_not_cleaned(wf(j))

    def with_steps(self, steps, path=None):
        j = job()
        j["steps"] = steps(j["steps"])
        if path is not None:
            j["steps"][-1]["with"]["path"] = path
        return j

    def test_download_dir_not_cleaned_is_reported(self):
        got = self.problems(job())
        self.assertEqual(len(got), 1, got)
        self.assertIn("reports", got[0])

    def test_cleaned_before_the_first_download_passes(self):
        self.assertEqual(self.problems(self.with_steps(lambda s: [s[0], CLEAN, *s[1:]])), [])

    def test_cleaned_after_the_download_is_reported(self):
        self.assertEqual(len(self.problems(self.with_steps(lambda s: [*s, CLEAN]))), 1)

    def test_cleaning_another_dir_is_reported(self):
        other = {**CLEAN, "run": "rm -rf _artifacts\n"}
        self.assertEqual(len(self.problems(self.with_steps(lambda s: [s[0], other, *s[1:]]))), 1)

    def test_cleanup_only_in_a_comment_is_reported(self):
        comment = {**CLEAN, "run": "# rm -rf reports\necho hi\n"}
        self.assertEqual(len(self.problems(self.with_steps(lambda s: [s[0], comment, *s[1:]]))), 1)

    def test_cleanup_split_over_continued_lines_passes(self):
        continued = {**CLEAN, "run": "rm -rf \\\n  reports\n"}
        self.assertEqual(self.problems(self.with_steps(lambda s: [s[0], continued, *s[1:]])), [])

    def test_conditional_cleanup_is_reported(self):
        for cond in ("false", "github.event_name == 'push'"):
            guarded = {**CLEAN, "if": cond}
            self.assertEqual(len(self.problems(self.with_steps(lambda s: [s[0], guarded, *s[1:]]))), 1, cond)

    def test_cleanup_that_always_runs_passes(self):
        always = {**CLEAN, "if": "always()"}
        self.assertEqual(self.problems(self.with_steps(lambda s: [s[0], always, *s[1:]])), [])

    def test_cleanup_in_another_working_directory_is_reported(self):
        elsewhere = {**CLEAN, "working-directory": "sub"}
        self.assertEqual(len(self.problems(self.with_steps(lambda s: [s[0], elsewhere, *s[1:]]))), 1)

    def test_rm_without_recursive_is_reported(self):
        flat = {**CLEAN, "run": "rm -f reports\n"}
        self.assertEqual(len(self.problems(self.with_steps(lambda s: [s[0], flat, *s[1:]]))), 1)

    def test_parent_dir_cleanup_covers_a_subdir_download(self):
        parent = {**CLEAN, "run": "rm -fr _artifacts\n"}
        j = self.with_steps(lambda s: [s[0], parent, *s[1:]], path="_artifacts/vibesec-g1-reports")
        self.assertEqual(self.problems(j), [])

    def test_trailing_slash_is_the_same_dir(self):
        self.assertEqual(self.problems(self.with_steps(lambda s: [s[0], CLEAN, *s[1:]], path="reports/")), [])

    def test_download_under_runner_temp_needs_no_cleanup(self):
        for path in ("${{ runner.temp }}/arts", "$RUNNER_TEMP/arts"):
            self.assertEqual(self.problems(self.with_steps(lambda s: s, path=path)), [], path)

    def test_a_name_that_only_starts_like_runner_temp_needs_cleanup(self):
        self.assertEqual(len(self.problems(self.with_steps(lambda s: s, path="$RUNNER_TEMPX/arts"))), 1)

    def test_repo_workflows_pass(self):
        import yaml
        root = pathlib.Path(__file__).resolve().parents[1]
        for name in ("pr-gates.yml", "nightly-full.yml"):
            doc = yaml.safe_load((root / ".github/workflows" / name).read_text(encoding="utf-8"))
            self.assertEqual(ci_invariants.artifact_dirs_not_cleaned(doc), [], name)


if __name__ == "__main__":
    unittest.main()
