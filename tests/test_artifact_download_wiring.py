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



if __name__ == "__main__":
    unittest.main()
