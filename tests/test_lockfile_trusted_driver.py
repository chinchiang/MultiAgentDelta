"""鎖定檔安裝檢查的驅動程式取自 default branch（#596）。

lockfile-check job 以前直接執行 PR 版的 scripts/lockfile_check.py：PR 同時改壞鎖定檔與這支腳本（讓它不檢查或直接回 0）
就能讓檢查變綠。現在檢查步驟先以 git show 把 default branch 的版本蓋到工作區同一路徑；被安裝的鎖定檔仍是 PR 版。
路徑經步驟的 env（LOCKFILE_DRIVER）傳入，default branch 版的 ci_invariants 也認得這個步驟（PR CI 以它驗受驗樹）。
"""
import pathlib
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_invariants  # noqa: E402

PR_GATES = ROOT / ".github" / "workflows" / "pr-gates.yml"


def load():
    return yaml.safe_load(PR_GATES.read_text(encoding="utf-8"))


def check_step(wf):
    return next(s for s in wf["jobs"]["lockfile-check"]["steps"] if "lockfile_check.py check" in (s.get("run") or ""))


class LockfileCheckRunsTheDefaultBranchDriver(unittest.TestCase):
    def test_the_workflow_passes_the_invariant(self):
        self.assertEqual(ci_invariants.lockfile_check_wiring(load()), [])

    def test_the_trusted_copy_comes_before_every_call(self):
        run = check_step(load())["run"]
        lines = [ln.strip() for ln in run.splitlines() if "lockfile_check.py" in ln or "LOCKFILE_DRIVER" in ln]
        self.assertEqual(lines[0], ci_invariants.LOCKFILE_TRUSTED_FETCH)
        self.assertEqual(check_step(load())["env"]["DEFAULT_BRANCH"], ci_invariants.DEFAULT_BRANCH_EXPR)
        self.assertEqual(check_step(load())["env"]["LOCKFILE_DRIVER"], "scripts/lockfile_check.py")

    def test_dropping_the_trusted_copy_is_caught(self):
        wf = load()
        st = check_step(wf)
        st["run"] = st["run"].replace(ci_invariants.LOCKFILE_TRUSTED_FETCH, "true")
        self.assertTrue(any("#596" in p for p in ci_invariants.lockfile_check_wiring(wf)))

    def test_a_pr_controlled_ref_is_caught(self):
        for ref in ("${{ github.base_ref }}", "${{ github.head_ref }}", ""):
            with self.subTest(ref):
                wf = load()
                check_step(wf)["env"]["DEFAULT_BRANCH"] = ref
                self.assertTrue(any("DEFAULT_BRANCH" in p for p in ci_invariants.lockfile_check_wiring(wf)))

    def test_the_step_replaces_the_pr_copy_and_fails_closed(self):
        """在真的 git repo 裡執行那一行：PR 版被換成 default branch 版；取不到時步驟失敗。"""
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        with tempfile.TemporaryDirectory() as d:
            origin, work = pathlib.Path(d, "origin"), pathlib.Path(d, "work")
            subprocess.run(["git", "init", "-q", "-b", "main", str(origin)], check=True)
            (origin / "scripts").mkdir()
            (origin / "scripts" / "lockfile_check.py").write_text("TRUSTED\n")
            subprocess.run(git + ["-C", str(origin), "add", "-A"], check=True)
            subprocess.run(git + ["-C", str(origin), "commit", "-qm", "base"], check=True)
            subprocess.run(["git", "clone", "-q", str(origin), str(work)], check=True)
            (work / "scripts" / "lockfile_check.py").write_text("import sys; sys.exit(0)  # PR 改的\n")
            subprocess.run(git + ["-C", str(work), "commit", "-qam", "pr"], check=True)
            cmd = ci_invariants.LOCKFILE_TRUSTED_FETCH
            env = {"LOCKFILE_DRIVER": check_step(load())["env"]["LOCKFILE_DRIVER"], "PATH": "/usr/bin:/bin"}
            ok = subprocess.run(["bash", "-eo", "pipefail", "-c", cmd], cwd=work, env={**env, "DEFAULT_BRANCH": "main"})
            self.assertEqual(ok.returncode, 0)
            self.assertEqual((work / "scripts" / "lockfile_check.py").read_text(), "TRUSTED\n")
            bad = subprocess.run(["bash", "-eo", "pipefail", "-c", cmd + "\necho reached"], cwd=work, capture_output=True, text=True, encoding="utf-8",
                                 env={**env, "DEFAULT_BRANCH": "no-such-branch"})
            self.assertNotEqual(bad.returncode, 0)
            self.assertNotIn("reached", bad.stdout)


if __name__ == "__main__":
    unittest.main()
