"""受信任驗證不執行 PR 的程式（#508）。

以前 pr-gates.yml 的 repo-validate job 先執行 PR 的 scripts/validate.py，之後在同一個 job 執行 default branch 的
_trusted/scripts/validate.py 與裁決檢查：PR 的程式可以先改寫 _trusted/、$GITHUB_PATH 或 site-packages。現在受信任版本
在獨立的 repo-validate-trusted job，validate.py 設 VIBESEC_VALIDATE_NO_TARGET_CODE=1 時不執行受驗樹的 selftest 與 tests/。
"""
import os
import pathlib
import subprocess
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_invariants as ci  # noqa: E402
import ci_validate  # noqa: E402

VALIDATE = ROOT / "scripts/validate.py"
FLAG = "VIBESEC_VALIDATE_NO_TARGET_CODE"
# 防遞迴：不認旗標的 validate（#508 之前）會在副本裡執行 tests/，又跑到這裡；巢狀的那一次直接略過
NESTED = "VIBESEC_TRUSTED_SPLIT_TEST_NESTED"


def _env(**kw):
    env = {k: v for k, v in os.environ.items() if k not in ("VIBESEC_PROJECT_ROOT", FLAG)}
    return {**env, NESTED: "1", **kw}


@unittest.skipIf(os.environ.get(NESTED), "巢狀執行（外層的測試正在跑 validate）")
class TrustedValidateRunsNoTargetCode(unittest.TestCase):
    def test_flag_skips_target_selftests_and_unittests(self):
        """受驗樹放了會留下記號的 selftest 與 unittest：設旗標時兩者都不執行，其餘檢查照常跑完。"""
        with ci_validate.enforce_copy(ROOT) as tree:
            tree = pathlib.Path(tree)
            marks = tree.parent / "marks"
            marks.mkdir()
            (tree / "scripts/zz_marker.py").write_text(
                "import pathlib, sys\n"
                "def selftest():\n"
                f"    pathlib.Path({str(marks / 'selftest')!r}).write_text('ran')\n"
                "    return []\n"
                "if __name__ == '__main__' and sys.argv[1:] == ['selftest']:\n"
                "    selftest()\n", encoding="utf-8")
            (tree / "tests/test_zz_marker.py").write_text(
                "import pathlib, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_mark(self):\n"
                f"        pathlib.Path({str(marks / 'unittest')!r}).write_text('ran')\n", encoding="utf-8")
            r = subprocess.run([sys.executable, "-X", "utf8", "-I", str(VALIDATE)], cwd=tree, capture_output=True, text=True, encoding="utf-8",
                               env=_env(VIBESEC_PROJECT_ROOT=str(tree), **{FLAG: "1"}), timeout=600)
            out = r.stdout + r.stderr
            self.assertEqual(sorted(p.name for p in marks.iterdir()), [], f"受驗樹的程式被執行了：\n{out[-2000:]}")
            self.assertRegex(out, r"通過 \d+ 項；警告 \d+；錯誤 \d+", "validate 沒有跑完")

    def test_flag_on_own_tree_is_an_error(self):
        """驗自己時設旗標等於少跑 selftest：validate 回報錯誤，不是安靜略過。"""
        r = subprocess.run([sys.executable, "-X", "utf8", "-I", str(VALIDATE)], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                           env=_env(**{FLAG: "1"}), timeout=600)
        self.assertEqual(r.returncode, 1, (r.stdout + r.stderr)[-1500:])
        self.assertIn(f"{FLAG}=1 只能搭配", r.stdout + r.stderr)


class TrustedValidateWiring(unittest.TestCase):
    def setUp(self):
        self.wf = yaml.safe_load((ROOT / ".github/workflows/pr-gates.yml").read_text(encoding="utf-8"))

    def test_real_workflow_is_wired(self):
        self.assertEqual(ci.trusted_validate_wiring(self.wf), [])

    def test_pr_script_in_trusted_job_is_reported(self):
        """受信任 job 出現 python3 scripts/…（PR 的程式）→ 報錯（issue #508 的驗收條件）。"""
        steps = self.wf["jobs"][ci.TRUSTED_VALIDATE_JOB]["steps"]
        steps.insert(4, {"name": "PR 版", "run": "python3 scripts/validate.py"})
        got = ci.trusted_validate_wiring(self.wf)
        self.assertTrue(any("執行 PR 的 scripts/" in m for m in got), got)

    def test_trusted_validate_back_in_pr_job_is_reported(self):
        """受信任版 validate 移回 PR 版的 job（拿掉獨立 job）→ 報錯。"""
        self.wf["jobs"].pop(ci.TRUSTED_VALIDATE_JOB)
        got = ci.trusted_validate_wiring(self.wf)
        self.assertTrue(any("沒有受信任驗證 job" in m for m in got), got)

    def test_trusted_node_tests_run_before_any_pr_code(self):
        """repo-validate 裡以 default branch 測試檔測 PR 的 .js：排在本 job 所有 PR 程式之前，_trusted/ 不會先被改寫。"""
        steps = self.wf["jobs"]["repo-validate"]["steps"]
        runs = [str(s.get("run") or "") for s in steps]
        trusted_at = next(i for i, r in enumerate(runs) if "_trusted/.github/scripts/" in r)
        pr_code_at = [i for i, s in enumerate(steps) if ci.untrusted_script_runs(runs[i])
                      or "node --test .github/" in runs[i] or str(s.get("uses") or "").startswith("./")]
        self.assertTrue(pr_code_at)
        self.assertLess(trusted_at, min(pr_code_at), [s.get("name") for s in steps])


if __name__ == "__main__":
    unittest.main()
