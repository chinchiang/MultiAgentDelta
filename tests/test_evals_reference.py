"""評測案例與 baseline 相對 default branch 只允許新增（#511）。

以前 validate 只檢查受驗樹內部一致：同一個 PR 把案例刪掉或改弱，再一起改 split.yaml、baseline.yaml 就會通過。
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_validate  # noqa: E402
import run_evals  # noqa: E402

VALIDATE = ROOT / "scripts/validate.py"
FLAG = "VIBESEC_VALIDATE_NO_TARGET_CODE"
NESTED = "VIBESEC_EVALS_REFERENCE_TEST_NESTED"
CASE = """id: c1
gate: G3
domain: injection
title: t
input:
  kind: code
  snippet: "eval(x)"
expected:
  should_flag: true
  rule_id: vibesec.g3.sql-string-concat
held_out: true
"""


class ReferenceGaps(unittest.TestCase):
    def setUp(self):
        self.assertTrue(hasattr(run_evals, "reference_gaps"), "run_evals 沒有 reference_gaps（#511 尚未實作）")
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.ref = pathlib.Path(d.name) / "ref"
        (self.ref / "evals/cases/g3").mkdir(parents=True)
        (self.ref / "evals/fixtures/f").mkdir(parents=True)
        (self.ref / "evals/cases/g3/c1.yaml").write_text(CASE, encoding="utf-8")
        (self.ref / "evals/baseline.yaml").write_text("executed:\n  - c1\n", encoding="utf-8")
        (self.ref / "evals/fixtures/f/a.txt").write_text("a\n", encoding="utf-8")
        self.mine = pathlib.Path(d.name) / "mine"
        shutil.copytree(self.ref, self.mine)

    def gaps(self):
        return run_evals.reference_gaps(self.ref, self.mine)

    def edit(self, rel, old, new):
        p = self.mine / rel
        s = p.read_text(encoding="utf-8")
        self.assertIn(old, s)
        p.write_text(s.replace(old, new), encoding="utf-8")

    def assert_one(self, text):
        got = self.gaps()
        self.assertEqual(len(got), 1, got)
        self.assertIn(text, got[0])

    def test_identical_and_additions_pass(self):
        self.assertEqual(self.gaps(), [])
        (self.mine / "evals/cases/g3/c2.yaml").write_text(CASE.replace("id: c1", "id: c2"), encoding="utf-8")
        self.edit("evals/baseline.yaml", "  - c1\n", "  - c1\n  - c2\n")
        (self.mine / "evals/fixtures/f/b.txt").write_text("b\n", encoding="utf-8")
        self.assertEqual(self.gaps(), [])

    def test_title_and_notes_may_change(self):
        self.edit("evals/cases/g3/c1.yaml", "title: t", "title: 新標題\nnotes: 補充")
        self.assertEqual(self.gaps(), [])

    def test_each_protected_field(self):
        for old, new, field in (("gate: G3", "gate: G4", "gate"), ("domain: injection", "domain: xss", "domain"),
                                ('"eval(x)"', '"x"', "input"), ("should_flag: true", "should_flag: false", "expected"),
                                ("rule_id: vibesec.g3.sql-string-concat", "rule_id: null", "expected"),
                                ("held_out: true", "held_out: false", "held_out")):
            with self.subTest(field=field, new=new):
                shutil.copy(self.ref / "evals/cases/g3/c1.yaml", self.mine / "evals/cases/g3/c1.yaml")
                self.edit("evals/cases/g3/c1.yaml", old, new)
                self.assert_one(f"案例 c1 的 {field} ")

    def test_delete_and_rename(self):
        (self.mine / "evals/cases/g3/c1.yaml").rename(self.mine / "evals/cases/g3/c9.yaml")
        self.assert_one("案例 c1 被刪除或改名")

    def test_baseline_removal(self):
        self.edit("evals/baseline.yaml", "  - c1\n", "")
        self.assert_one("executed 移出了 ['c1']")

    def test_fixture_change_and_delete(self):
        self.edit("evals/fixtures/f/a.txt", "a", "z")
        self.assert_one("evals/fixtures/f/a.txt")
        (self.mine / "evals/fixtures/f/a.txt").unlink()
        self.assert_one("evals/fixtures/f/a.txt")

    def test_unparsable_case_is_reported(self):
        (self.mine / "evals/cases/g3/c1.yaml").write_text("id: [", encoding="utf-8")
        self.assert_one("無法讀取或解析")


@unittest.skipIf(os.environ.get(NESTED), "巢狀執行（外層的測試正在跑 validate）")
class ValidateUsesReference(unittest.TestCase):
    def test_weakened_case_in_target_tree_is_an_error(self):
        """受信任版 validate 驗另一棵樹：改弱一個案例的 input → 回報錯誤並指出案例。"""
        with ci_validate.enforce_copy(ROOT) as tree:
            tree = pathlib.Path(tree)
            case = sorted((tree / "evals/cases/g4").glob("*.yaml"))[0]
            s = case.read_text(encoding="utf-8")
            case.write_text(s.replace("input:\n", "input:\n  weakened: true\n", 1), encoding="utf-8")
            env = {k: v for k, v in os.environ.items() if k not in ("VIBESEC_PROJECT_ROOT", FLAG)}
            env.update({NESTED: "1", "VIBESEC_PROJECT_ROOT": str(tree), FLAG: "1"})
            r = subprocess.run([sys.executable, "-X", "utf8", "-I", str(VALIDATE)], cwd=tree, capture_output=True, text=True,
                               encoding="utf-8", env=env, timeout=600)
            out = r.stdout + r.stderr
            self.assertIn(f"案例 {case.stem} 的 input 與 default branch 不同", out, out[-1500:])
            self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main()
