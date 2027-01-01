"""政策例外的 path_glob 嚴格 glob 語意（#159）：*／?／[...] 不跨越 /，** 須為獨立整段元件。

驗證項目：
1. path_matches 語意：單一 *、**、a/**/b、?、[...]、大小寫敏感；
2. 無法解析的 path_glob（a**b、未閉合 [、空 []、無效區間 [z-a]）拋出 InvalidPathGlobError，
   ProjectPolicy.for_project 將其 fail-closed 忽略並寫入 ignored，不退回 fnmatch；
3. 現行 config/policy/blocking-policy.yaml 的 4 筆例外對受驗樹所有追蹤檔的比對結果與舊 fnmatchcase 完全相同；
4. validate.py 對單一 * 不再發出警告，對無法解析的 path_glob 記為錯誤。
"""
import fnmatch
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import date

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from vibesec_policy import (  # noqa: E402
    InvalidPathGlobError,
    Policy,
    compile_path_glob,
    path_matches,
    temp_policy_root,
)


class StrictPathGlobTests(unittest.TestCase):
    def test_single_star_does_not_cross_slash(self):
        self.assertTrue(path_matches("app/a.py", "app/*.py"))
        self.assertTrue(path_matches("app/.py", "app/*.py"))
        self.assertFalse(path_matches("app/x/a.py", "app/*.py"))
        self.assertFalse(path_matches("app/x/y/a.py", "app/*.py"))

    def test_double_star_matches_zero_or_more_dirs(self):
        self.assertTrue(path_matches("app/a.py", "app/**"))
        self.assertTrue(path_matches("app/x/y/a.py", "app/**"))
        self.assertFalse(path_matches("app", "app/**"))
        self.assertFalse(path_matches("app2/a.py", "app/**"))

        self.assertTrue(path_matches("a/b", "a/**/b"))
        self.assertTrue(path_matches("a/x/b", "a/**/b"))
        self.assertTrue(path_matches("a/x/y/b", "a/**/b"))
        self.assertFalse(path_matches("a/xb", "a/**/b"))
        self.assertFalse(path_matches("a/b/c", "a/**/b"))

        self.assertTrue(path_matches("b.py", "**/b.py"))
        self.assertTrue(path_matches("x/b.py", "**/b.py"))
        self.assertTrue(path_matches("x/y/b.py", "**/b.py"))
        self.assertFalse(path_matches("xb.py", "**/b.py"))

        self.assertTrue(path_matches("any/path/file.py", "**"))

    def test_question_mark_and_char_class_do_not_cross_slash(self):
        self.assertTrue(path_matches("axb", "a?b"))
        self.assertFalse(path_matches("a/b", "a?b"))
        self.assertTrue(path_matches("a/x/b", "a/?/b"))
        self.assertFalse(path_matches("a///b", "a/?/b"))

        # 字元類別含 /（含區間 [.-0] 或反向類別 [!x]）皆不得比對 /
        self.assertTrue(path_matches("a0b", "a[.-0]b"))
        self.assertFalse(path_matches("a/b", "a[.-0]b"))
        self.assertTrue(path_matches("ayb", "a[!x]b"))
        self.assertFalse(path_matches("axb", "a[!x]b"))
        self.assertFalse(path_matches("a/b", "a[!x]b"))

    def test_noncanonical_paths_never_match(self):
        for path in ("examples/vulnapp/../../app/x.py", "a/x/../b", "a//b", "./x", "a/./b", "/x", r"a\b", "C:/x"):
            with self.subTest(path=path):
                self.assertFalse(path_matches(path, "**"))

    def test_case_sensitive(self):
        self.assertTrue(path_matches("app/a.py", "app/*.py"))
        self.assertFalse(path_matches("App/a.py", "app/*.py"))
        self.assertFalse(path_matches("app/A.PY", "app/*.py"))

    def test_invalid_globs_raise_error(self):
        for bad in ("/examples/**", "./x/**", "a/../b", "a**b", "foo**/bar", "a/**bar", "a/***/b", "app/[a-z", "app/[]", "app/[!]", "app/[z-a]", ""):
            with self.subTest(pattern=bad):
                with self.assertRaises(InvalidPathGlobError):
                    compile_path_glob(bad)

    def test_policy_ignores_invalid_path_glob_fail_closed(self):
        rule = "vibesec.g3.sql-string-concat"
        with temp_policy_root() as pr:
            pf = pr / "config/policy/blocking-policy.yaml"
            pol = yaml.safe_load(pf.read_text(encoding="utf-8"))
            pol["exceptions"] = [
                {"rule_id": rule, "path_glob": "app/*.py", "reason": "r", "approved_by": "@o", "expires": "2099-01-01"},
                {"rule_id": rule, "path_glob": "a**b", "reason": "r", "approved_by": "@o", "expires": "2099-01-01"},
                {"rule_id": rule, "path_glob": "app/[a-z", "reason": "r", "approved_by": "@o", "expires": "2099-01-01"},
            ]
            pf.write_text(yaml.safe_dump(pol, allow_unicode=True, sort_keys=False), encoding="utf-8")
            pp = Policy(pr, risk_tier="L2", project_root=ROOT).for_project(ROOT, scope="full", today=date(2026, 12, 1))
            # 嚴格單一 * 只命中同層，不跨子目錄
            self.assertIsNotNone(pp.classify(rule, "app/a.py")["exception"])
            self.assertIsNone(pp.classify(rule, "app/sub/a.py")["exception"])
            self.assertIsNone(pp.classify(rule, "app/../a.py")["exception"])
            self.assertTrue(any("非正規" in msg for msg in pp.ignored))
            # 無法解析的樣式不套用且列入 ignored
            self.assertIsNone(pp.classify(rule, "a/x/b")["exception"])
            self.assertIsNone(pp.classify(rule, "axb")["exception"])
            self.assertEqual(len(pp.ignored), 3, pp.ignored)
            self.assertTrue(any("a**b" in m and "path_glob 無法解析" in m for m in pp.ignored), pp.ignored)
            self.assertTrue(any("app/[a-z" in m and "path_glob 無法解析" in m for m in pp.ignored), pp.ignored)

    def test_existing_blocking_policy_exceptions_match_identically_on_tracked_files(self):
        pol = yaml.safe_load((ROOT / "config/policy/blocking-policy.yaml").read_text(encoding="utf-8"))
        proc = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True, encoding="utf-8", check=True)
        tracked = [line for line in proc.stdout.splitlines() if line]
        self.assertTrue(tracked)
        for ex in pol.get("exceptions") or []:
            pat = ex["path_glob"]
            old_hits = [p for p in tracked if fnmatch.fnmatchcase(p, pat)]
            new_hits = [p for p in tracked if path_matches(p, pat)]
            self.assertEqual(new_hits, old_hits, f"例外 {ex['rule_id']} @ {pat} 比對結果不一致")


class ValidatePathGlobTests(unittest.TestCase):
    def _run_validate_with_exception(self, path_glob: str) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as td:
            tree = pathlib.Path(td) / "repo"
            shutil.copytree(ROOT, tree, ignore=shutil.ignore_patterns(".git", "__pycache__", "reports", ".venv"))
            pf = tree / "config/policy/blocking-policy.yaml"
            pol = yaml.safe_load(pf.read_text(encoding="utf-8"))
            pol["exceptions"].append({
                "rule_id": "vibesec.g3.sql-string-concat",
                "path_glob": path_glob,
                "reason": "test",
                "approved_by": "@tester",
                "expires": "2099-01-01",
            })
            pf.write_text(yaml.safe_dump(pol, allow_unicode=True, sort_keys=False), encoding="utf-8")
            env = dict(os.environ, VIBESEC_PROJECT_ROOT=str(tree), VIBESEC_VALIDATE_NO_TARGET_CODE="1")
            return subprocess.run(
                [sys.executable, "-X", "utf8", "-B", "-I", str(ROOT / "scripts/validate.py")],
                capture_output=True, text=True, encoding="utf-8", env=env,
            )

    def test_validate_no_warning_for_single_star(self):
        proc = self._run_validate_with_exception("app/*.py")
        self.assertNotIn("單一 *", proc.stdout)
        self.assertNotIn("app/*.py", proc.stdout)
        self.assertNotIn("path_glob 無法解析", proc.stdout)

    def test_validate_errors_on_invalid_path_glob(self):
        for bad in ("/examples/**", "./x/**", "a/../b", "a**b", "app/[a-z"):
            with self.subTest(pattern=bad):
                proc = self._run_validate_with_exception(bad)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn("path_glob 無法解析", proc.stdout)
                self.assertIn(bad, proc.stdout)


if __name__ == "__main__":
    unittest.main()
