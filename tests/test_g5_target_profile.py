"""G5 受測服務宣告（scripts/g5_target_profile.py）的 loader、schema 與 validate 用檢查（#319）。"""
from __future__ import annotations

import pathlib
import sys
import unittest

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import g5_target_profile as tp  # noqa: E402
from vibesec_policy import tree_copy  # noqa: E402

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
LAB = "http://127.0.0.1:8000"


def write_profiles(root: pathlib.Path, targets: object, *, raw: str | None = None) -> None:
    """把 root 的宣告檔換成 targets（raw 不為 None 時直接寫入該文字）。"""
    path = root / tp.PROFILE_REL
    path.write_text(raw if raw is not None else yaml.safe_dump({"targets": targets}, allow_unicode=True), encoding="utf-8")


def one_target(checks: object, origin: str = LAB) -> dict:
    return {origin: {"name": "t", "checks": checks}}


SESSION = {"session_check": {"protected_paths": ["/me"]}}


class CanonicalOriginTests(unittest.TestCase):
    def test_canonical_form_and_mismatches(self):
        self.assertEqual(tp.canonical_origin("http://127.0.0.1:8000/x?y=1"), LAB)
        self.assertEqual(tp.canonical_origin("HTTP://LOCALHOST"), "http://localhost:80")
        self.assertEqual(tp.canonical_origin("https://api.test"), "https://api.test:443")
        self.assertEqual(tp.canonical_origin("http://[::1]:9000/"), "http://[::1]:9000")
        for bad in (None, "", "ftp://x", "http://u@h", "not a url"):
            with self.subTest(bad=bad):
                self.assertIsNone(tp.canonical_origin(bad))


class LoaderTests(unittest.TestCase):
    def test_repo_file_is_valid_and_declares_the_lab(self):
        self.assertEqual(tp.file_problems(REPO_ROOT), [])
        lab = tp.load_target_profile(REPO_ROOT, LAB)
        self.assertIsInstance(lab, tp.TargetProfile)
        self.assertEqual(lab.origin, LAB)
        self.assertEqual(lab.protected_paths(), ("/me", "/users", "/admin/users"))
        self.assertEqual(lab.bola_resources(),
                         (tp.BolaResource(path="/users/1/notes", owner="account_a", owner_marker="SECRET-ALICE-NOTE"),))

    def test_origin_must_match_exactly(self):
        with tree_copy("mode: shadow") as root:
            write_profiles(root, one_target(SESSION))
            self.assertIsInstance(tp.load_target_profile(root, LAB + "/some/path"), tp.TargetProfile)
            for other in ("http://127.0.0.1:8001", "https://127.0.0.1:8000", "http://localhost:8000",
                          "http://127.0.0.1", "http://sub.127.0.0.1:8000"):
                with self.subTest(other=other):
                    got = tp.load_target_profile(root, other)
                    self.assertIsInstance(got, tp.NoProfile)
                    self.assertEqual(got.origin, tp.canonical_origin(other))
            self.assertEqual(tp.load_target_profile(root, "not a url"), tp.NoProfile(None))

    def test_declaration_lookup_and_not_applicable(self):
        with tree_copy("mode: shadow") as root:
            write_profiles(root, one_target({
                "session_check": {"not_applicable": "沒有需要登入的端點"},
                "bola_idor": {"resources": [{"path": "/a/1", "owner": "account_a"}]},
            }))
            prof = tp.load_target_profile(root, LAB)
            self.assertIsInstance(prof, tp.TargetProfile)
            self.assertEqual(prof.protected_paths(), tp.NotApplicable("沒有需要登入的端點"))
            self.assertEqual(prof.declaration("session_check"), tp.NotApplicable("沒有需要登入的端點"))
            self.assertEqual(prof.bola_resources(), (tp.BolaResource("/a/1", "account_a", None),))
            write_profiles(root, one_target({}))
            empty = tp.load_target_profile(root, LAB)
            self.assertIsNone(empty.protected_paths())
            self.assertIsNone(empty.bola_resources())
            self.assertIsNone(empty.declaration("bola_idor"))

    def test_invalid_files_are_invalid_not_absent(self):
        cases = {
            "missing_file": None,
            "yaml_syntax": "targets: [unclosed",
            "not_a_mapping": "- a\n- b\n",
            "duplicate_origin": (f'targets:\n  "{LAB}":\n    name: a\n    checks: {{}}\n'
                                 f'  "{LAB}":\n    name: b\n    checks: {{}}\n'),
            "na_without_reason": one_target({"session_check": {"not_applicable": ""}}),
            "na_whitespace_reason": one_target({"session_check": {"not_applicable": "   "}}),
            "na_null_reason": one_target({"session_check": {"not_applicable": None}}),
            "na_true": one_target({"session_check": {"not_applicable": True}}),
            "na_mixed_with_decl": one_target({"session_check": {"not_applicable": "x", "protected_paths": ["/me"]}}),
            "empty_protected_paths": one_target({"session_check": {"protected_paths": []}}),
            "off_origin_path": one_target({"session_check": {"protected_paths": ["//evil.example/api"]}}),
            "absolute_url_path": one_target({"session_check": {"protected_paths": ["http://evil.example/api"]}}),
            "relative_path": one_target({"session_check": {"protected_paths": ["@evil.example/api"]}}),
            "path_with_space": one_target({"session_check": {"protected_paths": [" /me "]}}),
            "int_path": one_target({"session_check": {"protected_paths": ["/me", 123]}}),
            "bare_string_paths": one_target({"session_check": {"protected_paths": "/me"}}),
            "unknown_check": one_target({"no_such_check": {"not_applicable": "x"}}),
            "bola_owner_b": one_target({"bola_idor": {"resources": [{"path": "/a", "owner": "account_b"}]}}),
            "bola_no_resources": one_target({"bola_idor": {"resources": []}}),
            "bola_empty_marker": one_target({"bola_idor": {"resources": [{"path": "/a", "owner": "account_a",
                                                                          "owner_marker": ""}]}}),
            "non_canonical_origin": one_target(SESSION, origin="http://127.0.0.1"),
            "origin_with_path": one_target(SESSION, origin=LAB + "/api"),
            "wildcard_origin": one_target(SESSION, origin="http://*.example:80"),
            # 以下符合 schema 的 pattern，只有正規化檢查抓得到
            "uppercase_host": one_target(SESSION, origin="http://LocalHost:8000"),
            "leading_zero_port": one_target(SESSION, origin="http://127.0.0.1:08000"),
        }
        for label, content in cases.items():
            with self.subTest(case=label), tree_copy("mode: shadow") as root:
                if content is None:
                    (root / tp.PROFILE_REL).unlink(missing_ok=True)
                elif isinstance(content, str):
                    write_profiles(root, None, raw=content)
                else:
                    write_profiles(root, content)
                problems = tp.file_problems(root)
                self.assertTrue(problems, f"{label} 應回報問題")
                got = tp.load_target_profile(root, LAB)
                self.assertIsInstance(got, tp.InvalidProfile, label)
                self.assertTrue(got.reason.strip())

    def test_missing_schema_is_invalid(self):
        with tree_copy("mode: shadow") as root:
            (root / tp.SCHEMA_REL).unlink(missing_ok=True)
            self.assertTrue(tp.file_problems(root))
            self.assertIsInstance(tp.load_target_profile(root, LAB), tp.InvalidProfile)


class LegacyProtectedPathsTests(unittest.TestCase):
    def test_reports_any_protected_paths_key(self):
        self.assertEqual(tp.legacy_protected_paths({"gates": {"g5_dast_api": {"checks": []}}}), [])
        self.assertEqual(tp.legacy_protected_paths(None), [])
        self.assertEqual(tp.legacy_protected_paths({"gates": {"g5_dast_api": {"protected_paths": ["/me"]}}}),
                         ["gates.g5_dast_api.protected_paths"])
        self.assertEqual(tp.legacy_protected_paths({"a": [{"protected_paths": None}]}), ["a[0].protected_paths"])

    def test_repo_vibesec_yaml_has_none(self):
        cfg = yaml.safe_load((REPO_ROOT / "vibesec.yaml").read_text(encoding="utf-8"))
        self.assertEqual(tp.legacy_protected_paths(cfg), [])


if __name__ == "__main__":
    unittest.main()
