"""受測服務宣告（scripts/target_profile.py）的 loader、schema 與 validate 用檢查（#319）。"""
# 檔名維持 test_g5_target_profile.py（#453 改名時沒有跟著改）：validate.py 規定 default branch 有的測試檔不得在受驗樹中被刪除，
# 改名會被判成刪除。要不要讓這條規則認得改名，由人類在 #464 決定。
from __future__ import annotations

import pathlib
import sys
import unittest

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import target_profile as tp  # noqa: E402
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
        self.assertEqual(lab.for_check("session_check"), ("/me", "/users", "/admin/users"))
        self.assertEqual(lab.for_check("bola_idor"),
                         (tp.BolaResource(path="/users/1/notes", owner="account_a", owner_marker="SECRET-ALICE-NOTE"),))
        # 靶場的宣告要重現 PR 前探針實際打的路徑（#319）
        self.assertEqual(lab.for_check("swagger_exposed"), ("/openapi.json", "/docs", "/redoc", "/swagger", "/swagger.json"))
        self.assertEqual(lab.for_check("graphql_introspection"), "/graphql")
        self.assertEqual(lab.for_check("ssrf_metadata"), (tp.SsrfCandidate(path="/fetch", method="GET", param="url"),))
        self.assertEqual(lab.for_check("rate_limit"),
                         tp.LoginEndpoint(path="/login", method="POST", format="json",
                                          username_field="username", password_field="password"))
        # 每條 jwt_paths 分別判定（#552）：靶場只列真的受 JWT 保護的 /me
        self.assertEqual(lab.for_check("jwt_alg_none"), ("/me",))
        self.assertEqual(lab.for_check("jwt_alg_confusion"), lab.for_check("jwt_alg_none"))
        api = lab.for_check("cors_reflect_origin")
        self.assertEqual(api, lab.for_check("debug_stacktrace"))
        for p in ("/me", "/users", "/admin/users", "/api/me", "/profile", "/users/me", "/account", "/openapi.json", "/",
                  "/login", "/chat", "/graphql"):
            self.assertIn(p, api)
        for cid in tp.DECLARABLE_CHECKS:
            self.assertIsNotNone(lab.for_check(cid), cid)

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
            self.assertEqual(prof.for_check("session_check"), tp.NotApplicable("沒有需要登入的端點"))
            self.assertEqual(prof.for_check("bola_idor"), (tp.BolaResource("/a/1", "account_a", None),))
            write_profiles(root, one_target({}))
            empty = tp.load_target_profile(root, LAB)
            for cid in tp.DECLARABLE_CHECKS:
                self.assertIsNone(empty.for_check(cid), cid)
                self.assertIn("未宣告", empty.undeclared_reason(cid))
            self.assertIsNone(tp.NoProfile("http://x:1").for_check("bola_idor"))

    def test_shared_path_lists_and_per_check_declarations(self):
        with tree_copy("mode: shadow") as root:
            doc = {"targets": {LAB: {
                "name": "t",
                "api_paths": ["/a", "/b"],
                "jwt_paths": ["/me"],
                "checks": {
                    "debug_stacktrace": {"not_applicable": "錯誤頁由閘道統一處理"},
                    "jwt_alg_confusion": {"not_applicable": "只用 HS256"},
                    "ssrf_metadata": {"candidates": [{"path": "/f", "method": "POST", "param": "src"}],
                                      "canary": {"url": "http://10.0.0.5:8080/health", "marker": "INTERNAL-OK"}},
                    "rate_limit": {"path": "/auth", "method": "POST", "format": "form",
                                   "username_field": "user", "password_field": "pw"},
                    "graphql_introspection": {"path": "/gql"},
                    "swagger_exposed": {"doc_paths": ["/api-docs"]},
                },
            }}}
            write_profiles(root, None, raw=yaml.safe_dump(doc, allow_unicode=True))
            self.assertEqual(tp.file_problems(root), [])
            prof = tp.load_target_profile(root, LAB)
            self.assertEqual(prof.for_check("cors_reflect_origin"), ("/a", "/b"))
            self.assertEqual(prof.for_check("debug_stacktrace"), tp.NotApplicable("錯誤頁由閘道統一處理"))
            self.assertEqual(prof.for_check("jwt_alg_none"), ("/me",))
            self.assertEqual(prof.for_check("jwt_alg_confusion"), tp.NotApplicable("只用 HS256"))
            # 宣告的 canary（#552）帶進每個候選端點；沒宣告時兩欄是 None（探針改用預設的 127.0.0.1:<port>/openapi.json）
            self.assertEqual(prof.for_check("ssrf_metadata"),
                             (tp.SsrfCandidate("/f", "POST", "src", "http://10.0.0.5:8080/health", "INTERNAL-OK"),))
            self.assertEqual(prof.for_check("rate_limit"), tp.LoginEndpoint("/auth", "POST", "form", "user", "pw"))
            self.assertEqual(prof.for_check("graphql_introspection"), "/gql")
            self.assertEqual(prof.for_check("swagger_exposed"), ("/api-docs",))
            for cid in ("bola_idor", "session_check"):
                self.assertIsNone(prof.for_check(cid))

    def test_make_profile_validates_the_entry(self):
        good = tp.make_profile(REPO_ROOT, "http://127.0.0.1:9", {"name": "eval", "jwt_paths": ["/me"], "checks": {}})
        self.assertIsInstance(good, tp.TargetProfile)
        self.assertEqual(good.for_check("jwt_alg_none"), ("/me",))
        bad = tp.make_profile(REPO_ROOT, "http://127.0.0.1:9", {"name": "eval", "jwt_paths": [], "checks": {}})
        self.assertIsInstance(bad, tp.InvalidProfile)
        self.assertIsInstance(tp.make_profile(REPO_ROOT, "http://127.0.0.1", {"name": "e", "checks": {}}),
                              tp.InvalidProfile)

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
            # PR 2 的宣告
            "shared_check_with_paths": one_target({"cors_reflect_origin": {"paths": ["/a"]}}),
            "empty_api_paths": {LAB: {"name": "t", "api_paths": [], "checks": {}}},
            "off_origin_api_path": {LAB: {"name": "t", "api_paths": ["//evil.example/x"], "checks": {}}},
            "ssrf_no_candidates": one_target({"ssrf_metadata": {"candidates": []}}),
            "ssrf_bad_method": one_target({"ssrf_metadata": {"candidates": [{"path": "/f", "method": "DELETE", "param": "u"}]}}),
            "ssrf_canary_no_marker": one_target({"ssrf_metadata": {
                "candidates": [{"path": "/f", "method": "GET", "param": "u"}], "canary": {"url": "http://10.0.0.5/"}}}),
            "ssrf_canary_empty_marker": one_target({"ssrf_metadata": {
                "candidates": [{"path": "/f", "method": "GET", "param": "u"}], "canary": {"url": "http://10.0.0.5/", "marker": ""}}}),
            "ssrf_canary_not_http": one_target({"ssrf_metadata": {
                "candidates": [{"path": "/f", "method": "GET", "param": "u"}], "canary": {"url": "file:///etc/passwd", "marker": "root"}}}),
            "ssrf_canary_extra_key": one_target({"ssrf_metadata": {
                "candidates": [{"path": "/f", "method": "GET", "param": "u"}],
                "canary": {"url": "http://10.0.0.5/", "marker": "x", "port": 8000}}}),
            "ssrf_param_with_space": one_target({"ssrf_metadata": {"candidates": [{"path": "/f", "method": "GET", "param": "u rl"}]}}),
            "rate_limit_bad_format": one_target({"rate_limit": {"path": "/l", "method": "POST", "format": "xml",
                                                                "username_field": "u", "password_field": "p"}}),
            "rate_limit_missing_field": one_target({"rate_limit": {"path": "/l", "method": "POST", "format": "json",
                                                                   "username_field": "u"}}),
            "graphql_no_path": one_target({"graphql_introspection": {}}),
            "swagger_empty": one_target({"swagger_exposed": {"doc_paths": []}}),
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


LEGACY_PROFILE, NEW_PROFILE = "config/g5-targets.yaml", "config/target-profiles.yaml"   # #453 改名前後
LEGACY_SCHEMA, NEW_SCHEMA = "schemas/g5-target.schema.json", "schemas/target-profile.schema.json"


class RenamedProfileTests(unittest.TestCase):
    """#453 PR 2：只認新檔名；樹裡只有舊檔名時宣告檔無效，訊息提示已改名（不默默讀舊檔，也不只寫「讀不到」）。"""

    def test_only_the_legacy_profile_file_is_invalid_and_says_it_was_renamed(self):
        with tree_copy("mode: shadow") as root:
            (root / NEW_PROFILE).rename(root / LEGACY_PROFILE)
            got = tp.load_target_profile(root, LAB)
            self.assertIsInstance(got, tp.InvalidProfile)
            self.assertIn(f"已改名為 {NEW_PROFILE}", getattr(got, "reason", ""))
            self.assertTrue(tp.file_problems(root))

    def test_only_the_legacy_schema_is_invalid_and_says_it_was_renamed(self):
        with tree_copy("mode: shadow") as root:
            (root / tp.SCHEMA_REL).rename(root / LEGACY_SCHEMA)
            problems = tp.file_problems(root)
            self.assertTrue(any(f"已改名為 {NEW_SCHEMA}" in p for p in problems), problems)
            self.assertIsInstance(tp.load_target_profile(root, LAB), tp.InvalidProfile)

    def test_a_legacy_file_is_never_read(self):
        """舊檔宣告了新檔沒有的 origin：查那個 origin 仍是 NoProfile，舊檔的內容完全不生效。"""
        other = "http://127.0.0.1:9"
        with tree_copy("mode: shadow") as root:
            legacy = yaml.safe_load((root / tp.PROFILE_REL).read_text(encoding="utf-8"))
            legacy["targets"][other] = {"name": "only-in-legacy", "checks": SESSION}
            (root / LEGACY_PROFILE).write_text(yaml.safe_dump(legacy, allow_unicode=True), encoding="utf-8")
            self.assertIsInstance(tp.load_target_profile(root, other), tp.NoProfile)

    def test_errors_in_the_new_profile_file_name_it(self):
        with tree_copy("mode: shadow") as root:
            (root / tp.PROFILE_REL).write_text("targets: [", encoding="utf-8")
            got = tp.load_target_profile(root, LAB)
            self.assertIsInstance(got, tp.InvalidProfile)
            self.assertIn(NEW_PROFILE, got.reason)
            self.assertNotIn(LEGACY_PROFILE, got.reason)

    def test_undeclared_reasons_name_the_new_profile_file(self):
        with tree_copy("mode: shadow") as root:
            missing = tp.load_target_profile(root, "http://127.0.0.1:9")
            declared = tp.load_target_profile(root, LAB)
            self.assertIsInstance(missing, tp.NoProfile)
            self.assertIsInstance(declared, tp.TargetProfile)
            for prof in (missing, declared):
                with self.subTest(kind=type(prof).__name__):
                    self.assertIn(NEW_PROFILE, prof.undeclared_reason("graphql_introspection"))

    def test_make_profile_names_the_new_profile_file(self):
        """評測以 make_profile 直接建宣告（不讀宣告檔）：訊息照樣寫宣告檔名。"""
        with tree_copy("mode: shadow") as root:
            got = tp.make_profile(root, LAB, {"name": "t", "checks": {}})
            self.assertIsInstance(got, tp.TargetProfile)
            self.assertIn(NEW_PROFILE, got.undeclared_reason("graphql_introspection"))

    def test_profile_errors_reports_each_problem_once(self):
        """validate.py 逐筆報 profile_errors 的結果：每個檔案只報一次，只有舊檔名時說「改名」，新舊並存時說「刪掉舊檔」。"""
        with tree_copy("mode: shadow") as root:
            self.assertEqual(tp.profile_errors(root), [])
            (root / tp.PROFILE_REL).rename(root / LEGACY_PROFILE)   # 只有舊檔名
            errors = tp.profile_errors(root)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn(f"已改名為 {NEW_PROFILE}", errors[0])
            (root / NEW_PROFILE).write_text((root / LEGACY_PROFILE).read_text(encoding="utf-8"), encoding="utf-8")   # 新舊並存
            errors = tp.profile_errors(root)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn(f"刪掉 {LEGACY_PROFILE}", errors[0])
            (root / LEGACY_SCHEMA).write_text((root / NEW_SCHEMA).read_text(encoding="utf-8"), encoding="utf-8")
            errors = tp.profile_errors(root)
            self.assertEqual(len(errors), 2, errors)
            self.assertIn(f"刪掉 {LEGACY_SCHEMA}", errors[1])
            (root / NEW_PROFILE).write_text("targets: [", encoding="utf-8")   # 宣告檔本身的問題也在裡面
            self.assertTrue(any("無法解析" in e for e in tp.profile_errors(root)))

    def test_legacy_files_left_in_the_tree_are_listed(self):
        """改名後，舊檔名的宣告檔或 schema 又出現（例如 rebase 帶回來）：loader 不讀它，validate.py 要報錯。"""
        with tree_copy("mode: shadow") as root:
            self.assertEqual(tp.legacy_profile_files(root), [])
            (root / LEGACY_PROFILE).write_text("targets: {}\n", encoding="utf-8")
            self.assertEqual(tp.legacy_profile_files(root), [LEGACY_PROFILE])
            (root / LEGACY_SCHEMA).write_text("{}", encoding="utf-8")
            self.assertEqual(tp.legacy_profile_files(root), [LEGACY_PROFILE, LEGACY_SCHEMA])
            self.assertIsInstance(tp.load_target_profile(root, LAB), tp.TargetProfile)   # 新檔仍是唯一的來源


if __name__ == "__main__":
    unittest.main()
