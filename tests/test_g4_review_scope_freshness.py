"""G4 審查紀錄依受審範圍（git blob ID）判斷有效性測試（#361）。

涵蓋：
  1. 純函式 scope_valid：
     - 範圍外且非 PR 變更的檔案變動（如合併 main）→ 有效；
     - 範圍內路徑在 head 內容變更 → 無效，點名該路徑；
     - 範圍內路徑在 head 被刪除 → 無效，點名該路徑；
     - PR 變更了不在受審範圍內的檔案 → 無效，點名該檔案；
     - PR 只變更 reviews/g4/、rulings/ → 不影響有效性；
     - 受審範圍為空（例如只有 sub-agent）→ 無效，寫明沒有受審範圍；
     - 未傳 base（changed_files=None）：gate（check_coverage=True）→ 無效；check（check_coverage=False）→ 有效並寫明「沒有檢查涵蓋」。
  2. 真實 git 歷史端到端測試（find_record / gate / check）：
     - 合併 main 的無關檔案 → 有效；
     - rebase 到新的 main（commit 不再是 head 祖先，受審檔案內容不變）→ 仍有效；
     - 受審檔案修改／刪除 → 無效；
     - PR 變更未受審檔案 → 無效；
     - 只改 reviews/g4/ 與 rulings/ → 有效；
     - 只有 sub-agent 意見 → 無效；
     - gate 未傳 --base → incomplete；
     - check 未傳 --base → 只查第 1 條並印出「沒有檢查涵蓋」。
"""
from __future__ import annotations
import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import g4_review  # noqa: E402
import vibesec_signing  # noqa: E402
from g4_static import LLM_CONTROL  # noqa: E402

from gitrepo import TempRepo, git  # noqa: E402


def _commit_file(repo: pathlib.Path, rel: str, text: str, msg: str) -> str:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    git(repo, "add", "--", rel)
    git(repo, "commit", "-q", "-m", msg)
    return git(repo, "rev-parse", "HEAD").stdout.strip()


def _blob(repo: pathlib.Path, rev: str, rel: str) -> str:
    return git(repo, "rev-parse", f"{rev}:{rel}").stdout.strip()


class ScopeValidPureTests(unittest.TestCase):
    """純函式 scope_valid（不碰 git）。"""

    def test_valid_when_blobs_match_and_pr_changes_covered(self):
        ok, why = g4_review.scope_valid(
            {"app/auth.py": "a" * 40, "docs/threat-model.yaml": "b" * 40},
            {"app/auth.py": "a" * 40, "docs/threat-model.yaml": "b" * 40},
            ["app/auth.py", "reviews/g4/abc.yaml", "rulings/VS-20261005-11111111.yaml"],
        )
        self.assertTrue(ok, why)

    def test_modified_file_in_scope_is_invalid_and_named(self):
        ok, why = g4_review.scope_valid(
            {"app/auth.py": "a" * 40},
            {"app/auth.py": "9" * 40},
            ["app/auth.py"],
        )
        self.assertFalse(ok)
        self.assertIn("app/auth.py", why)
        self.assertIn("內容已變更", why)

    def test_deleted_file_in_scope_is_invalid_and_named(self):
        ok, why = g4_review.scope_valid(
            {"app/auth.py": "a" * 40},
            {"app/auth.py": None},
            ["app/auth.py"],
        )
        self.assertFalse(ok)
        self.assertIn("app/auth.py", why)
        self.assertIn("刪除", why)

    def test_uncovered_pr_change_is_invalid_and_named(self):
        ok, why = g4_review.scope_valid(
            {"app/auth.py": "a" * 40},
            {"app/auth.py": "a" * 40},
            ["app/auth.py", "app/billing.py"],
        )
        self.assertFalse(ok)
        self.assertIn("app/billing.py", why)

    def test_fresh_prefixes_changes_do_not_invalidate(self):
        ok, why = g4_review.scope_valid(
            {"app/auth.py": "a" * 40},
            {"app/auth.py": "a" * 40},
            ["reviews/g4/x.yaml", "reviews/g4/calls/y.json", "rulings/z.yaml"],
        )
        self.assertTrue(ok, why)

    def test_empty_scope_union_is_invalid(self):
        ok, why = g4_review.scope_valid({}, {}, ["app/auth.py"])
        self.assertFalse(ok)
        self.assertIn("受審範圍", why)

    def test_missing_base_fails_closed_when_check_coverage_true(self):
        ok, why = g4_review.scope_valid({"app/auth.py": "a" * 40}, {"app/auth.py": "a" * 40}, None, check_coverage=True)
        self.assertFalse(ok)
        self.assertIn("沒有檢查涵蓋", why)

    def test_missing_base_checks_rule1_only_when_check_coverage_false(self):
        ok, why = g4_review.scope_valid({"app/auth.py": "a" * 40}, {"app/auth.py": "a" * 40}, None, check_coverage=False)
        self.assertTrue(ok)
        self.assertIn("沒有檢查涵蓋", why)


class GitScopeFreshnessTests(unittest.TestCase):
    """真實 git 歷史的端到端測試（含合併 main、rebase、修改／刪除、未涵蓋檔、sub-agent only、gate 無 base、check 無 base）。"""

    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix="vibesec-361-keys-")
        cls.key_dir = pathlib.Path(cls._td.name)
        cls.skey = cls.key_dir / "signing-key"
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(cls.skey), "-q"], check=True, timeout=30)
        cls.skey.chmod(0o600)
        pub = pathlib.Path(str(cls.skey) + ".pub").read_text(encoding="utf-8").strip().split()[:2]
        cls.signers = cls.key_dir / "allowed_signers"
        cls.signers.write_text(f'reviewer@example.com namespaces="{vibesec_signing.NAMESPACE}" {" ".join(pub)}\n', encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def setUp(self):
        ctx = TempRepo()
        self.repo = ctx.__enter__().dir
        self.addCleanup(ctx.__exit__, None, None, None)
        git(self.repo, "checkout", "-q", "-b", "main")
        self.base0 = _commit_file(self.repo, "app/auth.py", "def auth(): return 1\n", "base0")
        git(self.repo, "checkout", "-q", "-b", "pr")
        self.pr1 = _commit_file(self.repo, "app/auth.py", "def auth(): return 2\n", "pr1")
        self.cfg = g4_review.load_cfg()
        self.controls = g4_review.known_controls()

    def _write_signed_record(self, commit: str, scope_files: dict[str, str], *, subagent_only: bool = False) -> str:
        rec = g4_review._example()
        rec.update(commit=commit, scope="diff", diff_base=self.base0, findings=[])
        rec["coverage"] = [{"control_id": LLM_CONTROL, "state": "pass", "reason": None}]
        if subagent_only:
            rec["providers"] = [rec["providers"][0]]
        else:
            rec, stubs = g4_review._make_stub_calls(rec, scope_files=scope_files)
            for cref, cr in stubs.items():
                sig = vibesec_signing.sign(vibesec_signing.canonical_bytes(cr["payload"]), self.skey)
                cp = self.repo / cref
                cp.parent.mkdir(parents=True, exist_ok=True)
                cp.write_text(json.dumps({**cr, "signature": sig}, ensure_ascii=False, indent=2), encoding="utf-8")
                git(self.repo, "add", "--", cref)
        rel = f"reviews/g4/{commit}.yaml"
        _commit_file(self.repo, rel, yaml.safe_dump(rec, allow_unicode=True), "add review record")
        return rel

    def _find(self, head: str, base: str | None):
        with mock.patch.object(g4_review, "PROJECT", self.repo), \
                mock.patch.object(g4_review, "REVIEWS_DIR", self.repo / "reviews/g4"), \
                mock.patch.object(g4_review, "ALLOWED_SIGNERS", self.signers):
            return g4_review.find_record(head, self.cfg, self.controls, base=base)

    def test_merge_main_unrelated_file_keeps_record_valid(self):
        self._write_signed_record(self.pr1, {"app/auth.py": _blob(self.repo, self.pr1, "app/auth.py")})
        # main 新增一個無關的 README.md，PR 把 main 合併進來
        git(self.repo, "checkout", "-q", "main")
        main_tip = _commit_file(self.repo, "README.md", "hello\n", "main readme")
        git(self.repo, "checkout", "-q", "pr")
        git(self.repo, "merge", "-q", "--no-edit", "main")
        head = git(self.repo, "rev-parse", "HEAD").stdout.strip()
        rec, _, _, reason = self._find(head, main_tip)
        self.assertIsNotNone(rec, reason)

    def test_rebase_onto_newer_main_keeps_record_valid_without_ancestor(self):
        # 先把紀錄與呼叫紀錄建在 pr1 上，再把 PR rebase 到新的 main（commit pr1 不再是 head 的祖先！）
        self._write_signed_record(self.pr1, {"app/auth.py": _blob(self.repo, self.pr1, "app/auth.py")})
        git(self.repo, "checkout", "-q", "main")
        main_tip = _commit_file(self.repo, "README.md", "newer main\n", "main advance")
        git(self.repo, "checkout", "-q", "pr")
        git(self.repo, "rebase", "-q", "main")
        head = git(self.repo, "rev-parse", "HEAD").stdout.strip()
        # 確認 pr1 真的不是 head 的祖先
        self.assertNotEqual(git(self.repo, "merge-base", "--is-ancestor", self.pr1, head, check=False).returncode, 0)
        rec, _, _, reason = self._find(head, main_tip)
        self.assertIsNotNone(rec, reason)

    def test_modified_reviewed_file_invalidates_record(self):
        self._write_signed_record(self.pr1, {"app/auth.py": _blob(self.repo, self.pr1, "app/auth.py")})
        head = _commit_file(self.repo, "app/auth.py", "def auth(): return 999\n", "edit reviewed file")
        rec, _, _, reason = self._find(head, self.base0)
        self.assertIsNone(rec)
        self.assertIn("app/auth.py", reason or "")

    def test_deleted_reviewed_file_invalidates_record(self):
        self._write_signed_record(self.pr1, {"app/auth.py": _blob(self.repo, self.pr1, "app/auth.py")})
        git(self.repo, "rm", "-q", "app/auth.py")
        git(self.repo, "commit", "-q", "-m", "delete reviewed file")
        head = git(self.repo, "rev-parse", "HEAD").stdout.strip()
        rec, _, _, reason = self._find(head, self.base0)
        self.assertIsNone(rec)
        self.assertIn("app/auth.py", reason or "")
        self.assertIn("刪除", reason or "")

    def test_pr_modifying_uncovered_file_invalidates_record(self):
        self._write_signed_record(self.pr1, {"app/auth.py": _blob(self.repo, self.pr1, "app/auth.py")})
        head = _commit_file(self.repo, "app/payments.py", "pay = 1\n", "add uncovered file")
        rec, _, _, reason = self._find(head, self.base0)
        self.assertIsNone(rec)
        self.assertIn("app/payments.py", reason or "")

    def test_pr_changing_only_reviews_and_rulings_keeps_record_valid(self):
        self._write_signed_record(self.pr1, {"app/auth.py": _blob(self.repo, self.pr1, "app/auth.py")})
        head = _commit_file(self.repo, "rulings/README.txt", "note\n", "touch rulings")
        rec, _, _, reason = self._find(head, self.base0)
        self.assertIsNotNone(rec, reason)

    def test_subagent_only_record_is_invalid_with_no_scope_reason(self):
        self._write_signed_record(self.pr1, {}, subagent_only=True)
        head = git(self.repo, "rev-parse", "HEAD").stdout.strip()
        rec, _, _, reason = self._find(head, self.base0)
        self.assertIsNone(rec)
        self.assertIn("受審範圍", reason or "")

    def test_gate_without_base_is_incomplete(self):
        self._write_signed_record(self.pr1, {"app/auth.py": _blob(self.repo, self.pr1, "app/auth.py")})
        head = git(self.repo, "rev-parse", "HEAD").stdout.strip()
        out, static = self.repo / "g4.json", self.repo / "static.json"
        static.write_text(json.dumps(g4_review._static()), encoding="utf-8")
        with mock.patch.object(g4_review, "PROJECT", self.repo), \
                mock.patch.object(g4_review, "REVIEWS_DIR", self.repo / "reviews/g4"), \
                mock.patch.object(g4_review, "ALLOWED_SIGNERS", self.signers), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            g4_review.main(["gate", "--static", str(static), "--head", head, "--out", str(out)])
        gate = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(gate["status"], "incomplete")
        self.assertIn("沒有檢查涵蓋", gate["status_reason"] or "")

    def test_check_without_base_reports_coverage_not_checked(self):
        rel = self._write_signed_record(self.pr1, {"app/auth.py": _blob(self.repo, self.pr1, "app/auth.py")})
        head = git(self.repo, "rev-parse", "HEAD").stdout.strip()
        buf = io.StringIO()
        with mock.patch.object(g4_review, "PROJECT", self.repo), \
                mock.patch.object(g4_review, "REVIEWS_DIR", self.repo / "reviews/g4"), \
                mock.patch.object(g4_review, "ALLOWED_SIGNERS", self.signers), \
                contextlib.redirect_stdout(buf):
            rc = g4_review.main(["check", str(self.repo / rel), "--head", head])
        self.assertEqual(rc, 0)
        self.assertIn("有效：", buf.getvalue())
        self.assertIn("沒有檢查涵蓋", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
