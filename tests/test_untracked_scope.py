"""本機的 G3／G4 掃描副本包含未追蹤、未被忽略的檔案（#568）。

本機掃的是工作目錄。以前掃描副本只複製 git 追蹤中的檔案：AI 助手剛產生、還沒 git add 的檔案完全沒被掃，
閘門卻回報 pass。G1 的全量探索見 tests/test_g1_scope.py 與 tests/test_g1_git.py。
"""
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import g3_sast  # noqa: E402
import g4_access  # noqa: E402
import g4_review  # noqa: E402
from vibesec_policy import tree_copy  # noqa: E402

from gitrepo import TempRepo, isolated_git_environment  # noqa: E402

DISABLE_RLS = "alter table notes disable row level security;\n"
RLS_RULE = "vibesec.g4.supabase-rls-disabled"


def copied(repo, **kw):
    with tempfile.TemporaryDirectory() as d:
        dst = pathlib.Path(d)
        skipped, problem = g3_sast.copy_tracked(repo.dir, dst, **kw)
        return sorted(p.relative_to(dst).as_posix() for p in dst.rglob("*") if p.is_file()), skipped, problem


class CopyForScanning(unittest.TestCase):
    def setUp(self):
        isolated_git_environment(self)

    def test_untracked_files_are_copied_only_when_asked_and_ignored_files_never(self):
        with TempRepo() as r:
            r.write(".gitignore", "ignored/\n"); r.write("app.py", "x = 1\n"); r.commit()
            r.write("new/agent.py", "y = 2\n"); r.write("ignored/secret.py", "z = 3\n")
            self.assertEqual(copied(r), ([".gitignore", "app.py"], 0, None))
            self.assertEqual(copied(r, include_untracked=True), ([".gitignore", "app.py", "new/agent.py"], 0, None))

    def test_an_untracked_symlink_is_skipped_and_counted_like_a_tracked_one(self):
        with TempRepo() as r:
            r.write("app.py", "x = 1\n"); r.commit()
            (r.dir / "link.py").symlink_to("/etc/hostname")
            files, skipped, problem = copied(r, include_untracked=True)
            self.assertEqual((files, skipped, problem), (["app.py"], 1, None))


    def test_an_untracked_nested_repo_is_copied_without_its_git_directory(self):
        # git 對未追蹤的巢狀 repo 只列出目錄「nested/」：以前當成「不是一般檔案」讓整個副本失敗
        with TempRepo() as r:
            r.write("app.py", "x = 1\n"); r.commit()
            (r.dir / "nested").mkdir(); r.git("-C", "nested", "init", "-q"); r.write("nested/src/new.py", "y = 2\n")
            self.assertEqual(copied(r, include_untracked=True), (["app.py", "nested/src/new.py"], 0, None))

    def test_untracked_dependency_directories_are_not_copied(self):
        with TempRepo() as r:
            r.write("app.py", "x = 1\n"); r.commit()
            r.write("node_modules/pkg/index.js", "x\n"); r.write("svc/.venv/lib/a.py", "x\n"); r.write("svc/new.py", "x\n")
            self.assertEqual(copied(r, include_untracked=True)[0], ["app.py", "svc/new.py"])

    def test_only_the_trees_own_gitignore_takes_files_out_of_scope(self):
        # 使用者的全域排除檔不在受驗樹裡：它列了 *.sql 也不能讓未追蹤的 migration 離開掃描範圍
        with TempRepo() as r, tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "ignore").write_text("*.sql\n", encoding="utf-8")
            r.git("config", "core.excludesFile", str(pathlib.Path(d) / "ignore"))
            r.write("app.py", "x = 1\n"); r.commit()
            r.write("migrations/001.sql", "select 1;\n")
            self.assertEqual(copied(r, include_untracked=True)[0], ["app.py", "migrations/001.sql"])


class ReviewRecordAndUntrackedFiles(unittest.TestCase):
    """靜態檢查掃了未追蹤的檔，審查者沒看過：與未提交的修改一樣，審查紀錄不能算數（#568）。"""

    def setUp(self):
        isolated_git_environment(self)
        self.cfg, self.controls = g4_review.load_cfg(), g4_review.known_controls()

    def record(self, head, **fields):
        rec = g4_review._example()
        rec.update(commit=head, scope="full", diff_base=None)
        rec.update(fields)
        return yaml.safe_dump(rec, allow_unicode=True)

    def test_this_repos_record_is_stale_once_an_untracked_file_appears(self):
        import json, subprocess, tempfile
        import vibesec_signing
        with TempRepo() as r, tempfile.TemporaryDirectory(prefix="vibesec-untracked-key-") as kd:
            r.write("app.py", "x = 1\n"); head = r.commit()
            skey = pathlib.Path(kd) / "signing-key"
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(skey), "-q"], check=True, timeout=30)
            skey.chmod(0o600)
            pub = pathlib.Path(str(skey) + ".pub").read_text(encoding="utf-8").strip().split()[:2]
            signers = pathlib.Path(kd) / "allowed-signers"
            signers.write_text(f't namespaces="{vibesec_signing.NAMESPACE}" {" ".join(pub)}\n', encoding="utf-8")
            blob = r.git("rev-parse", f"{head}:app.py").stdout.strip()
            rec = g4_review._example(); rec.update(commit=head, scope="full", diff_base=None)
            rec, stubs = g4_review._make_stub_calls(rec, scope_files={"app.py": blob})
            for cref, cr in stubs.items():
                sig = vibesec_signing.sign(vibesec_signing.canonical_bytes(cr["payload"]), skey)
                r.write(cref, json.dumps({**cr, "signature": sig}, ensure_ascii=False, indent=2))
            r.write(f"reviews/g4/{head}.yaml", yaml.safe_dump(rec, allow_unicode=True)); now = r.commit("record")
            with mock.patch.object(g4_review, "PROJECT", r.dir), \
                    mock.patch.object(g4_review, "REVIEWS_DIR", r.dir / "reviews/g4"), \
                    mock.patch.object(g4_review, "ALLOWED_SIGNERS", signers):
                record, _, _, reason, _ = g4_access.find_self_record(r.dir, now, self.cfg, self.controls)
                self.assertIsNotNone(record, reason)
                r.write("new_endpoint.py", "y = 2\n")
                record, _, _, reason, _ = g4_access.find_self_record(r.dir, now, self.cfg, self.controls)
            self.assertIsNone(record, "未追蹤的 new_endpoint.py 沒有人審過，紀錄卻仍被採用")
            self.assertIn("new_endpoint.py", reason or "")

    def external(self, target, reviews, **fields):
        head = target.git("rev-parse", "HEAD").stdout.strip()
        reviews.write(f"reviews/g4/external/{head}.yaml", self.record(head, **fields))
        return g4_access.find_external_record(target.dir, head, self.cfg, self.controls, root=reviews.dir)

    def test_an_external_record_is_not_used_while_the_target_has_untracked_files(self):
        with TempRepo() as target, TempRepo() as reviews:
            target.write("app.py", "x = 1\n"); target.commit()
            record, _, _, reason, _ = self.external(target, reviews)
            self.assertIsNotNone(record, reason)
            target.write("new_endpoint.py", "y = 2\n")
            record, _, _, reason, _ = self.external(target, reviews)
            self.assertIsNone(record)
            self.assertIn("未追蹤", reason or "")

    def test_an_external_record_with_an_empty_review_range_is_not_used(self):
        # #571 的檢查也要套用在外部專案的紀錄上
        with TempRepo() as target, TempRepo() as reviews:
            target.write("app.py", "x = 1\n"); target.commit()
            head = target.git("rev-parse", "HEAD").stdout.strip()
            record, _, _, reason, _ = self.external(target, reviews, scope="diff", diff_base=head)
            self.assertIsNone(record)
            self.assertIn("審查範圍是空的", reason or "")


class LocalG4(unittest.TestCase):
    def setUp(self):
        isolated_git_environment(self)

    def findings(self, repo):
        with tree_copy("mode: shadow") as tree, tempfile.TemporaryDirectory() as out:
            gate = g4_access.scan(repo.dir, pathlib.Path(out), tree / "scripts/g4_static.py")
            sarif = json.loads((pathlib.Path(out) / "g4-static.sarif").read_text(encoding="utf-8"))
        return gate, sorted((res["ruleId"], res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
                            for run in sarif["runs"] for res in run["results"])

    def test_an_untracked_migration_is_scanned(self):
        with TempRepo() as r:
            r.write("README.md", "hi\n"); r.commit()
            r.write("supabase/migrations/001.sql", DISABLE_RLS)
            gate, found = self.findings(r)
        self.assertIn((RLS_RULE, "supabase/migrations/001.sql"), found, f"未追蹤的 migration 沒有被掃到（G4 {gate['status']}）")

    def test_an_ignored_file_is_still_out_of_scope(self):
        with TempRepo() as r:
            r.write(".gitignore", "scratch/\n"); r.write("README.md", "hi\n"); r.commit()
            r.write("scratch/supabase/migrations/001.sql", DISABLE_RLS)
            _, found = self.findings(r)
        self.assertEqual([f for f in found if f[0] == RLS_RULE], [])


if __name__ == "__main__":
    unittest.main()
