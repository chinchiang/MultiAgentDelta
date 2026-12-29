"""G4 審查紀錄要涵蓋本次變更（#571），人工裁決只適用於它裁決的那筆發現（#572）。

#571：g4_review 以前不看紀錄自己的 scope／diff_base。diff_base 等於 commit（空的審查範圍）、或只審 PR 最後一個 commit
的紀錄，都能讓 G4 pass。
#572：裁決以前只綁 finding_id。新的審查紀錄沿用一個已合併的 refute 裁決的 ID，就能把無關的 blocking 發現變成 refuted。
"""
import contextlib
import copy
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
import ruling as ruling_tool  # noqa: E402
import vibesec_signing  # noqa: E402

from gitrepo import TempRepo, git  # noqa: E402


def commit_file(repo, rel, text, message):
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    git(repo, "add", "--", rel)
    git(repo, "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD").stdout.strip()


class History(unittest.TestCase):
    """main: c0 ── m1          （PR 開出之後 main 又前進一個 commit）
               └─ c1 ── c2 ── c3   （PR 的三個 commit；c3 是受審的 commit）"""

    def setUp(self):
        ctx = TempRepo()
        self.repo = ctx.__enter__().dir
        self.addCleanup(ctx.__exit__, None, None, None)
        git(self.repo, "checkout", "-q", "-b", "main")
        self.before = commit_file(self.repo, "old.py", "x = 0\n", "before")
        self.c0 = commit_file(self.repo, "app.py", "x = 1\n", "c0")
        git(self.repo, "checkout", "-q", "-b", "pr")
        self.c1 = commit_file(self.repo, "app.py", "x = 2\n", "c1")
        self.c2 = commit_file(self.repo, "app.py", "x = 3\n", "c2")
        self.c3 = commit_file(self.repo, "app.py", "x = 4\n", "c3")
        git(self.repo, "checkout", "-q", "main")
        self.m1 = commit_file(self.repo, "other.py", "y = 1\n", "m1")
        git(self.repo, "checkout", "-q", "pr")

    def record(self, **fields):
        rec = g4_review._example()
        rec.update(commit=self.c3, scope="diff", diff_base=self.c0)
        rec.update(fields)
        return rec


class ReviewScope(History):
    def problem(self, base, **fields):
        return g4_review.review_scope_problem(self.record(**fields), base, self.c3, repo=self.repo)

    def test_a_record_reviewing_the_whole_change_is_accepted(self):
        self.assertIsNone(self.problem(self.m1))

    def test_a_record_diffed_against_the_newer_target_branch_is_accepted(self):
        # harness 以 --diff origin/main 執行、而 main 在分支開出後又前進：diff_base 是 main 的新 commit，不是 commit 的祖先
        self.assertIsNone(self.problem(self.m1, diff_base=self.m1))
        self.assertIsNone(self.problem(None, diff_base=self.m1))

    def test_an_abbreviated_diff_base_is_resolved(self):
        self.assertIsNone(self.problem(self.m1, diff_base=self.c0[:12]))

    def test_a_full_scope_record_is_not_checked(self):
        self.assertIsNone(self.problem(self.m1, scope="full", diff_base=None))

    def test_an_empty_review_range_is_rejected(self):
        self.assertIn("審查範圍是空的", self.problem(self.m1, diff_base=self.c3) or "")
        self.assertIn("審查範圍是空的", self.problem(None, diff_base=self.c3) or "", "沒有 base 時也要擋下空的審查範圍")

    def test_a_range_of_empty_commits_is_rejected(self):
        # diff_base 與 commit 是不同的 commit、內容卻相同（--allow-empty）：審查者看到的 diff 是空的
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "empty")
        head = git(self.repo, "rev-parse", "HEAD").stdout.strip()
        why = g4_review.review_scope_problem(self.record(commit=head, diff_base=self.c3), None, head, repo=self.repo)
        self.assertIn("審查範圍是空的", why or "")

    def test_a_record_reviewing_only_the_last_commit_is_rejected(self):
        why = self.problem(self.m1, diff_base=self.c2) or ""
        self.assertIn("沒有涵蓋本次變更", why)
        self.assertIn("2 個 commit", why, "要說明有幾個 commit 不在審查範圍內（c1、c2）")

    def test_a_diff_base_older_than_the_fork_point_is_rejected(self):
        # 目標分支在 diff_base 之後修掉的內容，變更把它改回去時，diff_base..commit 看不到（內容與 diff_base 相同）
        self.assertIn("比本次變更的起點", self.problem(self.m1, diff_base=self.before) or "")

    def test_a_change_reverting_a_fix_cannot_hide_behind_an_older_diff_base(self):
        with TempRepo() as r:
            git(r.dir, "checkout", "-q", "-b", "main")
            old = commit_file(r.dir, "app.py", "vulnerable\n", "old")
            commit_file(r.dir, "other.py", "x\n", "unrelated")
            fix = commit_file(r.dir, "app.py", "fixed\n", "fix")
            git(r.dir, "checkout", "-q", "-b", "pr")
            commit_file(r.dir, "other.py", "y\n", "noise")
            head = commit_file(r.dir, "app.py", "vulnerable\n", "revert the fix")
            rec = self.record(commit=head, diff_base=old)
            self.assertIn("比本次變更的起點", g4_review.review_scope_problem(rec, fix, head, repo=r.dir) or "")

    def test_without_a_base_a_partial_range_cannot_be_judged(self):
        self.assertIsNone(self.problem(None, diff_base=self.c2))

    def test_a_diff_record_without_diff_base_is_rejected(self):
        self.assertIn("沒有 diff_base", self.problem(self.m1, diff_base=None) or "")

    def test_a_diff_base_outside_the_history_is_rejected(self):
        self.assertIn("不在本地歷史", self.problem(self.m1, diff_base="f" * 40) or "")

    def test_a_ref_name_that_looks_like_a_sha_is_rejected(self):
        git(self.repo, "tag", "deadbeef", self.c0)
        self.assertIn("不是 commit SHA", self.problem(self.m1, diff_base="deadbeef") or "")

    def test_an_unrelated_history_is_rejected(self):
        git(self.repo, "checkout", "-q", "--orphan", "island")
        other = commit_file(self.repo, "z.py", "z\n", "island")
        git(self.repo, "checkout", "-q", "pr")
        self.assertIn("沒有共同祖先", self.problem(None, diff_base=other) or "")

    def test_an_unknown_base_is_rejected(self):
        self.assertIn("merge-base", self.problem("e" * 40) or "")


class FindRecord(History):
    """經過 find_record（CI 的 gate 子命令與本機 G4 共用）：審查範圍不對的紀錄不採用，理由寫進無紀錄的原因。"""

    def _attach_signed_calls(self, rec):
        kd = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory(prefix="vibesec-binding-key-")))
        skey = kd / "binding-test-key"
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(skey), "-q"], check=True, timeout=30)
        skey.chmod(0o600)
        pub = pathlib.Path(str(skey) + ".pub").read_text(encoding="utf-8").strip().split()[:2]
        signers = kd / "binding-allowed-signers"
        signers.write_text(f'test namespaces="{vibesec_signing.NAMESPACE}" {" ".join(pub)}\n', encoding="utf-8")
        app_blob = git(self.repo, "rev-parse", f"{self.c3}:app.py").stdout.strip()
        rec2, stubs = g4_review._make_stub_calls(rec, scope_files={"app.py": app_blob})
        for cref, cr in stubs.items():
            sig = vibesec_signing.sign(vibesec_signing.canonical_bytes(cr["payload"]), skey)
            cp = self.repo / cref
            cp.parent.mkdir(parents=True, exist_ok=True)
            cp.write_text(json.dumps({**cr, "signature": sig}, ensure_ascii=False, indent=2), encoding="utf-8")
            git(self.repo, "add", "--", cref)
        return rec2, signers

    def find(self, base, **fields):
        rec, signers = self._attach_signed_calls(self.record(**fields))
        commit_file(self.repo, f"reviews/g4/{self.c3}.yaml", yaml.safe_dump(rec, allow_unicode=True), "record")
        head = git(self.repo, "rev-parse", "HEAD").stdout.strip()
        with mock.patch.object(g4_review, "PROJECT", self.repo), \
                mock.patch.object(g4_review, "REVIEWS_DIR", self.repo / "reviews/g4"), \
                mock.patch.object(g4_review, "ALLOWED_SIGNERS", signers):
            return g4_review.find_record(head, g4_review.load_cfg(), g4_review.known_controls(), base=base)

    def test_a_record_covering_the_change_is_used(self):
        record, _, ref, reason = self.find(self.m1)
        self.assertIsNotNone(record, reason)
        self.assertEqual(ref, f"reviews/g4/{self.c3}.yaml")

    def test_a_record_with_an_empty_range_is_not_used(self):
        record, _, _, reason = self.find(self.m1, diff_base=self.c3)
        self.assertIsNone(record)
        self.assertIn("審查範圍是空的", reason or "")

    def test_a_record_reviewing_only_the_last_commit_is_not_used(self):
        record, _, _, reason = self.find(self.m1, diff_base=self.c2)
        self.assertIsNone(record)
        self.assertIn("沒有涵蓋本次變更", reason or "")


class GateCommand(History):
    """CI 呼叫的是 gate 子命令：--base 要一路傳到審查範圍的檢查（少了這一段，上面的規則在 CI 完全不生效）。"""

    def gate(self, *extra, **fields):
        kd = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory(prefix="vibesec-gate-key-")))
        skey = kd / "gate-test-key"
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(skey), "-q"], check=True, timeout=30)
        skey.chmod(0o600)
        pub = pathlib.Path(str(skey) + ".pub").read_text(encoding="utf-8").strip().split()[:2]
        signers = kd / "gate-allowed-signers"
        signers.write_text(f'test namespaces="{vibesec_signing.NAMESPACE}" {" ".join(pub)}\n', encoding="utf-8")
        app_blob = git(self.repo, "rev-parse", f"{self.c3}:app.py").stdout.strip()
        rec, stubs = g4_review._make_stub_calls(self.record(**fields), scope_files={"app.py": app_blob})
        for cref, cr in stubs.items():
            sig = vibesec_signing.sign(vibesec_signing.canonical_bytes(cr["payload"]), skey)
            cp = self.repo / cref
            cp.parent.mkdir(parents=True, exist_ok=True)
            cp.write_text(json.dumps({**cr, "signature": sig}, ensure_ascii=False, indent=2), encoding="utf-8")
            git(self.repo, "add", "--", cref)
        commit_file(self.repo, f"reviews/g4/{self.c3}.yaml", yaml.safe_dump(rec, allow_unicode=True), "record")
        head = git(self.repo, "rev-parse", "HEAD").stdout.strip()
        out, static = self.repo / "g4.json", self.repo / "static.json"
        static.write_text(json.dumps(g4_review._static()), encoding="utf-8")
        with mock.patch.object(g4_review, "PROJECT", self.repo), \
                mock.patch.object(g4_review, "REVIEWS_DIR", self.repo / "reviews/g4"), \
                mock.patch.object(g4_review, "ALLOWED_SIGNERS", signers), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            g4_review.main(["gate", "--static", str(static), "--head", head, "--out", str(out), *extra])
        gate = json.loads(out.read_text(encoding="utf-8"))
        return next(c for c in gate["coverage"] if c["control_id"] == g4_review.LLM_CONTROL)

    def test_with_a_base_a_record_reviewing_only_the_last_commit_is_not_used(self):
        llm = self.gate("--base", self.m1, diff_base=self.c2)
        self.assertEqual(llm["state"], "pending")
        self.assertIn("沒有涵蓋本次變更", llm["reason"] or "")

    def test_the_same_record_is_not_rejected_for_that_reason_without_a_base(self):
        self.assertNotIn("沒有涵蓋本次變更", self.gate(diff_base=self.c2)["reason"] or "")


class RulingBinding(unittest.TestCase):
    def setUp(self):
        self.cfg, self.controls = g4_review.load_cfg(), g4_review.known_controls()
        self.record = g4_review._example()
        finding = self.record["findings"][0]
        self.fid, self.rule = finding["id"], finding["rule_id"]
        finding["ruling_ref"] = f"rulings/{self.fid}.yaml"

    def evaluate(self, **ruling_fields):
        ruling = g4_review._example_ruling(self.fid, self.rule, self.record["commit"])
        ruling.update(decision="refute", basis="manual_review")
        ruling.update(ruling_fields)
        # 回應每個與裁決不同的最後一輪意見（#500：由 dissent_of 推導，不看 minority 標記）
        ruling["minority_acknowledged"] = [{"role": role, "provider": prov, "response": "rejected", "comment": "測試"}
                                           for role, prov in ruling_tool.dissent_of(
                                               {"review": {"opinions": self.record["findings"][0]["opinions"]}}, ruling["decision"])]
        return g4_review.evaluate(copy.deepcopy(self.record), self.cfg, self.controls, None, ruling_loader=lambda ref: ruling)

    def test_a_ruling_for_this_finding_applies(self):
        ev = self.evaluate()
        self.assertEqual(ev["errors"], [])
        self.assertEqual(ev["findings"][0]["validation_status"], "refuted")

    def test_a_ruling_for_another_rule_does_not_apply(self):
        ev = self.evaluate(rule_id="vibesec.g4.single-middleware-authz")
        self.assertTrue(any("不得沿用到另一筆發現" in e for e in ev["errors"]), ev["errors"])
        self.assertNotEqual(ev["findings"][0]["validation_status"], "refuted", "另一條規則的裁決把本發現變成 refuted")

    def test_a_ruling_for_another_commit_does_not_apply(self):
        ev = self.evaluate(commit="a" * 40)
        self.assertTrue(any("另一個 commit" in e for e in ev["errors"]), ev["errors"])
        self.assertNotEqual(ev["findings"][0]["validation_status"], "refuted", "另一個 commit 的裁決把本發現變成 refuted")

    def test_a_ruling_without_the_binding_fields_does_not_apply(self):
        for field in ("rule_id", "commit"):
            with self.subTest(missing=field):
                ruling = g4_review._example_ruling(self.fid, self.rule, self.record["commit"])
                ruling.update(decision="refute", basis="manual_review")
                del ruling[field]
                ev = g4_review.evaluate(copy.deepcopy(self.record), self.cfg, self.controls, None, ruling_loader=lambda ref: ruling)
                self.assertTrue(ev["errors"], f"缺 {field} 的裁決被接受")
                self.assertNotEqual(ev["findings"][0]["validation_status"], "refuted")


if __name__ == "__main__":
    unittest.main()
