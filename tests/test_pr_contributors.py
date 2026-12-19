"""「不得自證」也要排除 PR 內 commit 的作者與提交者，不只 PR 開啟者（#603）。

以前 trust_cap／approvers_on_head 只排除 github.event.pull_request.user.login：A 寫程式與審查紀錄並推上分支，
由另一個帳號或 bot 開 PR，A 再 approve 並把 recorded_by 填自己，G4 就能到 pass；裁決（ruling_caps）同理。
現在 CI 以 pulls.listCommits 的結果（--commits）取得 PR 內 commit 的作者與提交者：他們的 approve 不算數、
也不能當 recorded_by／decided_by；有 commit 認不出帳號（email 沒有連結 GitHub 帳號）就無法確認，一律不採信。
"""
import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import g4_review  # noqa: E402

from gitrepo import TempRepo, isolated_git_environment  # noqa: E402


def commit(author, committer=None):
    return {"author": {"login": author} if author else None,
            "committer": {"login": committer or author} if (committer or author) else None}


class PrContributors(unittest.TestCase):
    def test_authors_and_committers_are_collected_and_web_flow_is_not_a_person(self):
        who, problem = g4_review.pr_contributors([commit("Alice"), commit("bob", "web-flow")])
        self.assertEqual((who, problem), ({"alice", "bob"}, None))

    def test_an_unlinked_commit_makes_the_contributors_unknown(self):
        _, problem = g4_review.pr_contributors([commit("alice"), {"author": None, "committer": {"login": "web-flow"}}])
        self.assertIsNotNone(problem)

    def test_a_truncated_commit_list_makes_the_contributors_unknown(self):
        _, problem = g4_review.pr_contributors([commit("alice")] * 250)
        self.assertIsNotNone(problem)

    def test_a_list_that_is_not_a_list_is_unknown(self):
        self.assertIsNotNone(g4_review.pr_contributors({"x": 1})[1])


class TrustCapExcludesContributors(unittest.TestCase):
    def test_a_contributor_cannot_be_recorded_by_even_when_approving(self):
        cap = g4_review.trust_cap(True, "alice", "bot-opener", ["alice"], contributors={"alice"})
        self.assertIsNotNone(cap, "commit 作者自己 approve 並當 recorded_by，卻被採信")
        self.assertIn("alice", cap)

    def test_a_contributors_approval_does_not_count(self):
        cap = g4_review.trust_cap(True, "carol", "bot-opener", ["alice"], contributors={"alice"})
        self.assertIsNotNone(cap)

    def test_a_non_contributor_approver_is_accepted(self):
        self.assertIsNone(g4_review.trust_cap(True, "carol", "bot-opener", ["carol", "alice"], contributors={"alice"}))

    def test_unknown_contributors_are_not_trusted(self):
        cap = g4_review.trust_cap(True, "carol", "bot-opener", ["carol"], contributors_problem="1 個 commit 認不出帳號")
        self.assertIsNotNone(cap)

    def test_a_record_already_on_base_is_unaffected(self):
        self.assertIsNone(g4_review.trust_cap(False, "alice", "x", [], contributors={"alice"},
                                              contributors_problem="認不出"))

    def test_rulings_follow_the_same_rule(self):
        caps = g4_review.ruling_caps([{"ruling_ref": "rulings/a.yaml"}], lambda r: True, "bot-opener", ["alice"],
                                     lambda r: {"decided_by": {"handle": "alice"}}, contributors={"alice"})
        self.assertEqual(len(caps), 1)
        self.assertIn("decided_by", caps[0])


class ApproversOnHeadExcludesContributors(unittest.TestCase):
    def test_contributors_are_not_approvers(self):
        reviews = [{"user": {"login": "Alice", "type": "User"}, "state": "APPROVED", "commit_id": "h", "author_association": "OWNER", "permission": "write"},
                   {"user": {"login": "carol", "type": "User"}, "state": "APPROVED", "commit_id": "h", "author_association": "MEMBER", "permission": "write"}]
        self.assertEqual(g4_review.approvers_on_head(reviews, "bot-opener", "h", contributors={"alice"}), ["carol"])


class ExternalTrustCli(unittest.TestCase):
    """external-trust 的 --commits：commit 作者不得以自己的 approve 讓外部紀錄可信。"""

    def setUp(self):
        isolated_git_environment(self)

    def run_cli(self, commits):
        rec = g4_review._example()
        rec.update(scope="full", diff_base=None)
        rec["recorded_by"] = {"handle": "alice"}
        with TempRepo() as r, tempfile.TemporaryDirectory() as d:
            r.write("README.md", "x\n"); base = r.commit("base")
            r.write(f"reviews/g4/external/{rec['commit']}.yaml", yaml.safe_dump(rec, allow_unicode=True))
            head = r.commit("record")
            reviews = pathlib.Path(d) / "reviews.json"
            reviews.write_text(json.dumps([{"user": {"login": "alice", "type": "User"}, "state": "APPROVED", "commit_id": head,
                                            "author_association": "COLLABORATOR", "permission": "write"}]), encoding="utf-8")
            args = ["external-trust", "--base", base, "--head", head, "--pr-author", "bot-opener", "--reviews", str(reviews)]
            if commits is not None:
                c = pathlib.Path(d) / "commits.json"
                c.write_text(commits if isinstance(commits, str) else json.dumps(commits), encoding="utf-8")
                args += ["--commits", str(c)]
            out = io.StringIO()
            with mock.patch.object(g4_review, "PROJECT", r.dir), contextlib.redirect_stdout(out):
                rc = g4_review.main(args)
        return rc, out.getvalue()

    def test_the_pusher_approving_their_own_record_is_rejected(self):
        rc, out = self.run_cli([commit("alice")])
        self.assertEqual(rc, 1, out)

    def test_someone_else_who_pushed_lets_alice_confirm(self):
        rc, out = self.run_cli([commit("dave")])
        self.assertEqual(rc, 0, out)

    def test_an_unreadable_commit_list_fails_closed(self):
        rc, out = self.run_cli("not json")
        self.assertEqual(rc, 1, out)


class WorkflowsPassTheCommitList(unittest.TestCase):
    def test_both_callers_pass_commits(self):
        for wf, sub in ((".github/workflows/pr-gates.yml", "_trusted/scripts/g4_review.py gate --static"),
                        (".github/workflows/review-record-trust.yml", "_trusted/scripts/g4_review.py external-trust \\")):
            text = (ROOT / wf).read_text(encoding="utf-8")
            with self.subTest(wf):
                self.assertIn("listCommits", text)
                self.assertEqual(text.count(sub), 1, f"{wf} 應恰有一處 {sub}")
                call = text[text.index(sub):text.index(sub) + 400]
                self.assertIn('"${COMMITS_ARG[@]}"', call, f"{wf} 呼叫 {sub} 時沒有傳 --commits")
                self.assertIn('COMMITS_ARG=(--commits "$RUNNER_TEMP/pr-commits.json")', text)


if __name__ == "__main__":
    unittest.main()
