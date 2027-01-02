"""改善審核的離線試算不能讓任何 PR 通過。"""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


class Draft(unittest.TestCase):
    def setUp(self):
        self.assertTrue((ROOT / "scripts/eval_approval_draft.py").exists())
        import eval_approval_draft
        self.draft = eval_approval_draft
        self.context = dict(repository="chinchiang/MultiAgentDelta", pr=738, base="a"*40, head="b"*40,
                            rules_sha256="c"*64, author="author", contributors=["author", "contributor"])
        self.old = dict(id="case", outcome="FN", runner="semgrep", rule_id="rule", hits=[], reason=None, should_flag=True)
        self.new = dict(self.old, outcome="TP", hits=["rule"])

    def test_exact_improvement_is_still_not_a_pass(self):
        plan = self.draft.proposal(self.context, [self.old], [self.new])
        review = dict(user=dict(login="reviewer", type="User"), state="APPROVED", permission="write",
                      author_association="MEMBER", commit_id=self.context["head"], body=plan["review_text"])
        def check(*events):
            result = self.draft.preview(plan, events)
            self.assertFalse(result["can_merge"])
            self.assertEqual(result["status"], "incomplete")
            return result["simulated_match"]
        self.assertTrue(check(review))
        for who in ("author", "contributor"):
            self.assertFalse(check(dict(review, user=dict(login=who, type="User"))))
        for values in (dict(commit_id="d"*40), dict(permission="read"), dict(body="APPROVE"),
                       dict(user=dict(login="robot", type="Bot"))):
            self.assertFalse(check(dict(review, **values)))
        self.assertFalse(check(review, dict(review, state="DISMISSED")))
        self.assertFalse(check(review, dict(review, body="other")))
        for key, value in (("pr", 739), ("rules_sha256", "e"*64), ("base", "f"*40)):
            old = self.context[key]
            self.context[key] = value
            plan = self.draft.proposal(self.context, [self.old], [self.new])
            self.assertFalse(check(review))
            self.context[key] = old

    def test_no_other_differences(self):
        for bad in (dict(outcome="untested"), dict(outcome="incomplete"), dict(runner="other"),
                    dict(hits=["rule","other"]), dict(should_flag=False), dict(id="other")):
            with self.assertRaises(ValueError):
                self.draft.proposal(self.context, [self.old], [dict(self.new, **bad)])
        for rows in ([], [self.new, self.new]):
            with self.assertRaises(ValueError):
                self.draft.proposal(self.context, [self.old], rows)
        with self.assertRaises(ValueError):
            self.draft.proposal(self.context, [self.new], [self.old])
        self.assertTrue(self.draft.proposal(self.context, [dict(self.new, should_flag=False, outcome="FP")],
                                             [dict(self.old, should_flag=False, outcome="TN")])["changes"])
