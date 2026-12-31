"""G2 祕密有效性（secret_live）人工裁決與優先序查表測試（#544）。"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import priority  # noqa: E402
import ruling  # noqa: E402


class TestSecretLive(unittest.TestCase):
    def test_ruling_allows_secret_live_on_confirm_and_rejects_on_refute_or_defer(self):
        finding, r = ruling._synthetic()
        finding["rule_id"] = "vibesec.g2.hardcoded-secret"
        r["rule_id"] = "vibesec.g2.hardcoded-secret"

        for val in (True, False, None):
            r_ok = dict(r, secret_live=val)
            self.assertEqual(ruling.ruling_errors(r_ok), [])

        r_refute = dict(r, decision="refute", secret_live=False)
        self.assertTrue(any("secret_live" in e for e in ruling.ruling_errors(r_refute)))

        r_defer = dict(r, decision="defer", basis="insufficient_evidence", next_review_by="2099-01-01", evidence_refs=[], secret_live=True)
        self.assertTrue(any("secret_live" in e for e in ruling.ruling_errors(r_defer)))

    def test_ruling_apply_propagates_secret_live(self):
        finding, r = ruling._synthetic()
        finding["rule_id"] = "vibesec.g2.hardcoded-secret"
        r["rule_id"] = "vibesec.g2.hardcoded-secret"

        applied_true = ruling.apply(dict(r, secret_live=True), finding, "rulings/x.yaml")
        self.assertIs(applied_true.get("secret_live"), True)
        self.assertEqual(applied_true["validation_status"], "confirmed")
        self.assertEqual(applied_true["evidence_grade"], "E3")

        applied_false = ruling.apply(dict(r, secret_live=False), finding, "rulings/x.yaml")
        self.assertIs(applied_false.get("secret_live"), False)

    def test_priority_branches_on_secret_live(self):
        base = {
            "rule_id": "vibesec.g2.hardcoded-secret",
            "severity": "high",
            "kev": None,
            "location": {"kind": "code"},
        }
        # 未驗證（None / 省略）→ P0 候選 + SECRET_NOTE
        p_none, n_none = priority.priority_for({**base, "validation_status": "pending"}, "public", None)
        self.assertEqual(p_none, "P0")
        self.assertIn(priority.SECRET_NOTE, n_none)
        self.assertIn(priority.CANDIDATE_NOTE, n_none)

        # 人工確認仍有效（true + confirmed）→ 正式 P0，無 CANDIDATE_NOTE
        p_true, n_true = priority.priority_for({**base, "validation_status": "confirmed", "secret_live": True}, "internal", None)
        self.assertEqual(p_true, "P0")
        self.assertIn(priority.SECRET_LIVE_CONFIRMED_NOTE, n_true)
        self.assertNotIn(priority.CANDIDATE_NOTE, n_true)

        # 人工確認無效／已撤銷（false + confirmed + high）→ 不列 P0，落到 P1
        p_false, n_false = priority.priority_for({**base, "validation_status": "confirmed", "secret_live": False}, "internal", None)
        self.assertEqual(p_false, "P1")
        self.assertIn(priority.SECRET_LIVE_FALSE_NOTE, n_false)


if __name__ == "__main__":
    unittest.main()
