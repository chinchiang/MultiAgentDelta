"""G4 以外高風險發現多模型審查紀錄與彙整接線測試（#467）。"""
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import g4_review  # noqa: E402
import high_risk_review  # noqa: E402
import review_risk  # noqa: E402


class TestHighRiskReview(unittest.TestCase):
    def setUp(self):
        self.cfg = g4_review.load_cfg(ROOT)
        self.rule_controls = review_risk.rule_controls()
        self.call_payload = {
            "provider": "openai-cloud",
            "data_class": "internal",
            "scope": {"files": {"app/db.py": "blob-v1"}},
            "opinion": {"verdict": "confirm"},
        }
        self.calls = {
            "reviews/high-risk/calls/c1.json": {
                "payload": self.call_payload,
                "raw_bytes": json.dumps(self.call_payload, sort_keys=True).encode("utf-8"),
                "signature": "valid-sig",
            }
        }
        self.record = {
            "review_version": 1,
            "commit": "a" * 40,
            "data_class": "internal",
            "reviewed_at": "2026-12-31T00:00:00Z",
            "providers": [
                {"provider": "claude-code-subagent", "family": "anthropic", "model": "claude-sonnet-5-5", "state": "ran"},
                {"provider": "openai-cloud", "family": "openai", "model": "gpt-5.4", "state": "ran"},
            ],
            "findings": [{
                "id": "VS-20261231-11112222",
                "fingerprint": "fp:0123456789abcdef",
                "gate": "G3",
                "rule_id": "vibesec.g3.sql-string-concat",
                "opinions": [
                    {"role": "appsec", "provider": "claude-code-subagent", "family": "anthropic", "model": "claude-sonnet-5-5", "round": 1, "verdict": "confirm"},
                    {"role": "appsec", "provider": "openai-cloud", "family": "openai", "model": "gpt-5.4", "round": 1, "verdict": "confirm", "raw_ref": "reviews/high-risk/calls/c1.json"},
                ],
            }],
            "recorded_by": {"handle": "alice", "at": "2026-12-31T00:00:00Z"},
        }

    def test_old_internal_calls_are_not_current_project_evidence(self):
        ev = high_risk_review.evaluate_project(self.record, self.cfg, call_records=self.calls,
                                               verify_call=lambda *_: (True, "ok"))
        self.assertFalse(ev["valid"])
        self.assertIn("confidential", ev["errors"][0])
        self.assertEqual(ev["by_id"], {})

    def test_two_valid_families_with_matching_blob_passes(self):
        ev = high_risk_review.evaluate(
            self.record, self.cfg,
            call_records=self.calls,
            verify_call=lambda _b, sig: (sig == "valid-sig", "ok"),
            head_blobs={"app/db.py": "blob-v1"},
        )
        self.assertTrue(ev["valid"])
        f = {"id": "VS-20261231-11112222", "fingerprint": "fp:0123456789abcdef", "gate": "G3",
             "rule_id": "vibesec.g3.sql-string-concat", "policy_tier": "blocking", "validation_status": "pending"}
        viols = high_risk_review.apply_to_findings([f], ev, min_families=2, rule_controls=self.rule_controls)
        self.assertEqual(viols, [])
        self.assertFalse(f["review"]["requires_human"])

    def test_invalid_signature_or_changed_blob_forces_pending_and_violation(self):
        ev_bad_sig = high_risk_review.evaluate(
            self.record, self.cfg,
            call_records=self.calls,
            verify_call=lambda _b, _sig: (False, "簽章無效"),
            head_blobs={"app/db.py": "blob-v1"},
        )
        f = {"id": "VS-20261231-11112222", "gate": "G3", "rule_id": "vibesec.g3.sql-string-concat",
             "policy_tier": "blocking", "validation_status": "confirmed"}
        viols = high_risk_review.apply_to_findings([f], ev_bad_sig, min_families=2, rule_controls=self.rule_controls)
        self.assertEqual(len(viols), 1)
        self.assertEqual(f["validation_status"], "pending")
        self.assertTrue(f["review"]["requires_human"])

        ev_stale = high_risk_review.evaluate(
            self.record, self.cfg,
            call_records=self.calls,
            verify_call=lambda _b, _sig: (True, "ok"),
            head_blobs={"app/db.py": "blob-v2"},
        )
        self.assertFalse(ev_stale["by_id"]["VS-20261231-11112222"]["meets_min_families"])

    def test_missing_review_record_for_high_risk_finding_raises_violation(self):
        f = {"id": "VS-20261231-99998888", "gate": "G1", "rule_id": "vibesec.g1.hallucinated-package",
             "policy_tier": "blocking", "validation_status": "confirmed"}
        viols = high_risk_review.apply_to_findings([f], {"valid": True, "errors": [], "by_id": {}, "by_fingerprint": {}},
                                                   min_families=2, rule_controls=self.rule_controls)
        self.assertEqual(len(viols), 1)
        self.assertEqual(f["validation_status"], "pending")
        self.assertTrue(f["review"]["requires_human"])

    def test_trust_problems_rejects_pr_author_self_approval(self):
        errs = high_risk_review.trust_problems({"reviews/high-risk/a.yaml": self.record}, pr_author="alice", approvers=[])
        self.assertTrue(errs)

    def test_selftest_passes(self):
        self.assertEqual(high_risk_review.selftest(), [])


if __name__ == "__main__":
    unittest.main()
