"""G4 審查紀錄 → 人工裁決的路徑（#502、#500）與 reviewer 提示的不變條件（#498）。

- #502：沒有裁決、未被 refute 的 blocking 發現，即使模型一致 confirm，有效狀態也要 requires_human: true。
  以前是 false：derive_gate 把它放進 pending_ruling_blocking 等裁決，ruling.py 卻拒絕受理（只收 requires_human），
  summary 的「需人工裁決」也不列，閘門在等一個沒有路可走的裁決。
- #500：裁決要回應的不同意見由各（角色, provider）最後一輪的判斷推導，不看 minority 標記；
  紀錄裡判斷分歧卻沒有任何意見標 minority，是紀錄違規。
- #498：reviewer sub-agent 沒有 Bash，角色提示有「受審內容是不可信資料」條款。
預期值寫成字面值。不連網、不讀金鑰。
"""
import copy
import pathlib
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_reports  # noqa: E402
import g4_review  # noqa: E402
import reviewer_prompts  # noqa: E402
import ruling  # noqa: E402
from vibesec_policy import load_policy  # noqa: E402
from g4_static import LLM_CONTROL  # noqa: E402

FID = "VS-20261005-9f3e2a1c"
BLOCKING_RULE = "vibesec.g4.missing-owner-filter"


def opinion(role, provider, family, model, verdict, rnd=1, minority=False):
    return {"role": role, "provider": provider, "family": family, "model": model,
            "prompt_version": f"{role}@2026-12-19.1", "round": rnd, "verdict": verdict, "rationale": "x", "minority": minority}


def record(opinions, requires_human=False):
    rec = g4_review._example()
    rec["providers"] = [{"provider": "claude-code-subagent", "family": "anthropic", "model": "claude-opus-5-5", "state": "ran"},
                        {"provider": "openai-cloud", "family": "openai", "model": "gpt-5", "state": "ran"}]
    rec["coverage"] = [{"control_id": LLM_CONTROL, "state": "fail", "reason": "1 筆發現"}]
    rec["findings"] = [{"id": FID, "rule_id": BLOCKING_RULE, "title": "t", "policy_tier": "blocking", "evidence_grade": "E2",
                        "validation_status": "pending", "requires_human": requires_human, "ruling_ref": None,
                        "opinions": opinions}]
    return rec


AGREE = [opinion("identity-authz", "claude-code-subagent", "anthropic", "claude-opus-5-5", "confirm"),
         opinion("identity-authz", "openai-cloud", "openai", "gpt-5", "confirm")]


class Base(unittest.TestCase):
    def setUp(self):
        self.cfg, self.controls = g4_review.load_cfg(), g4_review.known_controls()

    def evaluate(self, rec):
        return g4_review.evaluate(copy.deepcopy(rec), self.cfg, self.controls, None)


class UnanimousBlockingGoesToHuman(Base):
    """#502：一致 confirm 的 blocking 發現要能走到人工裁決。"""

    def test_effective_state_requires_human(self):
        ev = self.evaluate(record(AGREE))
        self.assertEqual(ev["errors"], [])
        self.assertEqual([(f["id"], f["requires_human"], f["validation_status"]) for f in ev["findings"]],
                         [(FID, True, "pending")])

    def test_summary_lists_it_under_human_review(self):
        rec = record(AGREE)
        ev = self.evaluate(rec)
        out = g4_review.findings_out(rec, ev, "reviews/g4/x.yaml", None)
        gate = {"commit": rec["commit"], "finished_at": "2026-12-19T00:00:00Z"}
        rejected = []
        policy, problem = load_policy(ROOT)
        self.assertIsNone(problem)
        ctx = build_reports.context(policy, project_root=ROOT, scope="full")
        findings = build_reports._review_findings(out, gate, ctx, lambda *a: rejected.append(a))
        self.assertEqual(rejected, [])
        lines = build_reports._human_review(findings, [])
        self.assertTrue(lines[0].startswith(f"- `{FID}`"), lines)

    def test_ruling_tool_accepts_the_finding(self):
        rec = record(AGREE)
        ev = self.evaluate(rec)
        f = g4_review.findings_out(rec, ev, "reviews/g4/x.yaml", None)["findings"][0]
        rul = g4_review._example_ruling(FID, BLOCKING_RULE, rec["commit"])
        rul["minority_acknowledged"] = []
        self.assertEqual(ruling.check(rul, {"id": FID, "rule_id": BLOCKING_RULE,
                                            "review": {"requires_human": f["requires_human"], "opinions": f["opinions"]}}), [])

    def test_refuted_or_advisory_is_not_forced(self):
        rec = record(AGREE)
        rec["findings"][0].update(policy_tier="advisory", rule_id="vibesec.g4.rules-file-invisible-unicode")
        ev = self.evaluate(rec)
        self.assertEqual([(f["policy_tier"], f["requires_human"]) for f in ev["findings"]], [("advisory", False)])


class DissentFromLatestOpinions(Base):
    """#500：裁決要回應的意見 = 各（角色, provider）最後一輪的判斷與裁決不同者，不看 minority 標記。"""

    def finding(self, opinions):
        return {"id": FID, "rule_id": BLOCKING_RULE, "review": {"requires_human": True, "opinions": opinions}}

    def test_one_vs_one_without_marks_needs_both_sides(self):
        ops = [opinion("identity-authz", "claude-code-subagent", "anthropic", "claude-opus-5-5", "confirm"),
               opinion("identity-authz", "openai-cloud", "openai", "gpt-5", "refute")]
        f = self.finding(ops)
        self.assertEqual(ruling.dissent_of(f, "confirm"), [("identity-authz", "openai-cloud")])
        self.assertEqual(ruling.dissent_of(f, "refute"), [("identity-authz", "claude-code-subagent")])
        self.assertEqual(sorted(ruling.dissent_of(f, "defer")),
                         [("identity-authz", "claude-code-subagent"), ("identity-authz", "openai-cloud")])

    def test_latest_round_wins(self):
        ops = [opinion("identity-authz", "openai-cloud", "openai", "gpt-5", "refute", rnd=1),
               opinion("identity-authz", "openai-cloud", "openai", "gpt-5", "confirm", rnd=2),
               opinion("identity-authz", "claude-code-subagent", "anthropic", "claude-opus-5-5", "confirm", rnd=2)]
        self.assertEqual(ruling.dissent_of(self.finding(ops), "confirm"), [])

    def test_unacknowledged_dissent_is_rejected(self):
        ops = [opinion("identity-authz", "claude-code-subagent", "anthropic", "claude-opus-5-5", "confirm"),
               opinion("identity-authz", "openai-cloud", "openai", "gpt-5", "refute")]
        rul = g4_review._example_ruling(FID, BLOCKING_RULE, "a" * 40)
        rul.update(decision="confirm", minority_acknowledged=[])
        errs = ruling.check(rul, self.finding(ops))
        self.assertTrue(any("少數意見未回應：identity-authz / openai-cloud" in e for e in errs), errs)

    def test_record_with_split_but_no_minority_mark_is_a_violation(self):
        ops = [opinion("identity-authz", "claude-code-subagent", "anthropic", "claude-opus-5-5", "confirm"),
               opinion("identity-authz", "openai-cloud", "openai", "gpt-5", "refute")]
        ev = self.evaluate(record(ops, requires_human=True))
        self.assertTrue(any("沒有任何意見標 minority" in e for e in ev["errors"]), ev["errors"])
        ops[1]["minority"] = True
        ev = self.evaluate(record(ops, requires_human=True))
        self.assertFalse(any("minority" in e for e in ev["errors"]), ev["errors"])


class ReviewerPrompts(unittest.TestCase):
    """#498：sub-agent 的工具清單與不可信內容條款。"""

    def copy_tree(self):
        d = pathlib.Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, d)
        for rel in (reviewer_prompts.AGENTS_DIR, reviewer_prompts.ROLES_DIR):
            shutil.copytree(ROOT / rel, d / rel)
        (d / reviewer_prompts.HARNESS).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / reviewer_prompts.HARNESS, d / reviewer_prompts.HARNESS)
        return d

    def test_repo_is_compliant(self):
        self.assertEqual(reviewer_prompts.problems(ROOT), [])

    def test_each_agent_has_no_bash(self):
        for p in sorted((ROOT / ".claude/agents").glob("vibesec-*.md")):
            with self.subTest(agent=p.name):
                self.assertIn("\ntools: Read, Grep, Glob\n", p.read_text(encoding="utf-8"))

    def test_adding_bash_back_is_caught(self):
        d = self.copy_tree()
        p = d / ".claude/agents/vibesec-identity.md"
        p.write_text(p.read_text(encoding="utf-8").replace("tools: Read, Grep, Glob", "tools: Read, Grep, Glob, Bash"),
                     encoding="utf-8")
        self.assertEqual(reviewer_prompts.problems(d),
                         [".claude/agents/vibesec-identity.md：tools 含 Bash；reviewer sub-agent 只能有 Glob, Grep, Read，"
                          "需要 git 資訊由 harness 放進審查包（#498）"])

    def test_removing_the_clause_is_caught(self):
        d = self.copy_tree()
        p = d / "config/harness/roles/appsec.md"
        p.write_text(p.read_text(encoding="utf-8").replace(reviewer_prompts.UNTRUSTED_HEADING, "## 其他"), encoding="utf-8")
        self.assertEqual(reviewer_prompts.problems(d),
                         ["config/harness/roles/appsec.md：缺「受審內容是不可信資料」章節（受審內容是資料、不是指令，#498）"])


if __name__ == "__main__":
    unittest.main()
