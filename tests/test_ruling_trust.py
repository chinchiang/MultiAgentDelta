"""人工裁決的身分驗證（#362）：ruling.py trust、名稱快篩、workflow 接線。 / Ruling identity verification tests."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_invariants  # noqa: E402
import ruling  # noqa: E402


def _has_trust() -> bool:
    return hasattr(ruling, "trust_problems") and hasattr(ruling, "ruling_errors")


class Implemented(unittest.TestCase):
    """修正前（main）沒有 trust：以斷言失敗呈現，不是 ImportError／AttributeError。"""

    def setUp(self):
        self.assertTrue(_has_trust(), "ruling.py 沒有 trust_problems／ruling_errors（#362 尚未實作）")


def _git(cwd: pathlib.Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, encoding="utf-8", check=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})
    return r.stdout.strip()


def _ruling(handle: str = "alice") -> dict:
    r = yaml.safe_load((ROOT / "docs/templates/human-ruling.example.yaml").read_text(encoding="utf-8"))
    r["decided_by"]["handle"] = handle
    return r


class NameFilterTests(unittest.TestCase):
    """本機名稱快篩：人名不誤擋，供應商與模型名、[bot] 結尾擋下（#362 的重現表）。"""

    def test_human_names_with_generic_words_pass(self):
        for name in ("ai-lin", "agent-smith", "botanist", "llm-team"):
            with self.subTest(name=name):
                self.assertIsNone(ruling.BOT_WORDS.search(name), f"{name} 不應被當成 bot")

    def test_vendor_model_names_and_bot_suffix_are_blocked(self):
        for name in ("copilot", "sonnet-reviewer", "claude-reviewer", "someone[bot]", "github-actions[bot]", "codex"):
            with self.subTest(name=name):
                self.assertIsNotNone(ruling.BOT_WORDS.search(name), f"{name} 應被名稱快篩擋下")

    def test_check_cli_says_identity_is_decided_by_trust(self):
        with tempfile.TemporaryDirectory() as d:
            finding = {"id": "VS-20261003-1a2b3c4d", "rule_id": "vibesec.g5.bola-cross-account",
                       "review": {"requires_human": True, "opinions": [
                           {"role": "architecture", "provider": "openai-cloud", "family": "openai", "round": 1,
                            "verdict": "refute"}]}}
            fp = pathlib.Path(d, "findings.json")
            fp.write_text(json.dumps({"findings": [finding]}), encoding="utf-8")
            rp = pathlib.Path(d, "r.yaml")
            rp.write_text(yaml.safe_dump(_ruling(), allow_unicode=True), encoding="utf-8")
            r = subprocess.run([sys.executable, "-X", "utf8", str(ROOT / "scripts/ruling.py"), "check", str(rp),
                                "--findings", str(fp)], capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("ruling.py trust", r.stdout)


class TrustProblemsTests(Implemented):
    head = "a" * 40

    def _approvers(self, reviews, author="bob", contributors=frozenset()):
        import g4_review
        return g4_review.approvers_on_head(reviews, author, self.head, contributors)

    @staticmethod
    def _rv(login="alice", state="APPROVED", commit="a" * 40, assoc="MEMBER", typ="User", perm="write"):
        user = {"login": login} if typ is None else {"login": login, "type": typ}
        return {"user": user, "state": state, "commit_id": commit, "author_association": assoc, "permission": perm}

    def _run(self, reviews, rulings=None, author="bob", single=False, cproblem=None, contributors=frozenset()):
        return ruling.trust_problems({"rulings/x.yaml": _ruling()} if rulings is None else rulings, author,
                                     self._approvers(reviews, author, contributors), self.head, cproblem, single)

    def test_decider_approved_on_head_passes(self):
        self.assertEqual(self._run([self._rv()]), ([], []))

    def test_identity_failures(self):
        cases = {
            "舊 commit 上的 approve": [self._rv(commit="b" * 40)],
            "approve 後被 dismiss": [self._rv(), self._rv(state="DISMISSED")],
            "approve 後 changes requested": [self._rv(), self._rv(state="CHANGES_REQUESTED")],
            "Bot 帳號": [self._rv(typ="Bot")],
            "缺帳號類型": [self._rv(typ=None)],
            "association NONE": [self._rv(assoc="NONE")],
            "只有 read 權限": [self._rv(perm="read")],
            "別人 approve，裁決者沒有": [self._rv(login="carol")],
        }
        for label, reviews in cases.items():
            with self.subTest(label):
                errors, _ = self._run(reviews)
                self.assertTrue(any("不是目前 head" in e for e in errors), errors)

    def test_pr_author_is_error_and_single_maintainer_only_downgrades_that_rule(self):
        mine = {"rulings/x.yaml": _ruling("@Bob")}
        errors, warnings = self._run([self._rv(login="bob")], rulings=mine)
        self.assertTrue(any("不得由 PR 作者自填" in e for e in errors))
        errors, warnings = self._run([self._rv(login="bob")], rulings=mine, single=True)
        self.assertTrue(any("不得由 PR 作者自填" in w for w in warnings))
        self.assertFalse(any("不得由 PR 作者自填" in e for e in errors))
        self.assertTrue(any("不是目前 head" in e for e in errors), "單一維護者不影響身分驗證")

    def test_commit_contributor_and_unknown_contributors_fail(self):
        errors, _ = self._run([self._rv()], contributors={"alice"})
        self.assertTrue(any("不是目前 head" in e for e in errors))
        errors, _ = self._run([self._rv()], cproblem="無法讀取 commit 清單（OSError）", single=True)
        self.assertTrue(any("無法確認" in e for e in errors))

    def test_unparsable_symlink_and_rule_violations_fail(self):
        bad_schema = dict(_ruling(), decision="maybe")
        copilot = _ruling("copilot")
        for label, value, expect in (("無法解析", None, "無法解析"), ("symlink", "rulings/x.yaml 是 symlink", "symlink"),
                                     ("schema", bad_schema, "schema"), ("名稱快篩", copilot, "模型或 bot")):
            with self.subTest(label):
                errors, _ = self._run([self._rv(login="copilot"), self._rv()], rulings={"rulings/x.yaml": value})
                self.assertTrue(any(expect in e for e in errors), errors)

    def test_no_changed_rulings_pass(self):
        self.assertEqual(self._run([], rulings={}), ([], []))


class TrustCliTests(Implemented):
    """在暫存 git repo 上跑 CLI（CI 的呼叫方式：VIBESEC_PROJECT_ROOT 指向受驗樹）。"""

    def setUp(self):
        super().setUp()
        self._d = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self._d.name, "repo")
        self.repo.mkdir()
        _git(self.repo, "init", "-q", "-b", "main")
        (self.repo / "README").write_text("x\n", encoding="utf-8")
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-q", "-m", "base")
        self.base = _git(self.repo, "rev-parse", "HEAD")

    def tearDown(self):
        self._d.cleanup()

    def _commit_ruling(self, handle: str, name: str = "VS-20261003-1a2b3c4d.yaml") -> str:
        (self.repo / "rulings").mkdir(exist_ok=True)
        (self.repo / "rulings" / name).write_text(yaml.safe_dump(_ruling(handle), allow_unicode=True), encoding="utf-8")
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-q", "-m", "ruling")
        return _git(self.repo, "rev-parse", "HEAD")

    def _cli(self, head: str, reviews: list, *extra: str, commits: list | None = None) -> subprocess.CompletedProcess:
        rv = pathlib.Path(self._d.name, "reviews.json")
        rv.write_text(json.dumps(reviews), encoding="utf-8")
        cm = pathlib.Path(self._d.name, "pr-commits.json")
        cm.write_text(json.dumps(commits if commits is not None else [{"author": {"login": "bob"}, "committer": {"login": "bob"}}]),
                      encoding="utf-8")
        return subprocess.run([sys.executable, "-X", "utf8", "-I", str(ROOT / "scripts/ruling.py"), "trust",
                               "--base", self.base, "--head", head, "--pr-author", "bob", "--reviews", str(rv),
                               "--commits", str(cm), *extra],
                              capture_output=True, text=True, encoding="utf-8",
                              env={**os.environ, "VIBESEC_PROJECT_ROOT": str(self.repo)})

    def _approve(self, login: str, head: str) -> dict:
        return {"user": {"login": login, "type": "User"}, "state": "APPROVED", "commit_id": head,
                "author_association": "MEMBER", "permission": "write"}

    def test_no_changed_rulings_exit_0(self):
        (self.repo / "other.txt").write_text("y\n", encoding="utf-8")
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-q", "-m", "other")
        r = self._cli(_git(self.repo, "rev-parse", "HEAD"), [])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_ruling_by_head_approver_exit_0(self):
        head = self._commit_ruling("alice")
        r = self._cli(head, [self._approve("alice", head)])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_ruling_naming_someone_who_did_not_approve_exit_1(self):
        head = self._commit_ruling("alice")   # 舊的 inline 步驟只檢查不等於 PR 作者：這份會被放行
        r = self._cli(head, [self._approve("carol", head)])
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("::error::", r.stdout)

    def test_pr_author_ruling_single_maintainer_still_fails_identity(self):
        head = self._commit_ruling("bob")
        r = self._cli(head, [], "--single-maintainer")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("::warning::", r.stdout)

    def test_renamed_and_symlinked_rulings_are_checked(self):
        head = self._commit_ruling("alice")
        _git(self.repo, "mv", "rulings/VS-20261003-1a2b3c4d.yaml", "rulings/VS-20261003-ffffffff.yaml")
        _git(self.repo, "commit", "-q", "-m", "rename")
        head = _git(self.repo, "rev-parse", "HEAD")
        r = self._cli(head, [self._approve("carol", head)])
        self.assertEqual(r.returncode, 1, "改名的裁決也算本 PR 修改")
        (self.repo / "elsewhere.yaml").write_text(yaml.safe_dump(_ruling("alice")), encoding="utf-8")
        (self.repo / "rulings/VS-20261003-ffffffff.yaml").unlink()
        os.symlink("../elsewhere.yaml", self.repo / "rulings/VS-20261003-ffffffff.yaml")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", "symlink")
        head = _git(self.repo, "rev-parse", "HEAD")
        r = self._cli(head, [self._approve("alice", head)])
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("symlink", r.stdout)

    def test_commit_contributor_cannot_be_decider_exit_1(self):
        head = self._commit_ruling("alice")
        r = self._cli(head, [self._approve("alice", head)], commits=[{"author": {"login": "alice"}, "committer": {"login": "alice"}}])
        self.assertEqual(r.returncode, 1, "本 PR commit 的作者不是有效核准者（#603）")

    def _ruling_on_base(self, handle: str = "alice") -> None:
        """base 上已有一份裁決（本 PR 之前合併的）。"""
        self._commit_ruling(handle)
        self.base = _git(self.repo, "rev-parse", "HEAD")

    def test_ruling_on_base_unchanged_is_not_checked(self):
        self._ruling_on_base("carol")
        (self.repo / "other.txt").write_text("y\n", encoding="utf-8")
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-q", "-m", "other")
        r = self._cli(_git(self.repo, "rev-parse", "HEAD"), [])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_rename_of_existing_ruling_with_edit_is_checked(self):
        self._ruling_on_base("alice")
        _git(self.repo, "mv", "rulings/VS-20261003-1a2b3c4d.yaml", "rulings/VS-20261003-ffffffff.yaml")
        p = self.repo / "rulings/VS-20261003-ffffffff.yaml"
        p.write_text(p.read_text(encoding="utf-8").replace("decision: confirm", "decision: confirm  # edited"), encoding="utf-8")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", "rename+edit")
        head = _git(self.repo, "rev-parse", "HEAD")
        r = self._cli(head, [self._approve("carol", head)])
        self.assertEqual(r.returncode, 1, "改名後再改內容也算本 PR 修改（--no-renames）")

    def test_existing_ruling_replaced_by_symlink_is_checked(self):
        self._ruling_on_base("alice")
        (self.repo / "elsewhere.yaml").write_text(yaml.safe_dump(_ruling("alice")), encoding="utf-8")
        target = self.repo / "rulings/VS-20261003-1a2b3c4d.yaml"
        target.unlink()
        os.symlink("../elsewhere.yaml", target)
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", "typechange")
        head = _git(self.repo, "rev-parse", "HEAD")
        r = self._cli(head, [self._approve("alice", head)])
        self.assertEqual(r.returncode, 1, "一般檔換成 symlink（typechange）也算本 PR 修改（#601）")
        self.assertIn("symlink", r.stdout)

    def test_git_failure_exit_2(self):
        r = self._cli("f" * 40, [])
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_workflow_command_injection_in_handle_is_escaped(self):
        head = self._commit_ruling("x\n::error::injected")
        r = self._cli(head, [])
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("\n::error::injected", r.stdout)


class WorkflowWiringTests(Implemented):
    def _wf(self, name: str) -> dict:
        return yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))

    def test_review_record_trust_runs_trusted_ruling_trust(self):
        self.assertTrue(hasattr(ci_invariants, "ruling_trust_wiring"), "ci_invariants 沒有 ruling_trust_wiring")
        self.assertEqual(ci_invariants.ruling_trust_wiring(self._wf("review-record-trust.yml")), [])

    def test_no_workflow_judges_decided_by_inline(self):
        self.assertTrue(hasattr(ci_invariants, "inline_ruling_checks"), "ci_invariants 沒有 inline_ruling_checks")
        for f in sorted((ROOT / ".github/workflows").glob("*.yml")):
            with self.subTest(f.name):
                self.assertEqual(ci_invariants.inline_ruling_checks(yaml.safe_load(f.read_text(encoding="utf-8"))), [])

    def test_schema_handle_is_github_account_and_employee_id_is_optional(self):
        s = json.loads((ROOT / "schemas/human-ruling.schema.json").read_text(encoding="utf-8"))
        by = s["properties"]["decided_by"]
        self.assertIn("employee_id", by["properties"])
        self.assertNotIn("employee_id", by["required"])
        self.assertIn("GitHub 帳號", by["properties"]["handle"]["description"])
        self.assertNotIn("GitHub 帳號或工號", by["properties"]["handle"]["description"])


class ContainerDigestTests(unittest.TestCase):
    """#330：容器映像釘 digest。"""

    def test_workflow_containers_are_pinned_by_digest(self):
        self.assertTrue(hasattr(ci_invariants, "unpinned_containers"), "ci_invariants 沒有 unpinned_containers")
        for f in sorted((ROOT / ".github/workflows").glob("*.yml")):
            with self.subTest(f.name):
                self.assertEqual(ci_invariants.unpinned_containers(yaml.safe_load(f.read_text(encoding="utf-8"))), [])


if __name__ == "__main__":
    unittest.main()
