"""外部 G4 紀錄引用的人工裁決也不能自證（#600）。

本 repo 自己的紀錄在 gate 子指令經 ruling_caps：本 PR 改過的裁決，decided_by 必須是在目前 head 上 approve 的非作者。
外部紀錄以前只在 external-trust 檢查「本 PR 新增／修改的紀錄」本身：base 上已有、ruling_ref 指向既有裁決的外部紀錄，
PR 只改 rulings/<id>.yaml（defer 改 refute、decided_by 填別人），external-trust 檢查 0 份就通過；本機的
find_external_record 也只核對紀錄檔已提交，裁決檔未提交的修改照樣採用。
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
import g4_access  # noqa: E402
import g4_review  # noqa: E402

from gitrepo import TempRepo, isolated_git_environment  # noqa: E402


def ruled_record(commit: str) -> tuple[dict, dict, str]:
    """範例紀錄＋對其第一筆發現的範例裁決（g4_review 的 selftest 用的同一組）→ (紀錄, 裁決, 裁決路徑)。"""
    rec = g4_review._example()
    rec.update(commit=commit, scope="full", diff_base=None)
    rec["recorded_by"] = {"handle": "reviewer"}
    f = rec["findings"][0]
    ruling = g4_review._example_ruling(f["id"], f["rule_id"], commit)
    ref = f"rulings/{f['id']}.yaml"
    f.update(ruling_ref=ref, policy_tier="advisory")
    return rec, ruling, ref


def run_external_trust(repo: pathlib.Path, base: str, head: str, reviews: list) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as d:
        p = pathlib.Path(d) / "reviews.json"
        p.write_text(json.dumps(reviews), encoding="utf-8")
        out = io.StringIO()
        with mock.patch.object(g4_review, "PROJECT", repo), contextlib.redirect_stdout(out):
            rc = g4_review.main(["external-trust", "--base", base, "--head", head,
                                 "--pr-author", "author", "--reviews", str(p)])
    return rc, out.getvalue()


def approve(login: str, head: str) -> dict:
    return {"user": {"login": login, "type": "User"}, "state": "APPROVED", "commit_id": head, "author_association": "COLLABORATOR", "permission": "write"}


class ExternalTrustChecksChangedRulings(unittest.TestCase):
    def setUp(self):
        isolated_git_environment(self)
        self.commit = g4_review._example()["commit"]
        self.rec, self.ruling, self.ref = ruled_record(self.commit)
        self.rel = f"reviews/g4/external/{self.commit}.yaml"

    def repo_with_record(self, r):
        r.write(self.rel, yaml.safe_dump(self.rec, allow_unicode=True))
        r.write(self.ref, yaml.safe_dump(self.ruling, allow_unicode=True))
        return r.commit("base")

    def change_ruling(self, r, handle):
        changed = dict(self.ruling, decided_by=dict(self.ruling["decided_by"], handle=handle))
        changed["rationale"] = self.ruling["rationale"] + "（本 PR 改過的版本）"
        r.write(self.ref, yaml.safe_dump(changed, allow_unicode=True))
        return r.commit("flip")

    def test_changing_only_the_ruling_of_an_unchanged_external_record_needs_the_decider_to_approve(self):
        with TempRepo() as r:
            base = self.repo_with_record(r)
            head = self.change_ruling(r, "someone-else")
            rc, out = run_external_trust(r.dir, base, head, [])
        self.assertEqual(rc, 1, f"只改 rulings/ 就翻轉外部紀錄的結論，卻被放行：\n{out}")
        self.assertIn(self.ref, out)

    def test_the_decider_approving_on_head_is_accepted(self):
        with TempRepo() as r:
            base = self.repo_with_record(r)
            head = self.change_ruling(r, "someone-else")
            rc, out = run_external_trust(r.dir, base, head, [approve("someone-else", head)])
        self.assertEqual(rc, 0, out)

    def test_the_pr_author_cannot_decide(self):
        with TempRepo() as r:
            base = self.repo_with_record(r)
            head = self.change_ruling(r, "author")
            rc, out = run_external_trust(r.dir, base, head, [approve("reviewer", head)])
        self.assertEqual(rc, 1, out)

    def test_a_ruling_not_referenced_by_any_external_record_is_not_this_checks_business(self):
        with TempRepo() as r:
            r.write("README.md", "x\n"); base = r.commit("base")
            r.write("rulings/VS-20261218-00000000.yaml", "finding_id: x\n"); head = r.commit("other")
            rc, out = run_external_trust(r.dir, base, head, [])
        self.assertEqual(rc, 0, out)


class LocalExternalRecordNeedsCommittedRulings(unittest.TestCase):
    def setUp(self):
        isolated_git_environment(self)
        self.cfg, self.controls = g4_review.load_cfg(), g4_review.known_controls()

    def test_an_uncommitted_ruling_change_caps_the_external_record(self):
        with TempRepo() as target, TempRepo() as reviews:
            target.write("app.py", "x = 1\n"); target.commit()
            head = target.git("rev-parse", "HEAD").stdout.strip()
            rec, ruling, ref = ruled_record(head)
            reviews.write(f"reviews/g4/external/{head}.yaml", yaml.safe_dump(rec, allow_unicode=True))
            reviews.write(ref, yaml.safe_dump(ruling, allow_unicode=True))
            reviews.commit("record")
            # 本機的「可信」要能在受信任分支取得（#503）：視同紀錄與裁決已經 PR 合併
            reviews.git("update-ref", "refs/remotes/origin/main", "HEAD")
            with mock.patch.object(g4_review, "PROJECT", reviews.dir):
                record, _, _, reason, cap = g4_access.find_external_record(target.dir, head, self.cfg, self.controls,
                                                                           root=reviews.dir)
                self.assertIsNotNone(record, reason)
                self.assertIsNone(cap)
                reviews.write(ref, yaml.safe_dump(dict(ruling, rationale=ruling["rationale"] + "（本機改過、尚未提交的版本）"), allow_unicode=True))
                record, _, _, reason, cap = g4_access.find_external_record(target.dir, head, self.cfg, self.controls,
                                                                           root=reviews.dir)
        self.assertIsNotNone(record, reason)
        self.assertIsNotNone(cap, "裁決檔有未提交的修改，外部紀錄仍被完全採信")
        self.assertIn(ref, cap)


if __name__ == "__main__":
    unittest.main()
