"""G4 審查紀錄與人工裁決不得經 symlink 讀取；改成 symlink 的變更也要被列為「本 PR 修改」（#601）。

一般檔改成 symlink 在 git 是 typechange（T）。以前 external-trust 用 --diff-filter=AMR、裁決檢查用 ACMR，都漏掉 T：
把既有的外部紀錄換成指向 repo 內另一個檔的 symlink，external-trust 看到 0 份變更就通過；讀取端又會跟隨連結，
竄改後的內容被當成已審核的紀錄。之後的 PR 只要改連結目標（可放在 CODEOWNERS 沒涵蓋的路徑）就能改紀錄內容。
"""
import contextlib
import io
import json
import os
import pathlib
import re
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


def record_yaml(commit: str, handle: str = "reviewer") -> str:
    rec = g4_review._example()
    rec.update(commit=commit, scope="full", diff_base=None)
    rec["recorded_by"] = {"handle": handle}
    return yaml.safe_dump(rec, allow_unicode=True)


def run_external_trust(repo: pathlib.Path, base: str, head: str) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as d:
        reviews = pathlib.Path(d) / "reviews.json"
        reviews.write_text("[]", encoding="utf-8")   # 沒有任何人 approve
        out = io.StringIO()
        with mock.patch.object(g4_review, "PROJECT", repo), contextlib.redirect_stdout(out):
            rc = g4_review.main(["external-trust", "--base", base, "--head", head,
                                 "--pr-author", "author", "--reviews", str(reviews)])
    return rc, out.getvalue()


class ExternalTrustSeesTypechanges(unittest.TestCase):
    def setUp(self):
        isolated_git_environment(self)
        self.commit = g4_review._example()["commit"]
        self.rel = f"reviews/g4/external/{self.commit}.yaml"

    def test_replacing_an_external_record_with_a_symlink_is_a_change_and_is_not_trusted(self):
        with TempRepo() as r:
            r.write(self.rel, record_yaml(self.commit)); base = r.commit("base")
            r.write("notes/forged.yaml", record_yaml(self.commit, handle="someone-else"))
            (r.dir / self.rel).unlink()
            os.symlink("../../../notes/forged.yaml", r.dir / self.rel)
            head = r.commit("swap")
            rc, out = run_external_trust(r.dir, base, head)
        self.assertEqual(rc, 1, f"把外部紀錄換成 symlink 的 PR 被放行：\n{out}")
        self.assertIn("symlink", out)

    def test_a_new_symlinked_external_record_is_not_trusted_even_with_an_approver(self):
        with TempRepo() as r:
            r.write("README.md", "x\n"); base = r.commit("base")
            r.write("notes/forged.yaml", record_yaml(self.commit))
            os.makedirs(r.dir / "reviews/g4/external", exist_ok=True)
            os.symlink("../../../notes/forged.yaml", r.dir / self.rel)
            head = r.commit("add")
            reviews = [{"user": {"login": "reviewer", "type": "User"}, "state": "APPROVED", "commit_id": head,
                        "author_association": "COLLABORATOR", "permission": "write"}]
            with tempfile.TemporaryDirectory() as d:
                p = pathlib.Path(d) / "reviews.json"; p.write_text(json.dumps(reviews), encoding="utf-8")
                out = io.StringIO()
                with mock.patch.object(g4_review, "PROJECT", r.dir), contextlib.redirect_stdout(out):
                    rc = g4_review.main(["external-trust", "--base", base, "--head", head,
                                         "--pr-author", "author", "--reviews", str(p)])
        self.assertEqual(rc, 1, f"symlink 形式的外部紀錄被採信：\n{out.getvalue()}")
        self.assertIn("symlink", out.getvalue())


class ReadersRejectSymlinks(unittest.TestCase):
    def setUp(self):
        isolated_git_environment(self)
        self.cfg, self.controls = g4_review.load_cfg(), g4_review.known_controls()

    def test_find_external_record_does_not_follow_a_symlinked_record(self):
        with TempRepo() as target, TempRepo() as reviews:
            target.write("app.py", "x = 1\n"); target.commit()
            head = target.git("rev-parse", "HEAD").stdout.strip()
            reviews.write("notes/forged.yaml", record_yaml(head))
            os.makedirs(reviews.dir / "reviews/g4/external")
            os.symlink("../../../notes/forged.yaml", reviews.dir / f"reviews/g4/external/{head}.yaml")
            reviews.commit("link")
            record, _, _, reason, _ = g4_access.find_external_record(target.dir, head, self.cfg, self.controls,
                                                                     root=reviews.dir)
        self.assertIsNone(record, "symlink 形式的外部紀錄被採用")
        self.assertIn("symlink", reason or "")

    def test_find_external_record_does_not_follow_a_symlinked_directory(self):
        with TempRepo() as target, TempRepo() as reviews:
            target.write("app.py", "x = 1\n"); target.commit()
            head = target.git("rev-parse", "HEAD").stdout.strip()
            reviews.write(f"elsewhere/{head}.yaml", record_yaml(head))
            os.makedirs(reviews.dir / "reviews/g4")
            os.symlink("../../elsewhere", reviews.dir / "reviews/g4/external")
            reviews.commit("link dir")
            record, _, _, reason, _ = g4_access.find_external_record(target.dir, head, self.cfg, self.controls,
                                                                     root=reviews.dir)
        self.assertIsNone(record, "經 symlink 目錄讀到的外部紀錄被採用")
        self.assertIn("symlink", reason or "")

    def test_a_symlinked_ruling_is_not_loaded(self):
        with TempRepo() as r:
            r.write("notes/ruling.yaml", "finding_id: x\n")
            os.makedirs(r.dir / "rulings")
            os.symlink("../notes/ruling.yaml", r.dir / "rulings/VS-20261218-00000000.yaml")
            r.write("rulings/VS-20261218-11111111.yaml", "finding_id: y\n")
            with mock.patch.object(g4_review, "PROJECT", r.dir):
                self.assertIsNone(g4_review._load_ruling("rulings/VS-20261218-00000000.yaml"), "symlink 形式的裁決被讀取")
                self.assertEqual(g4_review._load_ruling("rulings/VS-20261218-11111111.yaml"), {"finding_id": "y"})

    def test_find_record_skips_a_symlinked_record_of_this_repo(self):
        with TempRepo() as r:
            r.write("app.py", "x = 1\n"); head = r.commit()
            r.write("reviews/g4/notes/forged.txt", record_yaml(head))   # 放在 reviews/g4/ 下：不讓紀錄因程式變更而過期
            os.symlink("notes/forged.txt", r.dir / f"reviews/g4/{head}.yaml")
            now = r.commit("link")
            with mock.patch.object(g4_review, "PROJECT", r.dir), mock.patch.object(g4_review, "REVIEWS_DIR", r.dir / "reviews/g4"):
                record, _, _, reason = g4_review.find_record(now, self.cfg, self.controls)
        self.assertIsNone(record, "symlink 形式的本 repo 紀錄被採用")
        self.assertIn("symlink", reason or "")


class WorkflowDiffFiltersIncludeTypechanges(unittest.TestCase):
    """CI 裡挑出「本 PR 修改的紀錄／裁決」的 git diff，--diff-filter 必須含 T。"""

    def test_every_diff_filter_over_reviews_or_rulings_includes_T(self):
        hits = []
        for wf in sorted((ROOT / ".github/workflows").glob("*.yml")):
            for n, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
                m = re.search(r"--diff-filter=([A-Za-z]+)", line)
                if m and re.search(r"reviews/|rulings/", line):
                    hits.append((wf.name, n, m.group(1)))
        self.assertTrue(hits, "找不到挑選紀錄／裁決變更的 git diff")
        missing = [h for h in hits if "T" not in h[2]]
        self.assertEqual(missing, [], f"--diff-filter 漏了 T（typechange）：{missing}")


if __name__ == "__main__":
    unittest.main()
