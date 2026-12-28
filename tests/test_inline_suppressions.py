"""pr-gates 與 nightly 的「停用行內抑制註解」步驟（#507）：直接取出 workflow 裡的 run 腳本，在暫存 git 庫執行。
受測方用 .gitattributes 把檔案標成二進位（*.tf -diff）、或檔案本身含 NUL 位元組時，checkov:skip／trivy:ignore 仍要被改寫；
一般文字檔照舊改寫、沒有標記的檔案不動；git grep 失敗（exit > 1）中止。舊寫法 bridgecrew:skip（checkov）、
tfsec:ignore（trivy）工具也採信，同樣要改寫（#548）。預期值寫成字面值。"""
from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from gitrepo import TempRepo, clean_environ  # noqa: E402

STEPS = {
    "pr-gates": (".github/workflows/pr-gates.yml", "g3-iac", "停用受測方的行內抑制註解（checkov:skip／trivy:ignore 等）"),
    "nightly": (".github/workflows/nightly-full.yml", "g3-iac-full", "停用行內抑制註解（checkov:skip／trivy:ignore 等）"),
}
TF = b'resource "aws_s3_bucket" "b" {\n  # checkov:skip=CKV_AWS_18: \xe4\xb8\x8d\xe9\x9c\x80\xe8\xa6\x81\n  bucket = "x"\n}\n'
TF_DONE = TF.replace(b"checkov:skip", b"checkov-skip-disabled-by-vibesec")


def step_script(which: str) -> str:
    path, job, name = STEPS[which]
    wf = yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))
    steps = [s for s in wf["jobs"][job]["steps"] if s.get("name") == name]
    if len(steps) != 1:
        raise AssertionError(f"{path} 的 {job} 找不到唯一的步驟「{name}」")
    return steps[0]["run"]


class InlineSuppressionStepTests(unittest.TestCase):
    def run_step(self, which: str, repo: TempRepo, prelude: str = "") -> subprocess.CompletedProcess:
        """prelude：接在步驟腳本前面的 bash 函式（用來替換 git／sed；不建可執行檔、不改檔案權限）。"""
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        (repo.dir / "reports").mkdir(exist_ok=True)
        env = {**clean_environ(), "RUNNER_TEMP": tmp, "LC_ALL": "C.UTF-8"}
        return subprocess.run(["bash", "-e", "-o", "pipefail", "-c", prelude + step_script(which)], cwd=repo.dir, env=env,
                              capture_output=True, timeout=60)

    def both(self):
        for which in STEPS:
            with self.subTest(workflow=which), TempRepo() as repo:
                yield which, repo

    def test_gitattributes_binary_tf_is_rewritten(self):
        for which, repo in self.both():
            for attrs in ("*.tf -diff\n", "*.tf binary\n"):
                (repo.dir / ".gitattributes").write_text(attrs, encoding="utf-8")
                (repo.dir / "main.tf").write_bytes(TF)
                repo.git("add", "-A")
                repo.git("commit", "-qm", "x", "--allow-empty")
                p = self.run_step(which, repo)
                self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
                self.assertEqual((repo.dir / "main.tf").read_bytes(), TF_DONE, f"{attrs!r}：抑制註解必須被改寫")
                self.assertIn("main.tf", (repo.dir / "reports/_neutralized-suppressions.txt").read_text(encoding="utf-8"))

    def test_file_with_nul_bytes_is_rewritten(self):
        for which, repo in self.both():
            blob = b"\x00\x01PK# trivy:ignore:AVD-AWS-0086\n\xff\xfe"
            (repo.dir / "infra.bin").write_bytes(blob)
            repo.git("add", "-A")
            repo.git("commit", "-qm", "x")
            p = self.run_step(which, repo)
            self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
            self.assertEqual((repo.dir / "infra.bin").read_bytes(),
                             blob.replace(b"trivy:ignore", b"trivy-ignore-disabled-by-vibesec"))

    def test_plain_text_rewritten_and_unmarked_files_untouched(self):
        for which, repo in self.both():
            (repo.dir / "Dockerfile").write_text("FROM x\n# trivy:ignore:AVD-DS-0002\nUSER root\n", encoding="utf-8")
            (repo.dir / "clean.tf").write_text('resource "x" "y" {}\n', encoding="utf-8")
            repo.git("add", "-A")
            repo.git("commit", "-qm", "x")
            p = self.run_step(which, repo)
            self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
            self.assertEqual((repo.dir / "Dockerfile").read_text(encoding="utf-8"),
                             "FROM x\n# trivy-ignore-disabled-by-vibesec:AVD-DS-0002\nUSER root\n")
            self.assertEqual((repo.dir / "clean.tf").read_text(encoding="utf-8"), 'resource "x" "y" {}\n')
            self.assertEqual((repo.dir / "reports/_neutralized-suppressions.txt").read_text(encoding="utf-8"), "Dockerfile\n")

    def test_legacy_markers_rewritten(self):
        """bridgecrew:skip（checkov 3.4.11 實測仍採信）與 tfsec:ignore（trivy 相容 tfsec）也要改寫（#548）。"""
        for which, repo in self.both():
            (repo.dir / "Dockerfile").write_text("FROM x\n# bridgecrew:skip=CKV_DOCKER_2: ok\n", encoding="utf-8")
            (repo.dir / "main.tf").write_text('resource "aws_s3_bucket" "b" { #tfsec:ignore:aws-s3-enable-logging\n}\n',
                                              encoding="utf-8")
            repo.git("add", "-A")
            repo.git("commit", "-qm", "x")
            p = self.run_step(which, repo)
            self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
            self.assertEqual((repo.dir / "Dockerfile").read_text(encoding="utf-8"),
                             "FROM x\n# bridgecrew-skip-disabled-by-vibesec=CKV_DOCKER_2: ok\n")
            self.assertEqual((repo.dir / "main.tf").read_text(encoding="utf-8"),
                             'resource "aws_s3_bucket" "b" { #tfsec-ignore-disabled-by-vibesec:aws-s3-enable-logging\n}\n')
            self.assertEqual(sorted((repo.dir / "reports/_neutralized-suppressions.txt").read_text(encoding="utf-8").split()),
                             ["Dockerfile", "main.tf"])

    def test_legacy_marker_left_after_rewrite_aborts(self):
        """改寫後的複查也要找舊寫法：sed 什麼都不做時，只有 tfsec:ignore 的檔案也要中止。"""
        for which, repo in self.both():
            repo.write("main.tf", "# tfsec:ignore:aws-s3-enable-logging\n")
            repo.git("add", "-A")
            repo.git("commit", "-qm", "x")
            p = self.run_step(which, repo, prelude="sed() { return 0; }\n")
            self.assertNotEqual(p.returncode, 0, "改寫後仍有 tfsec:ignore 必須中止")
            self.assertIn("改寫後仍有", p.stdout.decode("utf-8", "replace"))

    def test_no_markers_is_a_clean_pass(self):
        for which, repo in self.both():
            repo.write("clean.tf", 'resource "x" "y" {}\n')
            repo.git("add", "-A")
            repo.git("commit", "-qm", "x")
            p = self.run_step(which, repo)
            self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
            self.assertFalse((repo.dir / "reports/_neutralized-suppressions.txt").exists())

    def test_git_grep_error_aborts(self):
        fake_git = 'git() { if [ "$1" = grep ]; then echo "fatal: boom" >&2; return 128; fi; command git "$@"; }\n'
        for which, repo in self.both():
            repo.write("main.tf", TF.decode("utf-8"))
            repo.git("add", "-A")
            repo.git("commit", "-qm", "x")
            p = self.run_step(which, repo, prelude=fake_git)
            self.assertNotEqual(p.returncode, 0, "git grep exit 128 必須中止，不得當成沒有抑制註解")
            self.assertIn("無法確認行內抑制註解", p.stdout.decode("utf-8", "replace"))   # 第一次搜尋就中止，不是靠改寫後的複查

    def test_marker_left_after_rewrite_aborts(self):
        """改寫後再找一次：sed 沒改到（這裡以不做事的 sed 函式模擬）→ 中止，不得帶著抑制註解進 IaC 掃描。"""
        for which, repo in self.both():
            repo.write("main.tf", TF.decode("utf-8"))
            repo.git("add", "-A")
            repo.git("commit", "-qm", "x")
            p = self.run_step(which, repo, prelude="sed() { return 0; }\n")
            self.assertNotEqual(p.returncode, 0, "改寫後仍有 checkov:skip 必須中止")
            self.assertIn("改寫後仍有", p.stdout.decode("utf-8", "replace"))

    def test_trusted_tree_excluded_on_pr_gates(self):
        with TempRepo() as repo:
            repo.write("_trusted/config/x.tf", "# checkov:skip=CKV_AWS_1\n")
            repo.git("add", "-A")
            repo.git("commit", "-qm", "x")
            p = self.run_step("pr-gates", repo)
            self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
            self.assertEqual((repo.dir / "_trusted/config/x.tf").read_text(encoding="utf-8"), "# checkov:skip=CKV_AWS_1\n")


class G3SastInlineSuppressionTests(unittest.TestCase):
    """scripts/g3_sast.py 副本中和 checkov:skip／bridgecrew:skip／trivy:ignore／tfsec:ignore（含二進位／非 UTF-8 檔案）。"""

    def test_neutralize_inline_suppressions_rewrites_all_markers_and_binary(self):
        import tempfile
        sys.path.insert(0, str(ROOT / "scripts"))
        import g3_sast

        with tempfile.TemporaryDirectory() as d:
            copy = pathlib.Path(d)
            (copy / "a.tf").write_bytes(b"# checkov:skip=CKV_1\n# bridgecrew:skip=BC_1\n")
            (copy / "b.bin").write_bytes(b"\x00\x01# trivy:ignore:AVD-1\n# tfsec:ignore:TF-1\xff")
            (copy / "clean.tf").write_bytes(b'resource "x" "y" {}\n')

            neutralized, problem = g3_sast.neutralize_inline_suppressions(copy)
            self.assertIsNone(problem)
            self.assertEqual(sorted(neutralized), ["a.tf", "b.bin"])
            self.assertEqual((copy / "a.tf").read_bytes(),
                             b"# checkov-skip-disabled-by-vibesec=CKV_1\n# bridgecrew-skip-disabled-by-vibesec=BC_1\n")
            self.assertEqual((copy / "b.bin").read_bytes(),
                             b"\x00\x01# trivy-ignore-disabled-by-vibesec:AVD-1\n# tfsec-ignore-disabled-by-vibesec:TF-1\xff")
            self.assertEqual((copy / "clean.tf").read_bytes(), b'resource "x" "y" {}\n')


if __name__ == "__main__":
    unittest.main()
