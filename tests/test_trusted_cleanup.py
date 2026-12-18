"""vibesec-trusted 清掉受測方的工具設定時，symlink 與名稱含換行的路徑也要清掉（#569）。

semgrep 採信任何深度的 .semgrepignore、trivy 與 checkov 會載入掃描目錄的設定檔。受信任設定 action 的清理步驟是
「子目錄的設定不採信」唯一的控制：以前只找一般檔、路徑以換行分隔，PR 把設定檔提交成 symlink，或放在名稱含換行的
目錄裡，清理後仍然存在，可以把任意子目錄藏離 G3。這裡取 action 實際的步驟內容，在暫存 git 庫裡執行後檢查結果。
"""
import os
import pathlib
import subprocess
import unittest

import yaml

from gitrepo import TempRepo, clean_environ, git

ROOT = pathlib.Path(__file__).resolve().parents[1]
ACTION = ROOT / ".github/actions/vibesec-trusted/action.yml"
STEP_NAME = "套用受信任的忽略清單並清掉工具輸出"
DEFAULT_BRANCH_IGNORE = "trusted-only/\n"   # default branch 版 .semgrepignore 的內容（測試用的忽略清單，不是機密）


def cleanup_script() -> str:
    steps = (yaml.safe_load(ACTION.read_text(encoding="utf-8")).get("runs") or {}).get("steps") or []
    runs = [str(st.get("run") or "") for st in steps if st.get("name") == STEP_NAME]
    if len(runs) != 1:
        raise AssertionError(f"預期 action 恰有一個「{STEP_NAME}」步驟，找到 {len(runs)} 個")
    return runs[0]


def run_cleanup(repo: pathlib.Path) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-eo", "pipefail", "-c", cleanup_script()], cwd=repo, capture_output=True,
                          text=True, encoding="utf-8", errors="replace", env=clean_environ(), timeout=60)


class TrustedCleanup(unittest.TestCase):
    def setUp(self):
        ctx = TempRepo()
        self.repo = ctx.__enter__().dir
        self.addCleanup(ctx.__exit__, None, None, None)
        (self.repo / "meta").mkdir()
        (self.repo / "meta/list.txt").write_text("*\n", encoding="utf-8")

    def commit(self):
        """提交受測方的檔案，再放上受信任樹（CI 的 _trusted/ 是另外 checkout 的，不在受測樹的追蹤檔裡）。"""
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "fixture")
        (self.repo / "_trusted").mkdir()
        (self.repo / "_trusted/.semgrepignore").write_text(DEFAULT_BRANCH_IGNORE, encoding="utf-8")

    def test_a_plain_nested_tool_config_is_removed(self):
        (self.repo / "src").mkdir()
        (self.repo / "src/.semgrepignore").write_text("*\n", encoding="utf-8")
        (self.repo / "src/trivy.yaml").write_text("scan:\n  skip-dirs: ['**']\n", encoding="utf-8")
        self.commit()
        p = run_cleanup(self.repo)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(os.path.lexists(self.repo / "src/.semgrepignore"))
        self.assertFalse(os.path.lexists(self.repo / "src/trivy.yaml"))

    def test_a_symlinked_tool_config_is_removed_and_its_target_is_kept(self):
        (self.repo / "sub").mkdir()
        os.symlink("../meta/list.txt", self.repo / "sub/.semgrepignore")
        os.symlink("../meta/list.txt", self.repo / "sub/.checkov.yaml")
        self.commit()
        p = run_cleanup(self.repo)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(os.path.lexists(self.repo / "sub/.semgrepignore"), "symlink 形式的 .semgrepignore 清理後仍在")
        self.assertFalse(os.path.lexists(self.repo / "sub/.checkov.yaml"), "symlink 形式的 .checkov.yaml 清理後仍在")
        self.assertEqual((self.repo / "meta/list.txt").read_text(encoding="utf-8"), "*\n", "清理不得改到連結指向的檔案")

    def test_a_symlinked_tool_config_at_the_root_is_removed(self):
        os.symlink("meta/list.txt", self.repo / "trivy.yaml")   # trivy 自動載入工作目錄的 trivy.yaml
        os.symlink("meta/list.txt", self.repo / ".checkov.yml")
        self.commit()
        p = run_cleanup(self.repo)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(os.path.lexists(self.repo / "trivy.yaml"), "根目錄 symlink 形式的 trivy.yaml 清理後仍在")
        self.assertFalse(os.path.lexists(self.repo / ".checkov.yml"), "根目錄 symlink 形式的 .checkov.yml 清理後仍在")

    def test_grype_and_syft_configs_are_removed(self):
        """#599：grype／syft 自動載入工作目錄的 .grype.y(a)ml、.grype/config.y(a)ml（syft 同理；以 grype 0.104.0、
        syft 1.38.0 的 `config --load` 實測）。G1 在 PR head 工作目錄執行 grype，ignore 規則會把 KEV 命中移到
        ignoredMatches，g1_kev 看不到也不會記 incomplete。"""
        (self.repo / ".grype.yaml").write_text("ignore:\n  - vulnerability: CVE-2099-0001\n", encoding="utf-8")
        (self.repo / ".grype").mkdir()
        (self.repo / ".grype/config.yml").write_text("ignore: []\n", encoding="utf-8")
        os.symlink("meta/list.txt", self.repo / ".grype.yml")
        (self.repo / ".syft.yml").write_text("exclude: ['./**']\n", encoding="utf-8")
        (self.repo / ".syft").mkdir()
        os.symlink("../meta/list.txt", self.repo / ".syft/config.yaml")
        (self.repo / "sub").mkdir()
        (self.repo / "sub/.syft.yaml").write_text("exclude: ['./**']\n", encoding="utf-8")
        self.commit()
        p = run_cleanup(self.repo)
        self.assertEqual(p.returncode, 0, p.stderr)
        for rel in (".grype.yaml", ".grype.yml", ".grype/config.yml", ".syft.yml", ".syft/config.yaml", "sub/.syft.yaml"):
            self.assertFalse(os.path.lexists(self.repo / rel), f"受測方的 {rel} 清理後仍在")
        self.assertEqual((self.repo / "meta/list.txt").read_text(encoding="utf-8"), "*\n", "清理不得改到連結指向的檔案")

    def test_a_tool_config_under_a_directory_with_a_newline_in_its_name_is_removed(self):
        odd = self.repo / "src\nx"
        try:
            odd.mkdir()
        except OSError:
            self.skipTest("檔案系統不接受名稱含換行的目錄")
        (odd / ".semgrepignore").write_text("*\n", encoding="utf-8")
        self.commit()
        p = run_cleanup(self.repo)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(os.path.lexists(odd / ".semgrepignore"), "名稱含換行的目錄裡的 .semgrepignore 清理後仍在")

    def test_a_path_cannot_start_a_new_output_line(self):
        odd = self.repo / "a\n::error::injected"
        try:
            odd.mkdir()
        except OSError:
            self.skipTest("檔案系統不接受名稱含換行的目錄")
        (odd / ".semgrepignore").write_text("*\n", encoding="utf-8")
        self.commit()
        p = run_cleanup(self.repo)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse([ln for ln in p.stdout.splitlines() if ln.startswith("::error::")],
                         f"路徑裡的換行讓輸出多了一行 workflow 指令：{p.stdout!r}")

    def test_a_symlinked_root_ignore_file_is_replaced_not_written_through(self):
        os.symlink("meta/list.txt", self.repo / ".semgrepignore")
        os.symlink("meta/missing.txt", self.repo / ".trivyignore")   # 斷掉的連結；default branch 沒有這個檔
        self.commit()
        p = run_cleanup(self.repo)
        self.assertEqual(p.returncode, 0, p.stderr)
        root_ignore = self.repo / ".semgrepignore"
        self.assertFalse(root_ignore.is_symlink(), "根目錄的 .semgrepignore 仍是 symlink")
        self.assertEqual(root_ignore.read_text(encoding="utf-8"), DEFAULT_BRANCH_IGNORE)
        self.assertEqual((self.repo / "meta/list.txt").read_text(encoding="utf-8"), "*\n", "受信任版本被寫進連結指向的檔案")
        self.assertFalse(os.path.lexists(self.repo / ".trivyignore"), "default branch 沒有的 .trivyignore（斷掉的連結）仍在")


if __name__ == "__main__":
    unittest.main()
