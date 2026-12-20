"""G2 的 gitleaks allowlist 不再整目錄豁免 docs/ 與 examples/vulnapp/（#554）。

以前 config/gitleaks.toml 的全域 allowlist 以 paths 豁免 `^examples/vulnapp/.*` 與 `^docs/.*\\.md$`：之後有人把真金鑰
誤貼進文件或靶場，G2 永遠抓不到。現在這兩處只以 regexes 精準豁免刻意的範例（VIBESEC-…FAKE／EXAMPLE 標記、
靶場歷史上的弱 JWT secret）。

1. 靜態：本 repo 的設定通過 ci_invariants.gitleaks_path_exemption_problems（validate.py 也檢查）。
2. 實測：本機有驗證過的 gitleaks（$VIBESEC_GITLEAKS 或 fetch_gitleaks.py 的快取）時，以本 repo 的設定掃描暫存 git 庫：
   docs/、examples/vulnapp/ 新增的假金鑰要被抓到；刻意的範例不算。
"""
from __future__ import annotations
import json, os, pathlib, random, string, subprocess, sys, tempfile, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import ci_invariants  # noqa: E402

CONFIG = ROOT / "config" / "gitleaks.toml"
ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
       "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
# 假 AWS access key：執行時才組出來（原始碼裡沒有完整字串，不會被本 repo 的祕密掃描命中）
_rng = random.Random(554)
FAKE_AWS = "AKIA" + "".join(_rng.choice(string.ascii_uppercase + "234567") for _ in range(16))
# 靶場歷史上的弱 JWT secret（0352b14）：只以 regexes 精準豁免。同樣執行時才組出來：CI 的 G2 用 main 的 gitleaks.toml，
# 那一版還沒有這條豁免，原始碼裡出現完整的賦值就會被當成新祕密
_HISTORIC_VALUE = "-".join(["vibesec", "vulnapp", "insecure", "secret"])
HISTORIC_JWT = 'JWT_SECRET = "' + _HISTORIC_VALUE + '"\n'


def _gitleaks() -> str | None:
    cand = os.environ.get("VIBESEC_GITLEAKS") or str(pathlib.Path.home() / ".cache/vibesec/gitleaks-8.28.0/gitleaks")
    return cand if os.access(cand, os.X_OK) else None


class AllowlistDoesNotCoverDocsOrVulnapp(unittest.TestCase):
    def test_repo_config_has_no_directory_exemption(self):
        self.assertEqual(ci_invariants.gitleaks_path_exemption_problems(CONFIG.read_text(encoding="utf-8")), [])


class GitleaksScan(unittest.TestCase):
    def setUp(self):
        self.gl = _gitleaks()
        if not self.gl:
            self.skipTest("沒有驗證過的 gitleaks（$VIBESEC_GITLEAKS 或 fetch_gitleaks.py 快取）；上面的靜態檢查仍然有效")
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def scan(self, files: dict[str, str]) -> list[str]:
        """在暫存 git 庫提交 files，以本 repo 的設定執行 gitleaks git（G2 的 log-opts），回傳命中的檔案路徑。"""
        repo = self.tmp / "r"
        repo.mkdir()
        run = lambda *a: subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True,
                                        encoding="utf-8", env=ENV, check=True)
        run("init", "-q", "-b", "main")
        for rel, text in files.items():
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (repo / rel).write_text(text, encoding="utf-8")
        run("add", ".")
        run("commit", "-qm", "c")
        report = self.tmp / "r.json"
        p = subprocess.run([self.gl, "git", str(repo), "--config", str(CONFIG), "--redact", "--no-banner",
                            "--log-opts=--text --all --full-history --diff-merges=remerge", "--exit-code", "0",
                            "--report-format", "json", "--report-path", str(report)],
                           capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(p.returncode, 0, p.stderr)
        return sorted(f["File"] for f in json.loads(report.read_text(encoding="utf-8")))

    def test_new_secret_in_docs_or_vulnapp_is_found(self):
        hits = self.scan({"docs/guide.md": f"aws_access_key_id = {FAKE_AWS}\n",
                          "examples/vulnapp/app/settings.py": f'AWS_KEY = "{FAKE_AWS}"\n',
                          "examples/vulnapp/README.md": f"export AWS_ACCESS_KEY_ID={FAKE_AWS}\n"})
        self.assertEqual(hits, ["docs/guide.md", "examples/vulnapp/README.md", "examples/vulnapp/app/settings.py"])

    def test_deliberate_examples_stay_exempt(self):
        hits = self.scan({"examples/vulnapp/app/main.py": HISTORIC_JWT,
                          "docs/02-example.md": "ANTHROPIC_API_KEY=sk-ant-api03-EXAMPLE" + "A" * 80 + "\n",
                          "docs/03-example.md": "api_key = \"VIBESEC-FAKE-" + "Zq9" * 10 + "\"\n"})
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
