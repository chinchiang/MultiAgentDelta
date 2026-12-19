"""gitleaks 要看得到只出現在 merge commit 的內容（evil merge，#548）。

gitleaks git 以 `git log -p -U0 <--log-opts>` 取得差異；git log -p 預設不印 merge commit 的差異，解衝突時順手加進去的
金鑰只存在於 merge commit，gitleaks 完全看不到（實測 8.28.0：0 筆）。這裡取出每一處實際使用的 --log-opts（pr-gates、
nightly、本機 harness 的 g2_secrets.py、workflow.md 第 7 步中英兩段），在暫存 git 庫建一個 evil merge，確認：
  1. 以該 log-opts 執行 git log -p，金鑰那一行出現在輸出裡（gitleaks 看得到）；
  2. 乾淨的 merge 不會讓一般 commit 帶進來的金鑰被印第二次（不重複回報，.gitleaksignore 的指紋不變）。
本機有驗證過的 gitleaks（$VIBESEC_GITLEAKS 或 fetch_gitleaks.py 的快取）時，另以實際的 gitleaks 掃描核對筆數。
"""
from __future__ import annotations
import json, os, pathlib, random, re, shlex, string, subprocess, tempfile, unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
       "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
# 測試用的假 AWS access key：執行時才組出來（原始碼裡沒有完整字串，不會被本 repo 的祕密掃描命中）
_rng = random.Random(548)
FAKE_KEY = "AKIA" + "".join(_rng.choice(string.ascii_uppercase + "234567") for _ in range(16))
GITLEAKS_DEFAULT = "--full-history --all"   # gitleaks 8.x 沒給 --log-opts 時 git log 的參數
LOG_OPTS = re.compile(r'--log-opts="([^"\n]*)"')   # 指令裡的參數都加引號；說明文字的 `--log-opts` 不算


def _step_run(workflow: str, job: str, step_id: str | None = None, name: str | None = None) -> str:
    wf = yaml.safe_load((ROOT / workflow).read_text(encoding="utf-8"))
    for st in wf["jobs"][job]["steps"]:
        if (step_id and st.get("id") == step_id) or (name and st.get("name") == name):
            return st["run"]
    raise AssertionError(f"{workflow} 找不到 {job} 的步驟 {step_id or name}")


def _opts_in(text: str) -> list[str]:
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    found = [m.group(1) for m in LOG_OPTS.finditer(code)]
    assert found, f"找不到 --log-opts：{text[:200]}"
    return found


def log_opts_in_use() -> dict[str, str]:
    """{位置: log-opts（範圍以 {RANGE} 表示）}。"""
    out = {}
    (pr,) = _opts_in(_step_run(".github/workflows/pr-gates.yml", "g2-secrets", step_id="gitleaks"))
    out["pr-gates"] = pr.replace("${RANGE}", "{RANGE}")
    (nightly,) = _opts_in(_step_run(".github/workflows/nightly-full.yml", "g2-history", name="gitleaks 掃描全部歷史"))
    out["nightly"] = nightly
    local = re.findall(r'"--log-opts=([^"]*)"', (ROOT / "scripts/g2_secrets.py").read_text(encoding="utf-8"))
    assert len(local) <= 1, f"g2_secrets.py 有 {len(local)} 處 --log-opts"
    out["g2_secrets.py"] = local[0] if local else GITLEAKS_DEFAULT   # 沒給 --log-opts → gitleaks 的預設
    zh, en = _opts_in((ROOT / "docs/agents/workflow.md").read_text(encoding="utf-8"))
    out["workflow.md（中文）"] = zh.replace("origin/main..HEAD", "{RANGE}")
    out["workflow.md（English）"] = en.replace("origin/main..HEAD", "{RANGE}")
    return out


def git(repo: pathlib.Path, *args: str, check: bool = True) -> str:
    p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8", env=ENV)
    if check and p.returncode:
        raise AssertionError(f"git {' '.join(args)} 失敗：{p.stderr}")
    return p.stdout


def evil_merge_repo(tmp: pathlib.Path) -> tuple[pathlib.Path, str, str]:
    """base → feat、main 各改 a.py 一行（衝突）；解衝突時加一行金鑰。回傳 (repo, base, merge)。"""
    repo = tmp / "evil"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "a.py").write_text("x = 1\n")
    git(repo, "add", "."); git(repo, "commit", "-qm", "base")
    base = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "checkout", "-qb", "feat")
    (repo / "a.py").write_text("x = 2\n")
    git(repo, "commit", "-qam", "feat")
    git(repo, "checkout", "-q", "main")
    (repo / "a.py").write_text("x = 3\n")
    git(repo, "commit", "-qam", "main")
    git(repo, "merge", "-q", "feat", check=False)   # 衝突
    (repo / "a.py").write_text(f"x = 2\naws_key = \"{FAKE_KEY}\"\n")
    git(repo, "commit", "-qam", "merge feat")
    return repo, base, git(repo, "rev-parse", "HEAD").strip()


def clean_merge_repo(tmp: pathlib.Path) -> tuple[pathlib.Path, str, str]:
    """金鑰由 feat 的一般 commit 帶進來，merge 沒有衝突、沒有額外修改。"""
    repo = tmp / "clean"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "a.py").write_text("x = 1\n")
    git(repo, "add", "."); git(repo, "commit", "-qm", "base")
    base = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "checkout", "-qb", "feat")
    (repo / "k.py").write_text(f"aws_key = \"{FAKE_KEY}\"\n")
    git(repo, "add", "."); git(repo, "commit", "-qm", "feat")
    git(repo, "checkout", "-q", "main")
    (repo / "b.py").write_text("y = 1\n")
    git(repo, "add", "."); git(repo, "commit", "-qm", "main")
    git(repo, "merge", "-q", "--no-edit", "feat")
    return repo, base, git(repo, "rev-parse", "HEAD").strip()


def log_args(opts: str, base: str, head: str) -> list[str]:
    return shlex.split(opts.replace("{RANGE}", f"{base}..{head}"))


def _gitleaks() -> str | None:
    cand = os.environ.get("VIBESEC_GITLEAKS") or str(pathlib.Path.home() / ".cache/vibesec/gitleaks-8.28.0/gitleaks")
    return cand if os.access(cand, os.X_OK) else None


class MergeDiffsVisible(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_every_log_opts_shows_the_evil_merge(self):
        repo, base, merge = evil_merge_repo(self.tmp)
        added = f'+aws_key = "{FAKE_KEY}"'
        # 對照組：沒有 --diff-merges 時 git log -p 看不到（#548 以前的行為）
        self.assertNotIn(added, git(repo, "log", "-p", "-U0", "--text", f"{base}..{merge}"))
        for where, opts in log_opts_in_use().items():
            with self.subTest(where=where):
                out = git(repo, "log", "-p", "-U0", *log_args(opts, base, merge))
                self.assertTrue(added in out.splitlines(), f"{where} 的 --log-opts（{opts}）看不到 evil merge 加入的金鑰")

    def test_clean_merge_is_not_reported_twice(self):
        repo, base, merge = clean_merge_repo(self.tmp)
        added = f'+aws_key = "{FAKE_KEY}"'
        for where, opts in log_opts_in_use().items():
            with self.subTest(where=where):
                out = git(repo, "log", "-p", "-U0", *log_args(opts, base, merge))
                self.assertEqual(out.splitlines().count(added), 1,
                                 f"{where} 的 --log-opts（{opts}）讓乾淨 merge 重複印出同一行（指紋會換）")

    def test_gitleaks_finds_the_evil_merge(self):
        binary = _gitleaks()
        if not binary:
            self.skipTest("沒有驗證過的 gitleaks（$VIBESEC_GITLEAKS 或 fetch_gitleaks.py 快取）；上面兩個 git 層級的測試仍然有效")
        for make, want in ((evil_merge_repo, 1), (clean_merge_repo, 1)):
            repo, base, merge = make(self.tmp)
            for where, opts in log_opts_in_use().items():
                with self.subTest(repo=repo.name, where=where):
                    report = self.tmp / f"{repo.name}-{len(where)}.json"
                    p = subprocess.run([binary, "git", str(repo), "--no-banner", "--redact", "--exit-code", "0",
                                        "--log-opts=" + opts.replace("{RANGE}", f"{base}..{merge}"),
                                        "--report-format", "json", "--report-path", str(report)],
                                       capture_output=True, text=True, encoding="utf-8", env=ENV)
                    self.assertEqual(p.returncode, 0, p.stderr)
                    found = [f for f in json.loads(report.read_text()) if f["RuleID"] == "aws-access-token"]
                    self.assertEqual(len(found), want, f"{where}：{repo.name} 應有 {want} 筆（得到 {len(found)}）")


if __name__ == "__main__":
    unittest.main()
