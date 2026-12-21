#!/usr/bin/env python3
"""Git 接縫：快篩對 git 的三個需求收在這裡（#265，#260 的 S4）。

介面（Git）有四個方法，工作目錄是建構時給的被掃描目標專案：
  staged()         -> list[str] | GitFailure   暫存區中新增／修改／改名的檔（--diff-filter=d：刪除的檔沒有內容可查），
                                                路徑相對於工作目錄、以 -z 取回而逐字保留（非 ASCII、空白、換行皆不跳脫）。git 取不到（非 git 目錄、git 缺席）→ GitFailure：
                                                不知道改了什麼 ≠ 沒有變更，呼叫端必須記未完成（AGENTS.md 規則 2）
  tracked_files()  -> list[str] | None         git 追蹤中的檔（含已 git add 還沒提交的）。None＝git 說不出來（不是 git
                                                工作樹、git 缺席）：呼叫端退回走訪目錄，掃得更多、不是更少
  untracked_files() -> list[str] | None        未追蹤、也沒有被 .gitignore 等排除的檔（#568）：AI 助手剛產生、還沒 git add 的清單檔
                                                就在這裡。全量掃描把它們和追蹤檔一起掃。None＝git 說不出來，呼叫端同樣退回走訪目錄
  show(ref, path)  -> str | None               ref 版本的檔案內容；path 相對於工作目錄。檔案不存在（新檔）與 git 失敗都回 None
                                                （沿用重構前的語意）：呼叫端把 None 當成「base 查不到」，朝較嚴的一側走
HEAD 的 commit 只用來填閘門結果，不在接縫內：head_commit(cwd) 是獨立的函式，由命令列入口取得後傳給閘門結果。

生產轉接器是 SubprocessGit；記憶體內的替身 FakeGit 放在 tests/fakes.py。旗標（--relative、--diff-filter=d、ref:./path、-z）
與「只取追蹤檔」是轉接器的邏輯，替身驗證不了，由 tests/test_g1_git.py 的真 git 契約測試把關。
只用標準函式庫、沒有全域狀態。
"""
from __future__ import annotations
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class GitFailure:
    reason: str          # 例如「git diff --cached 失敗（exit 129：…）」；呼叫端把它組進未完成原因


class SubprocessGit:
    def __init__(self, cwd):
        self.cwd = cwd

    def staged(self):
        # -z：以 NUL 分隔、路徑逐字。沒有 -z 時 git 會把非 ASCII 路徑加引號跳脫（"\344\270\255…"），分類認不得而悄悄略過
        # （fail-open，#280）；含換行、Tab、雙引號的檔名也會被切錯。不用 .strip()：前後有空白的檔名要保留。
        # 明確用 UTF-8 解碼並以 surrogateescape 保留非 UTF-8 的位元組：-z 輸出是原始位元組，嚴格解碼會讓一個舊編碼的檔名
        # 把整個 --staged 變成「git 無法執行（UnicodeDecodeError）」；以前（引號跳脫）不會有這個問題，不能因修 -z 而退步。
        try:
            r = subprocess.run(["git", "diff", "--cached", "--name-only", "--relative", "--diff-filter=d", "-z"],
                               capture_output=True, text=True, encoding="utf-8", errors="surrogateescape", cwd=self.cwd)
        except Exception as e:
            return GitFailure(f"git 無法執行（{type(e).__name__}）")
        if r.returncode != 0:
            return GitFailure(f"git diff --cached 失敗（exit {r.returncode}：{(r.stderr.strip().splitlines() or ['?'])[0][:120]}）")
        return [f for f in r.stdout.split("\0") if f]

    def tracked_files(self):
        try:
            # 與 staged() 一致：-z 的輸出是原始位元組，嚴格解碼會讓一個舊編碼的檔名使整個全量掃描崩潰（UnicodeDecodeError，
            # #283）；surrogateescape 把非 UTF-8 的位元組保留成代理字元，輸出邊界再轉義（g1_slopcheck.printable）
            r = subprocess.run(["git", "ls-files", "-z"], capture_output=True, text=True, encoding="utf-8",
                               errors="surrogateescape", cwd=self.cwd)
        except OSError:
            return None
        return [f for f in r.stdout.split("\0") if f] if r.returncode == 0 else None

    def untracked_files(self):
        # 未追蹤且未被受驗樹自己的 .gitignore 排除的檔。不用 --exclude-standard：它還會套用 .git/info/exclude 與使用者的
        # 全域排除檔，兩者都不在受驗樹裡——同一棵樹在不同機器掃出不同範圍，全域排除檔列了 package.json 就整份不掃（#568）。
        # 未追蹤的巢狀 git repo 只列出目錄（結尾是 /），由呼叫端走訪。解碼方式同 tracked_files()
        try:
            r = subprocess.run(["git", "ls-files", "-z", "--others", "--exclude-per-directory=.gitignore"], capture_output=True, text=True,
                               encoding="utf-8", errors="surrogateescape", cwd=self.cwd)
        except OSError:
            return None
        return [f for f in r.stdout.split("\0") if f] if r.returncode == 0 else None

    def show(self, ref, path):
        try:
            # 與 staged()／tracked_files() 一致：二進位鎖定檔（如 bun.lockb）含非 UTF-8 位元組，嚴格解碼會誤回 None
            r = subprocess.run(["git", "show", f"{ref}:./{path}"], capture_output=True, text=True,
                               encoding="utf-8", errors="surrogateescape", cwd=self.cwd)
            return r.stdout if r.returncode == 0 else None
        except Exception:
            return None


def head_commit(cwd):
    """目標專案 HEAD 的 commit；不是 git 工作樹、還沒有任何提交、git 缺席都回 None。
    要看退出碼：還沒有任何提交的庫裡 git rev-parse HEAD 會把字面上的 HEAD 印在標準輸出並以 exit 128 結束，
    重構前只取標準輸出，閘門結果的 commit 因此被寫成 "HEAD"，不合 gate-result.schema.json 的 ^[0-9a-f]{7,40}$。"""
    try:
        r = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, encoding="utf-8", cwd=cwd)
    except Exception:
        return None
    return (r.stdout.strip() or None) if r.returncode == 0 else None
