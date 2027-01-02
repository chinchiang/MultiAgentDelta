#!/usr/bin/env python3
"""G2 .env 防護 — 確保機密檔不入版控。一律執行，不可關閉（docs/03「.env 檢查」）。

檢查：(1) 無已追蹤的 .env / .env.* / *.env / .envrc 檔（.env.example / .env.sample 除外）；
      (2) .gitignore 含 .env 規則。
用法：python3 scripts/env_guard.py [--target <dir>] [--json]（預設本 repo；scripts/g2_secrets.py 以 record() 檢查被測專案）
      python3 scripts/env_guard.py selftest
  --json：印出 g2-envcheck.json（scripts/sarif_gate.py --envcheck 的輸入），三種結果分開記：
    env_gitignore_fail（.gitignore 少規則，RULE_IGNORE）、committed（已提交的機密檔，RULE_COMMITTED）、
    error（git 無法列出追蹤檔 → incomplete）。以前三種壓成同一個 0/1，已提交的 .env 也只記成 advisory 的
    「.gitignore 少一條規則」，G2 照樣 pass。
退出碼：0 通過（--json 一律 0，結論在 JSON 裡；--help 也是 0）；1 阻擋；2 命令列參數不認得或缺值（#417）。
  參數錯誤時不做任何檢查：以前打錯的旗標（例如 --targt x）被忽略，改檢查本 repo，可能印出「通過」。
"""
from __future__ import annotations
import argparse, errno, json, stat, sys, re, subprocess, fnmatch
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALLOW = re.compile(r'\.env\.(example|sample|template)$')
RULE_IGNORE = "vibesec.g2.env-not-ignored"
RULE_COMMITTED = "vibesec.g2.env-committed"
ENV_RE = re.compile(r'(^|/)(?:\.env(?:\.[^/]*)?|[^/]+\.env|\.envrc)\Z')

def _printable(s: str) -> str:
    """輸出邊界：把 surrogateescape 保留的原始位元組轉成可輸出的 \\xNN，合法 UTF-8 原樣不動。"""
    try:
        s.encode("utf-8")
        return s
    except UnicodeEncodeError:
        return "".join(f"\\x{ord(c) - 0xDC00:02x}" if 0xDC80 <= ord(c) <= 0xDCFF
                       else f"\\u{ord(c):04x}" if 0xD800 <= ord(c) <= 0xDFFF else c for c in s)

def tracked(root=ROOT):
    """已追蹤的檔案路徑；不是 git repo 或 git 失敗 → None（不是空清單：查不到不等於沒有）。
    -z 與 surrogateescape：含非 ASCII 或非 UTF-8 位元組的路徑逐字保留，不讓單一舊編碼檔名使整份列檔失效（#310）。"""
    try:
        r = subprocess.run(["git", "-c", "core.quotepath=false", "ls-files", "-z"],
                           capture_output=True, text=True, encoding="utf-8", errors="surrogateescape", cwd=root)
    except Exception:
        return None
    if r.returncode != 0:
        return None
    return [f for f in r.stdout.split("\0") if f]

def ignores_env(gi_text: str) -> bool:
    """.gitignore 是否真的忽略根目錄的 .env（git 語意：最後一條相符的規則勝出，! 開頭為反向）。
    舊版只看「有行以 .env 開頭」，.env.example、.envrc 也算；!.env 之類的反向規則也會被當成忽略。"""
    ignored = False
    for line in gi_text.splitlines():
        pat = line.rstrip()
        if not pat or pat.startswith("#"):
            continue
        neg = pat.startswith("!")
        pat = pat[1:] if neg else pat
        if pat.startswith("\\"):
            pat = pat[1:]                       # \# 與 \! 跳脫
        if pat.endswith("/"):
            continue                            # 只比對目錄，不會忽略 .env 檔
        for pre in ("**/", "/"):
            if pat.startswith(pre):
                pat = pat[len(pre):]
                break
        if "/" in pat:
            continue                            # 含中間斜線：只比對特定子路徑，不涵蓋根目錄的 .env
        if fnmatch.fnmatchcase(".env", pat):
            ignored = not neg
    return ignored

def record(root=ROOT):
    """g2-envcheck.json 的內容：.gitignore 少規則、已提交的機密檔、git／.gitignore 讀取失敗分開記（見檔首說明）。"""
    root = Path(root)
    files = tracked(root)
    gi = root / ".gitignore"
    gi_text, gi_problem = "", None
    try:
        st = gi.lstat()
    except OSError as e:
        st = None
        if e.errno != errno.ENOENT:
            gi_text, gi_problem = None, f"無法讀取 .gitignore（{type(e).__name__}）：無法確認 .env 已忽略"
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            gi_text, gi_problem = None, "無法讀取 .gitignore（不跟隨 symlink）：無法確認 .env 已忽略"
        else:
            try:
                gi_text = gi.read_text(encoding="utf-8", errors="surrogateescape")
            except OSError as e:
                gi_text, gi_problem = None, f"無法讀取 .gitignore（{type(e).__name__}）：無法確認 .env 已忽略"
    problems = []
    if files is None:
        problems.append("無法列出已追蹤檔案（不是 git repo 或 git 失敗）：無法確認 .env 未入版控")
    if gi_problem:
        problems.append(gi_problem)
    return {"gate": "G2", "rule_id": RULE_IGNORE,
            "env_gitignore_fail": 0 if (gi_text is None or ignores_env(gi_text)) else 1,
            "committed_rule_id": RULE_COMMITTED,
            "committed": sorted(_printable(f) for f in files or [] if ENV_RE.search(f) and not ALLOW.search(f)),
            "error": "；".join(problems) or None}

def check(root=ROOT):
    """回傳錯誤訊息清單；空清單 = 通過。"""
    rec = record(root)
    errs = []
    if rec["error"]:
        errs.append(rec["error"] + "（incomplete ≠ pass）。")
    if rec["committed"]:
        errs.append("已追蹤的機密檔（應移出版控並撤銷其中憑證）：\n  - " + "\n  - ".join(rec["committed"]))
    if rec["env_gitignore_fail"]:
        errs.append(".gitignore 未包含 .env 規則（新建的 .env 可能被誤加入）。")
    return errs

def selftest():
    import tempfile
    fails = []
    for name in ("prod.env", "config/secrets.env", ".envrc", "sub/.envrc"):
        if not ENV_RE.search(name) or ALLOW.search(name):
            fails.append(f"{name} 必須受 .env 防護")
    with tempfile.TemporaryDirectory() as d:
        D = Path(d)
        if not any("無法列出" in e for e in check(D)):
            fails.append("非 git 目錄應回報無法確認（fail closed）")
        if not record(D)["error"] or record(D)["committed"]:
            fails.append("非 git 目錄：record() 應記 error（incomplete），不是「沒有已提交的檔」")
        env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x", "HOME": d, "PATH": __import__("os").environ.get("PATH", "")}
        subprocess.run(["git", "init", "-q", "."], cwd=D, check=True, env=env)
        (D / ".gitignore").write_text(".env\n")
        (D / "設定").mkdir(); (D / "設定/.env").write_text("X=1\n"); (D / ".env.example").write_text("X=\n")
        subprocess.run(["git", "add", "-f", "."], cwd=D, check=True, env=env)
        errs = check(D)
        if not any("設定/.env" in e for e in errs) or any(".env.example" in e for e in errs):
            fails.append(f"含非 ASCII 路徑的已追蹤 .env 應被抓到，.env.example 不算（得到 {errs}）")
        rec = record(D)
        if rec["committed"] != ["設定/.env"] or rec["env_gitignore_fail"] or rec["error"]:
            fails.append(f"record() 應把已提交的 .env 記在 committed，不是 .gitignore 少規則（得到 {rec}）")
        subprocess.run(["git", "rm", "-q", "--cached", "設定/.env"], cwd=D, check=True, env=env)
        if check(D):
            fails.append(f"移出版控後應通過（得到 {check(D)}）")
        # #310：非 UTF-8 追蹤檔名與 .gitignore 讀取防護
        import os
        (D / "設定/.env").unlink()
        try:
            raw_dir = os.fsencode(D) + b"/cfg-\xff"
            os.makedirs(raw_dir, exist_ok=True)
            with open(raw_dir + b"/.env", "wb") as fh:
                fh.write(b"X=1\n")
            subprocess.run(["git", "add", "-f", "."], cwd=D, check=True, env=env)
            rec = record(D)
            if rec["error"] or rec["committed"] != [r"cfg-\xff/.env"]:
                fails.append(f"非 UTF-8 目錄下已追蹤的 .env 應轉義記在 committed（得到 {rec}）")
            json.dumps(rec, ensure_ascii=False).encode("utf-8")
        except OSError:
            pass
        except Exception as e:
            fails.append(f"非 UTF-8 追蹤檔名不得拋例外（{type(e).__name__}: {e}）")
        (D / ".gitignore").unlink()
        (D / ".gitignore").mkdir()
        try:
            if not record(D)["error"]:
                fails.append(".gitignore 為目錄無法讀取時應記 error（incomplete）")
        except Exception as e:
            fails.append(f".gitignore 讀取 OSError 不得拋例外（{type(e).__name__}: {e}）")
        (D / ".gitignore").rmdir()
        (D / ".gitignore").symlink_to("missing")
        if not record(D)["error"]:
            fails.append(".gitignore 為 symlink 時應記 error（incomplete）")
    # .gitignore 必須真的忽略 .env：.env.example、.envrc、反向規則、只限目錄或子路徑者都不算
    for text, want in [(".env\n", True), (".env*\n", True), ("/.env\n", True), ("**/.env\n", True), ("*.env\n", True),
                       ("node_modules/\n  .env\n", False), (".env.example\n", False), (".envrc\n", False),
                       (".env\n!.env\n", False), ("!.env\n", False), (".env*\n!.env.example\n", True),
                       (".env/\n", False), ("config/.env\n", False), ("# .env\n", False), ("", False)]:
        if ignores_env(text) != want:
            fails.append(f".gitignore {text!r} 應{'視為' if want else '不視為'}忽略 .env")
    # 命令列參數（#417）：-h／--help 印用法、exit 0；打錯或不認得的參數 exit 2，不得改檢查 repo 根目錄、印出「通過」
    # （以前 --targt x 被忽略，檢查的是本 repo，可能顯示 ✅；--target 少了值也一樣）
    import contextlib, io
    for argv, want_rc in ((["--help"], 0), (["-h"], 0), (["--targt", "x"], 2), (["--target"], 2), (["--bogus"], 2),
                          (["--json", "extra"], 2), (["--js"], 2)):   # --js：不接受縮寫（allow_abbrev=False）
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = main(argv)
        except SystemExit as e:   # 紅燈要是 FAIL、不是崩潰
            rc = f"SystemExit {e.code}"
        except Exception as e:
            rc = f"{type(e).__name__}: {e}"
        text = out.getvalue()
        usage = "--target" in text and "--json" in text
        if rc != want_rc or "防護通過" in text or (want_rc == 0 and not usage) or (want_rc == 2 and not err.getvalue().strip()):
            fails.append(f"CLI {' '.join(argv)} → exit {want_rc}、不印出「防護通過」"
                         f"{'、stdout 印出用法' if want_rc == 0 else '、stderr 寫明'}（得到 {rc}、stdout {text[:60]!r}）")
    return fails

def main(argv):
    if argv == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    ap = argparse.ArgumentParser(prog="env_guard.py", description=__doc__, allow_abbrev=False,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", type=Path, default=ROOT, help="受驗的 git repo 根目錄（預設本 repo）")
    ap.add_argument("--json", action="store_true", help="印出 g2-envcheck.json（一律 exit 0）")
    try:
        args = ap.parse_args(argv)   # 不認得的參數、--target 缺值 → stderr 寫明、exit 2，不做任何檢查
    except SystemExit as e:
        return e.code
    root = args.target
    if args.json:
        print(json.dumps(record(root), ensure_ascii=False))
        return 0
    errs = check(root)
    if errs:
        print("⛔ G2 .env 防護阻擋：\n" + "\n".join(errs), file=sys.stderr)
        return 1
    print("✅ G2 .env 防護通過。")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
