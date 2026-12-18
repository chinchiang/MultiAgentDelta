#!/usr/bin/env python3
"""VibeSec：PR 修改雜湊鎖定檔（requirements-*.txt）時，以 --require-hashes 實際安裝 PR 版的鎖定檔並跑冒煙測試（#578）。

為什麼：閘門 job 一律安裝 default branch（_trusted/）的鎖定檔（.github/actions/vibesec-pip-install），所以 PR 改了鎖定檔
（例如 Dependabot 的升版），PR CI 驗的仍是舊版本；雜湊不符或裝不起來的鎖定檔要到合併後才壞，而且第一次執行是在 main 的
nightly。本腳本由 pr-gates.yml 的 lockfile-check job 執行：該 job 沒有任何權限與 secret（permissions: {}），只把 PR 版的
鎖定檔裝進暫存的 venv，不影響閘門 job 安裝的版本。

  python3 -I scripts/lockfile_check.py check --changed-files <一行一個路徑的清單> --workdir <暫存目錄>
  python3 -I scripts/lockfile_check.py check --all --workdir <暫存目錄>        # 沒有 base 可比對時：全部檢查
  python3 scripts/lockfile_check.py selftest

哪些要檢查：變更清單裡位於 repo 根目錄的 requirements-<名稱>.txt 或 requirements-<名稱>.in → 檢查 requirements-<名稱>.txt。
每個鎖定檔的步驟（任一步失敗 → 該鎖定檔失敗，其餘鎖定檔照樣檢查）：
  1. 建立全新的 venv；
  2. <venv>/bin/python -I -m pip install --disable-pip-version-check --require-hashes -r <鎖定檔>（另加 PIP_ARGS 的 index 參數）；
  3. pip check（已安裝套件的相依是否互相滿足）；
  4. SMOKE 列出的冒煙指令（import、工具的 --version、用到這些套件的 selftest）。沒有列在 SMOKE 的鎖定檔只做 1–3。
子行程的環境變數去掉 token 類的名稱（DROPPED_ENV）：安裝與冒煙測試執行的是 PR 指定的套件。
退出碼：0 沒有要檢查的鎖定檔，或全部通過；1 有鎖定檔失敗（含 .in 還在、鎖定檔卻不存在）；
        2 無法判定（參數不合法、變更清單讀不到、暫存目錄建不起來；incomplete ≠ pass，AGENTS.md 規則 2）。
"""
from __future__ import annotations
import argparse, os, pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCK_RE = re.compile(r"^requirements-([A-Za-z0-9][A-Za-z0-9_.-]*)\.(txt|in)$")
PIP_INSTALL = ("-I", "-m", "pip", "install", "--disable-pip-version-check", "--require-hashes", "-r")
# 鎖定檔需要的額外 index（與安裝它的 workflow 相同；見 requirements-garak.in 的檔頭）
_TORCH_INDEX = "https://download.pytorch.org/whl/cpu"
PIP_ARGS = {"requirements-garak.txt": ("--index-url", _TORCH_INDEX, "--extra-index-url", "https://pypi.org/simple")}
# 冒煙指令：{py} 是 venv 的 python、{bin} 是 venv 的 bin 目錄；工作目錄是 repo 根目錄
SMOKE = {
    "requirements-ci.txt": (
        ("{py}", "-I", "-c", "import yaml, jsonschema"),
        ("{py}", "-I", "scripts/gate_verdict.py", "selftest"),
        ("{py}", "-I", "scripts/sarif_gate.py", "selftest"),
    ),
    "requirements-evals.txt": (
        ("{py}", "-I", "-c", "import yaml"),
        ("{bin}/semgrep", "--version"),
        ("{bin}/checkov", "--version"),
    ),
    "requirements-garak.txt": (
        ("{py}", "-I", "-c", "import torch, garak"),
        ("{py}", "-I", "-m", "garak", "--version"),
    ),
}
DROPPED_ENV = ("GITHUB_TOKEN", "GH_TOKEN", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
               "ACTIONS_ID_TOKEN_REQUEST_URL")
TIMEOUT = 1500   # 單一指令最多 25 分鐘（garak 的 torch 約 2 GB）


class UsageError(Exception):
    pass


def lockfiles_for(changed: list[str]) -> list[str]:
    """變更清單 → 要檢查的鎖定檔名（排序、不重複）。只認 repo 根目錄的 requirements-<名稱>.txt／.in。"""
    out = set()
    for path in changed:
        m = LOCK_RE.match(path.strip())
        if m:
            out.add(f"requirements-{m.group(1)}.txt")
    return sorted(out)


def all_lockfiles(root: pathlib.Path) -> list[str]:
    return sorted(p.name for p in root.glob("requirements-*.txt") if LOCK_RE.match(p.name))


def child_env(env: dict) -> dict:
    return {k: v for k, v in env.items() if k not in DROPPED_ENV}


def _run(argv, *, cwd, env) -> tuple[int, str]:
    """執行一個指令 → (退出碼, 輸出尾段)。啟動不了、逾時也算失敗（退出碼 127／124），不拋例外。"""
    try:
        r = subprocess.run(list(argv), cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return 124, f"逾時（{TIMEOUT} 秒）"
    except OSError as e:
        return 127, f"無法執行（{type(e).__name__}：{e}）"
    return r.returncode, "\n".join((r.stdout + "\n" + r.stderr).strip().splitlines()[-25:])


def check_one(name: str, *, root: pathlib.Path, workdir: pathlib.Path, env: dict, run=_run, python: str = sys.executable,
              emit=print) -> str | None:
    """檢查一個鎖定檔 → None（通過）或失敗原因。run 可注入（selftest 與單元測試）。"""
    lock = root / name
    if not lock.is_file():
        if (root / name).with_suffix(".in").is_file():
            return f"{name} 不存在，但 {pathlib.Path(name).with_suffix('.in')} 還在（鎖定檔被刪掉或沒有產生）"
        emit(f"{name}：鎖定檔與 .in 都已不存在（PR 移除了它），不檢查")
        return None
    venv = workdir / pathlib.Path(name).stem
    py, bindir = venv / "bin" / "python", venv / "bin"
    steps = [("建立 venv", (python, "-I", "-m", "venv", "--clear", str(venv))),
             ("pip install --require-hashes", (str(py), *PIP_INSTALL, str(lock), *PIP_ARGS.get(name, ()))),
             ("pip check", (str(py), "-I", "-m", "pip", "check", "--disable-pip-version-check"))]
    for cmd in SMOKE.get(name, ()):
        argv = tuple(a.format(py=py, bin=bindir) for a in cmd)
        steps.append(("冒煙測試 " + " ".join(cmd[1:] if cmd[0] == "{py}" else cmd), argv))
    if name not in SMOKE:
        emit(f"{name}：沒有登錄冒煙指令（scripts/lockfile_check.py 的 SMOKE），只做安裝與 pip check")
    for label, argv in steps:
        rc, tail = run(argv, cwd=str(root), env=env)
        if rc != 0:
            emit(tail)
            return f"{name}：{label} 失敗（exit {rc}）"
        emit(f"{name}：{label} 通過")
    return None


def check(names: list[str], **kw) -> list[str]:
    """逐一檢查；回傳失敗原因（空清單 = 全部通過）。一個失敗不影響其他鎖定檔的檢查。"""
    emit = kw.get("emit", print)
    fails = []
    for name in names:
        why = check_one(name, **kw)
        if why:
            emit(f"::error::{why}")
            fails.append(why)
    return fails


def _parse(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], allow_abbrev=False, exit_on_error=False)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", allow_abbrev=False, exit_on_error=False)
    g = c.add_mutually_exclusive_group(required=True)
    g.add_argument("--changed-files")
    g.add_argument("--all", action="store_true")
    c.add_argument("--workdir", required=True)
    try:
        return ap.parse_args(argv)
    except (argparse.ArgumentError, SystemExit) as e:
        raise UsageError(str(e)) from None


def main(argv=None, *, root: pathlib.Path = ROOT, env: dict | None = None, run=_run, emit=print) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest 通過" if not fails else f"selftest 失敗 {len(fails)} 項")
        return 1 if fails else 0
    try:
        args = _parse(argv)
    except UsageError as e:
        print(f"lockfile_check：{e}", file=sys.stderr)
        return 2
    if args.all:
        names = all_lockfiles(root)
    else:
        try:
            # errors=surrogateescape：路徑不一定是合法 UTF-8；這裡只比對檔名，不能因為別的路徑而讀不到清單
            changed = pathlib.Path(args.changed_files).read_text(encoding="utf-8", errors="surrogateescape").splitlines()
        except OSError as e:
            print(f"::error::變更清單讀不到（{type(e).__name__}），無法判定哪些鎖定檔有變更", file=sys.stderr)
            return 2
        names = lockfiles_for(changed)
    if not names:
        emit("沒有變更的鎖定檔（requirements-*.txt／.in），不需要檢查")
        return 0
    workdir = pathlib.Path(args.workdir)
    try:
        workdir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        print(f"::error::暫存目錄建不起來（{type(e).__name__}），無法檢查", file=sys.stderr)
        return 2
    emit("要檢查的鎖定檔：" + "、".join(names))
    fails = check(names, root=root, workdir=workdir, env=child_env(dict(os.environ) if env is None else env), run=run, emit=emit)
    emit(f"鎖定檔檢查：{len(names) - len(fails)} 個通過、{len(fails)} 個失敗")
    return 1 if fails else 0


def selftest() -> list[str]:
    """以假的執行器驗證挑選、步驟順序、失敗即停與退出碼；實際的 pip（雜湊不符 → 失敗）在 tests/test_lockfile_check.py。"""
    import tempfile
    fails = []
    got = lockfiles_for(["requirements-ci.txt", "requirements-evals.in", "docs/requirements-x.txt", "requirements.txt",
                         "sub/requirements-ci.txt", "requirements-ci.txt.bak", "README.md"])
    if got != ["requirements-ci.txt", "requirements-evals.txt"]:
        fails.append(f"lockfiles_for：只認根目錄的 requirements-<名稱>.txt／.in（得到 {got}）")
    if "GITHUB_TOKEN" in child_env({"GITHUB_TOKEN": "x", "PATH": "/bin"}) or "PATH" not in child_env({"PATH": "/bin"}):
        fails.append("child_env：token 類的環境變數要去掉、其餘保留")

    def scenario(label, files, argv_tail, fail_on, want_rc, want_calls):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d, "repo")
            root.mkdir()
            for f in files:
                (root / f).write_text("x==1 --hash=sha256:" + "0" * 64 + "\n", encoding="utf-8")
            changed = pathlib.Path(d, "changed.txt")
            changed.write_text("\n".join(argv_tail) + "\n", encoding="utf-8")
            calls, lines = [], []

            def fake(argv, *, cwd, env):
                calls.append(argv)
                return (1, "假的失敗") if any(a == fail_on or a.endswith(f"/{fail_on}") for a in argv) else (0, "")
            try:
                rc = main(["check", "--changed-files", str(changed), "--workdir", str(pathlib.Path(d, "w"))], root=root,
                          env={"GITHUB_TOKEN": "x"}, run=fake, emit=lines.append)
            except BaseException as e:   # selftest 要回報 FAIL，不是崩潰
                fails.append(f"{label}：拋出 {type(e).__name__}（{e}）")
                return
            if rc != want_rc or len(calls) != want_calls:
                fails.append(f"{label}：預期 exit {want_rc}、{want_calls} 次指令，得到 exit {rc}、{len(calls)} 次")
            if calls and len(calls) > 1 and "--require-hashes" not in calls[1]:
                fails.append(f"{label}：第二個指令應是 pip install --require-hashes（得到 {calls[1]}）")

    scenario("沒有變更鎖定檔", ["requirements-ci.txt"], ["scripts/x.py"], None, 0, 0)
    scenario("變更一個、全部通過", ["requirements-ci.txt"], ["requirements-ci.txt"], None, 0, 3 + len(SMOKE["requirements-ci.txt"]))
    scenario("安裝失敗（雜湊不符）即停", ["requirements-ci.txt"], ["requirements-ci.txt"], "--require-hashes", 1, 2)
    scenario("pip check 失敗", ["requirements-ci.txt"], ["requirements-ci.txt"], "check", 1, 3)
    scenario("冒煙測試失敗", ["requirements-ci.txt"], ["requirements-ci.txt"], "selftest", 1, 5)
    scenario("只改 .in 也檢查鎖定檔", ["requirements-new.txt", "requirements-new.in"], ["requirements-new.in"], None, 0, 3)
    scenario(".in 還在、鎖定檔不存在", ["requirements-new.in"], ["requirements-new.txt"], None, 1, 0)
    scenario("鎖定檔與 .in 都移除", [], ["requirements-old.txt"], None, 0, 0)
    scenario("一個失敗不影響另一個", ["requirements-a.txt", "requirements-b.txt"], ["requirements-a.txt", "requirements-b.txt"],
             "requirements-a.txt", 1, 2 + 3)
    import contextlib, io
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            rc = main(["check", "--changed-files", "/nonexistent/vibesec-changed.txt", "--workdir", "/nonexistent/w"],
                      emit=lambda s: None)
    except BaseException as e:
        rc = f"拋出 {type(e).__name__}"
    if rc != 2:
        fails.append(f"變更清單讀不到：預期 exit 2（無法判定），得到 {rc}")
    return fails


if __name__ == "__main__":
    sys.exit(main())
