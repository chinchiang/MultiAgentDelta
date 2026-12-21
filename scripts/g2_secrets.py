#!/usr/bin/env python3
"""G2 機密掃描（本機／harness 版）— gitleaks 全 Git 歷史 + .env 防護；可用 --target 掃其他專案。

與 .github/workflows/pr-gates.yml 的 G2 job 對齊：gitleaks 用本 repo 的 config/gitleaks.toml；.env 檢查同
scripts/env_guard.py；gate JSON 由 scripts/sarif_gate.py 的 derive() 推導（同一份規則對應、tier 與 coverage）。

--target <dir>：被掃描的 git repo 根目錄（預設本 repo）。設定與阻擋政策一律取自本 repo，輸出寫在本 repo
  （不寫進被測專案）。blocking-policy 的 exceptions 只核准給本 repo 的路徑，掃其他專案時不套用；
  目標專案自己的 `gitleaks:allow` 註解也不採信（--ignore-gitleaks-allow），例外只能經 blocking-policy 核准。
  掃其他專案時（#317）改用沒有任何 allowlist 的 config/gitleaks-packet.toml（gitleaks.toml 的路徑 allowlist 是為本 repo 寫的），
  並掃受驗樹的 bare mirror：gitleaks 一定會讀掃描來源根目錄的 .gitleaksignore，mirror 沒有工作目錄 → 目標的 .gitleaksignore 不採信。
原則（AGENTS.md #2）：gitleaks 缺席／逾時／失敗、目標不是 git repo 根目錄、shallow clone（不是全歷史）
  → incomplete，絕不視為通過。報告只留遮罩（gitleaks --redact），不印出原始祕密（AGENTS.md #7）。

用法：python3 scripts/g2_secrets.py [--target <dir>] [--out-dir reports/raw/G2] [--gate reports/gates/G2.json]
      python3 scripts/g2_secrets.py selftest
gitleaks 路徑：$VIBESEC_GITLEAKS，否則 PATH 上的 gitleaks（需 v8.19+ 的 `gitleaks git` 子命令）。
退出碼：0 無 blocking 且完成；1 有 blocking 發現；2 無法完成（incomplete）。
"""
from __future__ import annotations
import argparse, datetime, json, os, pathlib, shutil, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import sarif_gate  # noqa: E402  缺 PyYAML 時以 exit 2 結束（無法判定，不視為通過）
from env_guard import record as env_record  # noqa: E402


def _git(target: pathlib.Path, *args: str) -> str | None:
    try:
        r = subprocess.run(["git", *args], capture_output=True, text=True, encoding="utf-8", cwd=target)
    except OSError:
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def repo_problem(target: pathlib.Path) -> str | None:
    """全歷史掃描的前提：目標是 git repo 的根目錄，而且不是 shallow clone。"""
    top = _git(target, "rev-parse", "--show-toplevel")
    if top is None:
        return f"目標不是 git repo（{target}），無法掃全 Git 歷史"
    if pathlib.Path(top).resolve() != target.resolve():
        return f"--target 必須是 git repo 根目錄（{top}），否則 .gitignore 與歷史範圍不一致"
    if _git(target, "rev-parse", "--is-shallow-repository") == "true":
        return "目標是 shallow clone，不是全 Git 歷史（先 git fetch --unshallow）"
    return None


def _tail(text: str, n: int = 160) -> str:
    """工具 stderr 的最後 n 字元，跳脫控制字元與 surrogate：內容含受驗方可控的路徑，會寫進 status_reason。"""
    return "".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in (text or "").strip()[-n:])


def run_gitleaks(binary: str | None, target: pathlib.Path, sarif: pathlib.Path, external: bool,
                 timeout: int) -> dict:
    """執行 gitleaks；回傳 tools[] 一列（state: ran / missing / timeout / error）與失敗原因。"""
    row = {"name": "gitleaks", "version": None, "state": "missing", "exit_code": None,
           "output_ref": str(sarif), "duration_seconds": None, "reason": None}
    sarif.unlink(missing_ok=True)            # 不讓上一次的輸出被當成這次的結果
    if not binary:
        row["reason"] = "gitleaks binary not found in PATH"
        return row
    try:
        row["version"] = subprocess.run([binary, "version"], capture_output=True, text=True, encoding="utf-8",
                                        timeout=30).stdout.strip().lstrip("v") or None
    except (OSError, subprocess.TimeoutExpired):
        pass
    # 外部受驗樹（#317）：
    # - gitleaks.toml 的全域 allowlist 是為本 repo 寫的（evals 的案例、本 repo 的範例標記與歷史字串…）→ 改用同一套規則、沒有任何 allowlist
    #   的 gitleaks-packet.toml。
    # - 目標自帶的 .gitleaksignore 不採信：gitleaks 不論 --gitleaks-ignore-path 指向哪裡，都會另外讀「掃描來源」根目錄的
    #   .gitleaksignore（實測 8.28.0）→ 掃受驗樹的 bare mirror（git clone --mirror：沒有工作目錄，所有 ref 都在；只在其他 linked
    #   worktree 的 detached HEAD 上、沒有 ref 指向的 commit 不在 mirror 裡，屬已知殘留）；
    #   --gitleaks-ignore-path 指向空目錄（預設是呼叫端的 cwd，在本 repo 裡執行會套用本 repo 的 .gitleaksignore）。
    config = ROOT / ("config/gitleaks-packet.toml" if external else "config/gitleaks.toml")
    t0 = time.monotonic()
    deadline = t0 + timeout   # mirror 與 gitleaks 共用同一份時間預算
    try:
        with tempfile.TemporaryDirectory(prefix="vibesec-g2-") as tmp:
            source, empty = target, pathlib.Path(tmp) / "empty"
            if external:
                source = pathlib.Path(tmp) / "mirror.git"
                try:
                    mirror = subprocess.run(["git", "clone", "-q", "--mirror", "--no-hardlinks", str(target), str(source)],
                                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
                except subprocess.TimeoutExpired:
                    row.update(state="timeout", duration_seconds=round(time.monotonic() - t0, 1),
                               reason=f"gitleaks 副本：git clone --mirror 逾時（{timeout}s）")
                    return row
                except OSError as e:
                    row.update(state="error", reason=f"gitleaks 副本：無法執行 git（{type(e).__name__}）")
                    return row
                if mirror.returncode != 0:
                    row.update(state="error", reason=f"gitleaks 副本：git clone --mirror 失敗（{_tail(mirror.stderr)}）")
                    return row
                empty.mkdir()
            cmd = [binary, "git", str(source), "--config", str(config),
                   "--report-format", "sarif", "--report-path", str(sarif),
                   "--redact", "--no-banner", "--log-level", "warn", "--exit-code", "0",
                   # 與 nightly 相同：--text 不受 .gitattributes 的 binary／-diff 影響；--diff-merges=remerge 才看得到只出現在
                   # merge commit 的內容（evil merge，#548）。給了 --log-opts 就不套用 gitleaks 預設的 --full-history --all，要自己帶
                   "--log-opts=--text --all --full-history --diff-merges=remerge"]
            if external:
                cmd += ["--ignore-gitleaks-allow", "--gitleaks-ignore-path", str(empty)]
            p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=max(1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        row.update(state="timeout", duration_seconds=round(time.monotonic() - t0, 1),
                   reason=f"gitleaks 逾時（{timeout}s）")
        sarif.unlink(missing_ok=True)
        return row
    except OSError as e:
        row.update(state="error", reason=f"gitleaks 無法執行（{type(e).__name__}）")
        return row
    row.update(exit_code=p.returncode, duration_seconds=round(time.monotonic() - t0, 1))
    if p.returncode != 0 or not sarif.is_file():
        row.update(state="error", reason=f"gitleaks exit {p.returncode}：{_tail(p.stderr, 200)}")
        sarif.unlink(missing_ok=True)
        return row
    row["state"] = "ran"
    return row


def scan(target: pathlib.Path, out_dir: pathlib.Path, binary: str | None, timeout: int,
         pol: dict | None = None, policy_root: pathlib.Path = ROOT) -> dict:
    """掃描目標專案並回傳 G2 gate JSON（schemas/gate-result.schema.json）。
    pol：sarif_gate.load_context 的結果（selftest 注入）；沒給 → 以 policy_root 的政策建立，讀不到 → 不掃描、incomplete。"""
    started = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
    target = target.resolve()
    if pol is None:   # 只建立一次；政策讀不到 → 不跑 gitleaks，直接回傳 incomplete
        pol, unreadable = sarif_gate.context_or_unreadable("G2", policy_root, started)
        if unreadable:
            return unreadable
    pol = dict(pol)
    external = not pol["policy"].is_this_repo(target)   # 與例外是否套用同一份判斷（Policy；含 VIBESEC_PROJECT_ROOT）
    # 受驗樹的政策例外：外部專案 → 沒有任何例外，note 說明。本機版掃全歷史 → full（例外照常套用，#163）
    project = pol["policy"].for_project(target, scope="full")
    notes = []
    if external:
        notes.append(f"{project.note}；目標專案的 gitleaks:allow 註解不採信；未套用本 repo 的路徑 allowlist")
        ignore = target / ".gitleaksignore"
        if ignore.is_file():
            try:
                n = sum(1 for ln in ignore.read_text(encoding="utf-8", errors="replace").splitlines()
                        if ln.strip() and not ln.lstrip().startswith("#"))
            except OSError:
                n = "?"
            notes.append(f"目標專案的 .gitleaksignore 不採信（{n} 筆指紋未套用）")
    out_dir.mkdir(parents=True, exist_ok=True)
    sarif, envcheck = out_dir / "gitleaks.sarif", out_dir / "g2-envcheck.json"
    problem = repo_problem(target)
    if problem:
        sarif.unlink(missing_ok=True); envcheck.unlink(missing_ok=True)
        row = {"name": "gitleaks", "version": None, "state": "error", "exit_code": None,
               "output_ref": str(sarif), "duration_seconds": None, "reason": problem}
    else:
        row = run_gitleaks(binary, target, sarif, external, timeout)
        # .gitignore 少規則、已提交的 .env、git 失敗分開記（env_guard.record）；以前三種壓成 env_gitignore_fail 一個旗標，
        # 已提交的 .env 只記成 advisory 的 env-not-ignored（位置 .gitignore），G2 照樣 pass
        envcheck.write_text(json.dumps(env_record(target), ensure_ascii=False), encoding="utf-8")
    gate = sarif_gate.derive("G2", {"gitleaks": sarif}, envcheck, pol, project, started)
    reason = row.pop("reason")
    gate["tools"] = [dict(t, **row) if t["name"] == "gitleaks" else t for t in gate["tools"]]
    if reason:
        notes.insert(0, reason)
    if notes:
        gate["status_reason"] = "；".join(([gate["status_reason"]] if gate["status_reason"] else []) + notes)
    gate.update(diff_base=None, commit=_git(target, "rev-parse", "HEAD") if not problem else None)   # scope 由 project 決定（full）
    return gate


def configured_timeout(path: pathlib.Path = ROOT / "vibesec.yaml", default: int = 300) -> int:
    """vibesec.yaml gates.g2_secrets.timeout_seconds；讀不到、YAMLError 或結構不符 → 預設值（只影響逾時，不影響結論）。"""
    import yaml
    try:
        return int((((yaml.safe_load(path.read_text(encoding="utf-8")) or {})
                     .get("gates") or {}).get("g2_secrets") or {}).get("timeout_seconds") or default)
    except (OSError, ValueError, TypeError, AttributeError, yaml.YAMLError):
        return default


# ------------------------------------------------------------------ selftest
def selftest() -> list[str]:
    import tempfile
    from jsonschema import Draft202012Validator
    fails: list[str] = []
    schema = Draft202012Validator(json.loads((ROOT / "schemas/gate-result.schema.json").read_text(encoding="utf-8")))
    from vibesec_policy import Policy, temp_policy_root
    # 合成例外（不依賴政策檔現有例外與其到期日）：暫存 root 放本 repo 政策的副本，只換掉 exceptions；外部目標必須忽略它
    synthetic = [{"rule_id": r, "path_glob": "examples/vulnapp/app/main.py", "reason": "selftest",
                  "approved_by": "selftest", "expires": "2099-12-31"}
                 for r in ("vibesec.g2.hardcoded-secret", "vibesec.g2.hardcoded-llm-key")]
    with temp_policy_root(synthetic) as PR:
        pol = sarif_gate.load_context(Policy(PR, project_root=None))   # 建構時讀完政策檔；不受 VIBESEC_PROJECT_ROOT 影響
    git = lambda d, *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=d,
                                       capture_output=True, check=True)
    with tempfile.TemporaryDirectory() as d:
        D = pathlib.Path(d)
        repo, out = D / "proj", D / "out"
        repo.mkdir()
        (repo / ".gitignore").write_text(".env*\n")
        git(repo, "init", "-q"); git(repo, "add", "."); git(repo, "commit", "-qm", "t")
        # 假 gitleaks：依環境變數寫出 SARIF（含一筆會對到 hardcoded-secret 的結果）或失敗
        fake = D / "gitleaks"
        fake.write_text("#!/bin/sh\n[ \"$1\" = version ] && { echo 8.28.0; exit 0; }\n"
                        "[ -n \"$FAKE_FAIL\" ] && { echo boom >&2; exit 3; }\n"
                        "[ -n \"$FAKE_ARGS\" ] && { printf '%s\\n' \"$@\" > \"$FAKE_ARGS\"; "
                        "[ -e \"$2/.gitleaksignore\" ] && echo SRC_HAS_IGNORE >> \"$FAKE_ARGS\"; "
                        "[ -f \"$2/HEAD\" ] && [ ! -e \"$2/.git\" ] && echo SRC_BARE >> \"$FAKE_ARGS\"; }\n"
                        "while [ $# -gt 0 ]; do [ \"$1\" = --report-path ] && R=$2; shift; done\n"
                        "printf '%s' \"$FAKE_SARIF\" > \"$R\"\n")
        fake.chmod(0o755)
        sarif = lambda *res: json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "gitleaks"}},
                                                                        "results": list(res)}]})
        hit = lambda uri: {"ruleId": "vibesec-openai-api-key",
                           "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]}

        def run(target, binary=str(fake), env=None):
            os.environ.update(env or {})
            try:
                g = scan(target, out, binary, 60, pol)
            finally:
                for k in env or {}:
                    os.environ.pop(k, None)
            errs = list(schema.iter_errors(g))
            if errs:
                fails.append(f"gate JSON 不符 schema：{errs[0].message}")
            return g

        # #496：gitleaks exit 0 但 SARIF 是空的或被截斷 → G2 incomplete（gitleaks 不算跑完），不得 traceback
        for label, body in (("空的", ""), ("截斷", sarif()[:40])):
            try:
                g = run(repo, env={"FAKE_SARIF": body})
                if g["status"] != "incomplete" or "gitleaks" not in (g["status_reason"] or ""):
                    fails.append(f"gitleaks SARIF {label} → G2 incomplete（得到 {g['status']}：{g['status_reason']}）")
            except Exception as e:   # noqa: BLE001
                fails.append(f"gitleaks SARIF {label} 不得讓 G2 崩潰（{type(e).__name__}: {e}）")
        g = run(repo, env={"FAKE_SARIF": sarif()})
        head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, encoding="utf-8", cwd=repo).stdout.strip()
        if g["status"] != "pass" or g["commit"] != head or g["scope"] != "full":
            fails.append(f"外部目標無發現、.env 已忽略 → pass，commit 取目標 HEAD（得到 {g['status']}）")
        if "exceptions" not in (g["status_reason"] or ""):
            fails.append("外部目標 → status_reason 註明 blocking-policy 例外未套用")
        g = run(repo, env={"FAKE_SARIF": sarif(hit("examples/vulnapp/app/main.py"))})
        if g["status"] != "fail" or not g["findings_count"]["blocking"]:
            fails.append("外部目標：本 repo 對 examples/vulnapp/app/main.py 的例外不得套用（仍為 blocking → fail）")
        # 接線：目標是本 repo（project_root 指向它）→ scan 以受驗樹綁定的例外照常套用：命中的發現降為 advisory、
        # status_reason 註明命中筆數（gate JSON 只有計數；逐筆的 exception 紀錄由 sarif_gate 的 selftest 檢查）
        with temp_policy_root(synthetic) as PR2:
            pol_ext, pol = pol, sarif_gate.load_context(Policy(PR2, project_root=repo))
        try:
            g = run(repo, env={"FAKE_SARIF": sarif(hit("examples/vulnapp/app/main.py"))})
        finally:
            pol = pol_ext
        n = g["findings_count"]["advisory"]   # 一筆 gitleaks 命中經 implemented_by 對到 hardcoded-secret 與 hardcoded-llm-key
        if g["status"] != "pass" or g["findings_count"]["blocking"] or not n \
                or f"{n} 筆命中 blocking-policy 例外" not in (g["status_reason"] or ""):
            fails.append(f"本 repo：命中例外 → advisory、status_reason 註明命中筆數（得到 {g['status']}：{g['findings_count']}、{g['status_reason']}）")
        # #317：外部受驗樹 → packet 設定（沒有本 repo 的路徑 allowlist）、不採信目標的 .gitleaksignore；本 repo → 參數不變
        args_f = D / "args.txt"
        def args_of(**env):
            args_f.unlink(missing_ok=True)
            run(repo, env={"FAKE_SARIF": sarif(), "FAKE_ARGS": str(args_f), **env})
            if not args_f.exists():   # 紅燈要是 FAIL，不是崩潰
                fails.append("假 gitleaks 沒有被執行（參數沒有記錄）")
                return ["", "", "--config", ""], None
            a = args_f.read_text(encoding="utf-8").splitlines()
            return a, (a[a.index("--gitleaks-ignore-path") + 1] if "--gitleaks-ignore-path" in a else None)
        a, ign = args_of()
        if a[a.index("--config") + 1] != str(ROOT / "config/gitleaks-packet.toml") or ign is None:
            fails.append(f"外部受驗樹：--config 應為 gitleaks-packet.toml、要有 --gitleaks-ignore-path（得到 {a}）")
        elif ign == str(repo) or pathlib.Path(ign).resolve() == repo.resolve():
            fails.append(f"外部受驗樹：--gitleaks-ignore-path 不得指向受驗樹（得到 {ign}）")
        (repo / ".gitleaksignore").write_text("# 註解\nabc:src/app.py:generic-api-key:1\n\ndef:src/b.py:generic-api-key:2\n")
        # gitleaks 不論 -i 指向哪裡，都會另外讀「掃描來源」根目錄的 .gitleaksignore（實測 8.28.0）→ 外部受驗樹改掃 bare mirror
        a, _ = args_of()
        if a[1] == str(repo) or "SRC_HAS_IGNORE" in a or "SRC_BARE" not in a:
            fails.append(f"外部受驗樹：gitleaks 掃受驗樹的 bare mirror（沒有工作目錄、沒有 .gitleaksignore），不是受驗樹本身（得到 {a[:2]}、{a[-2:]}）")
        g = run(repo, env={"FAKE_SARIF": sarif()})
        why = g["status_reason"] or ""
        if "目標專案的 .gitleaksignore 不採信（2 筆指紋未套用）" not in why or "需人工確認" in why \
                or "未套用本 repo 的路徑 allowlist" not in why:
            fails.append(f"外部受驗樹的 .gitleaksignore → status_reason 寫明不採信與筆數、未套用路徑 allowlist（得到 {why}）")
        # mirror clone 失敗或逾時 → gitleaks error／timeout、G2 incomplete，原因寫明是副本（不是 gitleaks 本身），stderr 跳脫控制字元
        fakegit = D / "fakegit"; fakegit.mkdir()
        real_git = shutil.which("git")
        (fakegit / "git").write_text(f"#!/bin/sh\n[ \"$1\" = clone ] || exec {real_git} \"$@\"\n"
                                     "[ -n \"$FAKE_GIT_SLEEP\" ] && sleep \"$FAKE_GIT_SLEEP\"\nprintf 'fatal: boom\\033[31m\\n' >&2; exit 128\n")
        (fakegit / "git").chmod(0o755)
        old_path = os.environ["PATH"]
        os.environ["PATH"] = f"{fakegit}:{old_path}"
        try:
            row = run_gitleaks(str(fake), repo, D / "m.sarif", True, 60)
            if row["state"] != "error" or "gitleaks 副本" not in (row["reason"] or "") or "\x1b" in (row["reason"] or ""):
                fails.append(f"mirror clone 失敗 → error、原因寫明 gitleaks 副本、跳脫控制字元（得到 {row}）")
            os.environ["FAKE_GIT_SLEEP"] = "5"
            row = run_gitleaks(str(fake), repo, D / "m.sarif", True, 1)
            if row["state"] != "timeout" or "副本" not in (row["reason"] or ""):
                fails.append(f"mirror clone 逾時 → timeout、原因寫明是副本逾時，不是 gitleaks 逾時（得到 {row}）")
        finally:
            os.environ["PATH"] = old_path
            os.environ.pop("FAKE_GIT_SLEEP", None)
        (repo / ".gitleaksignore").unlink()
        with temp_policy_root(synthetic) as PR3:
            pol_ext, pol = pol, sarif_gate.load_context(Policy(PR3, project_root=repo))
        try:
            a, ign = args_of()
        finally:
            pol = pol_ext
        if a[a.index("--config") + 1] != str(ROOT / "config/gitleaks.toml") or ign is not None or "--ignore-gitleaks-allow" in a \
                or a[1] != str(repo.resolve()):
            fails.append(f"本 repo：參數與以前相同（gitleaks.toml、沒有 --gitleaks-ignore-path）（得到 {a}）")
        g = run(repo, binary=None)
        if g["status"] != "incomplete" or "not found" not in (g["status_reason"] or "") or g["tools"][0]["state"] != "missing":
            fails.append("gitleaks 缺席 → incomplete（state missing），不是 pass")
        g = run(repo, env={"FAKE_FAIL": "1"})
        if g["status"] != "incomplete" or g["tools"][0]["state"] != "error" or g["tools"][0]["exit_code"] != 3:
            fails.append("gitleaks 非零結束 → incomplete（state error、記 exit_code）")
        (repo / ".gitignore").write_text("node_modules/\n")
        g = run(repo, env={"FAKE_SARIF": sarif()})
        if g["status"] != "pass" or g["findings_count"]["advisory"] + g["findings_count"]["blocking"] != 1:
            fails.append(".gitignore 未含 .env → env-not-ignored 發現（依政策 tier）")
        # 已提交的 .env（.gitignore 有規則，但 git add -f 強制追蹤）：以前記成「.gitignore 少規則」（env-not-ignored）
        (repo / ".gitignore").write_text(".env*\n")
        (repo / ".env").write_text("DB_PASSWORD=hunter2\n")
        git(repo, "add", "-f", ".gitignore", ".env"); git(repo, "commit", "-qm", "oops")
        g = run(repo, env={"FAKE_SARIF": sarif()})
        rec = json.loads((out / "g2-envcheck.json").read_text(encoding="utf-8"))
        if rec.get("committed") != [".env"] or rec.get("env_gitignore_fail") or rec.get("error"):
            fails.append(f"已提交的 .env 應記在 committed（vibesec.g2.env-committed），不是 .gitignore 少規則（得到 {rec}）")
        if g["findings_count"]["advisory"] + g["findings_count"]["blocking"] != 1:
            fails.append(f"已提交的 .env → 一筆發現（得到 {g['findings_count']}）")
        # tier 依 blocking-policy：政策把 env-committed 列為 blocking 時，同一個目標必須 fail
        class _Blocking:
            def __init__(self, inner): self.inner = inner
            def tier(self, rid): return "blocking" if rid == "vibesec.g2.env-committed" else self.inner.tier(rid)
            def __getattr__(self, name): return getattr(self.inner, name)   # 其餘（for_project 等）照實際政策
        pol_saved = dict(pol); pol["policy"] = _Blocking(pol["policy"])
        try:
            g = run(repo, env={"FAKE_SARIF": sarif()})
        finally:
            pol.clear(); pol.update(pol_saved)
        if g["status"] != "fail" or g["findings_count"]["blocking"] != 1:
            fails.append(f"env-committed 為 blocking 時，已提交的 .env → fail（得到 {g['status']}）")
        git(repo, "rm", "-q", "--cached", ".env"); git(repo, "commit", "-qm", "fix")
        sub = repo / "sub"; sub.mkdir()
        g = run(sub, env={"FAKE_SARIF": sarif()})
        if g["status"] != "incomplete" or "根目錄" not in (g["status_reason"] or ""):
            fails.append("--target 不是 repo 根目錄 → incomplete")
        g = run(D / "out", env={"FAKE_SARIF": sarif()})
        if g["status"] != "incomplete" or "不是 git repo" not in (g["status_reason"] or ""):
            fails.append("目標不是 git repo → incomplete")
        if any(p.is_relative_to(repo) for p in out.iterdir()):
            fails.append("輸出不得寫進被測專案")
        # vibesec.yaml 壞掉（YAMLError、結構不符）→ 用預設逾時，不得讓 main 以例外結束
        vb = D / "vibesec.yaml"
        for label, body, want in [("壞 YAML", "gates: [\n", 300), ("gates 是清單", "gates: [1]\n", 300),
                                  ("有設定", "gates:\n  g2_secrets:\n    timeout_seconds: 42\n", 42)]:
            vb.write_text(body)
            try:
                got = configured_timeout(vb)
            except Exception as e:
                got = f"例外 {type(e).__name__}"
            if got != want:
                fails.append(f"vibesec.yaml {label} → 逾時 {want}（得到 {got}）")
    # 政策檔讀不到 → scan 一開始就停：不跑 gitleaks、G2 incomplete、控制 untested 並寫明未完成原因、沒有任何發現
    # 政策 root 的 vibesec.yaml 缺 mode 也是政策讀不到（#200）；兩種情況 mode 都記 enforce（mode 不明）
    from vibesec_policy import POLICY_UNREADABLE, broken_policy_root, modeless_policy_root
    import gate_result
    for make_root in (broken_policy_root, modeless_policy_root):
        with make_root() as pr, tempfile.TemporaryDirectory() as d:
            g = scan(pathlib.Path(d), pathlib.Path(d, "out"), None, 60, policy_root=pr)
            why = g["status_reason"] or ""
            if g["status"] != "incomplete" or POLICY_UNREADABLE + "（" not in why or "not found" in why or g["mode"] != "enforce" \
                    or (make_root is modeless_policy_root and "mode" not in why) \
                    or {c["state"] for c in g["coverage"]} != {"untested"} or g["findings_count"] != {"blocking": 0, "advisory": 0} \
                    or [c["control_id"] for c in g["coverage"]] != list(sarif_gate.GATE_CONTROLS["G2"]) \
                    or g["tools"] != [gate_result.tool(sarif_gate.SELF_TOOL, "error")] \
                    or list(schema.iter_errors(g)):
                fails.append(f"政策讀不到（{make_root.__name__}；只有 vibesec-sarif-gate 一列 error）→ 不跑 gitleaks、G2 incomplete、"
                             f"控制 untested、寫明原因、mode 記 enforce（得到 {g}）")
            # 經 main()：退出碼 2（同政策讀不到）、gitleaks 沒有執行（替身被呼叫會留下記號檔）
            rc, ran = sarif_gate.main_with_policy(sys.modules[__name__], pr, pathlib.Path(d), "VIBESEC_GITLEAKS")
            if rc != 2 or ran:
                fails.append(f"政策讀不到（{make_root.__name__}）→ main 退出碼 2、不執行 gitleaks（得到 {rc}、執行了 {ran}）")
    from vibesec_policy import temp_policy_root
    with temp_policy_root() as pr, tempfile.TemporaryDirectory() as d:   # 對照組：政策讀得到時替身確實會被執行
        if sarif_gate.main_with_policy(sys.modules[__name__], pr, pathlib.Path(d), "VIBESEC_GITLEAKS")[1] != ["VIBESEC_GITLEAKS"]:
            fails.append("對照組：政策讀得到時 gitleaks 替身應被執行（否則上面的「不執行」檢查沒有意義）")
    # #496：舊 gate 檔是 pass、scan 崩潰 → main 退出碼 2、舊檔被 incomplete 覆寫
    fails += sarif_gate.stale_gate_selftest(sys.modules[__name__], "G2")
    # mode 取自政策（#201）：閘門結果記受信任政策的 mode，不讀 ROOT 的 vibesec.yaml（ROOT 是 shadow：enforce 那一輪才分得出來源）
    from vibesec_policy import mode_policy_root
    for m in ("enforce", "shadow"):
        with mode_policy_root(f"mode: {m}") as pr, tempfile.TemporaryDirectory() as d:
            g = scan(pathlib.Path(d), pathlib.Path(d, "out"), None, 60, policy_root=pr)
            if g["mode"] != m or POLICY_UNREADABLE in (g["status_reason"] or ""):
                fails.append(f"G2：閘門結果的 mode 取自政策（{m}）（得到 {g['mode']}：{g['status_reason']}）")
    return fails


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["selftest"]:
        fails = selftest()
        for f in fails:
            print(f"FAIL {f}")
        print("selftest " + ("通過" if not fails else f"失敗 {len(fails)} 項"))
        return 1 if fails else 0
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", default=str(ROOT), help="被掃描的 git repo 根目錄（預設本 repo）")
    ap.add_argument("--out-dir", default="reports/raw/G2", help="gitleaks SARIF 與 envcheck 的輸出目錄")
    ap.add_argument("--gate", default="reports/gates/G2.json", help="G2 gate JSON 輸出路徑")
    a = ap.parse_args(argv)
    target = pathlib.Path(a.target).expanduser()
    timeout = configured_timeout()
    binary = os.environ.get("VIBESEC_GITLEAKS") or shutil.which("gitleaks")
    # 先刪舊 gate 檔、未預期的例外收成 incomplete（#496）
    g, crashed = sarif_gate.run_scan("G2", pathlib.Path(a.gate), lambda: scan(target, pathlib.Path(a.out_dir), binary, timeout))
    print(f"G2 {g['status']}（{target.resolve()}）：blocking={g['findings_count']['blocking']} "
          f"advisory={g['findings_count']['advisory']}" + (f"；{g['status_reason']}" if g["status_reason"] else ""))
    if crashed:
        return 2
    if g["findings_count"]["blocking"]:
        return 1
    return 2 if g["status"] == "incomplete" else 0


if __name__ == "__main__":
    sys.exit(main())
