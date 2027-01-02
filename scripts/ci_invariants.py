#!/usr/bin/env python3
"""CI 設定的不變式（由 scripts/validate.py 呼叫）：防止已修過的 CI 弱點被改回去。

  workflow_write_permissions(text)        workflow 層級要有 permissions，且不得有 write（寫入權限按 job 宣告；含 flow 寫法，#549）
  unpinned_uses(doc)                      workflow／composite action 的 uses 都釘 40 字元 commit SHA（本地 ./ 與 docker digest 除外，#549）
  precommit_unpinned_revs(text)           .pre-commit-config.yaml 的 rev 都是 40 字元 commit SHA（#549）
  pr_workflow_script_runs(wf)             PR 觸發的 workflow：只有 PR_CODE_JOBS 可以執行本分支的 scripts/（其他 job 只用 _trusted/，#549）
  kev_feed_wiring(pr)                     pr-gates 的 KEV feed 不沿用快取、寫在工作區之外（#549）
  unpaginated_list_comments(text)         issues.listComments 必須經 github.paginate（否則只拿到第一頁 30 則）
  precommit_semgrep_drift(pc, rules)      pre-commit 的 semgrep --config 與 vibesec.yaml g3 semgrep_rules 一致
  untrusted_script_runs(text)             執行本分支 scripts/ 的行（python3／bash／node scripts/…、-m scripts.…、cd scripts）；
                                          validate 套用到 staging-blackbox.yml，PR 觸發的 workflow 由 pr_workflow_script_runs 依 job 套用
  module_runs_without_isolation(text)     python -m 必須帶 -I（-m 會把工作目錄放進 sys.path，受驗樹的同名模組會先載入，#533）
  sed_target_substitution(text)           不得以 sed 把受測目標 URL 代入設定（URL 含 # 或 & 會壞）
  sarif_jobs_without_permission(wf)       有 upload-sarif 的 job，有效權限須含 security-events: write
  pip_install_without_setup_python(wf)    用 vibesec-pip-install 的 job，之前要有一定會執行的 actions/setup-python（#533）
  self_sarif_uploads_without_hashfiles(wf)  上傳自產 SARIF 的步驟須以 hashFiles(<該檔>) 為條件（閘門沒有判定任何發現時不寫 SARIF）
  action_mode_reader_problems(action)      受信任設定 action 以受信任樹的 vibesec_mode 讀 mode，不內嵌自己的 regex（ADR 0002）；不輸出 mode（#220）
  action_cleanup_problems(action)          受信任設定 action 清理受測方工具設定：symlink 也刪、路徑以 NUL 分隔、根目錄忽略清單先刪再複製（#569）
  gate_mode_channels(wf)                  workflow 不得以 --mode／VIBESEC_MODE 把 mode 傳給閘門腳本（mode 只取自受信任政策，ADR 0002）
  step_mode_decisions(wf)                 workflow 步驟不得讀 mode 自己判定；判定只在 gate_verdict（#209、GLOSSARY「阻擋判定」）
  g5_probes_wiring(staging)               staging-blackbox.yml 的 G5 api-probes 步驟固定執行 _trusted/scripts/g5_api_probes.py、無路徑覆寫變數與 inline 判定（#292）
  local_gitleaks_flag_drift(pr, md)       workflow.md 第 7 步（中英）的本機 gitleaks 帶 PR CI G2 的掃描旗標（--config 等，#366）
  base_change_wiring(pr, base_changed)    pr-gates 不監聽 edited；目標分支改變由 pr-base-changed.yml 以 fail 的 check 提醒（#368）
  semgrep_registry_wiring(wf, jobs)       semgrep 不以 --config p/ 自己下載；經 semgrep_registry.py fetch／annotate，帶 -j（#374）
  g6_redteam_wiring(staging)              G6 promptfoo redteam 的評分 provider 由 _trusted/scripts/g6_redteam_provider.py 依資料分級挑選，不 inline、不寫死（#356）
  g6_promptfoo_wiring(staging)            G6 promptfoo 只讀依受測服務宣告產生的設定，g6_gate 帶略過清單（#320）
  artifact_dirs_not_cleaned(wf)           下載 artifact 的目錄要先以 rm -rf 清除（受驗樹提交的檔案不得留下來，#534）
  semgrep_baseline_env(wf)                semgrep 的 baseline 不得以 SEMGREP_BASELINE_COMMIT／_REF 環境變數設定，只經有保護的 --baseline-commit（#480）
  artifact_digest_wiring(pr)              pr-gates 的 summary 以各閘門 job 傳出的 digest 核對 artifact，不只憑名稱（#579）
  nightly_full_wiring(nightly)            nightly：第三方掃描沒跑完會轉紅、G3／G4 全量經 gate_verdict 判定、notify 涵蓋每個 job（#582）
  lockfile_check_wiring(pr)               pr-gates 有一個無權限的 job 以 lockfile_check.py 安裝 PR 版的鎖定檔，失敗不被吞掉（#578）
  trusted_validate_wiring(pr)             pr-gates 的受信任驗證 job 不執行 PR 的任何程式，只以 -I 執行 _trusted/ 的腳本（#508）
  g4_static_before_locked_install(wf)     執行 g4_static.py 的步驟之前，同一個 job 要先有雜湊鎖定安裝（不用 runner 映像內未釘選的 PyYAML，#587）
  blackbox_egress_wiring(staging)         ZAP 不用 zaproxy/action-*、API Scan 帶 -O；promptfoo eval／garak 經出口代理，g6_gate 讀代理紀錄（規則 8，#505）
  blackbox_artifact_scope(staging)        外部目標的 artifact 只上傳閘門 JSON、自產 SARIF 與狀態摘要，不含原始輸出（規則 7，#510）
  job_timeouts(workflows, vibesec)        閘門 job 的 timeout-minutes 取自 vibesec.yaml timeout_seconds；nightly 每個 job 都要有（#389）
  ruling_trust_wiring(review_trust)       人工裁決的身分驗證經 review-record-trust.yml 以受信任樹的 ruling.py trust 執行（#362）
  g4_review_rerun_wiring(rerun_wf)        PR approve／dismiss 後經 g4-review-rerun.yml 以受信任樹重跑 G4 審查紀錄判定（#363）
  inline_ruling_checks(wf)                workflow 不得 inline 判定 decided_by，也不得執行受驗樹或不帶 -I 的 ruling.py trust（#362）
  unpinned_containers(doc)                job 的 container／services 映像釘 sha256 digest（tag 可以被移動，#330）
  dockerfile_pin_problems(text)           Dockerfile 的 FROM／COPY --from 釘 digest、下載以寫死的 SHA-256 核對、不以 pipe 執行網路腳本（#719）

  python3 scripts/ci_invariants.py selftest
"""
from __future__ import annotations
import ast, copy, pathlib, re, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))   # python3 -I 時腳本目錄不在 sys.path（artifact_guard）

_WRITE = re.compile(r"^\s+[a-z-]+:\s*write\b")


def workflow_write_permissions(text: str) -> list[str]:
    """workflow 層級 permissions 的問題：write 權限（block 與 flow 寫法 `permissions: {contents: write}`、write-all），
    以及沒有宣告 workflow 層級 permissions（預設權限由 repo 設定決定，可能是讀寫，#549）。YAML 解析不了時退回逐行比對。"""
    try:
        import yaml
        doc = yaml.safe_load(text)
    except Exception:   # noqa: BLE001  語法錯誤由 validate 的 YAML 檢查回報；這裡照舊逐行比對
        doc = None
    if isinstance(doc, dict):
        if "permissions" not in doc:
            return ["沒有宣告（預設權限由 repo 設定決定；至少宣告 permissions: {} 或 contents: read）"]
        perms = doc["permissions"]
        if perms in ("write-all", "read-all"):
            return ["write-all"] if perms == "write-all" else []
        if perms is None or perms == {}:
            return []
        if not isinstance(perms, dict):
            return [f"不是 mapping（{perms!r}）"]
        return [f"{k}: {v}" for k, v in perms.items() if v == "write"]
    out, inside = [], False
    for ln in text.splitlines():
        if re.match(r"^permissions:\s*(?:#.*)?$", ln):
            inside = True; continue
        if re.match(r"^permissions:\s*write-all\b", ln):
            out.append("write-all"); continue
        if inside:
            if ln and not ln[0].isspace() and not ln.lstrip().startswith("#"):
                inside = False; continue
            if _WRITE.match(ln):
                out.append(ln.strip().split("#", 1)[0].strip())
    return out


def unpaginated_list_comments(text: str) -> list[int]:
    """呼叫 rest.issues.listComments(…) 但不是傳給 github.paginate 的行號（1 起算）。"""
    return [i for i, ln in enumerate(text.splitlines(), 1)
            if re.search(r"issues\.listComments\s*\(", ln) and not ln.lstrip().startswith("//")]


def precommit_semgrep_drift(precommit: str, rules: list[str]) -> tuple[list[str], list[str]]:
    """(pre-commit 少了的規則集, pre-commit 多出的規則集)。只比對 semgrep hook 的 --config。"""
    have = set(re.findall(r"--config=(\S+?)\"?\s*(?:#|$)", precommit, re.M))
    want = set(rules or [])
    return sorted(want - have), sorted(have - want)


_UNTRUSTED_SCRIPT = re.compile(
    r"(?:\b(?:python3?|bash|sh|node)(?:\s+-\S+)*\s+|=\s*[\"']?)(?:\./)?scripts/"   # python3 scripts/x.py、S=scripts/…
    r"|\bpython3?(?:\s+-\S+)*\s+-[A-Za-z]*m\s*scripts\."                              # python3 -m scripts.x（#549）
    r"|\bcd\s+[\"']?(?:\./)?scripts(?:[/\"'\s;&|)]|$)")                                # cd scripts && python3 x.py（#549）


def untrusted_script_runs(text: str) -> list[int]:
    """執行或指向本分支 scripts/（不經 _trusted/）的行號：python3／bash／node scripts/…、S=scripts/…、python3 -m scripts.…、
    cd scripts。註解行略過。"""
    return [i for i, ln in enumerate(text.splitlines(), 1)
            if not ln.lstrip().startswith("#") and _UNTRUSTED_SCRIPT.search(ln.split(" #", 1)[0])]


# PR 觸發的 workflow 中，刻意執行 PR head 程式的 job（沒有寫入權限、不持有祕密）：repo-validate 跑 PR 版的 validate.py 與
# 測試（PR 自己的檢查），lockfile-check 以 PR 版 lockfile_check.py 安裝 PR 的鎖定檔（#578）。其他 job 的判定程式只能取自 _trusted/。
PR_CODE_JOBS = frozenset({"repo-validate", "lockfile-check"})
_PR_EVENTS = ("pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment")


def pr_workflow_script_runs(wf: dict) -> list[str]:
    """PR 觸發的 workflow（on 含 pull_request*）裡，PR_CODE_JOBS 以外的 job 執行本分支 scripts/ 的步驟（#549）。
    以前 untrusted_script_runs 只套用在 staging-blackbox.yml；PR 觸發的 workflow 改成依 job 檢查。"""
    on = wf.get("on", wf.get(True))
    events = set(on) if isinstance(on, dict) else ({on} if isinstance(on, str) else set(on or []))
    if not events & set(_PR_EVENTS):
        return []
    out = []
    for jid, job in (wf.get("jobs") or {}).items():
        if jid in PR_CODE_JOBS:
            continue
        for st in (job or {}).get("steps") or []:
            if untrusted_script_runs(_code_lines(st)):
                out.append(f"job {jid} 的「{st.get('name') or st.get('id') or '（無名步驟）'}」執行本分支的 scripts/"
                           f"（只有 {'、'.join(sorted(PR_CODE_JOBS))} 可以；判定程式只能取自 _trusted/）")
    return out


_SHA40 = re.compile(r"^[0-9a-f]{40}$")


def unpinned_uses(doc: dict) -> list[str]:
    """workflow（jobs.*.steps、jobs.*.uses）與 composite action（runs.steps）的 uses 沒有釘 40 字元 commit SHA 的（#549）。
    本地 action（./…）與以 sha256 digest 指定的 docker://…@sha256:… 不在此限。"""
    uses = []
    for jid, job in ((doc or {}).get("jobs") or {}).items():
        if isinstance(job, dict) and job.get("uses"):
            uses.append((f"job {jid}", job["uses"]))
        for st in (job or {}).get("steps") or [] if isinstance(job, dict) else []:
            if isinstance(st, dict) and st.get("uses"):
                uses.append((f"job {jid}", st["uses"]))
    for st in (((doc or {}).get("runs") or {}).get("steps") or []) if isinstance((doc or {}).get("runs"), dict) else []:
        if isinstance(st, dict) and st.get("uses"):
            uses.append(("action", st["uses"]))
    out = []
    for where, u in uses:
        u = str(u)
        if u.startswith("./") or re.fullmatch(r"docker://[^@\s]+@sha256:[0-9a-f]{64}", u):
            continue
        ref = u.rpartition("@")[2] if "@" in u else ""
        if not _SHA40.match(ref):
            out.append(f"{where} 的 uses: {u} 沒有釘 40 字元 commit SHA")
    return out


def precommit_unpinned_revs(text: str) -> list[str]:
    """.pre-commit-config.yaml 的 rev 不是 40 字元 commit SHA 的（tag 可以被移動，#549）。local／meta repo 沒有 rev，不檢查。"""
    try:
        import yaml
        doc = yaml.safe_load(text) or {}
    except Exception as e:   # noqa: BLE001
        return [f"無法解析（{type(e).__name__}）"]
    out = []
    for r in doc.get("repos") or []:
        if not isinstance(r, dict) or r.get("repo") in ("local", "meta"):
            continue
        if not _SHA40.match(str(r.get("rev") or "")):
            out.append(f"{r.get('repo')} 的 rev: {r.get('rev')} 不是 40 字元 commit SHA")
    return out


KEV_FETCH = "_trusted/scripts/fetch_kev.py"
KEV_CHECK = "_trusted/scripts/g1_kev.py"


def kev_feed_wiring(pr: dict) -> list[str]:
    """pr-gates 的 KEV feed（#549）：
      - 不使用 actions/cache（PR 裡執行 PR 程式的 job 能存入同名快取，restore 時 PR 的 scope 先被找到）；
      - fetch_kev.py --out 與 g1_kev.py --kev-feed 是同一個路徑，而且在工作區之外（以 $RUNNER_TEMP 開頭）：
        工作區的 .cache/ 是 PR 可以提交的檔案，下載失敗時會被沿用。"""
    out, outs, feeds = [], [], []
    for jid, job in (pr.get("jobs") or {}).items():
        for st in (job or {}).get("steps") or []:
            if str(st.get("uses") or "").startswith("actions/cache"):
                out.append(f"job {jid} 的「{st.get('name') or '（無名步驟）'}」使用 actions/cache（PR 可以存入同名快取）")
            code = _code_lines(st)
            if KEV_FETCH in code:
                outs.append(_flag_value_on_line(code, KEV_FETCH, "--out"))
            if KEV_CHECK in code:
                feeds.append(_flag_value_on_line(code, KEV_CHECK, "--kev-feed"))
    if len(outs) != 1 or len(feeds) != 1:
        return out + [f"pr-gates.yml 應恰有一個 {KEV_FETCH} 與一個 {KEV_CHECK} 步驟（得到 {len(outs)}、{len(feeds)} 個）"]
    for label, v in (("fetch_kev.py --out", outs[0]), ("g1_kev.py --kev-feed", feeds[0])):
        if not (v or "").startswith(("$RUNNER_TEMP/", "${RUNNER_TEMP}/")):
            out.append(f"{label} 不在工作區之外（{v!r}；應以 $RUNNER_TEMP/ 開頭）")
    if outs[0] != feeds[0]:
        out.append(f"g1_kev.py --kev-feed（{feeds[0]!r}）不是 fetch_kev.py --out 寫出的檔（{outs[0]!r}）")
    return out


_PYTHON_CMD = re.compile(r"(?:^|[\s;&|(/'\"`])python(?:3(?:\.\d+t?)?)?(?=\s)")


def _isolated_module_run(args: list[str]) -> bool | None:
    """直譯器後面的參數：以 -m 執行模組時回傳旗標是否含 -I；不是執行模組（腳本、-c、--version…）回傳 None。
    -X／-W 帶一個參數；-IS、-Im 這類合併旗標只要含 I 就算隔離，以 m 結尾的合併旗標（-um）也是 -m。"""
    rest = iter(args)
    isolated = False
    for arg in rest:
        if not arg.startswith("-") or arg.startswith(("--", "-c")):
            return None
        if arg in ("-X", "-W"):
            next(rest, None)
        elif not arg.startswith(("-X", "-W")):
            isolated = isolated or "I" in arg
            if arg.endswith("m"):
                return isolated
    return None


def module_runs_without_isolation(text: str) -> list[int]:
    """以 python -m 執行模組、但直譯器旗標沒有 -I 的行號（1 起算；shell 續行回報第一行）。註解行略過。
    -m 會把目前目錄放在 sys.path 最前面；CI 的工作目錄是受驗樹（PR head），PR 在根目錄放 pip/ 這類同名套件，
    執行的就是 PR 的程式（#533）。-I 讓 sys.path 不含目前目錄，也忽略 PYTHON* 環境變數與使用者 site-packages。
    限制：YAML 折行（run: >）把 -m 摺到下一行時看不到。"""
    out, lines, idx = [], text.splitlines(), 0
    while idx < len(lines):
        first, code = idx + 1, lines[idx]
        while code.rstrip().endswith("\\") and idx + 1 < len(lines):   # shell 續行
            idx += 1
            code = code.rstrip()[:-1] + " " + lines[idx]
        idx += 1
        if code.lstrip().startswith("#"):
            continue
        code = code.split(" #", 1)[0]
        if any(_isolated_module_run(code[m.end():].split()) is False for m in _PYTHON_CMD.finditer(code)):
            out.append(first)
    return out


def sed_target_substitution(text: str) -> list[int]:
    """以 sed 代入受測目標 URL（VIBESEC_TARGET_URL）的行號。"""
    return [i for i, ln in enumerate(text.splitlines(), 1)
            if not ln.lstrip().startswith("#") and re.search(r"\bsed\b", ln) and "VIBESEC_TARGET_URL" in ln]


def sarif_jobs_without_permission(wf: dict) -> list[str]:
    """有 upload-sarif 步驟、但有效權限（job 層級，未宣告則取 workflow 層級）沒有 security-events: write 的 job。
    寫入權限從 workflow 層級移到 job 層級後，新增上傳 SARIF 的 job 忘了宣告就會上傳失敗——而這些步驟多半
    continue-on-error，失敗不會被注意到。"""
    top = wf.get("permissions")
    out = []
    for name, job in (wf.get("jobs") or {}).items():
        steps = (job or {}).get("steps") or []
        if not any("github/codeql-action/upload-sarif" in str(st.get("uses", "")) for st in steps):
            continue
        eff = job.get("permissions", top)
        if eff != "write-all" and not (isinstance(eff, dict) and eff.get("security-events") == "write"):
            out.append(name)
    return out


PIP_INSTALL_ACTION = "./.github/actions/vibesec-pip-install"
SETUP_PYTHON_ACTION = "actions/setup-python@"


def pip_install_without_setup_python(wf: dict) -> list[str]:
    """用 vibesec-pip-install 的步驟，同一個 job 之前要有一定已經執行的 actions/setup-python（#533）。
    vibesec-pip-install 以 python3 -I -m pip 安裝：-I 停用使用者 site-packages，runner 系統的 python3 又不能寫入
    系統 site-packages，沒有 setup-python 就裝不起來（PR #560 的 g4-access-control）。setup-python 帶 if 可能被略過：
    只有 always() 一律算；沒有 if 的只在 pip-install 也沒有 if 時算（pip-install 是 always() 時，前面的步驟失敗，
    沒有 if 的 setup-python 會被略過、pip-install 照跑）。回傳「job「步驟」」清單。"""
    always = lambda st: str(st.get("if") or "").strip() in ("always()", "${{ always() }}")
    out = []
    for name, job in (wf.get("jobs") or {}).items():
        ready = {"none": False, "always": False}   # 之前有沒有 if 的／always() 的 setup-python
        for st in (job or {}).get("steps") or []:
            uses = str(st.get("uses") or "")
            if uses.startswith(SETUP_PYTHON_ACTION):
                if always(st):
                    ready["always"] = True
                elif "if" not in st:
                    ready["none"] = True
            elif uses in (PIP_INSTALL_ACTION, TRUSTED_PIP_INSTALL_ACTION):
                ok = ready["always"] or (ready["none"] and "if" not in st)
                if not ok:
                    out.append(f"{name}「{st.get('name', '?')}」")
    return out


def g4_static_before_locked_install(wf: dict) -> list[str]:
    """執行 g4_static.py 的步驟，同一個 job 之前要有不帶條件（或 always()）的 vibesec-pip-install（#587）。
    g4_static.py 以 PyYAML 讀政策、設定與受驗樹的 YAML；沒有先做雜湊鎖定安裝，用到的就是 runner 映像內未釘選的那一份。
    只看 run 裡實際的指令列（# 註解不算）。回傳「job「步驟」」清單。"""
    always = lambda st: str(st.get("if") or "").strip() in ("always()", "${{ always() }}")
    out = []
    for name, job in (wf.get("jobs") or {}).items():
        installed = False
        for st in (job or {}).get("steps") or []:
            if str(st.get("uses") or "") in (PIP_INSTALL_ACTION, TRUSTED_PIP_INSTALL_ACTION) and ("if" not in st or always(st)):
                installed = True
                continue
            code = "\n".join(ln for ln in str(st.get("run") or "").splitlines() if not ln.lstrip().startswith("#"))
            if "g4_static.py" in code and not installed:
                out.append(f"{name}「{st.get('name', '?')}」")
    return out


# 本 repo 閘門程式自產的 SARIF（gate_result.sarif）：沒有判定任何發現時會刪掉舊檔、不寫新檔（#179、#182、#184），
# 上傳步驟必須在檔案缺席時略過；第三方工具（grype、trivy、semgrep、checkov）的 SARIF 不在此列
SELF_SARIF = ("g1-slopcheck.sarif", "g1-sbom.sarif", "g1-kev.sarif", "g1-maintenance.sarif", "g1-provenance.sarif",
              "g4-static.sarif", "g5-api-probes.sarif", "g6.sarif")


def self_sarif_uploads_without_hashfiles(wf: dict) -> list[str]:
    """上傳自產 SARIF、但 if 條件沒有 hashFiles('<sarif_file>') 的步驟（「job：步驟名稱」）。
    沒有這個條件時，檔案缺席只會讓上傳步驟失敗（多半 continue-on-error），job 紀錄出現假的錯誤。"""
    out = []
    for name, job in (wf.get("jobs") or {}).items():
        for st in (job or {}).get("steps") or []:
            if "github/codeql-action/upload-sarif" not in str(st.get("uses", "")):
                continue
            sf = str((st.get("with") or {}).get("sarif_file") or "")
            if sf.rsplit("/", 1)[-1] in SELF_SARIF and f"hashFiles('{sf}')" not in str(st.get("if", "")):
                out.append(f"{name}：{st.get('name') or sf}")
    return out


def _step_runs(wf: dict, job: str, step_id: str | None = None, name: str | None = None) -> str | None:
    for st in (((wf.get("jobs") or {}).get(job) or {}).get("steps") or []):
        if (step_id and st.get("id") == step_id) or (name and st.get("name") == name):
            return str(st.get("run") or "")
    return None


VERDICT_STEP = "彙整 gate-status 矩陣"


def verdict_wiring(pr_gates: dict, staging: dict) -> list[str]:
    """閘門判定必須交給受信任樹的 scripts/gate_verdict.py（docs/08 §8）：以前 summary、staging 各自 inline 一份規則，
    順序不一致（#120、#121）。改回 inline 判定，或 staging 沒把 blackbox_problems 交給 notify → 回報。"""
    out = []
    run = _step_runs(pr_gates, "summary", name=VERDICT_STEP)
    if run is None or "_trusted/scripts/gate_verdict.py enforce" not in run:
        out.append(f"pr-gates.yml summary 的「{VERDICT_STEP}」沒有以 _trusted/scripts/gate_verdict.py enforce 判定")
    elif re.search(r"(?:^|\s)--partial(?:[\s=]|$)", _code_lines({"run": run})):
        # PR 的判定涵蓋 G1–G4：--partial 會讓政策列出、卻沒傳入的閘門不算缺席（#551）
        out.append(f"pr-gates.yml summary 的「{VERDICT_STEP}」不得帶 --partial（政策列出卻沒傳入的閘門必須算缺席）")
    run = _step_runs(staging, "blackbox", step_id="verdict")
    for cmd in ("blackbox", "enforce"):
        if run is None or f"_trusted/scripts/gate_verdict.py {cmd}" not in run:
            out.append(f"staging-blackbox.yml 的 verdict 步驟沒有以 _trusted/scripts/gate_verdict.py {cmd} 判定")
    outputs = (((staging.get("jobs") or {}).get("blackbox") or {}).get("outputs") or {})
    if "steps.verdict.outputs.blackbox_problems" not in str(outputs.get("blackbox_problems", "")):
        out.append("staging-blackbox.yml 的 blackbox job outputs 沒有 blackbox_problems（notify 會改走舊判定）")
    return out


G4_STATIC_STEP = "G4 靜態檢查"
G4_STATIC_CALL = "python3 -I _trusted/scripts/g4_static.py"
G5_PROBES_STEP = "G5 api-probes"
G5_PROBES_SCRIPT = "_trusted/scripts/g5_api_probes.py"
G5_ALLOWED_STEP_ENV = frozenset({"VIBESEC_TARGET_URL", "HAS_A", "HAS_B", "VIBESEC_TOKEN_DIR", "VIBESEC_CONFIG"})
_G5_GUARD_LINE = re.compile(
    rf"^(?:if \[ ! -f {re.escape(G5_PROBES_SCRIPT)} \]; then|echo \"::error::[^\n`$]*\"|exit 1|fi)$"
)


def _matching_steps(wf: dict, prefix: str) -> list[tuple[dict, dict]]:
    return [
        (job or {}, st)
        for job in (wf.get("jobs") or {}).values()
        for st in ((job or {}).get("steps") or [])
        if str(st.get("name", "")).startswith(prefix)
    ]


def _has_inline_python(code: str) -> bool:
    return bool(
        "<<" in code
        or re.search(r"\bpython3?\b[^\n]*(?:\s-c\b|\s-\s*(?:<|$))", code, re.M)
        or re.search(r"\|\s*python3?(?:\s|$)", code)
    )


def g4_static_wiring(pr_gates: dict) -> list[str]:
    """G4 靜態檢查必須以隔離模式執行受信任樹的 scripts/g4_static.py（#151／#152）：以前是 workflow 內約 270 行的
    inline heredoc，run_evals 與 g4_access 從 workflow 文字取出同一段來跑。改回 inline、改呼叫 PR head 的
    scripts/、或拿掉 -I（PYTHON* 環境變數與使用者 site-packages 可改寫判定程式 import 的模組）→ 回報。"""
    matches = _matching_steps(pr_gates, G4_STATIC_STEP)
    if len(matches) != 1:
        return [f"pr-gates.yml 應恰有一個「{G4_STATIC_STEP}」步驟（得到 {len(matches)} 個）"]
    run, out = str(matches[0][1].get("run") or ""), []
    if G4_STATIC_CALL not in run:
        out.append(f"「{G4_STATIC_STEP}」步驟沒有以 `{G4_STATIC_CALL}` 執行")
    if _has_inline_python(run):
        out.append(f"「{G4_STATIC_STEP}」步驟含 inline 程式碼（heredoc／stdin），判定程式必須在受信任的腳本內")
    return out


def g5_probes_wiring(staging: dict) -> list[str]:
    """staging-blackbox.yml 的 G5 api-probes 步驟持有雙帳號 token（#292）：固定只執行受信任樹的
    _trusted/scripts/g5_api_probes.py（搭配缺檔 fail-closed 檢查），不得含腳本路徑覆寫變數、退回分支或 inline 程式碼。"""
    matches = _matching_steps(staging, G5_PROBES_STEP)
    if len(matches) != 1:
        return [f"staging-blackbox.yml 應恰有一個「{G5_PROBES_STEP}」步驟（得到 {len(matches)} 個）"]
    job, st = matches[0]
    raw_run = str(st.get("run") or "")
    lines = [ln.strip() for ln in raw_run.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    code = "\n".join(lines)
    out: list[str] = []
    exact_line = re.compile(rf"^python3(?:\s+-I)?\s+{re.escape(G5_PROBES_SCRIPT)}$")
    call_lines = [ln for ln in lines if exact_line.match(ln)]
    if len(call_lines) != 1:
        out.append(f"「{G5_PROBES_STEP}」步驟必須恰有一行獨立的 `python3 {G5_PROBES_SCRIPT}` 呼叫")
    step_env = st.get("env") or {}
    extra_step_env = sorted(set(step_env) - G5_ALLOWED_STEP_ENV)
    has_override = (
        "VIBESEC_G5_PROBES" in (staging.get("env") or {})
        or "VIBESEC_G5_PROBES" in (job.get("env") or {})
        or "VIBESEC_G5_PROBES" in step_env
        or "VIBESEC_G5_PROBES" in code
        or bool(extra_step_env)
        or bool(re.search(r"\$\{[^}]*:-", code))
    )
    if has_override:
        out.append(f"「{G5_PROBES_STEP}」步驟含腳本路徑覆寫或非預期環境變數設定")
    if _has_inline_python(code):
        out.append(f"「{G5_PROBES_STEP}」步驟含 inline 程式碼（heredoc／stdin／-c／pipe），判定程式必須在受信任的腳本內")
    other_lines = [ln for ln in lines if not exact_line.match(ln)]
    if any(not _G5_GUARD_LINE.match(ln) for ln in other_lines):
        out.append(f"「{G5_PROBES_STEP}」步驟含允許守衛以外的額外指令或退回分支")
    return out


G6_REDTEAM_STEP = "G6 promptfoo redteam"
G6_REDTEAM_CALL = "python3 -I _trusted/scripts/g6_redteam_provider.py"
_G6_HARDCODED_PROVIDER = re.compile(r"\banthropic:messages:|\bopenai:chat:")


def g6_redteam_wiring(staging: dict) -> list[str]:
    """redteam 會把目標回應送給 provider 評分（#356、規則 7）：評分 provider 只能由受信任樹的 g6_redteam_provider.py
    依資料分級挑選。改回 inline 選 provider、寫死 provider ID、直接讀 providers.yaml、改呼叫本分支腳本或拿掉 -I → 回報。
    註解不算（只看指令行）。"""
    matches = _matching_steps(staging, G6_REDTEAM_STEP)
    if len(matches) != 1:
        return [f"staging-blackbox.yml 應恰有一個「{G6_REDTEAM_STEP}」步驟（得到 {len(matches)} 個）"]
    lines = [ln for ln in str(matches[0][1].get("run") or "").splitlines() if not ln.lstrip().startswith("#")]
    code, out = "\n".join(lines), []
    if G6_REDTEAM_CALL not in code:
        out.append(f"「{G6_REDTEAM_STEP}」步驟沒有以 `{G6_REDTEAM_CALL}` 挑選評分 provider")
    if _has_inline_python(code):
        out.append(f"「{G6_REDTEAM_STEP}」步驟含 inline 程式碼（heredoc／stdin／-c／pipe），provider 必須由受信任的腳本挑選")
    if _G6_HARDCODED_PROVIDER.search(code):
        out.append(f"「{G6_REDTEAM_STEP}」步驟寫死 provider ID（anthropic:messages:／openai:chat:）")
    if "providers.yaml" in code:
        out.append(f"「{G6_REDTEAM_STEP}」步驟直接讀 providers.yaml（資料分級判斷只在 g6_redteam_provider.py）")
    # fail-closed：只有「exit 0 且輸出 provider=」才往下執行 redteam；退出碼被忽略時，腳本出錯也會照樣送出
    if not re.search(r'case "\$rc:\$DECISION" in', code) or not re.search(r"^\s*0:provider=\*\)", code, re.M):
        out.append(f"「{G6_REDTEAM_STEP}」步驟沒有以 case \"$rc:$DECISION\" 判斷退出碼（只有 0:provider=* 可以往下執行 redteam）")
    return out


G6_EVAL_STEP = "G6 promptfoo eval"
G6_GATE_STEP = "G6 彙整"
G6_RENDER_CALL = "python3 -I _trusted/scripts/g6_promptfoo_config.py"
G6_GARAK_STEP = "G6 garak"
G6_GARAK_CALL = "python3 -I _trusted/scripts/garak_config.py"
G6_GARAK_SKIPS = "reports/g6-profile-skips-garak.json"
# 彙整步驟帶入 garak 略過清單的那一行，整行完全比對（寫進 echo、換成別的檔名都不算）
G6_GARAK_GATE_ARG = re.compile(rf"^\s*\[ -f {re.escape(G6_GARAK_SKIPS)} \] && "
                               rf"args\+=\(--profile-skips {re.escape(G6_GARAK_SKIPS)}\)\s*$", re.M)
G6_EVAL_TEMPLATE = "_trusted/config/promptfoo/tests.yaml"


def _code_lines(step: dict) -> str:
    """步驟 run 的指令（去掉註解行，接起以反斜線續行的行）。"""
    lines = [ln for ln in str(step.get("run") or "").splitlines() if not ln.lstrip().startswith("#")]
    return re.sub(r"\\\n\s*", " ", "\n".join(lines))


def _flag_value_on_line(code: str, cmd: str, flag: str) -> str | None:
    """code 中第一個含 cmd 的那一行裡，flag 的值（去掉引號）；沒有這一行或沒有這個 flag → None。"""
    for ln in code.splitlines():
        if cmd in ln:
            m = re.search(rf"{re.escape(flag)}\s+(\"[^\"]*\"|[^\s;)]+)", ln)   # 不加引號時值到空白、; 或 ) 為止
            return m.group(1).strip('"') if m else None
    return None


def _promptfoo_config_arg(code: str, subcommand: str) -> str | None:
    """`npx … promptfoo@<版本> <subcommand> -c <設定>` 或鎖定安裝的 `…/promptfoo <subcommand> -c <設定>` 的設定路徑。"""
    m = re.search(rf'(?:promptfoo@[^"\s]*|/promptfoo)"?\s+{subcommand}\s+-c\s+("[^"]*"|[^\s;)]+)', code)
    return m.group(1).strip('"') if m else None


def _render_exit_branches_ok(code: str) -> bool:
    """產生程式的退出碼以 case "$prc" 判斷：只有 `0)` 可以往下執行，其餘每個分支都要先 exit（不執行 promptfoo）。"""
    m = re.search(r'case "\$prc" in\n(.*?)\n\s*esac', code, re.S)
    if not m:
        return False
    branches = re.split(r"^\s*([^\s()]+)\)", m.group(1), flags=re.M)[1:]   # [模式, 內容, 模式, 內容, …]
    pairs = list(zip(branches[::2], branches[1::2]))
    if not pairs or pairs[0][0] != "0" or pairs[0][1].strip() != ";;":
        return False
    return all(re.search(r"\bexit\b", body) for _, body in pairs[1:]) and any(pat == "*" for pat, _ in pairs)


def g6_promptfoo_wiring(staging: dict) -> list[str]:
    """G6 的 promptfoo 只能讀依受測服務宣告產生的設定（#320）：
    - 決定性測試與 redteam 步驟都以 `python3 -I _trusted/scripts/g6_promptfoo_config.py` 產生設定，以 case "$prc" 判斷退出碼
      （只有 `0)` 可以往下執行 promptfoo，其餘分支都先 exit），promptfoo 的 -c 必須是產生程式的 --out，步驟不含 inline 程式碼；
    - 決定性測試的範本是受信任樹的 tests.yaml；redteam 的範本是 g6_redteam_provider.py 挑好 provider 的臨時設定；
    - garak 步驟以 `python3 -I _trusted/scripts/garak_config.py --root _trusted` 依宣告產生設定、寫出略過清單，
      garak 的 --config 必須是產生程式的 --out（#320 PR 2）；
    - 彙整步驟帶 --profile-skips（決定性測試；garak 那份以 `[ -f … ] && args+=(…)` 整行帶入），--redteam-config 是產生的 redteam 設定（不是受信任樹的範本）。註解不算。"""
    out: list[str] = []
    steps: dict[str, str] = {}
    for prefix in (G6_EVAL_STEP, G6_REDTEAM_STEP, G6_GARAK_STEP, G6_GATE_STEP):
        matches = _matching_steps(staging, prefix)
        if len(matches) != 1:
            out.append(f"staging-blackbox.yml 應恰有一個「{prefix}」步驟（得到 {len(matches)} 個）")
        else:
            steps[prefix] = _code_lines(matches[0][1])
    rendered: dict[str, str | None] = {}
    # (步驟, promptfoo 子指令, 期望的範本)：redteam 的範本是同一步驟裡 g6_redteam_provider.py 寫出的臨時設定
    for prefix, subcommand, template_of in (
            (G6_EVAL_STEP, "eval", lambda code: G6_EVAL_TEMPLATE),
            (G6_REDTEAM_STEP, "redteam run", lambda code: _flag_value_on_line(code, G6_REDTEAM_CALL, "--out"))):
        code = steps.get(prefix)
        if code is None:
            continue
        if G6_RENDER_CALL not in code:
            out.append(f"「{prefix}」步驟沒有以 `{G6_RENDER_CALL}` 依受測服務宣告產生 promptfoo 設定")
            continue
        if _has_inline_python(code):
            out.append(f"「{prefix}」步驟含 inline 程式碼（heredoc／stdin／-c／pipe），設定必須由受信任的腳本產生")
        if not _render_exit_branches_ok(code):
            out.append(f"「{prefix}」步驟沒有以 case \"$prc\" 判斷產生程式的退出碼"
                       "（只有 0) 可以往下執行 promptfoo，其餘分支都要先 exit，並要有 *) 分支）")
        rendered[prefix] = _flag_value_on_line(code, G6_RENDER_CALL, "--out")
        cfg = _promptfoo_config_arg(code, subcommand)
        if not rendered[prefix] or cfg != rendered[prefix]:
            out.append(f"「{prefix}」步驟的 promptfoo {subcommand} -c（{cfg}）不是產生程式的 --out（{rendered[prefix]}）")
        if "--skips" not in code:
            out.append(f"「{prefix}」步驟的產生程式沒有寫出略過清單（--skips）")
        template, want = _flag_value_on_line(code, G6_RENDER_CALL, "--template"), template_of(code)
        if not template or template != want:
            out.append(f"「{prefix}」步驟的產生程式範本（{template}）應為 {want}")
    garak = steps.get(G6_GARAK_STEP)
    if garak is not None:
        if G6_GARAK_CALL not in garak:
            out.append(f"「{G6_GARAK_STEP}」步驟沒有以 `{G6_GARAK_CALL}` 依受測服務宣告產生 garak 設定")
        else:
            if _flag_value_on_line(garak, G6_GARAK_CALL, "--root") != "_trusted":
                out.append(f"「{G6_GARAK_STEP}」步驟的產生程式沒有以 --root _trusted 讀受信任樹的宣告")
            if _flag_value_on_line(garak, G6_GARAK_CALL, "--skips") != G6_GARAK_SKIPS:
                out.append(f"「{G6_GARAK_STEP}」步驟的產生程式沒有寫出略過清單（--skips {G6_GARAK_SKIPS}）")
            garak_out = _flag_value_on_line(garak, G6_GARAK_CALL, "--out")
            m = re.search(r'^\s*garak\s+--config\s+("[^"]*"|[^\s;)]+)', garak, re.M)
            garak_cfg = m.group(1).strip('"') if m else None
            if not garak_out or garak_cfg != garak_out:
                out.append(f"「{G6_GARAK_STEP}」步驟的 garak --config（{garak_cfg}）不是產生程式的 --out（{garak_out}）")
    gate = steps.get(G6_GATE_STEP)
    if gate is not None:
        if not G6_GARAK_GATE_ARG.search(gate):
            out.append(f"「{G6_GATE_STEP}」步驟沒有帶入 garak 的略過清單"
                       f"（[ -f {G6_GARAK_SKIPS} ] && args+=(--profile-skips {G6_GARAK_SKIPS})）")
        if "--profile-skips reports/g6-profile-skips-eval.json" not in gate:
            out.append(f"「{G6_GATE_STEP}」步驟沒有以 --profile-skips 帶入決定性測試的略過清單")
        red_cfg = _flag_value_on_line(gate, "--redteam-config", "--redteam-config")
        if rendered.get(G6_REDTEAM_STEP) and red_cfg != rendered[G6_REDTEAM_STEP]:
            out.append(f"「{G6_GATE_STEP}」步驟的 --redteam-config（{red_cfg}）不是產生的 redteam 設定"
                       f"（{rendered[G6_REDTEAM_STEP]}）")
    return out


GITLEAKS_SCAN_FLAGS = ("--config", "--gitleaks-ignore-path", "--ignore-gitleaks-allow")
LOCAL_GITLEAKS_STEPS = ("**本機 gitleaks**", "**Local gitleaks**")   # workflow.md 中英兩段該步驟的標題（不綁步驟編號）
_NUMBERED_ITEM = re.compile(r"^\d+\.\s")


ZAP_API_STEP = "ZAP API Scan"
EGRESS_CALL = "python3 -I _trusted/scripts/egress_proxy.py serve"
EGRESS_LOGS = {"promptfoo": "reports/g6-egress-promptfoo.jsonl", "garak": "reports/g6-egress-garak.jsonl"}


ZAP_API_STEP = "ZAP API Scan"
ZAP_BASELINE_STEP = "ZAP Baseline Scan"
ZAP_MERGE_STEP = "G5 ZAP 彙整"


def zap_auth_wiring(staging: dict) -> list[str]:
    """G5 ZAP 認證接線與不外洩 token（AGENTS.md 規則 7，#354）：
    - ZAP API Scan 與 ZAP Baseline Scan 兩個步驟都讀 VIBESEC_TOKEN_DIR/a、以 ::add-mask:: 遮罩、
      以 ZAP -z replacer 注入 Authorization: Bearer，且不得把 TOKEN_A 印到 log（echo／printf）或寫入 reports/；
    - G5 ZAP 彙整步驟依 token 存在與否傳入 --authenticated／--unauthenticated 給 g5_zap.py。"""
    out: list[str] = []
    for prefix, tool in ((ZAP_API_STEP, "zap-api-scan.py"), (ZAP_BASELINE_STEP, "zap-baseline.py")):
        steps = _matching_steps(staging, prefix)
        if len(steps) != 1:
            out.append(f"應恰有一個「{prefix}」步驟（得到 {len(steps)} 個）")
            continue
        st = steps[0][1]
        code = _code_lines(st)
        env = st.get("env") or {}
        if "VIBESEC_TOKEN_DIR" not in env or "HAS_A" not in env:
            out.append(f"「{prefix}」步驟 env 缺 HAS_A 或 VIBESEC_TOKEN_DIR（ZAP 無法取得帳號 A token，#354）")
        if "replacer.full_list(0).matchstr=Authorization" not in code or "Bearer" not in code or "-z" not in code:
            out.append(f"「{prefix}」步驟沒有以 ZAP -z replacer 注入 Authorization: Bearer（#354）")
        if "::add-mask::$TOKEN_A" not in code:
            out.append(f"「{prefix}」步驟沒有以 ::add-mask:: 遮罩 TOKEN_A（規則 7，#354）")
        for ln in code.splitlines():
            if "TOKEN_A" in ln and "::add-mask::" not in ln and re.search(r"\b(echo|printf)\b", ln):
                out.append(f"「{prefix}」步驟不得印出 TOKEN_A（規則 7，#354）")
            if "TOKEN_A" in ln and "reports/" in ln:
                out.append(f"「{prefix}」步驟不得將 TOKEN_A 寫入 reports/（規則 7，#354）")
        if not any(tool in ln and "ZAP_AUTH_ARGS" in ln for ln in code.splitlines()):
            out.append(f"「{prefix}」步驟的 {tool} 沒有傳入 ZAP_AUTH_ARGS（#354）")
    merge = _matching_steps(staging, ZAP_MERGE_STEP)
    if len(merge) != 1:
        out.append(f"應恰有一個「{ZAP_MERGE_STEP}」步驟（得到 {len(merge)} 個）")
    else:
        code = _code_lines(merge[0][1])
        if "--authenticated" not in code or "--unauthenticated" not in code:
            out.append(f"「{ZAP_MERGE_STEP}」步驟沒有依 token 狀態傳入 --authenticated／--unauthenticated 給 g5_zap.py（#354）")
    return out


_TARGET_INPUT_PAT = re.compile(r"(url|target|host|origin|endpoint)", re.I)


def staging_workflow_call_wiring(staging: dict) -> list[str]:
    """staging-blackbox.yml 的可重用 workflow_call 上線前閘門入口（AGENTS.md 規則 8，#543）：
    - 必須定義 on.workflow_call 並輸出 g5_status／g6_status；
    - workflow_call 與 workflow_dispatch 都不得接受可覆寫目標 URL 的 inputs（目標只能由 vars.VIBESEC_TARGET_URL
      指定並經 _trusted/scripts/target_guard.py check 驗證允許清單）。"""
    out: list[str] = []
    triggers = staging.get("on")
    if triggers is None:
        triggers = staging.get(True)   # PyYAML 1.1 會將未引號的 `on:` 解析為 bool True
    if not isinstance(triggers, dict) or "workflow_call" not in triggers:
        return ["缺少 on.workflow_call 入口（部署流程無法呼叫上線前閘門，#543）"]
    wc = triggers.get("workflow_call")
    if not isinstance(wc, dict):
        wc = {}
    outputs = wc.get("outputs") if isinstance(wc.get("outputs"), dict) else {}
    for key in ("g5_status", "g6_status"):
        if key not in outputs:
            out.append(f"workflow_call.outputs 缺少 {key}（呼叫端無法判斷閘門結果，#543）")
    for trig in ("workflow_call", "workflow_dispatch"):
        cfg = triggers.get(trig)
        inputs = cfg.get("inputs") if isinstance(cfg, dict) and isinstance(cfg.get("inputs"), dict) else {}
        bad_inputs = [k for k in inputs if _TARGET_INPUT_PAT.search(str(k))]
        if bad_inputs:
            out.append(f"on.{trig}.inputs 不得接受目標 URL 參數 {bad_inputs}（目標只能來自 vars.VIBESEC_TARGET_URL 與允許清單，規則 8，#543）")
    # 確認目標步驟仍呼叫受信任樹的 target_guard.py check
    guard_found = False
    for job in (staging.get("jobs") or {}).values():
        for st in (job or {}).get("steps") or []:
            if "python3 _trusted/scripts/target_guard.py check" in _code_lines(st) or "python3 -I _trusted/scripts/target_guard.py check" in _code_lines(st):
                guard_found = True
    if not guard_found:
        out.append("缺少受信任樹 _trusted/scripts/target_guard.py check 目標授權檢查（規則 8，#543）")
    return out


def blackbox_egress_wiring(staging: dict) -> list[str]:
    """第三方工具只能打授權目標（AGENTS.md 規則 8，#505）：
    - 不用 zaproxy/action-*（它們會另外上傳完整報告，#510）；ZAP API Scan 以 zap-api-scan.py 執行並帶 -O <值>
      （沒有 -O 時 ZAP 匯入 OpenAPI 會改打 spec 的 servers）；
    - promptfoo eval、garak 步驟以 `python3 -I _trusted/scripts/egress_proxy.py serve --allow "$VIBESEC_TARGET_URL"` 啟動出口代理，
      紀錄寫到 EGRESS_LOGS；promptfoo eval 那一行設 HTTP_PROXY／HTTPS_PROXY 並以 npm_config_offline 只讀快取；
      garak_config.py 帶 --proxy；
    - G6 彙整步驟以 --egress-log <layer>=<紀錄> 交給 g6_gate.py（有非預期的擋下 → 該層不採信）。"""
    out: list[str] = []
    for job in (staging.get("jobs") or {}).values():
        for st in (job or {}).get("steps") or []:
            if str(st.get("uses") or "").startswith("zaproxy/action-"):
                out.append(f"「{st.get('name')}」使用 {st.get('uses')}：ZAP action 會另外上傳完整報告（#510），改以 docker 執行")
    zap = _matching_steps(staging, ZAP_API_STEP)
    if len(zap) != 1:
        out.append(f"應恰有一個「{ZAP_API_STEP}」步驟（得到 {len(zap)} 個）")
    else:
        code = _code_lines(zap[0][1])
        line = next((ln for ln in code.splitlines() if "zap-api-scan.py" in ln), None)
        if line is None:
            out.append(f"「{ZAP_API_STEP}」步驟沒有執行 zap-api-scan.py")
        elif not re.search(r'\s-O\s+("[^"]+"|[^\s;)"]+)', line):
            out.append(f"「{ZAP_API_STEP}」步驟的 zap-api-scan.py 沒有 -O <授權目標>（ZAP 會改打 OpenAPI spec 的 servers，#505）")
    steps = {prefix: _matching_steps(staging, prefix) for prefix in (G6_EVAL_STEP, G6_GARAK_STEP, G6_GATE_STEP)}
    for prefix, layer in ((G6_EVAL_STEP, "promptfoo"), (G6_GARAK_STEP, "garak")):
        if len(steps[prefix]) != 1:
            out.append(f"應恰有一個「{prefix}」步驟（得到 {len(steps[prefix])} 個）")
            continue
        code = _code_lines(steps[prefix][0][1])
        serve = next((ln for ln in code.splitlines() if EGRESS_CALL in ln), None)
        if serve is None:
            out.append(f"「{prefix}」步驟沒有以 `{EGRESS_CALL}` 啟動出口代理（#505）")
            continue
        if _flag_value_on_line(code, EGRESS_CALL, "--allow") != "$VIBESEC_TARGET_URL":
            out.append(f"「{prefix}」步驟的出口代理 --allow 不是 \"$VIBESEC_TARGET_URL\"（只允許授權目標）")
        if _flag_value_on_line(code, EGRESS_CALL, "--log") != EGRESS_LOGS[layer]:
            out.append(f"「{prefix}」步驟的出口代理 --log 不是 {EGRESS_LOGS[layer]}")
        if layer == "promptfoo":
            run = next((ln for ln in code.splitlines() if re.search(r'(?:promptfoo@[^\s]*|/promptfoo"?)\s+eval\s', ln)), "")
            if not all(re.search(rf'\b{v}="\$PROXY"', run) for v in ("HTTP_PROXY", "HTTPS_PROXY")) \
                    or "npm_config_offline=true" not in run:
                out.append(f"「{prefix}」步驟的 promptfoo eval 沒有在同一行設 HTTP_PROXY／HTTPS_PROXY=\"$PROXY\" 與 "
                           "npm_config_offline=true（不經出口代理就會跟隨轉址，#505）")
        elif _flag_value_on_line(code, "_trusted/scripts/garak_config.py", "--proxy") is None:
            out.append(f"「{prefix}」步驟的 garak_config.py 沒有 --proxy（garak 不經出口代理就會跟隨轉址，#505）")
    if len(steps[G6_GATE_STEP]) == 1:
        gate = _code_lines(steps[G6_GATE_STEP][0][1])
        for layer, log in EGRESS_LOGS.items():
            if f"--egress-log {layer}={log}" not in gate:
                out.append(f"「{G6_GATE_STEP}」步驟沒有 --egress-log {layer}={log}（g6_gate 不會檢查代理紀錄，#505）")
    else:
        out.append(f"應恰有一個「{G6_GATE_STEP}」步驟（得到 {len(steps[G6_GATE_STEP])} 個）")
    return out


LAB_UPLOAD_IF = "always() && steps.target.outputs.is_vulnapp == 'true'"
EXTERNAL_UPLOAD_PATHS = frozenset({"reports/g5-gate.json", "reports/g6-gate.json", "reports/g5-api-probes.sarif",
                                   "reports/g6.sarif", "reports/blackbox-status.md"})


def blackbox_artifact_scope(staging: dict) -> list[str]:
    """外部目標的回應是未分類資料（AGENTS.md 規則 7，#510）：staging-blackbox 每個 upload-artifact 步驟，
    除非條件恰為 LAB_UPLOAD_IF（只在打 job 內啟動的靶場時執行），path 只能是 EXTERNAL_UPLOAD_PATHS 中的檔案
    （不得有目錄、萬用字元、排除規則或其他檔案）。至少要有一個外部目標的上傳步驟（否則外部目標的閘門結果不留存）。"""
    out: list[str] = []
    external = 0
    for job in (staging.get("jobs") or {}).values():
        for st in (job or {}).get("steps") or []:
            if not str(st.get("uses") or "").startswith("actions/upload-artifact@"):
                continue
            if str(st.get("if") or "").strip() == LAB_UPLOAD_IF:
                continue
            external += 1
            paths = [p.strip() for p in str((st.get("with") or {}).get("path") or "").splitlines() if p.strip()]
            extra = [p for p in paths if p not in EXTERNAL_UPLOAD_PATHS]
            if extra or not paths:
                out.append(f"「{st.get('name')}」在外部目標也會執行，上傳路徑含閘門結果以外的檔案：{extra or '（未指定）'}"
                           f"（只允許 {', '.join(sorted(EXTERNAL_UPLOAD_PATHS))}；靶場的完整上傳條件須恰為 {LAB_UPLOAD_IF!r}）")
    if not external:
        out.append("沒有外部目標的 artifact 上傳步驟（外部目標的閘門結果不留存）")
    return out


def _has_flag(text: str, flag: str) -> bool:
    return bool(re.search(rf"(?<![\w-]){re.escape(flag)}(?=[\s=]|$)", text))


G1_SCREEN_STEP = "G1 四層快篩"
SARIF_GATE_STEP = "推導 G2 / G3 gate JSON"
SARIF_GATE_G2_CALL = "_trusted/scripts/sarif_gate.py --gate G2"


_SCOPE_ARG = re.compile(r"(?<![\w-])--scope(?:=|\s+)(\S+)")


def pr_scope_wiring(pr_gates: dict) -> list[str]:
    """PR 的判定只能是 diff 範圍（#163）：diff 範圍的 G1／G2 不套用路徑型例外，因為 PR 只掃本次變更、每筆發現都是本次引入的。
    full 範圍會套用例外，PR 把內容放進例外涵蓋的路徑就能借用。所以 pr-gates.yml 裡：
      - 呼叫 sarif_gate.py 的步驟不得傳 diff 以外的 --scope（沒給就是 diff）；以變數傳也不行，看不出值；
      - G1 快篩步驟必須呼叫 g1_slopcheck.py，且帶 --changed-files／--base／--staged（只給 --target 是 full 掃描）；
      - G2 判定步驟必須直接呼叫受信任樹的 sarif_gate.py（以變數或 PR head 的 scripts/ 呼叫，上面的 --scope 檢查就看不到）。
    PR head 的 workflow 本來就能整段改掉；這些檢查由受信任樹的 validate.py 對 PR head 執行，擋下改回 full 的寫法。"""
    out = []
    sg = _matching_steps(pr_gates, SARIF_GATE_STEP)
    if len(sg) != 1:
        out.append(f"pr-gates.yml 應恰有一個「{SARIF_GATE_STEP}」步驟（得到 {len(sg)} 個）")
    elif SARIF_GATE_G2_CALL not in str(sg[0][1].get("run") or ""):
        out.append(f"「{SARIF_GATE_STEP}」步驟沒有以 `{SARIF_GATE_G2_CALL}` 判定 G2")
    for job in (pr_gates.get("jobs") or {}).values():
        for st in ((job or {}).get("steps") or []):
            run = str(st.get("run") or "")
            if "sarif_gate.py" not in run:
                continue
            for m in _SCOPE_ARG.finditer(run):
                if m.group(1).strip("\"'") != "diff":
                    out.append(f"「{st.get('name', '?')}」以 --scope {m.group(1)} 呼叫 sarif_gate.py：PR 的判定只能是 diff 範圍")
    matches = _matching_steps(pr_gates, G1_SCREEN_STEP)
    if len(matches) != 1:
        return out + [f"pr-gates.yml 應恰有一個「{G1_SCREEN_STEP}」步驟（得到 {len(matches)} 個）"]
    run = str(matches[0][1].get("run") or "")
    if "g1_slopcheck.py" not in run or not any(_has_flag(run, f) for f in ("--changed-files", "--base", "--staged")):
        out.append(f"「{G1_SCREEN_STEP}」步驟必須以 diff 範圍呼叫 g1_slopcheck.py（--changed-files／--base／--staged）")
    return out


BUILD_REPORTS_CALL = "python3 -I _trusted/scripts/build_reports.py"
_CMD_SEP = re.compile(r"\n|;|&&|\|\|?")


ENRICH_TRUSTED_CALL = "python3 -I _trusted/scripts/enrich_cve.py"
ENRICH_LOCAL_CALL = "python3 -I scripts/enrich_cve.py"


NIGHTLY_BUILD_REPORTS_CALL = "python3 -I scripts/build_reports.py"


def nightly_reports_wiring(nightly: dict) -> list[str]:
    """nightly 報告彙整 job（#350）：
      - 必須有一個報告 job 呼叫 `python3 -I scripts/build_reports.py`（nightly 跑在 main 上，無 _trusted/）；
      - 該 job 與報告步驟皆不得設 continue-on-error，且不得有 inline Python；
      - 該 job 必須有 if: always()，並上傳名為 vibesec-nightly-reports 的 artifact。"""
    out: list[str] = []
    jobs = (nightly or {}).get("jobs") or {}
    found_jobs: list[tuple[str, dict, list[tuple[dict, str]]]] = []
    for jname, job in jobs.items():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps") or []
        report_steps = []
        for st in steps:
            if not isinstance(st, dict):
                continue
            code = _code_lines(st)
            if "build_reports.py" in code or "vibesec-nightly-reports" in str(st.get("with") or {}):
                if "build_reports.py" in code:
                    report_steps.append((st, code))
        if report_steps or jname == "nightly-reports":
            found_jobs.append((jname, job, report_steps))
    if not found_jobs:
        return ["nightly-full.yml 沒有呼叫 `python3 -I scripts/build_reports.py` 的報告彙整 job"]
    for jname, job, report_steps in found_jobs:
        if job.get("continue-on-error") is True or str(job.get("continue-on-error") or "").lower() == "true":
            out.append(f"nightly-full.yml {jname} job 不得設定 continue-on-error")
        if "always()" not in str(job.get("if") or ""):
            out.append(f"nightly-full.yml {jname} job 的 if 沒有 always()")
        if not report_steps:
            out.append(f"nightly-full.yml {jname} 沒有呼叫 `{NIGHTLY_BUILD_REPORTS_CALL}` 的步驟")
        for st in (job.get("steps") or []):
            if not isinstance(st, dict):
                continue
            code = _code_lines(st)
            if _has_inline_python(code):
                out.append(f"nightly-full.yml {jname}「{st.get('name', '?')}」含 inline Python，報告彙整必須透過 scripts/build_reports.py")
        for st, code in report_steps:
            label = f"nightly-full.yml {jname}「{st.get('name', '?')}」"
            if st.get("continue-on-error") is True or str(st.get("continue-on-error") or "").lower() == "true":
                out.append(f"{label}不得設定 continue-on-error（build_reports 失敗應讓報告 job 失敗）")
            calls = [seg for seg in _CMD_SEP.split(code) if "build_reports.py" in seg]
            if not calls or any(NIGHTLY_BUILD_REPORTS_CALL not in seg for seg in calls):
                out.append(f"{label}必須以 `{NIGHTLY_BUILD_REPORTS_CALL}` 執行報告彙整")
        uploads = [st for st in (job.get("steps") or []) if isinstance(st, dict)
                   and isinstance(st.get("with"), dict) and st["with"].get("name") == "vibesec-nightly-reports"]
        if not uploads:
            out.append(f"nightly-full.yml {jname} 沒有上傳 artifact `vibesec-nightly-reports`")
    return out


def enrichment_wiring(pr_gates: dict, nightly: dict) -> list[str]:
    """EPSS／KEV 富化（#348）：
      - pr-gates.yml 的 g1-supply-chain 必須呼叫 `_trusted/scripts/enrich_cve.py`（不得呼叫工作區的 scripts/）；
      - nightly-full.yml 的 g1-full 必須呼叫 `scripts/enrich_cve.py`；
      - 兩者皆不得有 inline Python（heredoc／-c），也不得設 continue-on-error；
      - 不得另有 inline 步驟寫出 enrichment.json。"""
    out: list[str] = []
    for wf_name, wf, job_name, want_call in (
        ("pr-gates.yml", pr_gates, "g1-supply-chain", ENRICH_TRUSTED_CALL),
        ("nightly-full.yml", nightly, "g1-full", ENRICH_LOCAL_CALL),
    ):
        steps = (((wf or {}).get("jobs") or {}).get(job_name) or {}).get("steps") or []
        matched = []
        for st in steps:
            if not isinstance(st, dict):
                continue
            code = _code_lines(st)
            if "enrich_cve.py" in code or "enrichment.json" in code:
                if "build_reports.py" in code:
                    continue
                matched.append((st, code))
        if not matched:
            out.append(f"{wf_name} {job_name} 沒有呼叫 `{want_call}` 的 EPSS／KEV 富化步驟")
            continue
        for st, code in matched:
            label = f"{wf_name} {job_name}「{st.get('name', '?')}」"
            if _has_inline_python(code):
                out.append(f"{label}含 inline Python（heredoc／-c），EPSS／KEV 富化必須透過 scripts/enrich_cve.py")
            if st.get("continue-on-error") is True or str(st.get("continue-on-error") or "").lower() == "true":
                out.append(f"{label}不得設定 continue-on-error（API 失敗由 enrich_cve.py 回 exit 0 並記 unavailable）")
            calls = [seg for seg in _CMD_SEP.split(code) if "enrich_cve.py" in seg and "[ -f " not in seg]
            if not calls or any(want_call not in seg for seg in calls):
                out.append(f"{label}必須以 `{want_call}` 執行 EPSS／KEV 富化")
    return out


def build_reports_wiring(pr_gates: dict) -> list[str]:
    """報告彙整必須以隔離模式執行受信任樹的 scripts/build_reports.py（#318 PR B）：目錄、政策、schema 都取自 _trusted/，
    PR head 只提供資料。所以 pr-gates.yml 裡：
      - summary job 恰有一個呼叫 build_reports.py 的步驟，在「彙整 gate-status 矩陣」之後，if 含 always()
        （判定 exit 1／2 時也要產生報告）；
      - 任何 job 呼叫 build_reports.py 的每一行都是 `python3 -I _trusted/scripts/build_reports.py`（工作區的 scripts/、
        拿掉 -I 都擋下）；不得傳 diff 以外的 --scope（以變數傳也不行，#163）；不得 inline 程式碼。
    註解行不算。"""
    out = []
    for name, job in (pr_gates.get("jobs") or {}).items():
        for st in ((job or {}).get("steps") or []):
            code = _code_lines(st)
            # 以 ;、&&、||、| 串接的每一段各自檢查：同一行先寫受信任的呼叫、再串一個工作區的呼叫也要擋下
            calls = [seg for seg in _CMD_SEP.split(code) if "build_reports.py" in seg]
            if not calls:
                continue
            label = f"{name}「{st.get('name', '?')}」"
            if any(BUILD_REPORTS_CALL not in ln for ln in calls):
                out.append(f"{label}沒有以 `{BUILD_REPORTS_CALL}` 執行報告彙整")
            for m in _SCOPE_ARG.finditer("\n".join(calls)):
                if m.group(1).strip("\"'") != "diff":
                    out.append(f"{label}以 --scope {m.group(1)} 呼叫 build_reports.py：PR 的報告只能是 diff 範圍")
            if _has_inline_python(code):
                out.append(f"{label}含 inline 程式碼（heredoc／stdin），報告彙整必須在受信任的腳本內")
    steps = ((pr_gates.get("jobs") or {}).get("summary") or {}).get("steps") or []
    idx = [i for i, st in enumerate(steps) if "build_reports.py" in _code_lines(st)]
    if len(idx) != 1:
        return out + [f"pr-gates.yml summary 應恰有一個呼叫 build_reports.py 的步驟（得到 {len(idx)} 個）"]
    st = steps[idx[0]]
    if "always()" not in str(st.get("if") or ""):
        out.append(f"summary「{st.get('name', '?')}」的 if 沒有 always()：判定失敗時就不會產生報告")
    verdict = [i for i, s in enumerate(steps) if s.get("name") == VERDICT_STEP]
    if not verdict or idx[0] < verdict[0]:
        out.append(f"summary「{st.get('name', '?')}」不在「{VERDICT_STEP}」之後：報告要照抄判定 JSON")
    return out


DOWNLOAD_ACTION = "actions/download-artifact@"
ARTIFACT_GUARD_LOCAL = "python3 -I scripts/artifact_guard.py"            # nightly：main 自己的 checkout
ARTIFACT_GUARD_TRUSTED = "python3 -I _trusted/scripts/artifact_guard.py"  # pr-gates：受信任樹的副本（#478 PR B）
_STEP_OUTPUT = re.compile(r"^\$\{\{\s*steps\.([A-Za-z0-9_-]+)\.outputs\.(id_[A-Za-z0-9_]+)\s*\}\}$")


def _runs_prefix(code: str, prefix: str) -> bool:
    """code（_code_lines 的結果）是否有一行以 prefix 開頭（例如 `python3 -I _trusted/scripts/artifact_guard.py plan`）。"""
    return any(ln.strip().startswith(prefix) for ln in code.splitlines())


_ALWAYS = re.compile(r"(?<![!\w])always\(\)")   # if 裡的 always()；!always() 不算


def artifact_download_wiring(wf: dict, call: str) -> list[str]:
    """artifact 下載要先檢查同名份數（#478）：重跑單一 job 會留下同名的舊 artifact，download-artifact 依名稱或全部下載時
    取 ID 最大的那份，但 ID 不保證隨時間遞增。所以 workflow 裡每個有 download-artifact 步驟的 job：
      - 權限有 actions: read（列出 artifact 用）；
      - 在第一個下載步驟之前，有一個帶 id 的步驟以 `<call> plan` 執行受信任的 artifact_guard.py；
      - plan 的每個 --name 都有以它的 ID 下載的步驟（名單寫在 plan 與下載兩處，漏掉一個就讀不到那份 artifact）；
      - 每個下載步驟都不用 name／pattern，artifact-ids 是 `${{ steps.<plan 的 id>.outputs.id_… }}`，
        if 含 `steps.<plan 的 id>.outputs.<同一個 key> != ''` 而且沒有 `||`（artifact-ids 為空字串時 download-artifact 會
        退回下載全部；以 || 串接時守衛不一定成立）。
    call：nightly 是 `python3 -I scripts/artifact_guard.py`（main 自己的 checkout），pr-gates 是 _trusted/ 的副本。"""
    out = []
    for name, job in (wf.get("jobs") or {}).items():
        steps = (job or {}).get("steps") or []
        dl = [i for i, st in enumerate(steps) if str(st.get("uses") or "").startswith(DOWNLOAD_ACTION)]
        if not dl:
            continue
        perms = (job or {}).get("permissions")
        if not (isinstance(perms, dict) and perms.get("actions") in ("read", "write")):
            out.append(f"{name}：下載 artifact 的 job 沒有 actions: read（列出 artifact 檢查同名份數要用）")
        plans = [i for i, st in enumerate(steps) if st.get("id") and _runs_prefix(_code_lines(st), f"{call} plan")]
        plan_ids = {steps[i].get("id") for i in plans if i < dl[0]}
        downloaded, before = set(), len(out)   # (plan 的 id, 輸出名稱)；before：下載步驟本身有問題時不再重複回報漏掉的名稱
        if not plan_ids:
            out.append(f"{name}：第一個下載步驟之前沒有以 `{call} plan` 檢查同名份數的步驟（需要 id）")
        for i in dl:
            st = steps[i]
            label = f"{name}「{st.get('name', '?')}」"
            w = st.get("with") or {}
            if "name" in w or "pattern" in w:
                out.append(f"{label}以 name／pattern 下載：同名多份時會挑 ID 最大的那份，改用 artifact_guard plan 的 artifact-ids")
                continue
            m = _STEP_OUTPUT.match(str(w.get("artifact-ids") or "").strip())
            if not m or m.group(1) not in plan_ids:
                out.append(f"{label}的 artifact-ids 不是 artifact_guard plan 步驟的輸出（沒有 artifact-ids 就是下載全部）")
                continue
            guard = re.compile(rf"steps\.{re.escape(m.group(1))}\.outputs\.{re.escape(m.group(2))}\s*!=\s*''")
            cond = str(st.get("if") or "")
            if not guard.search(cond) or "||" in cond:   # 守衛必須是 && 的一項：以 || 串接時空值仍可能下載全部
                out.append(f"{label}的 if 沒有擋住空的 artifact-ids（{m.group(2)} != ''）：空字串會退回下載全部")
            downloaded.add((m.group(1), m.group(2)))
        import artifact_guard   # 輸出名稱的規則只有一份（artifact_guard.output_key）
        for i in plans:
            if i > dl[0] or len(out) > before:
                continue
            for n in re.findall(r"--name\s+(\S+)", _code_lines(steps[i])):
                if (steps[i].get("id"), artifact_guard.output_key(n)) not in downloaded:
                    out.append(f"{name}：plan 檢查的 artifact {n} 沒有以它的 ID（{artifact_guard.output_key(n)}）下載的步驟")
    return out


_RUNNER_TEMP_PATH = re.compile(r"^(?:\$\{\{\s*runner\.temp\s*\}\}|\$RUNNER_TEMP|\$\{RUNNER_TEMP\})(?:/|$)")


def _norm_dir(path: str) -> str:
    path = path.strip().strip("'\"").rstrip("/")
    return path[2:] if path.startswith("./") else path


def _removed_dirs(code: str) -> set[str]:
    """code（_code_lines 的結果）裡以 rm -r／-rf／--recursive 刪除的路徑。"""
    out = set()
    for ln in code.splitlines():
        for cmd in re.split(r"&&|\|\||;", ln):
            toks = cmd.split()
            if not toks or toks[0] != "rm":
                continue
            flags = [x for x in toks[1:] if x.startswith("-")]
            if any(f == "--recursive" or (not f.startswith("--") and re.search(r"[rR]", f)) for f in flags):
                out |= {_norm_dir(x) for x in toks[1:] if not x.startswith("-")}
    return out


def artifact_dirs_not_cleaned(wf: dict) -> list[str]:
    """工作區是受驗樹（PR head）時，PR 可以預先提交下載目錄裡的檔案；download-artifact 解壓到既有目錄，artifact 沒帶的檔案
    會留下來，判定就讀到 PR 偽造的內容（#534）。所以每個下載步驟的 path，在該步驟之前要有步驟以 rm -r 清除它（或它的上層
    目錄）；path 位於 $RUNNER_TEMP 時不必（受驗樹寫不到）。清除步驟有 if（always() 除外）可能被略過、設了
    working-directory 刪的是別處，都不算。回傳「job「步驟」…」的問題清單。"""
    out = []
    for name, job in (wf.get("jobs") or {}).items():
        steps = (job or {}).get("steps") or []
        removed: set[str] = set()
        for st in steps:
            if str(st.get("uses") or "").startswith(DOWNLOAD_ACTION):
                path = str((st.get("with") or {}).get("path") or "")
                if _RUNNER_TEMP_PATH.match(path.strip()):
                    continue
                target = _norm_dir(path) or "."
                if not any(target == d or target.startswith(d + "/") for d in removed):
                    out.append(f"{name}「{st.get('name', '?')}」下載到 {path or '工作區'}，但之前沒有步驟以 rm -r 清除它"
                               f"（受驗樹提交的檔案會留下來，判定可能讀到偽造的內容）")
            if str(st.get("if") or "always()").strip() in ("always()", "${{ always() }}") and "working-directory" not in st:
                removed |= _removed_dirs(_code_lines(st))
    return out


def artifact_apply_wiring(pr_gates: dict) -> list[str]:
    """同名多份的閘門要寫明原因（#478）：pr-gates 的 summary 恰有一個以 `python3 -I _trusted/scripts/artifact_guard.py apply`
    執行的步驟，在 plan 步驟之後、「彙整 gate-status 矩陣」之前，if 含 always()（前面的步驟失敗時也要執行）；plan 與 apply
    都有 continue-on-error: true（它們失敗時判定仍要執行）；
    apply 的 --gate 要涵蓋 plan 的每個 --name。少了 apply 時仍是 fail-closed（缺席 → incomplete），但原因只會是「不存在」。"""
    out = []
    steps = ((pr_gates.get("jobs") or {}).get("summary") or {}).get("steps") or []
    codes = [_code_lines(st) for st in steps]
    plan_idx = [k for k, c in enumerate(codes) if _runs_prefix(c, f"{ARTIFACT_GUARD_TRUSTED} plan")]
    apply_idx = [k for k, c in enumerate(codes) if "artifact_guard.py apply" in c]
    verdict_idx = [k for k, st in enumerate(steps) if st.get("name") == VERDICT_STEP]
    if len(apply_idx) != 1:
        return [f"pr-gates.yml summary 應恰有一個 artifact_guard.py apply 步驟（得到 {len(apply_idx)} 個）"]
    k = apply_idx[0]
    label = f"summary「{steps[k].get('name', '?')}」"
    if not _runs_prefix(codes[k], f"{ARTIFACT_GUARD_TRUSTED} apply"):
        out.append(f"{label}沒有以 `{ARTIFACT_GUARD_TRUSTED} apply` 執行")
    if not _ALWAYS.search(str(steps[k].get("if") or "")):
        out.append(f"{label}的 if 沒有 always()：前面的步驟失敗時，同名多份的閘門不會寫明原因")
    if not plan_idx or not verdict_idx or not (plan_idx[0] < k < verdict_idx[0]):
        out.append(f"{label}不在 plan 步驟之後、「{VERDICT_STEP}」之前")
    # plan 或 apply 本身失敗時，判定仍要執行：判定步驟預設 success()，前面有步驟失敗就會被跳過
    for idx in plan_idx[:1] + [k]:
        if steps[idx].get("continue-on-error") is not True:
            out.append(f"summary「{steps[idx].get('name', '?')}」沒有 continue-on-error: true：它失敗時「{VERDICT_STEP}」會被跳過")
    if plan_idx:
        names = re.findall(r"--name\s+(\S+)", codes[plan_idx[0]])
        covered = {n for spec in re.findall(r"--gate\s+G\d=(\S+)", codes[k]) for n in spec.split(",")}
        missing = [n for n in names if n not in covered]
        if missing:
            out.append(f"{label}的 --gate 沒有涵蓋 plan 檢查的 artifact：{'、'.join(missing)}")
    return out


UPLOAD_ACTION = "actions/upload-artifact@"
DIGEST_FALLBACK_GUARD = "if ! grep -q -- '--expect-digest' _trusted/scripts/artifact_guard.py; then"
_NEEDS_OUTPUT = re.compile(r"^\$\{\{\s*needs\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)\s*\}\}$")
_UPLOAD_DIGEST = re.compile(r"^\$\{\{\s*steps\.([A-Za-z0-9_-]+)\.outputs\.artifact-digest\s*\}\}$")
_EXPECT_ARG = re.compile(r"--expect-digest\s+\"([A-Za-z0-9_.-]+)=\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?\"")


def artifact_digest_wiring(pr_gates: dict) -> list[str]:
    """summary 不能只憑名稱採信 artifact（#579）：同一個 run 的 repo-validate 會執行 PR 的程式，可以搶先上傳同名的
    artifact。pr-gates.yml summary 的 plan 步驟，每個 --name 都要有 `--expect-digest "<名稱>=$<變數>"`，而且一路追得回去：
      - 變數在該步驟的 env 是 `${{ needs.<job>.outputs.<key> }}`，<job> 在 summary 的 needs 裡；
      - <job> 的 outputs.<key> 是 `${{ steps.<id>.outputs.artifact-digest }}`；
      - <job> 的步驟 <id> 是 actions/upload-artifact，with.name 就是這個名稱（digest 來自上傳這一份的步驟）。
    --expect-digest 收在陣列裡時，陣列要原樣交給 plan（"${名稱[@]}"）；把陣列清空（過渡：default branch 的 artifact_guard.py
    還不認 --expect-digest）只能在 DIGEST_FALLBACK_GUARD 這一個判斷裡，判斷讀的是受信任樹，PR 改不到它的結果。"""
    jobs = pr_gates.get("jobs") or {}
    summary = jobs.get("summary") or {}
    steps = summary.get("steps") or []
    plans = [st for st in steps if _runs_prefix(_code_lines(st), f"{ARTIFACT_GUARD_TRUSTED} plan")]
    if len(plans) != 1:
        return [f"pr-gates.yml summary 應恰有一個以 `{ARTIFACT_GUARD_TRUSTED} plan` 執行的步驟（得到 {len(plans)} 個），無法檢查 digest"]
    st = plans[0]
    label, code, env = f"summary「{st.get('name', '?')}」", _code_lines(st), st.get("env") if isinstance(st.get("env"), dict) else {}
    needs = summary.get("needs") or []
    needs = [needs] if isinstance(needs, str) else list(needs)
    expects = dict(_EXPECT_ARG.findall(code))
    out = []
    for name in re.findall(r"--name\s+(\S+)", code):
        var = expects.get(name)
        if var is None:
            out.append(f"{label}的 {name} 沒有 --expect-digest：只憑名稱採信，同一個 run 的其他 job 可以搶先上傳同名的 artifact")
            continue
        m = _NEEDS_OUTPUT.match(str(env.get(var) or "").strip())
        if not m:
            out.append(f"{label}的 {name}：${var} 不是 ${{{{ needs.<job>.outputs.<key> }}}}（digest 要來自上傳它的 job）")
            continue
        job_id, key = m.groups()
        job = jobs.get(job_id) or {}
        if job_id not in needs:
            out.append(f"{label}的 {name}：{job_id} 不在 summary 的 needs 裡（needs.{job_id}.outputs 會是空的）")
            continue
        outputs = job.get("outputs") if isinstance(job.get("outputs"), dict) else {}
        d = _UPLOAD_DIGEST.match(str(outputs.get(key) or "").strip())
        if not d:
            out.append(f"{label}的 {name}：{job_id} 的 outputs.{key} 不是 ${{{{ steps.<id>.outputs.artifact-digest }}}}")
            continue
        up = [x for x in (job.get("steps") or []) if x.get("id") == d.group(1)]
        if len(up) != 1 or not str(up[0].get("uses") or "").startswith(UPLOAD_ACTION) \
                or (up[0].get("with") or {}).get("name") != name:
            out.append(f"{label}的 {name}：{job_id} 的步驟 {d.group(1)} 不是上傳 {name} 的 upload-artifact"
                       f"（digest 要來自上傳這一份的步驟）")
    arrays = set(re.findall(r"^\s*([A-Za-z_][A-Za-z0-9_]*)=\(\s*$", code, re.M)) if expects else set()
    for arr in sorted(arrays):
        if f'"${{{arr}[@]}}"' not in code:
            out.append(f'{label}把 --expect-digest 收在 {arr}，卻沒有以 "${{{arr}[@]}}" 交給 plan')
    resets = re.findall(r"^\s*[A-Za-z_][A-Za-z0-9_]*=\(\)\s*$", code, re.M)
    lines = [ln.strip() for ln in code.splitlines()]
    for i, ln in enumerate(lines):
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=\(\)", ln):
            before = [x for x in lines[:i] if x.startswith(("if ", "fi", "else", "elif "))]
            if len(resets) > 1 or not before or before[-1] != DIGEST_FALLBACK_GUARD:
                out.append(f"{label}清空了 --expect-digest 的陣列，卻不在「{DIGEST_FALLBACK_GUARD}」裡")
    return out


SCAN_ACTIONS = ("aquasecurity/trivy-action@", "bridgecrewio/checkov-action@", "docker://ghcr.io/bridgecrewio/checkov:")   # nightly 裡 continue-on-error 的第三方掃描
REQUIRE_CALL = "python3 -I scripts/sarif_notifications.py require"
NIGHTLY_VERDICT_CALL = "python3 scripts/gate_verdict.py enforce"
NIGHTLY_GATES = {"G3": "python3 scripts/sarif_gate.py --gate G3", "G4": "python3 -I scripts/g4_static.py"}
NIGHTLY_G3_TOOLS = ("semgrep", "checkov", "trivy")
NIGHTLY_EXPECTED_CALL = "python3 -I scripts/nightly_expected.py check --expected config/nightly/expected-incomplete.yaml"
_STEP_OUTCOME = re.compile(r"^\$\{\{\s*steps\.([A-Za-z0-9_-]+)\.outcome\s*\}\}$")


def _joined(code: str) -> str:
    """shell 續行（行尾的 \\）接成一行，方便檢查同一個指令的旗標。"""
    return re.sub(r"\\\n\s*", " ", code)


def nightly_full_wiring(nightly: dict) -> list[str]:
    """nightly 是 main 唯一的全量掃描，「任一 job 失敗 → 開 issue」要成立（#582）：
      1. 第三方掃描步驟（Trivy、Checkov）若是 continue-on-error，失敗是看不見的：它要有 id，同一個 job 後面要有一個
         if 含 always()、沒有 continue-on-error 的步驟，以 `python3 -I scripts/sarif_notifications.py require` 檢查，而且該步驟的
         env 有 `${{ steps.<id>.outcome }}`（步驟失敗 → require 退出碼 2 → job 轉紅）。
      2. G3、G4 全量經 gate_verdict 判定：各恰有一個步驟以 `python3 scripts/gate_verdict.py enforce` 帶 `--gate G<N>=`，
         同一個指令有 `--trusted-root .` 與 `--mode enforce`（以 enforce 的規則判定；只在 shadow 判定就永遠不轉紅）；步驟與 job
         都沒有 continue-on-error，步驟的 if 含 always()；腳本最後以 `exit "$rc"` 把判定的退出碼交出去。
         G3 的 job 要以 sarif_gate.py --gate G3 --scope full 帶齊 semgrep、checkov、trivy；G4 的 job 要執行 g4_static.py。
      3. 沒有 job 層級的 continue-on-error；notify 的 needs 涵蓋 workflow 的每個其他 job，if 含 always()。
      4. G3、G4 不在政策的 incomplete 也擋清單，新的未完成原因會被預期內的 incomplete 蓋住（#597）：判定步驟所在的 job
         另有一個步驟以 `NIGHTLY_EXPECTED_CALL` 比對同一份閘門結果（`--gate <判定用的同一個路徑>`），if 含 always()、沒有
         continue-on-error；G3 另要帶齊 semgrep、checkov、trivy 的 --sarif。
      5. 有簽章權限（permissions 的 id-token 或 attestations 是 write）的 job 只在 main 執行：job 的 if 含
         `github.ref == 'refs/heads/main'`（#509）；g1_provenance.py 的呼叫若帶 --source-ref，值必須是 refs/heads/main。"""
    jobs = nightly.get("jobs") or {}
    out = []
    for name, job in jobs.items():
        steps = (job or {}).get("steps") or []
        if (job or {}).get("continue-on-error"):
            out.append(f"{name}：job 有 continue-on-error，失敗不會讓 nightly 轉紅")
        for i, st in enumerate(steps):
            if not str(st.get("uses") or "").startswith(SCAN_ACTIONS) or not st.get("continue-on-error"):
                continue
            label = f"{name}「{st.get('name', '?')}」"
            sid = st.get("id")
            checked = sid and any(
                _runs_prefix(_code_lines(later), REQUIRE_CALL) and not later.get("continue-on-error")
                and _ALWAYS.search(str(later.get("if") or ""))
                and any((m := _STEP_OUTCOME.match(str(v).strip())) and m.group(1) == sid
                        for v in (later.get("env") if isinstance(later.get("env"), dict) else {}).values())
                for later in steps[i + 1:])
            if not checked:
                out.append(f"{label}是 continue-on-error，卻沒有後續步驟（if: always()、沒有 continue-on-error）以 `{REQUIRE_CALL}` "
                           f"檢查它的 outcome：掃描失敗時 nightly 不會轉紅")
    for gate, producer in NIGHTLY_GATES.items():
        hits = [(name, job, st) for name, job in jobs.items() for st in ((job or {}).get("steps") or [])
                if re.search(rf"{re.escape(NIGHTLY_VERDICT_CALL)}\b[^\n]*--gate {gate}=", _joined(_code_lines(st)))]
        if len(hits) != 1:
            out.append(f"nightly 應恰有一個步驟以 `{NIGHTLY_VERDICT_CALL}` 判定 {gate} 全量（得到 {len(hits)} 個）")
            continue
        name, job, st = hits[0]
        label, code = f"{name}「{st.get('name', '?')}」", _joined(_code_lines(st))
        call = next(ln for ln in code.splitlines() if NIGHTLY_VERDICT_CALL in ln and f"--gate {gate}=" in ln)
        if not call.strip().startswith(NIGHTLY_VERDICT_CALL):
            out.append(f"{label}沒有以 `{NIGHTLY_VERDICT_CALL}` 開頭執行判定")
        if not re.search(r"--trusted-root \.(?:\s|$)", call):
            out.append(f"{label}的判定沒有 --trusted-root .（政策要取自 main 自己的 checkout）")
        if not re.search(r"--mode enforce(?:\s|$)", call):
            out.append(f"{label}的判定沒有 --mode enforce：shadow 下有 blocking 發現也不會轉紅")
        if "--report-only" in call:
            out.append(f"{label}的判定帶 --report-only：永遠不會轉紅")
        if st.get("continue-on-error"):
            out.append(f"{label}有 continue-on-error：有 blocking 發現時 nightly 不會轉紅")
        if not _ALWAYS.search(str(st.get("if") or "")):
            out.append(f"{label}的 if 沒有 always()：前面的步驟失敗時就不判定")
        if not re.search(r'^\s*exit "\$rc"\s*$', _code_lines(st), re.M):
            out.append(f'{label}沒有以 exit "$rc" 把判定的退出碼交出去')
        gate_file = re.search(rf"--gate {gate}=(\S+)", call)
        exp = [(x, ln) for x in (job or {}).get("steps") or [] for ln in _joined(_code_lines(x)).splitlines()
               if ln.strip().startswith(NIGHTLY_EXPECTED_CALL)]
        if not exp:
            out.append(f"{name}：沒有以 `{NIGHTLY_EXPECTED_CALL}` 比對 {gate} 的未完成原因：新的 untested／incomplete 原因"
                       "會被預期內的 incomplete 蓋住（#597）")
        for x, ln in exp:
            xl = f"{name}「{x.get('name', '?')}」"
            if not gate_file or not re.search(rf"--gate {re.escape(gate_file.group(1))}(?:\s|$)", ln):
                out.append(f"{xl}比對的閘門結果和判定用的不是同一份（應為 --gate {gate_file.group(1) if gate_file else '?'}）")
            if x.get("continue-on-error"):
                out.append(f"{xl}有 continue-on-error：預期外的未完成原因不會讓 nightly 轉紅")
            if not _ALWAYS.search(str(x.get("if") or "")):
                out.append(f"{xl}的 if 沒有 always()：判定步驟轉紅時就不比對")
            if gate == "G3":
                for tool in NIGHTLY_G3_TOOLS:
                    if not re.search(rf'--sarif "?{tool}=', ln):
                        out.append(f"{xl}沒有 --sarif {tool}=…：該工具沒跑完時一律算預期外，但它的工具通知無法和清單比對")
        job_code = "\n".join(_joined(_code_lines(x)) for x in (job or {}).get("steps") or [])
        made = [ln for ln in job_code.splitlines() if ln.strip().startswith(producer)]
        if not made:
            out.append(f"{name}：沒有以 `{producer}` 產生 {gate} 的閘門結果")
        elif gate == "G3":
            if not all(re.search(r"--scope full(?:\s|$)", ln) for ln in made):
                out.append(f"{name}：sarif_gate.py 沒有 --scope full（nightly 是全量）")
            for tool in NIGHTLY_G3_TOOLS:
                if not all(re.search(rf'--tool "?{tool}=', ln) for ln in made):
                    out.append(f"{name}：sarif_gate.py 沒有 --tool {tool}=…（G3 全量要帶齊 {'、'.join(NIGHTLY_G3_TOOLS)}）")
    for name, job in jobs.items():
        perms = (job or {}).get("permissions") if isinstance((job or {}).get("permissions"), dict) else {}
        if any(perms.get(k) == "write" for k in ("id-token", "attestations")) \
                and not re.search(r"github\.ref\s*==\s*'refs/heads/main'", str((job or {}).get("if") or "")):
            out.append(f"{name}：有簽章權限（id-token／attestations: write）卻沒有限定 github.ref == 'refs/heads/main'："
                       "其他分支 dispatch 的 nightly 能簽出會通過驗證的證明（#509）")
        for st in (job or {}).get("steps") or []:
            for ln in _joined(_code_lines(st)).splitlines():
                if "g1_provenance.py" in ln and (m := re.search(r"--source-ref[ =](\S+)", ln)) \
                        and m.group(1).strip("'\"") != "refs/heads/main":
                    out.append(f"{name}：g1_provenance.py 的 --source-ref 不是 refs/heads/main（得到 {m.group(1)}）")
    notify = jobs.get("notify")
    if not isinstance(notify, dict):
        out.append("nightly 沒有 notify job：任一 job 失敗時不會開追蹤 issue")
    else:
        needs = notify.get("needs") or []
        needs = [needs] if isinstance(needs, str) else list(needs)
        missing = [n for n in jobs if n != "notify" and n not in needs]
        if missing:
            out.append(f"notify 的 needs 沒有涵蓋 {'、'.join(missing)}：這些 job 失敗時不會開追蹤 issue")
        if not _ALWAYS.search(str(notify.get("if") or "")):
            out.append("notify 的 if 沒有 always()：有 job 失敗時 notify 會被略過")
    return out


LOCKFILE_CHECK_CALL = "python3 -I scripts/lockfile_check.py check"
# 驅動程式取自 default branch（#596）：PR 同時改鎖定檔與 lockfile_check.py 就能讓檢查變綠。檢查步驟先以 git show
# 把 default branch 的版本蓋到工作區同一路徑（只用標準函式庫，單檔即可；checkout 的 fetch-depth: 0 已取得 origin/<default>），
# 被安裝的鎖定檔與冒煙測試仍是 PR 版。git show 失敗 → 重導向的步驟失敗（bash -e），不會退回 PR 版。
# 路徑放在步驟的 env（LOCKFILE_DRIVER）：舊版的本不變式要求 run 裡每一行提到 lockfile_check.py 的都是檢查呼叫，
# 這樣寫 default branch 尚未更新時 PR 的 CI 也過得了（受信任樹是 default branch 的版本）。
LOCKFILE_TRUSTED_FETCH = 'git show "origin/${DEFAULT_BRANCH}:${LOCKFILE_DRIVER}" > "$LOCKFILE_DRIVER"'
LOCKFILE_DRIVER = "scripts/lockfile_check.py"
DEFAULT_BRANCH_EXPR = "${{ github.event.repository.default_branch }}"
_CREDENTIAL_EXPR = re.compile(r"\bsecrets\s*[.\[]|\bgithub\s*\.\s*token\b|\bgithub\s*\[\s*['\"]token['\"]\s*\]")


# job 對閘門（#389）：timeout-minutes ＝ ceil(對應閘門 timeout_seconds 的總和 / 60)。一個 job 跑多個閘門時取總和
# （blackbox：G5＋G6）。不屬於閘門的 job 列在 TIMEOUT_EXEMPT_JOBS；兩邊都沒列的 job 一律報錯（新 job 要明確歸類）。
GATE_JOBS = {
    "pr-gates.yml": {"g1-supply-chain": ("G1",), "g2-secrets": ("G2",), "g3-sast-iac": ("G3",), "g3-iac": ("G3",),
                     "g4-access-control": ("G4",)},
    "staging-blackbox.yml": {"blackbox": ("G5", "G6")},
}
TIMEOUT_EXEMPT_JOBS = {"pr-gates.yml": ("repo-validate", "repo-validate-trusted", "lockfile-check", "evals", "summary", "g4-comment"), "staging-blackbox.yml": ("notify",)}
# nightly 是全量掃描，範圍與 PR 不同：timeout_seconds（PR 與本機範圍的上限）不適用，只要求每個 job 都設 timeout-minutes
TIMEOUT_ANY_JOBS = ("nightly-full.yml",)


def _is_pos_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def job_timeouts(workflows: dict, vibesec: dict) -> list[str]:
    """CI job 的 timeout-minutes（#389）：沒設就用 GitHub 預設的 360 分鐘，工具卡住時 runner 被占用 6 小時，「逾時 →
    incomplete」只在本機成立。workflows：{檔名: 解析後的 workflow}；vibesec：解析後的 vibesec.yaml。
      - GATE_JOBS 的 job：timeout-minutes ＝ ceil(Σ 對應閘門的 timeout_seconds / 60)；
      - 同一個 workflow 裡不在 GATE_JOBS、也不在 TIMEOUT_EXEMPT_JOBS 的 job → 報錯；
      - TIMEOUT_ANY_JOBS（nightly）：每個 job 都要有正整數的 timeout-minutes，值不檢查；
      - timeout_seconds 讀不到或不是正整數 → 報錯，不退回預設值（fail closed）。"""
    gates = {}
    for key, meta in (((vibesec or {}).get("gates") or {}).items()):
        m = re.match(r"^g(\d)_", str(key))
        if m and isinstance(meta, dict):
            gates[f"G{m.group(1)}"] = meta.get("timeout_seconds")
    out = []
    for wf_name, mapping in GATE_JOBS.items():
        jobs = ((workflows.get(wf_name) or {}).get("jobs") or {})
        if not jobs:
            out.append(f"{wf_name}：讀不到 jobs，無法檢查 timeout-minutes")
            continue
        for name, job in jobs.items():
            if name in TIMEOUT_EXEMPT_JOBS.get(wf_name, ()):
                continue
            if name not in mapping:
                out.append(f"{wf_name}：job {name} 不在閘門對應表（GATE_JOBS）也不在豁免清單（TIMEOUT_EXEMPT_JOBS），"
                           f"無法決定 timeout-minutes")
                continue
            secs = [gates.get(g) for g in mapping[name]]
            bad = [g for g, s in zip(mapping[name], secs) if not _is_pos_int(s)]
            if bad:
                out.append(f"{wf_name}：job {name} 對應的 {'、'.join(bad)} 在 vibesec.yaml 沒有正整數的 timeout_seconds"
                           f"（得到 {[gates.get(g) for g in bad]!r}）")
                continue
            want = -(-sum(secs) // 60)
            got = (job or {}).get("timeout-minutes")
            if got != want:
                out.append(f"{wf_name}：job {name} 的 timeout-minutes 應為 {want}（{'＋'.join(mapping[name])} 的 timeout_seconds "
                           f"{'＋'.join(map(str, secs))} 秒），得到 {got!r}")
        for name in mapping:
            if name not in jobs:
                out.append(f"{wf_name}：閘門對應表的 job {name} 不存在（GATE_JOBS 要跟 workflow 一起改）")
    for wf_name in TIMEOUT_ANY_JOBS:
        jobs = ((workflows.get(wf_name) or {}).get("jobs") or {})
        if not jobs:
            out.append(f"{wf_name}：讀不到 jobs，無法檢查 timeout-minutes")
        for name, job in jobs.items():
            if not _is_pos_int((job or {}).get("timeout-minutes")):
                out.append(f"{wf_name}：job {name} 沒有正整數的 timeout-minutes（得到 {(job or {}).get('timeout-minutes')!r}；"
                           f"預設 360 分鐘）")
    return out


_FETCH_CALL = re.compile(r"semgrep_registry\.py\s+fetch\b(?P<args>[^)\n;|&]*)")
_FETCH_VALUE_OPTS = ("--out", "--record")


def semgrep_fetch_rulesets(wf: dict) -> list[tuple[str, list[str]]]:
    """workflow 中每一次 `semgrep_registry.py fetch` 的 (step 名稱, 規則集)。行尾 \\ 的續行先接起來；註解行略過；
    `--out`／`--record` 與它們的值不是規則集；`_trusted/` 前綴去掉（受信任副本與 repo 內路徑同一份）。"""
    out = []
    for job in (wf.get("jobs") or {}).values():
        for st in ((job or {}).get("steps") or []):
            code = "\n".join(ln for ln in str(st.get("run") or "").splitlines() if not ln.lstrip().startswith("#"))
            code = re.sub(r"\\\n\s*", " ", code)
            for m in _FETCH_CALL.finditer(code):
                toks, rules, skip = m.group("args").split(), [], False
                for tok in toks:
                    if skip:
                        skip = False; continue
                    if tok in _FETCH_VALUE_OPTS:
                        skip = True; continue
                    if tok.startswith("--"):
                        continue
                    tok = tok.strip("\"'")
                    rules.append(tok[len("_trusted/"):] if tok.startswith("_trusted/") else tok)
                out.append((str(st.get("name") or st.get("id") or "（未命名 step）"), rules))
    return out


def semgrep_ruleset_drift(workflows: dict, rules: list) -> list[str]:
    """workflow 傳給 semgrep_registry.py fetch 的規則集要跟 vibesec.yaml gates.g3_sast_iac.semgrep_rules 相同（#387）。
    workflows：{檔名: 解析後的 workflow}。以集合比對：semgrep 合併所有 --config 的規則，順序不影響結果；重複的項目
    另外報錯。沒有任何 workflow 呼叫 fetch → 報錯（不能靜默通過）。semgrep_rules 讀不到或不是清單 → 報錯。"""
    if not isinstance(rules, list) or not rules or not all(isinstance(r, str) for r in rules):
        return [f"vibesec.yaml gates.g3_sast_iac.semgrep_rules 不是非空的字串清單（得到 {rules!r}），無法比對 workflow 的規則集"]
    want, out, n = set(rules), [], 0
    for wf_name, wf in sorted(workflows.items()):
        for step, got in semgrep_fetch_rulesets(wf or {}):
            n += 1
            miss, extra = sorted(want - set(got)), sorted(set(got) - want)
            dup = sorted({r for r in got if got.count(r) > 1})
            if miss or extra or dup:
                out.append(f"{wf_name}「{step}」：semgrep_registry.py fetch 的規則集與 vibesec.yaml semgrep_rules 不一致"
                           f"（少：{miss or '無'}；多：{extra or '無'}；重複：{dup or '無'}）")
    if not n:
        out.append("沒有任何 workflow 呼叫 semgrep_registry.py fetch：無法確認 CI 的 semgrep 規則集與 semgrep_rules 一致")
    return out


# pr-gates 中不是閘門的 job，不要求依賴 G1：repo-validate 跑 PR 版的 validate 與測試；lockfile-check 在 permissions: {}、
# 不持有祕密的 job 以 --require-hashes 安裝 PR 的鎖定檔（#578）。兩者都刻意執行 PR head，與閘門順序無關。
# repo-validate-trusted 以 default branch 的 validate.py 驗 PR head 的資料，不執行、不安裝 PR 的程式（#508），也不是閘門
G1_ORDER_EXEMPT_JOBS = ("repo-validate", "repo-validate-trusted", "lockfile-check")


def g1_first(pr_gates: dict) -> list[str]:
    """pr-gates 的閘門 job 都要經由 needs 直接或間接依賴 g1-supply-chain（#387，落實 vibesec.yaml 的鎖定值 order: first）：
    惡意 postinstall 在安裝瞬間執行，G1 沒跑完就安裝相依的 job 等於繞過 G1。豁免清單以外、沒有依賴 G1 的 job → 報錯。"""
    jobs = (pr_gates or {}).get("jobs") or {}
    if "g1-supply-chain" not in jobs:
        return ["pr-gates.yml 沒有 g1-supply-chain job：無法確認 G1 最先執行"]
    def needs(name):
        n = (jobs.get(name) or {}).get("needs") or []
        return [n] if isinstance(n, str) else list(n)
    out = []
    for name in jobs:
        if name == "g1-supply-chain" or name in G1_ORDER_EXEMPT_JOBS:
            continue
        seen, stack = set(), [name]
        while stack:
            cur = stack.pop()
            for dep in needs(cur):
                if dep not in seen:
                    seen.add(dep); stack.append(dep)
        if "g1-supply-chain" not in seen:
            out.append(f"pr-gates.yml：job {name} 沒有經由 needs 依賴 g1-supply-chain（G1 必須最先執行；"
                       f"不是閘門的 job 要列在 G1_ORDER_EXEMPT_JOBS）")
    return out


def _semgrep_and_order_selftest() -> list[str]:
    fails = []
    rules = ["config/semgrep/vibesec-rules.yaml", "p/owasp-top-ten", "p/security-audit"]
    def fetch(*cfg, name="s"):
        return {"jobs": {"j": {"steps": [{"name": name, "run": "set +e\n# python3 x/semgrep_registry.py fetch p/old\n"
                 "CONFIGS=$(python3 -I _trusted/scripts/semgrep_registry.py fetch --out \"$RUNNER_TEMP/r\" \\\n"
                 "  --record reports/r.json \\\n  " + " ".join(cfg) + "); rc=$?\n"}]}}}
    same = fetch("_trusted/config/semgrep/vibesec-rules.yaml", "p/owasp-top-ten", "p/security-audit")
    for label, wfs, want_n in [
        ("規則集相同（含 _trusted/ 前綴、續行、註解行）", {"a.yml": same}, 0),
        ("順序不同不算漂移", {"a.yml": fetch("p/security-audit", "config/semgrep/vibesec-rules.yaml", "p/owasp-top-ten")}, 0),
        ("少一個規則集", {"a.yml": fetch("config/semgrep/vibesec-rules.yaml", "p/owasp-top-ten")}, 1),
        ("多一個規則集", {"a.yml": fetch(*rules, "p/xss")}, 1),
        ("重複的規則集（集合相同）", {"a.yml": fetch(*rules, "p/owasp-top-ten")}, 1),
        ("兩個 workflow 其中一個漂移", {"a.yml": same, "b.yml": fetch("p/owasp-top-ten")}, 1),
        ("沒有任何 fetch", {"a.yml": {"jobs": {"j": {"steps": [{"run": "semgrep scan"}]}}}}, 1),
    ]:
        got = semgrep_ruleset_drift(wfs, rules)
        if len(got) != want_n:
            fails.append(f"semgrep_ruleset_drift：{label} → 預期 {want_n} 則，得到 {got}")
    if not semgrep_ruleset_drift({"a.yml": same}, None):
        fails.append("semgrep_ruleset_drift：semgrep_rules 缺席應報錯")
    chain = lambda **extra: {"jobs": {"g1-supply-chain": {}, "g2-secrets": {"needs": "g1-supply-chain"},
                                      "g3-sast-iac": {"needs": "g2-secrets"}, "g3-iac": {"needs": ["g2-secrets"]},
                                      "g4-access-control": {"needs": "g3-sast-iac"}, "repo-validate": {},
                                      "summary": {"needs": ["g1-supply-chain", "g4-access-control"]}, **extra}}
    ok = chain()
    no3 = chain(); no3["jobs"]["g3-sast-iac"] = {}
    for label, wf, want_n in [
        ("間接依賴（G4→G3→G2→G1）", ok, 0),
        ("G3 拿掉 needs（G3 與依賴它的 G4 都報）", no3, 2),
        ("新增沒有 needs 的閘門 job", chain(**{"g7-new": {}}), 1),
        ("needs 指向不存在的 job", chain(**{"g7-new": {"needs": "nope"}}), 1),
        ("沒有 g1-supply-chain", {"jobs": {"g2-secrets": {}}}, 1),
    ]:
        got = g1_first(wf)
        if len(got) != want_n:
            fails.append(f"g1_first：{label} → 預期 {want_n} 則，得到 {got}")
    return fails


def _job_timeouts_selftest() -> list[str]:
    fails = []
    vb = {"gates": {"g1_supply_chain": {"timeout_seconds": 600}, "g2_secrets": {"timeout_seconds": 300},
                    "g3_sast_iac": {"timeout_seconds": 900}, "g4_access_control_review": {"timeout_seconds": 900},
                    "g5_dast_api": {"timeout_seconds": 1800}, "g6_ai_red_team": {"timeout_seconds": 1800}}}
    def wfs():
        pr = {"jobs": {"g1-supply-chain": {"timeout-minutes": 10}, "g2-secrets": {"timeout-minutes": 5},
                       "g3-sast-iac": {"timeout-minutes": 15}, "g3-iac": {"timeout-minutes": 15},
                       "g4-access-control": {"timeout-minutes": 15}, "repo-validate": {"timeout-minutes": 20},
                       "lockfile-check": {}, "summary": {}}}
        return {"pr-gates.yml": pr, "staging-blackbox.yml": {"jobs": {"blackbox": {"timeout-minutes": 60}, "notify": {}}},
                "nightly-full.yml": {"jobs": {"a": {"timeout-minutes": 15}, "b": {"timeout-minutes": 30}}}}
    def case(label, mutate, want_sub, vibesec=vb):
        w = wfs()
        mutate(w)
        got = job_timeouts(w, vibesec)
        if want_sub is None and got:
            fails.append(f"job_timeouts「{label}」應通過（得到 {got}）")
        elif want_sub is not None and not any(want_sub in m for m in got):
            fails.append(f"job_timeouts「{label}」應回報含「{want_sub}」的問題（得到 {got}）")
    case("值都相符", lambda w: None, None)
    case("g2-secrets 沒有 timeout-minutes", lambda w: w["pr-gates.yml"]["jobs"]["g2-secrets"].pop("timeout-minutes"), "g2-secrets")
    case("g2-secrets 是 6", lambda w: w["pr-gates.yml"]["jobs"]["g2-secrets"].update({"timeout-minutes": 6}), "應為 5")
    case("blackbox 只算一個閘門（30）", lambda w: w["staging-blackbox.yml"]["jobs"]["blackbox"].update({"timeout-minutes": 30}), "應為 60")
    case("新 job 沒有歸類", lambda w: w["pr-gates.yml"]["jobs"].update({"g9-new": {"timeout-minutes": 5}}), "g9-new")
    case("對應表的 job 被刪掉", lambda w: w["pr-gates.yml"]["jobs"].pop("g3-iac"), "g3-iac 不存在")
    case("nightly 有 job 沒設", lambda w: w["nightly-full.yml"]["jobs"]["b"].pop("timeout-minutes"), "job b")
    case("nightly 的值是 0", lambda w: w["nightly-full.yml"]["jobs"]["b"].update({"timeout-minutes": 0}), "job b")
    case("timeout-minutes 是字串", lambda w: w["pr-gates.yml"]["jobs"]["g1-supply-chain"].update({"timeout-minutes": "10"}), "應為 10")
    case("timeout_seconds 是字串", lambda w: None, "G2",
         vibesec={"gates": {**vb["gates"], "g2_secrets": {"timeout_seconds": "300"}}})
    case("timeout_seconds 缺席", lambda w: None, "G5",
         vibesec={"gates": {k: v for k, v in vb["gates"].items() if k != "g5_dast_api"}})
    case("沒有 nightly", lambda w: w.pop("nightly-full.yml"), "nightly-full.yml")
    case("不足一分鐘也進位", lambda w: w["pr-gates.yml"]["jobs"]["g2-secrets"].update({"timeout-minutes": 6}), None,
         vibesec={"gates": {**vb["gates"], "g2_secrets": {"timeout_seconds": 301}}})
    return fails


EVALS_JOB = "evals"
# evals job 的關鍵指令（整行比對；少了、被改寫或接上 `|| true` 都算沒有執行）
EVALS_REQUIRED_LINES = (
    'git -C _trusted archive HEAD | tar -x -C "$RUNNER_TEMP/ev/main"',
    'git archive HEAD | tar -x -C "$RUNNER_TEMP/ev/pr"',
    'cp _trusted/scripts/run_evals.py "$RUNNER_TEMP/ev/pr/scripts/run_evals.py"',
    'cp -R _trusted/evals/. "$RUNNER_TEMP/ev/pr/evals/"',
    'cd "$RUNNER_TEMP/ev/main" && python3 -X utf8 scripts/run_evals.py --no-network --no-target --json ../main.json --md /dev/null',
    'cd "$RUNNER_TEMP/ev/pr" && python3 -X utf8 scripts/run_evals.py --no-network --no-target --json ../pr.json --md /dev/null',
    'set -uo pipefail',
    'python3 -I _trusted/scripts/compare_evals.py --allow-new "$RUNNER_TEMP/ev/main.json" "$RUNNER_TEMP/ev/pr.json" | tee "$RUNNER_TEMP/ev/compare.txt"',
    'exit "$rc"',
)


def evals_job_wiring(pr_gates: dict) -> list[str]:
    """pr-gates 的評測 job（#512）：以 default branch 的 run_evals.py 與案例跑 PR head，並以 default branch 的
    compare_evals.py 和 main 逐案比對。這個 job 執行 PR 的程式，所以：permissions 是 {contents: read}、checkout 不保留
    憑證、不引用 secrets／github.token；job 與步驟沒有 if、沒有 continue-on-error；EVALS_REQUIRED_LINES 依序各出現一次。"""
    job = (pr_gates.get("jobs") or {}).get(EVALS_JOB)
    if not isinstance(job, dict):
        return [f"pr-gates.yml 沒有評測 job `{EVALS_JOB}`：PR 不跑評測，漏報／誤報要到 nightly 才會發現"]
    name, out = EVALS_JOB, []
    if job.get("permissions") != {"contents": "read"}:
        out.append(f"{name}：permissions 必須是 {{contents: read}}（得到 {job.get('permissions')!r}）")
    if "if" in job:
        out.append(f"{name}：job 有 if，可能被略過")
    if job.get("continue-on-error"):
        out.append(f"{name}：job 有 continue-on-error")
    if _CREDENTIAL_EXPR.search(str(job)):
        out.append(f"{name}：引用了 secrets 或 github.token")
    lines = []
    for st in job.get("steps") or []:
        label = f"{name}「{st.get('name') or st.get('uses') or '?'}」"
        if "if" in st:
            out.append(f"{label}有 if，可能被略過")
        if st.get("continue-on-error"):
            out.append(f"{label}有 continue-on-error")
        if str(st.get("uses") or "").startswith("actions/checkout@") and (st.get("with") or {}).get("persist-credentials") is not False:
            out.append(f"{label}沒有 persist-credentials: false")
        lines += [ln.strip() for ln in _code_lines(st).splitlines()]
    at = -1
    for want in EVALS_REQUIRED_LINES:
        if lines.count(want) != 1 or lines.index(want) <= at:
            out.append(f"{name}：缺少指令、重複或順序不對：{want}")
        else:
            at = lines.index(want)
    return out


def lockfile_check_wiring(pr_gates: dict) -> list[str]:
    """PR 改了雜湊鎖定檔時，PR 版要實際以 --require-hashes 裝一次（#578）：閘門 job 只安裝 default branch 的版本，雜湊不符
    或裝不起來的鎖定檔要到合併後才壞。pr-gates.yml 恰有一個 job 以 `python3 -I scripts/lockfile_check.py check` 執行檢查，而且：
      - job 的 permissions 是空的（{}）：安裝與冒煙測試執行的是 PR 指定的套件，不能拿到任何權限；
      - job 內（含 env、with、if）不引用 secrets 或 github.token；checkout 都是 persist-credentials: false；
      - job 沒有 if、job 與每個步驟都沒有 continue-on-error（失敗、略過都不能變成綠燈）；檢查步驟沒有 if；
      - 檢查步驟的每個呼叫都帶 --changed-files 或 --all；
      - 不用 vibesec-pip-install（那是把套件裝進 job 的 python；這裡只裝進暫存 venv）。"""
    jobs = pr_gates.get("jobs") or {}
    found = [(name, job) for name, job in jobs.items()
             if any(_runs_prefix(_code_lines(st), LOCKFILE_CHECK_CALL) for st in ((job or {}).get("steps") or []))]
    if len(found) != 1:
        return [f"pr-gates.yml 應恰有一個 job 以 `{LOCKFILE_CHECK_CALL}` 檢查 PR 版的鎖定檔（得到 {len(found)} 個）"]
    name, job = found[0]
    out = []
    if job.get("permissions") != {}:
        out.append(f"{name}：permissions 必須是 {{}}（得到 {job.get('permissions')!r}）：這個 job 執行 PR 指定的套件")
    if "if" in job:
        out.append(f"{name}：job 有 if，可能被略過（略過的檢查在 PR 上不是失敗）")
    if job.get("continue-on-error"):
        out.append(f"{name}：job 有 continue-on-error：鎖定檔裝不起來時檢查不會失敗")
    if _CREDENTIAL_EXPR.search(str(job)):
        out.append(f"{name}：引用了 secrets 或 github.token（這個 job 不得持有任何憑證）")
    for st in job.get("steps") or []:
        label = f"{name}「{st.get('name') or st.get('uses') or '?'}」"
        uses = str(st.get("uses") or "")
        if st.get("continue-on-error"):
            out.append(f"{label}有 continue-on-error：失敗不會讓檢查失敗")
        if uses.startswith("actions/checkout@") and (st.get("with") or {}).get("persist-credentials") is not False:
            out.append(f"{label}沒有 persist-credentials: false")
        if uses.startswith(PIP_INSTALL_ACTION):
            out.append(f"{label}用了 vibesec-pip-install：PR 版的鎖定檔只能裝進 lockfile_check.py 的暫存 venv")
        code = _code_lines(st)
        calls = [ln.strip() for ln in code.splitlines() if "lockfile_check.py" in ln]
        if not calls:
            continue
        if "if" in st:
            out.append(f"{label}有 if，可能被略過")
        lines = [ln.strip() for ln in code.splitlines()]
        fetch_at = next((i for i, ln in enumerate(lines) if ln == LOCKFILE_TRUSTED_FETCH), None)
        first_call = next(i for i, ln in enumerate(lines) if "lockfile_check.py" in ln and ln != LOCKFILE_TRUSTED_FETCH)
        if fetch_at is None or fetch_at > first_call:
            out.append(f"{label}執行前沒有先以 `{LOCKFILE_TRUSTED_FETCH}` 換成 default branch 的版本"
                       "：PR 同時改鎖定檔與 lockfile_check.py 就能讓檢查變綠（#596）")
        else:
            env = st.get("env") if isinstance(st.get("env"), dict) else {}
            if str(env.get("DEFAULT_BRANCH") or "").strip() != DEFAULT_BRANCH_EXPR:
                out.append(f"{label}的 env.DEFAULT_BRANCH 必須是 `{DEFAULT_BRANCH_EXPR}`（不是 PR 可控的 base 或 head）")
            if str(env.get("LOCKFILE_DRIVER") or "").strip() != LOCKFILE_DRIVER:
                out.append(f"{label}的 env.LOCKFILE_DRIVER 必須是 `{LOCKFILE_DRIVER}`（換成 default branch 版的必須是被執行的那支）")
        for ln in calls:
            if not ln.startswith(LOCKFILE_CHECK_CALL):
                out.append(f"{label}沒有以 `{LOCKFILE_CHECK_CALL}` 執行：{ln[:80]}")
            elif not re.search(r"(?<![\w-])--(?:changed-files|all)(?![\w-])", ln):
                out.append(f"{label}的呼叫沒有 --changed-files 或 --all：{ln[:80]}")
    return out


TRUSTED_VALIDATE_JOB = "repo-validate-trusted"
TRUSTED_VALIDATE_SCRIPT = "_trusted/scripts/validate.py"
NO_TARGET_CODE_ENV = "VIBESEC_VALIDATE_NO_TARGET_CODE"
# 受信任驗證 job 只能用 default branch（_trusted/）的鎖定安裝 action：PR head 的同名 composite action 是 PR 的程式
TRUSTED_PIP_INSTALL_ACTION = "./_trusted/.github/actions/vibesec-pip-install"
TRUSTED_REF_EXPR = ("${{ github.event.repository.default_branch && format('refs/heads/{0}', "
                    "github.event.repository.default_branch) || 'refs/heads/vibesec-default-branch-unknown' }}")
# 受信任驗證 job 裡會執行程式的其他指令：node 系列、以路徑執行的檔案（./x、scripts/x）、source／.
_OTHER_EXEC = re.compile(r"(?:^|[\s;&|(`])(?:node|npm|npx|pnpm|yarn|deno|bun|source|\.)(?=\s)"
                         r"|(?:^|[\s;&|(`])\.{0,2}/?(?:scripts|tests|\.github)/\S+\.(?:py|sh|js|mjs|cjs)\b(?!\S)"
                         r"|(?:^|[\s;&|(`])\./\S")


def _strip_heredocs(code: str) -> str:
    """去掉 here-document 的內容（<<'X' … X）：那是餵給 stdin 的資料（例如 python3 -I - 的程式），不是 shell 指令。"""
    out, end = [], None
    for ln in code.splitlines():
        if end is not None:
            if ln.strip() == end:
                end = None
            continue
        out.append(ln)
        if m := re.search(r"<<-?\s*(['\"]?)(\w+)\1", ln):
            end = m[2]
    return "\n".join(out)


def _python_target(args: list[str]) -> str | None:
    """python 直譯器後面的參數 → 執行的對象（腳本路徑、"-" 表示 stdin、"-m <mod>"、"-c"）；旗標沒有 -I 時回傳 "no -I"。"""
    rest, isolated = iter(args), False
    for arg in rest:
        if arg == "-":
            return "-" if isolated else "no -I"
        if arg.startswith("-c") or (arg.startswith("-") and not arg.startswith(("--", "-X", "-W")) and arg.endswith("m")):
            return ("-m" if arg.endswith("m") and not arg.startswith("-c") else "-c") if isolated else "no -I"
        if arg in ("-X", "-W"):
            next(rest, None)
        elif arg.startswith("-") and not arg.startswith(("--", "-X", "-W")):
            isolated = isolated or "I" in arg
        elif not arg.startswith("-"):
            return arg if isolated else "no -I"
    return None


def trusted_validate_wiring(pr_gates: dict) -> list[str]:
    """受信任驗證 job（repo-validate-trusted，#508）不執行 PR 的任何程式。以前 default branch 的 validate.py 與 PR 版在同一個
    job，PR 的程式先跑，可以改寫 _trusted/、$GITHUB_PATH 或 site-packages，只改 scripts/ 就讓受信任檢查失去意義。檢查：
      - job 存在，permissions 是 {contents: read}，job 沒有 if，job 與步驟都沒有 continue-on-error，不引用 secrets／github.token；
      - checkout 都是 persist-credentials: false；_trusted 的 checkout 取 default branch（與 vibesec-trusted 相同的運算式）；
      - 本地 action（uses: ./…）只能是 _trusted/ 的 vibesec-pip-install（PR head 的同名 composite action 是 PR 的程式）；
      - 其他 job 不得設定 VIBESEC_VALIDATE_NO_TARGET_CODE（PR 版 validate 帶上它就不跑 selftest 與 tests/）；
      - run 裡每個 python 呼叫都帶 -I，執行的只能是 _trusted/ 的腳本或 stdin（-）；不執行 node／npm、./x、scripts/x 這類 PR 的檔案；
      - 有一步以 -I 執行 _trusted/scripts/validate.py，且 env 設 VIBESEC_VALIDATE_NO_TARGET_CODE: "1"（不跑受驗樹的 selftest）。
    here-document 的內容是餵給 python3 -I - 的程式，不當成 shell 指令檢查。"""
    job = (pr_gates.get("jobs") or {}).get(TRUSTED_VALIDATE_JOB)
    if not isinstance(job, dict):
        return [f"pr-gates.yml 沒有受信任驗證 job `{TRUSTED_VALIDATE_JOB}`：default branch 的 validate.py 不得與 PR 的程式同一個 job"]
    name, out = TRUSTED_VALIDATE_JOB, []
    if job.get("permissions") != {"contents": "read"}:
        out.append(f"{name}：permissions 必須是 {{contents: read}}（得到 {job.get('permissions')!r}）")
    if "if" in job:
        out.append(f"{name}：job 有 if，可能被略過（略過的檢查在 PR 上不是失敗）")
    if job.get("continue-on-error"):
        out.append(f"{name}：job 有 continue-on-error：受信任檢查失敗不會讓檢查失敗")
    if _CREDENTIAL_EXPR.search(str(job)):
        out.append(f"{name}：引用了 secrets 或 github.token")
    out += [f"{other}：設定了 {NO_TARGET_CODE_ENV}（只有 {name} 可以；PR 版 validate 帶上它就不跑 selftest 與 tests/）"
            for other, j in (pr_gates.get("jobs") or {}).items() if other != name and NO_TARGET_CODE_ENV in str(j)]
    validate_ok = False
    for st in job.get("steps") or []:
        label = f"{name}「{st.get('name') or st.get('uses') or '?'}」"
        uses = str(st.get("uses") or "")
        if st.get("continue-on-error"):
            out.append(f"{label}有 continue-on-error：失敗不會讓檢查失敗")
        with_ = st.get("with") if isinstance(st.get("with"), dict) else {}
        if uses.startswith("actions/checkout@") and with_.get("persist-credentials") is not False:
            out.append(f"{label}沒有 persist-credentials: false")
        if (uses.startswith("actions/checkout@") and str(with_.get("path") or "").strip("/") == "_trusted"
                and str(with_.get("ref") or "").strip() != TRUSTED_REF_EXPR):
            out.append(f"{label}的 ref 不是 default branch（與 .github/actions/vibesec-trusted 相同的運算式）")
        if uses.startswith("./") and uses != TRUSTED_PIP_INSTALL_ACTION:
            out.append(f"{label}使用工作區的 action `{uses}`：只允許 {TRUSTED_PIP_INSTALL_ACTION}")
        code = _strip_heredocs(_code_lines(st))
        for i in untrusted_script_runs(code):
            out.append(f"{label}執行 PR 的 scripts/：{code.splitlines()[i - 1].strip()[:80]}")
        for ln in code.splitlines():
            bare = ln.split(" #", 1)[0]
            if _OTHER_EXEC.search(bare):
                out.append(f"{label}執行工作區的程式（node／./x／scripts/x）：{ln.strip()[:80]}")
            for m in _PYTHON_CMD.finditer(bare):
                tgt = _python_target(bare[m.end():].split())
                if tgt == "no -I":
                    out.append(f"{label}的 python 沒有帶 -I：{ln.strip()[:80]}")
                elif tgt is not None and tgt != "-" and not tgt.startswith("_trusted/"):
                    out.append(f"{label}的 python 執行的不是 _trusted/ 的腳本或 stdin（{tgt}）：{ln.strip()[:80]}")
                elif tgt == TRUSTED_VALIDATE_SCRIPT:
                    env = st.get("env") if isinstance(st.get("env"), dict) else {}
                    if str(env.get(NO_TARGET_CODE_ENV)) != "1":
                        out.append(f"{label}的 env 沒有 {NO_TARGET_CODE_ENV}: \"1\"：validate.py 會執行受驗樹的 selftest 與 tests/")
                    else:
                        validate_ok = True
    if not validate_ok and not any(TRUSTED_VALIDATE_SCRIPT in m for m in out):
        out.append(f"{name}：沒有以 python3 -I 執行 {TRUSTED_VALIDATE_SCRIPT}（並設 {NO_TARGET_CODE_ENV}: \"1\"）的步驟")
    return out


SEMGREP_BASELINE_ENVS = ("SEMGREP_BASELINE_COMMIT", "SEMGREP_BASELINE_REF")


def _baseline_env_keys(env) -> list[str]:
    """env 區塊（workflow／job／step）裡設定 semgrep baseline 的鍵；env 不是 dict（例如以運算式整組給）→ 沒有。"""
    return sorted(k for k in env if k in SEMGREP_BASELINE_ENVS) if isinstance(env, dict) else []


def semgrep_baseline_env(wf: dict) -> list[str]:
    """semgrep 的 baseline 不得以環境變數設定（#480）：semgrep 1.179 的 --baseline-commit 會讀 SEMGREP_BASELINE_COMMIT、
    SEMGREP_BASELINE_REF（cli/src/semgrep/commands/scan.py:130-131 的 scan_options；semgrep ci 經 ci.py:45、164 套用）。在 env 寫 `origin/${{ github.base_ref }}` 時，
    workflow_dispatch 沒有 base_ref，值變成 `origin/`，semgrep 的 BaselineHandler 失敗、G3 incomplete。
    baseline 只能由 run 內有保護的 --baseline-commit 傳入。檢查 workflow／job／step 的 env，以及 run 的程式碼
    （行內設定、export、寫進 $GITHUB_ENV）；註解行不算。"""
    out = []
    names = re.compile(rf"\b({'|'.join(SEMGREP_BASELINE_ENVS)})\b")
    for k in _baseline_env_keys(wf.get("env")):
        out.append(f"workflow 層級的 env 設了 {k}")
    for jname, job in (wf.get("jobs") or {}).items():
        for k in _baseline_env_keys((job or {}).get("env")):
            out.append(f"{jname}：job 層級的 env 設了 {k}")
        for st in ((job or {}).get("steps") or []):
            label = f"{jname}「{st.get('name', '?')}」"
            for k in _baseline_env_keys(st.get("env")):
                out.append(f"{label}的 env 設了 {k}")
            for k in sorted(set(names.findall(_code_lines(st)))):
                out.append(f"{label}的 run 提到了 {k}")
    return [f"{m}：semgrep 會把它當成 --baseline-commit，沒有 base_ref 時會失敗；baseline 只能經 run 內有保護的 --baseline-commit 傳入"
            for m in out]


SEMGREP_RUN = re.compile(r"\bsemgrep\s+(?:ci|scan)\b")
SARIF_REDACT = "sarif_redact.py"


def _expand_var(value: str, before: list[str]) -> str:
    """value 若整個是 $NAME／${NAME}，換成 before 中最後一次 `NAME=…` 的值（去引號）；否則原樣。只展開一層。"""
    m = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", value)
    if not m:
        return value
    vals = [ln.split("=", 1)[1].strip().strip('"') for ln in before if re.match(rf"\s*(?:export\s+)?{m.group(1)}=", ln)]
    return vals[-1] if vals else value


def semgrep_sarif_redaction(wf: dict) -> list[str]:
    """semgrep 的原始 SARIF 不得直接上傳（AGENTS.md 規則 7，#564）：region.snippet 帶比對到的原文（實測含完整金鑰）。
    每個執行 `semgrep ci|scan` 的步驟：--output 必須寫在 $RUNNER_TEMP（工作區之外：上傳 reports/ 的 artifact、
    upload-sarif 都拿不到），同一步驟之後要以 sarif_redact.py --in <同一個路徑> --out <報告路徑> 改寫；
    --out 不得與 --in 相同。註解行不算。semgrep 沒有 --output 也回報（輸出位置無法確認）。"""
    out = []
    for jname, job in (wf.get("jobs") or {}).items():
        for st in ((job or {}).get("steps") or []):
            code = _code_lines(st)
            lines = code.splitlines()
            idx = [i for i, ln in enumerate(lines) if SEMGREP_RUN.search(ln)]
            if not idx:
                continue
            label = f"{jname}「{st.get('name', '?')}」"
            for i in idx:
                raw = _flag_value_on_line(lines[i], "semgrep", "--output")
                if raw is None:
                    out.append(f"{label}：semgrep 沒有 --output，原始 SARIF 的位置無法確認")
                    continue
                where = _expand_var(raw, lines[:i])
                if not where.startswith(("$RUNNER_TEMP/", "${RUNNER_TEMP}/")):
                    out.append(f"{label}：semgrep 的 --output（{raw}）不在 $RUNNER_TEMP：原始 SARIF 帶 snippet 原文，不得放在會上傳的位置")
                    continue
                later = "\n".join(ln for ln in lines[i + 1:] if SARIF_REDACT in ln)
                src = _flag_value_on_line(later, SARIF_REDACT, "--in")
                dst = _flag_value_on_line(later, SARIF_REDACT, "--out")
                if src != raw or not dst:
                    out.append(f"{label}：semgrep 之後沒有以 {SARIF_REDACT} --in {raw} --out <報告路徑> 改寫原始 SARIF")
                elif dst == src:
                    out.append(f"{label}：{SARIF_REDACT} 的 --out 與 --in 相同（原始 SARIF 不得留在要上傳的位置）")
    return out


GITLEAKS_GIT_RUN = re.compile(r"gitleaks[\"']?\s+git(?=\s|$)")
GITLEAKS_LOG_OPTS = ("--text", "--diff-merges=remerge")
_LOG_OPTS_ARG = re.compile(r"(?<![\w-])--log-opts(?:=|\s+)(\"[^\"]*\"|'[^']*'|\S+)")


def _log_opts_problems(command: str) -> list[str]:
    """一段 gitleaks git 指令（已接起續行）的 --log-opts 缺哪些必要參數；沒有 --log-opts 也算缺。"""
    m = _LOG_OPTS_ARG.search(command)
    if not m:
        return ["沒有 --log-opts（gitleaks 預設的 git log 不印 merge commit 的差異）"]
    tokens = m.group(1).strip("\"'").split()
    missing = [o for o in GITLEAKS_LOG_OPTS if o not in tokens]
    return [f"--log-opts 少了 {'、'.join(missing)}"] if missing else []


def gitleaks_log_opts(wf: dict) -> list[str]:
    """每個執行 `gitleaks git` 的步驟，--log-opts 都要帶 --text 與 --diff-merges=remerge（#548）。
    --text：.gitattributes 設 binary／-diff 時 git log -p 只印 Binary files differ；--diff-merges=remerge：git log -p
    預設不印 merge commit 的差異，只出現在 merge commit 的內容（evil merge）gitleaks 看不到（實測 8.28.0 為 0 筆）。
    remerge 而不是 first-parent／-m：乾淨的 merge 沒有差異，不會以 merge commit 的 ID 重複回報同一筆（指紋會換）。
    註解行不算；以反斜線續行的指令先接起來。"""
    out = []
    for jname, job in (wf.get("jobs") or {}).items():
        for st in ((job or {}).get("steps") or []):
            for ln in _code_lines(st).splitlines():
                if GITLEAKS_GIT_RUN.search(ln):
                    out += [f"{jname}「{st.get('name', '?')}」：gitleaks git 的 {m}" for m in _log_opts_problems(ln)]
    return out


# 行內抑制註解：checkov／trivy 一定採信、也沒有關閉選項 → 掃描前改寫成無效字串（#507）。bridgecrew:skip 是 checkov 的
# 舊名（3.4.11 實測仍採信）、tfsec:ignore 是 trivy 為了相容 tfsec 保留的寫法（#548）。清單只在這裡；兩個 workflow 的
# 改寫步驟由 inline_suppression_wiring 核對，g3_sast.py 對外部專案的提示也由 validate 核對與這份一致
INLINE_SUPPRESSION_MARKERS = ("checkov:skip", "bridgecrew:skip", "trivy:ignore", "tfsec:ignore")
INLINE_SUPPRESSION_STEPS = {
    "pr-gates.yml": ("g3-iac", "停用受測方的行內抑制註解（checkov:skip／trivy:ignore 等）"),
    "nightly-full.yml": ("g3-iac-full", "停用行內抑制註解（checkov:skip／trivy:ignore 等）"),
}
_GIT_GREP_PATTERN = re.compile(r"\bgit\s+grep\s+(?:-\w+\s+)*'([^']*)'")
_SED_SCRIPT = re.compile(r"\bsed\s+(?:-[\w-]+\s+)*'([^']*)'")
_SED_SUB = re.compile(r"s/([^/]*)/([^/]*)/g")


def inline_suppression_wiring(wf: dict, job: str, name: str) -> list[str]:
    """改寫行內抑制註解的步驟（#507、#548）：每個 `git grep -E '<樣式>'`（改寫前找檔、改寫後再確認，至少兩個）的樣式
    都要含 INLINE_SUPPRESSION_MARKERS 的每一個；sed 要把每一個標記換成不含冒號的字串（改寫後不再是標記）。
    找不到步驟、git grep 少於兩個或沒有 sed → 回報（無法確認，不是通過）。註解行不算。"""
    steps = [st for st in ((((wf.get("jobs") or {}).get(job) or {}).get("steps")) or []) if st.get("name") == name]
    if len(steps) != 1:
        return [f"{job} 應恰有一個「{name}」步驟（得到 {len(steps)} 個）"]
    code = _code_lines(steps[0])
    out = []
    greps = _GIT_GREP_PATTERN.findall(code)
    if len(greps) < 2:
        out.append(f"「{name}」應有改寫前、改寫後各一個 git grep -E '<樣式>'（得到 {len(greps)} 個）")
    for pat in greps:
        missing = [m for m in INLINE_SUPPRESSION_MARKERS if m not in pat.split("|")]
        if missing:
            out.append(f"「{name}」的 git grep 樣式（{pat}）少了 {'、'.join(missing)}")
    seds = _SED_SCRIPT.findall(code)
    if not seds:
        out.append(f"「{name}」沒有 sed 改寫")
    subs = {src: dst for script in seds for src, dst in _SED_SUB.findall(script)}
    for m in INLINE_SUPPRESSION_MARKERS:
        if m not in subs:
            out.append(f"「{name}」的 sed 沒有改寫 {m}")
        elif ":" in subs[m]:
            out.append(f"「{name}」的 sed 把 {m} 換成 {subs[m]}：改寫後的字串不得含冒號（仍可能是抑制標記）")
    return out


_G3_INLINE = re.compile(r'^INLINE_SUPPRESSIONS\s*=\s*r?"([^"]*)"', re.M)


def g3_inline_marker_drift(g3_sast_src: str) -> list[str]:
    """scripts/g3_sast.py 的 INLINE_SUPPRESSIONS（對外部專案列出行內抑制註解）要涵蓋 INLINE_SUPPRESSION_MARKERS 的每一個，
    也不得多出清單外的標記（清單只有一份，#548）。各項可帶結尾的 =（checkov:skip=）。找不到常數 → 回報。"""
    m = _G3_INLINE.search(g3_sast_src)
    if not m:
        return ["scripts/g3_sast.py 找不到 INLINE_SUPPRESSIONS：無法核對行內抑制標記"]
    have = {alt.rstrip("=") for alt in m.group(1).split("|")}
    out = [f"scripts/g3_sast.py 的 INLINE_SUPPRESSIONS 少了 {x}" for x in INLINE_SUPPRESSION_MARKERS if x not in have]
    out += [f"scripts/g3_sast.py 的 INLINE_SUPPRESSIONS 有清單外的 {x}（先加進 ci_invariants.INLINE_SUPPRESSION_MARKERS）"
            for x in sorted(have - set(INLINE_SUPPRESSION_MARKERS))]
    return out


_ANCHORED_DIR = re.compile(r"^\(\^\|/\)(?:[A-Za-z0-9_-]|\\\.)+\(/\|\$\)$")


def checkov_skip_paths(cfg: dict) -> list[str]:
    """config/checkov/.checkov.yaml 的 skip-path 每一項都要是錨定的完整目錄名 (^|/)名稱(/|$)（. 要跳脫）：checkov 拿它做
    regex 子字串搜尋，寫成 dist 會連 distribution/ 一起跳過（3.4.11 實測，#548）。不是清單 → 回報。"""
    paths = cfg.get("skip-path", [])
    if not isinstance(paths, list):
        return [f"skip-path 應是清單（得到 {type(paths).__name__}）"]
    return [f"skip-path 的 {p!r} 不是錨定的完整目錄名（寫成 '(^|/)名稱(/|$)'，. 要寫成 \\.）"
            for p in paths if not (isinstance(p, str) and _ANCHORED_DIR.match(p))]


SETUP_NODE_ACTION = "actions/setup-node@"
# 指令位置：行首或 ; & | ( $( 之後，可帶 if／then／!／timeout N 等前置字與 VAR=… 前綴（echo node 不算）
_NODE_CMD = re.compile(r"(?:^|[;&|(]|\$\()\s*(?:(?:if|then|else|do|!|time|exec|timeout\s+\S+)\s+)*"
                       r"(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(node|npx|npm)(?=\s|$)")
_SHA_PIN = re.compile(r"@[0-9a-f]{40}$")
_EXACT_VERSION = re.compile(r"^\d+\.\d+\.\d+$")


def node_runtime_pinned(wf: dict) -> list[str]:
    """執行 node／npx／npm 的 job，第一個這種步驟之前要有 actions/setup-node@<40 碼 SHA>，node-version 寫成完整版本號
    （x.y.z）、package-manager-cache: false（#613）：runner image 內建的 Node 隨 image 更新漂移，可能落後安全更新；
    快取跨 PR 共用。指令位置的 node／npx／npm 才算（見 _NODE_CMD），註解行不算。"""
    out = []
    for jname, job in (wf.get("jobs") or {}).items():
        setup_ok, problems = False, []
        for st in ((job or {}).get("steps") or []):
            uses = str(st.get("uses") or "")
            if uses.startswith(SETUP_NODE_ACTION):
                w = st.get("with") or {}
                ver = str(w.get("node-version", ""))
                problems = []
                if not _SHA_PIN.search(uses):
                    problems.append(f"{uses} 沒有釘到 40 碼 commit SHA")
                if not _EXACT_VERSION.match(ver):
                    problems.append(f"node-version（{ver or '未設定'}）不是完整版本號 x.y.z")
                if w.get("package-manager-cache") is not False:
                    problems.append("沒有設 package-manager-cache: false")
                setup_ok = not problems
                continue
            m = next((m for ln in _code_lines(st).splitlines() for m in [_NODE_CMD.search(ln)] if m), None)
            if m:
                where = f"{jname}「{st.get('name', '?')}」執行 {m.group(1)}"
                if problems:
                    out += [f"{where}，但之前的 setup-node：{x}" for x in problems]
                elif not setup_ok:
                    out.append(f"{where}，之前沒有 {SETUP_NODE_ACTION}<SHA> 釘選 Node.js 版本（會用 runner image 內建的）")
                break   # 每個 job 只看第一個執行 Node 的步驟
    return out


def local_gitleaks_flag_drift(pr_gates: dict, workflow_md: str) -> list[str]:
    """workflow.md「本機 gitleaks」步驟（中英兩段）的指令與 PR CI 的 G2（pr-gates.yml 的 id: gitleaks）都必須帶三個掃描旗標
    （--config、--gitleaks-ignore-path、--ignore-gitleaks-allow）。以前本機步驟沒帶 config/gitleaks.toml，本機 no leaks found、
    CI 的 G2 卻 fail（#366，PR #360）。只比旗標、不比路徑：CI 的設定是 _trusted/config/gitleaks.toml，.gitleaksignore 由受信任
    action 換成 default branch 的版本；本機兩者都取自 /tmp/wt-main。
    CI 少帶其中任何一個也回報（等於放寬 G2）。本機步驟只比對該項內的 ```bash 程式碼區塊（說明文字提到旗標不算）；
    範圍是從該項到下一個編號項目為止。找不到 CI step、該步驟或程式碼區塊 → 回報（無法比對，不是通過）。"""
    runs = [str(st.get("run") or "") for job in (pr_gates.get("jobs") or {}).values()
            for st in ((job or {}).get("steps") or []) if st.get("id") == "gitleaks"]
    if len(runs) != 1:
        return [f"pr-gates.yml 應恰有一個 id: gitleaks 的步驟（得到 {len(runs)} 個），無法比對本機 gitleaks 的旗標"]
    out = [f"pr-gates.yml 的 gitleaks 步驟少了掃描旗標 {f}（G2 不得少於這三個旗標）"
           for f in GITLEAKS_SCAN_FLAGS if not _has_flag(runs[0], f)]
    lines = workflow_md.splitlines()
    for head in LOCAL_GITLEAKS_STEPS:
        starts = [i for i, ln in enumerate(lines) if _NUMBERED_ITEM.match(ln) and head in ln]
        if len(starts) != 1:
            out.append(f"docs/agents/workflow.md 應恰有一個「{head}」步驟（得到 {len(starts)} 個）")
            continue
        end = next((j for j in range(starts[0] + 1, len(lines)) if _NUMBERED_ITEM.match(lines[j])), len(lines))
        code, inside = [], False
        for ln in lines[starts[0] + 1:end]:
            if ln.strip().startswith("```"):
                inside = not inside
                continue
            if inside:
                code.append(ln)
        command = "\n".join(code)
        if not command.strip():
            out.append(f"docs/agents/workflow.md「{head}」步驟沒有 ```bash 程式碼區塊，無法比對旗標")
            continue
        missing = [f for f in GITLEAKS_SCAN_FLAGS if not _has_flag(command, f)]
        if missing:
            out.append(f"docs/agents/workflow.md「{head}」的指令少了 PR CI G2 用到的旗標：{'、'.join(missing)}")
        out += [f"docs/agents/workflow.md「{head}」的 gitleaks {m}（#548）"
                for m in _log_opts_problems(re.sub(r"\\\n\s*", " ", command))]
    return out


BASE_CHANGED_EVENTS = ("opened", "synchronize", "reopened", "edited")


def _on(wf: dict) -> dict:
    """workflow 的 on：PyYAML 把裸的 on 讀成 True。"""
    on = wf.get("on", wf.get(True))
    return on if isinstance(on, dict) else {}


def pr_gates_triggers(pr_gates: dict) -> list[str]:
    """pr-gates 只由 pull_request 觸發（#547）：手動觸發（workflow_dispatch）沒有 base，G1／G2 只看最後一個 commit、
    人工裁決檢查整步略過，產生的同名 check 卻掛在同一個 head SHA 上，可以蓋掉 PR 觸發那次較嚴的結果。
    push、schedule 等其他觸發同理（沒有 PR 的 base 與 review）。on 不是 mapping（例如 `on: [pull_request, workflow_dispatch]`）
    也回報：無法確認觸發清單。"""
    on = pr_gates.get("on", pr_gates.get(True))
    if not isinstance(on, dict):
        return [f"on 應是只有 pull_request 的 mapping（得到 {type(on).__name__}：{on!r}），無法確認沒有其他觸發"]
    extra = sorted(str(k) for k in on if k != "pull_request")
    out = [f"不得有 pull_request 以外的觸發：{', '.join(extra)}（沒有 base 的執行會產生同名 check，蓋掉 PR 的結果）"] if extra else []
    if "pull_request" not in on:
        out.append("缺 pull_request 觸發")
    return out


def approval_permission_wiring(wf: dict) -> list[str]:
    """讀 PR review 的 github-script（以 listReviews 取清單）都要以權限 API 核對核准者（#547、#604）：
    author_association 的 COLLABORATOR／MEMBER 不保證有寫入權，公開 repo 上任何帳號都能 approve。
    沒有 getCollaboratorPermissionLevel 的步驟就是只看 author_association（或什麼都不看）。"""
    out = []
    for jid, job in ((wf or {}).get("jobs") or {}).items():
        for st in (job or {}).get("steps") or []:
            script = str(((st or {}).get("with") or {}).get("script") or "")
            if "listReviews" in script and not re.search(r"\bgithub\.rest\.repos\.getCollaboratorPermissionLevel\s*\(", script):
                out.append(f"job {jid} 的「{st.get('name') or st.get('id') or '（無名步驟）'}」讀 review 卻沒有以 "
                           f"getCollaboratorPermissionLevel 核對核准者的寫入權")
    return out


RULING_TRUST_CALL = re.compile(r"\bpython3\s+-I\s+_trusted/scripts/ruling\.py\s+trust\b(?!\s+--help)")
RULING_TRUST_FLAGS = ("--base", "--head", "--pr-author", "--reviews", "--commits")


G4_RERUN_STATIC_CALL = re.compile(r"\bpython3\s+-I\s+_trusted/scripts/g4_static\.py\b")
G4_RERUN_GATE_CALL = re.compile(r"\bpython3\s+-I\s+_trusted/scripts/g4_review\.py\s+gate\b")
G4_RERUN_GATE_FLAGS = ("--static", "--head", "--base", "--pr-author", "--approvers", "--commits")


def g4_review_rerun_wiring(rerun_wf: dict | None) -> list[str]:
    """PR review 後重判 G4（#363）：g4-review-rerun.yml 監聽 pull_request_review（submitted 與 dismissed），
    不得使用 pull_request_target；以受信任樹（./_trusted/.github/actions/vibesec-trusted）執行 python3 -I _trusted/scripts/g4_static.py
    與 python3 -I _trusted/scripts/g4_review.py gate（帶齊 --static／--head／--base／--pr-author／--approvers／--commits）。"""
    if rerun_wf is None:
        return ["g4-review-rerun.yml 不存在：approve／dismiss 後 G4 不會重新判定（#363）"]
    out = []
    on = _on(rerun_wf)
    if "pull_request_target" in on:
        out.append("g4-review-rerun.yml 不得使用 pull_request_target")
    prr = on.get("pull_request_review")
    types = (prr or {}).get("types") if isinstance(prr, dict) else None
    if not isinstance(types, list):
        out.append("g4-review-rerun.yml 的 pull_request_review 必須明確列出 types（submitted、dismissed）")
    else:
        missing = [t for t in ("submitted", "dismissed") if t not in types]
        if missing:
            out.append(f"g4-review-rerun.yml 的 pull_request_review.types 少了 {'、'.join(missing)}")
    jobs = (rerun_wf or {}).get("jobs") or {}
    steps = [st for job in jobs.values() for st in ((job or {}).get("steps") or []) if isinstance(st, dict)]
    if not any(str(st.get("uses") or "").strip() == "./_trusted/.github/actions/vibesec-trusted" for st in steps):
        out.append("g4-review-rerun.yml 缺少 ./_trusted/.github/actions/vibesec-trusted（判定程式須取自 default branch，ADR 0002）")
    if not any(G4_RERUN_STATIC_CALL.search(_code_lines(st)) for st in steps):
        out.append("g4-review-rerun.yml 缺少以 python3 -I _trusted/scripts/g4_static.py 執行 G4 靜態檢查的步驟")
    gate_steps = [st for st in steps if G4_RERUN_GATE_CALL.search(_code_lines(st))]
    if not gate_steps:
        out.append("g4-review-rerun.yml 缺少以 python3 -I _trusted/scripts/g4_review.py gate 重判 G4 的步驟")
    for st in gate_steps:
        code = re.sub(r"\\\n\s*", " ", _code_lines(st))
        missing = [f for f in G4_RERUN_GATE_FLAGS if not re.search(rf"(?<!\S){re.escape(f)}\s+\S", code)]
        if missing:
            out.append(f"g4-review-rerun.yml 呼叫 g4_review.py gate 缺 {'、'.join(missing)}")
    return out


def ruling_trust_wiring(review_trust: dict) -> list[str]:
    """人工裁決的身分驗證（#362）：review-record-trust.yml 監聽 pull_request 與 pull_request_review（approve、dismiss 後
    重新判定），有一個步驟以 python3 -I _trusted/scripts/ruling.py trust 檢查本 PR 新增或修改的裁決，帶齊
    --base／--head／--pr-author／--reviews／--commits，且不 continue-on-error（失敗要讓 check 轉紅）。"""
    out = []
    on = _on(review_trust)
    for t in ("pull_request", "pull_request_review"):
        if t not in on:
            out.append(f"缺 {t} 觸發（approve、dismiss 後要重新判定裁決）")
    calls = [(jid, st) for jid, job in ((review_trust or {}).get("jobs") or {}).items()
             for st in ((job or {}).get("steps") or []) if isinstance(st, dict) and RULING_TRUST_CALL.search(_code_lines(st))]
    if not calls:
        out.append("沒有以 python3 -I _trusted/scripts/ruling.py trust 檢查人工裁決的步驟（裁決者身分要以受信任樹判定）")
    for jid, st in calls:
        where = f"job {jid} 的「{st.get('name') or '（無名步驟）'}」"
        line = next(ln for ln in _code_lines(st).splitlines() if RULING_TRUST_CALL.search(ln))
        missing = [f for f in RULING_TRUST_FLAGS if not re.search(rf"(?<!\S){re.escape(f)}\s+\S", line)]
        if missing:
            out.append(f"{where} 呼叫 ruling.py trust 時缺 {'、'.join(missing)}")
        if st.get("continue-on-error") not in (None, False):
            out.append(f"{where} 不得 continue-on-error（裁決不可信時 check 要失敗）")
    return out


def inline_ruling_checks(wf: dict) -> list[str]:
    """裁決者的身分只由受信任樹的 ruling.py trust 判定（#362）：workflow 步驟（run 或 github-script）出現 decided_by，
    就是在 workflow 裡 inline 判定（以前 pr-gates 的 inline 步驟只比對 handle 不等於 PR 作者，handle 是自填的）；
    執行受驗樹的 scripts/ruling.py trust，或不帶 -I（工作目錄是受驗樹，同名模組會先載入），判定程式就由 PR 決定。"""
    out = []
    for jid, job in ((wf or {}).get("jobs") or {}).items():
        for st in (job or {}).get("steps") or []:
            if not isinstance(st, dict):
                continue
            where = f"job {jid} 的「{st.get('name') or st.get('id') or '（無名步驟）'}」"
            code = _code_lines(st) + "\n" + "\n".join(
                ln for ln in str(((st.get("with") or {}).get("script")) or "").splitlines() if not ln.lstrip().startswith("//"))
            if "decided_by" in code:
                out.append(f"{where} 在 workflow 內判定 decided_by（裁決者身分只經 _trusted/scripts/ruling.py trust）")
            for m in re.finditer(r"(?P<cmd>\S*python3?\S*(?:\s+-\S+)*)\s+(?P<path>\S*ruling\.py)\s+trust\b", code):
                if m.group("path") != "_trusted/scripts/ruling.py":
                    out.append(f"{where} 執行 {m.group('path')} trust（只能用受信任樹的 _trusted/scripts/ruling.py）")
                elif not re.search(r"(?<!\S)-I(?!\S)", m.group("cmd")):
                    out.append(f"{where} 執行 ruling.py trust 沒有 -I（工作目錄是受驗樹，同名模組會先載入）")
    return out


def attestation_ref_problems(doc: dict) -> list[str]:
    """只採信明列的完整條件，避免額外的 OR 分支使簽章不限來源（#702）。"""
    allowed = {
        "always() && github.ref == 'refs/heads/main'",
        "success() && (github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/'))",
    }
    problems = []
    for name, job in (doc.get("jobs") or {}).items():
        permissions = job.get("permissions", doc.get("permissions"))
        if permissions == "write-all" or (isinstance(permissions, dict) and permissions.get("attestations") == "write"):
            if str(job.get("if", "")).strip() not in allowed:
                problems.append(f"{name}：attestations: write 必須限制為 main 或 tag")
    return problems


def release_evidence_wiring(doc: dict) -> list[str]:
    """收集證據前清空報告，判定與簽章只依據受信任樹（#702）。"""
    problems = []
    for name in ("collect-evidence", "attest-evidence"):
        steps = (doc.get("jobs", {}).get(name) or {}).get("steps", [])
        trusted = False
        clean = name == "attest-evidence"
        checked = False
        for step in steps:
            uses = str(step.get("uses", ""))
            opts = step.get("with") or {}
            unconditional = "if" not in step and not step.get("continue-on-error")
            if uses.startswith("actions/checkout@"):
                trusted = (unconditional and opts.get("path") == "_trusted" and opts.get("ref") == TRUSTED_REF_EXPR
                           and opts.get("persist-credentials") is False)
                if not trusted and name == "collect-evidence":
                    clean = False
            code = _code_lines(step)
            if step.get("id") == "clean":
                clean = unconditional and code.strip() == "rm -rf -- reports _trusted\nmkdir reports"
            if step.get("id") == "evidence" and name == "collect-evidence":
                checked = (clean and trusted and unconditional and
                           _runs_prefix(code, "python3 -I _trusted/scripts/cra_evidence.py ") and
                           "_trusted/schemas/cra-evidence.schema.json" in code and
                           "python3 -I _trusted/scripts/g1_sbom.py --target ." in code)
            if step.get("id") == "artifacts" and name == "attest-evidence":
                checked = trusted and _runs_prefix(code, ARTIFACT_GUARD_TRUSTED + " plan ")
        if not checked:
            problems.append(f"{name}：發布證據缺少清理或未使用受信任樹")
    return problems


def unpinned_containers(doc: dict) -> list[str]:
    """job 的 container 與 services 映像沒有釘 sha256 digest 的（#330）：tag（例如 semgrep/semgrep:1.187.0）可以被移動，
    上游換掉映像就在 CI 裡執行。寫成 image@sha256:<64 hex>（可以保留 tag 方便閱讀：repo:tag@sha256:…）。"""
    out = []
    for jid, job in ((doc or {}).get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        imgs = []
        c = job.get("container")
        if c is not None:
            imgs.append(("container", c.get("image") if isinstance(c, dict) else c))
        for sid, svc in (job.get("services") or {}).items() if isinstance(job.get("services"), dict) else []:
            imgs.append((f"services.{sid}", svc.get("image") if isinstance(svc, dict) else svc))
        # 只接受目前 workflow 用到的 docker run 旗標；新寫法需明確指定映像的位置。
        for step in job.get("steps") or []:
            for line in _code_lines(step).splitlines():
                if not re.search(r"\bdocker\s+run\b", line):
                    continue
                match = re.match(r'\s*docker\s+run\s+(?:(?:--rm|--network=\S+|-v\s+"[^"]+")\s+)*(\S+)', line)
                image = match[1].strip('"') if match else ""
                if image == "$ZAP_IMAGE":
                    image = (step.get("env") or {}).get("ZAP_IMAGE")
                imgs.append(("docker run", image))
        for where, img in imgs:
            if not re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", str(img or "")):
                out.append(f"job {jid} 的 {where} 映像 {img!r} 沒有釘 sha256 digest")
    return out


_DIGEST_REF = re.compile(r"[^@\s]+@sha256:[0-9a-f]{64}")
# pipe 的右邊是直譯器：… | sh、| /bin/sh、| sudo -E bash、| env python3
_INTERPRETER = r"(?:sudo(?:\s+-\S+)*\s+)?(?:env\s+)?(?:/\S*/)?(?:(?:ba|da|z|k)?sh|python[0-9.]*|node|perl|ruby)"
_SCRIPT_PIPE = re.compile(rf"\|\s*{_INTERPRETER}(?![\w.-])"      # … | sh
                          rf"|\$\(\s*(?:\S*/)?(?:curl|wget)\b"    # sh -c "$(curl …)"
                          rf"|<\(\s*(?:\S*/)?(?:curl|wget)\b")    # bash <(curl …)
# 套件管理器安裝的 curl／wget 是套件名，不是下載；其餘位置的 curl／wget（含 /usr/bin/curl、command curl、
# sh -c 'curl …'、exec form 的 "curl"）都算一次下載。寧可多算：多算只會要求多寫一個雜湊（fail-closed）
_PKG_INSTALL = re.compile(r"^\s*(?:sudo\s+)?(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:apt-get|apt|apk|dnf|yum|microdnf)\s+(?:\S+\s+)*?(?:install|add)\b")
_DOWNLOADER = re.compile(r"(?:^|[\s;&|(\"'`/=])(?:curl|wget)(?![\w.-])")
_SHA256_CHECK = re.compile(r"\bsha256sum\s+(?:[^|;&]*\s)?(?:-c|--check)\b")
_HEX64 = re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
_HASH_VAR = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=([\"']?)([0-9a-f]{64})\2$")
_HEREDOC = re.compile(r"<<-?\s*([\"']?)([A-Za-z_][A-Za-z0-9_]*)\1")


def _dockerfile_instructions(text: str) -> list[tuple[int, str, str]]:
    """Dockerfile 的指令：(起始行號, 大寫指令名, 引數)。以 \\ 結尾的行接到下一行；註解行與空行略過（接續中的註解行也略過）。
    heredoc（RUN <<EOF … EOF）的內文併進引數，不當成獨立指令；ONBUILD X 當成 X（子映像建置時才執行，一樣要檢查）。
    exec form（RUN ["curl", …]）維持原字串：不經 shell，不會有 pipe；下載由 _DOWNLOADER 認引號後的 curl。"""
    out, buf, start, heredocs = [], "", 0, []

    def flush():
        name, _, args = buf.strip().replace("\t", " ").partition(" ")
        name, args = name.upper(), args.strip()
        if name == "ONBUILD":
            name, _, args = args.partition(" ")
            name, args = name.upper(), args.strip()
        out.append((start, name, args))

    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if heredocs:
            buf += s + " ; "
            if s == heredocs[0]:
                heredocs.pop(0)
                if not heredocs:
                    flush(); buf = ""
            continue
        if (not s or s.startswith("#")):
            continue
        if not buf:
            start = n
        cont = s.endswith("\\")
        buf += (s[:-1] if cont else s) + " "
        if not cont:
            heredocs = [m.group(2) for m in _HEREDOC.finditer(buf)]
            if not heredocs:
                flush(); buf = ""
    if buf:
        flush()
    return out


def _run_pin_problem(n: int, args: str, hash_vars: set[str]) -> str | None:
    """一個 RUN 的問題（沒有 → None）。雜湊核對是啟發式：同一個 RUN 要有 sha256sum -c，而且寫死的雜湊（64 hex 字面值，
    或值為 64 hex 的 ARG／ENV）不少於下載次數。不解析 shell，所以不核對每個雜湊配的是哪個檔案；目的是擋下「下載了卻沒核對」
    與「只核對一起下載的 checksum 檔」（來源相同，攻擊者換掉檔案時可以一起換掉它）這兩種常見寫法。"""
    if _SCRIPT_PIPE.search(args):
        return f"第 {n} 行 RUN 把 pipe 的內容交給直譯器執行（網路內容沒有核對雜湊）：先下載成檔案、sha256sum -c 核對後再執行"
    segments = re.split(r"&&|\|\||;", args)
    downloads = sum(len(_DOWNLOADER.findall(seg)) for seg in segments if not _PKG_INSTALL.match(seg))
    pinned = len(_HEX64.findall(args)) + sum(len(re.findall(rf"\$\{{?{v}\b", args)) for v in hash_vars)
    if downloads and (not _SHA256_CHECK.search(args) or pinned < downloads):
        return (f"第 {n} 行 RUN 下載了 {downloads} 個檔案，沒有以寫死的 SHA-256 核對每一個"
                f"（sha256sum -c 搭配 64 hex 或 ARG 中的雜湊）")
    return None


def dockerfile_file_problems(root: pathlib.Path, path: pathlib.Path) -> list[str]:
    """只讀取受驗樹內一般檔案。首行 BOM 不應遮蔽 FROM。"""
    import g1_manifests
    try:
        if path.is_symlink() or not path.resolve(strict=True).is_relative_to(root.resolve()) or not path.is_file():
            return ["不是受驗樹內的一般檔案，無法檢查釘選"]
        text = g1_manifests.read_text(path)
    except (OSError, RuntimeError, g1_manifests.TextUnreadable) as exc:
        return [f"無法讀取（{type(exc).__name__}），無法檢查釘選"]
    return dockerfile_pin_problems(text)


def dockerfile_pin_problems(text: str) -> list[str]:
    """Dockerfile 的供應鏈釘選問題（#719）：tag 可以被移動，FROM 與 COPY --from 的映像一律以 sha256 digest 指定
    （可以接先前以 AS 命名的 stage 或 scratch）；ADD 網址要帶 --checksum；RUN 的規則見 _run_pin_problem。"""
    out, stages, hash_vars = [], {"scratch"}, set()
    for n, name, args in _dockerfile_instructions(text):
        if name in ("ARG", "ENV"):
            hash_vars.update(m.group(1) for m in map(_HASH_VAR.match, args.split()) if m)
        elif name == "FROM":
            words = [w for w in args.split() if not w.startswith("--")]
            ref = words[0] if words else ""
            if ref.lower() not in stages and not _DIGEST_REF.fullmatch(ref):
                out.append(f"第 {n} 行 FROM {ref!r} 沒有釘 sha256 digest")
            if len(words) >= 3 and words[1].lower() == "as":
                stages.add(words[2].lower())
        elif name == "COPY":
            m = re.search(r"(?<!\S)--from=(\S+)", args)
            if m and m.group(1).lower() not in stages and not m.group(1).isdigit() and not _DIGEST_REF.fullmatch(m.group(1)):
                out.append(f"第 {n} 行 COPY --from={m.group(1)!r} 沒有釘 sha256 digest")
        elif name == "ADD" and re.search(r"(?:^|[\s'\"])https?://", args, re.I) and not re.search(
                r"(?<!\S)--checksum=sha256:[0-9a-f]{64}(?!\S)", args):
            out.append(f"第 {n} 行 ADD 下載網址沒有帶 --checksum=sha256:<64 hex>")
        elif name == "RUN":
            problem = _run_pin_problem(n, args, hash_vars)
            if problem:
                out.append(problem)
    return out


def base_change_wiring(pr_gates: dict, base_changed: dict | None) -> list[str]:
    """改 PR 內文不得觸發 pr-gates；目標分支改變由 pr-base-changed.yml 以 fail 的 check 提醒（#368）。
    pr-gates 監聽 edited → 改標題或內文就整套重跑；而在 job 層略過又會產生同名的 skipped check，蓋掉真正的結果。
    pr-base-changed.yml：必須存在、監聽 opened／synchronize／reopened／edited、以 changes.base 判斷，
    不 checkout、權限只有 contents: read（它不需要讀程式碼）。"""
    out = []
    types = (_on(pr_gates).get("pull_request") or {}).get("types")
    if not isinstance(types, list):
        out.append("pr-gates.yml 的 pull_request 沒有明確列出 types（預設事件無法確認不含 edited）")
    elif "edited" in types:
        out.append("pr-gates.yml 的 pull_request.types 含 edited：改 PR 內文就整套重跑（目標分支改變改由 pr-base-changed.yml 處理）")
    if base_changed is None:
        return out + ["pr-base-changed.yml 不存在：目標分支改變後沒有任何提醒，pr-gates 的結果會停在舊的 base"]
    btypes = (_on(base_changed).get("pull_request") or {}).get("types") or []
    missing = [t for t in BASE_CHANGED_EVENTS if t not in btypes]
    if missing:
        out.append(f"pr-base-changed.yml 的 pull_request.types 少了 {'、'.join(missing)}")
    jobs = base_changed.get("jobs") or {}
    steps = [st for job in jobs.values() for st in ((job or {}).get("steps") or [])]
    # 只看 step（if／env／run）：job 名稱的運算式也含 changes.base，但它只決定名稱，不決定 fail
    if not any("changes.base" in repr({k: st.get(k) for k in ("if", "env", "run")}) for st in steps):
        out.append("pr-base-changed.yml 沒有在 step 以 github.event.changes.base 判斷目標分支是否改變（fail 的條件）")
    if any(str(st.get("uses") or "").startswith("actions/checkout") for st in steps):
        out.append("pr-base-changed.yml 含 actions/checkout（它不需要讀程式碼）")
    # 權限不得超過 contents: read 與 checks: read（更小的 {}、none 可以；checks: read 供 edited 內文變更查詢先前 check-run，
    # 避免蓋掉目標分支變更紅燈也不改 job 名稱導致卡住 Ruleset）；workflow 層必須明確宣告，否則是 repo 的預設權限
    within = lambda perms: isinstance(perms, dict) and all(v == "none" or (k in ("contents", "checks") and v == "read")
                                                           for k, v in perms.items())
    if not within(base_changed.get("permissions")):
        out.append(f"pr-base-changed.yml 的 workflow 權限必須明確宣告且不超過 contents/checks: read（得到 {base_changed.get('permissions')!r}）")
    for jid, job in jobs.items():
        perms = (job or {}).get("permissions")
        if perms is not None and not within(perms):
            out.append(f"pr-base-changed.yml 的 job {jid} 權限超過 contents/checks: read（得到 {perms!r}）")
    return out


# semgrep 的呼叫：行首（可有 VAR=值 前綴）的 semgrep，後面接 ci／scan 子命令或直接接旗標（舊寫法 `semgrep --config …`）
_SEMGREP_RUN = re.compile(r"^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*semgrep\s+(?:ci\b|scan\b|-)", re.M)
# registry 規則集：--config／-c 接 p/、r/，或 auto（也會從 registry 下載）
_REGISTRY_CONFIG = re.compile(r"(?:--config|(?<![\w-])-c)[\s=]+['\"]?(?:[pr]/|auto\b)")


def semgrep_registry_wiring(wf: dict, max_jobs: int) -> list[str]:
    """workflow 的 semgrep 不得以 --config p/<名稱> 讓 semgrep 自己下載 registry 規則集（#374）：那樣沒有任何紀錄能說明
    這次用的是哪一版規則集。要經 semgrep_registry.py fetch（下載一次、記 SHA-256、輸出檔案路徑）與 annotate（紀錄寫進 SARIF），
    semgrep 也要帶 -j <max_jobs>（scripts/g3_sast.py 的 SEMGREP_MAX_JOBS，#344）。沒有執行 semgrep 的 workflow 不檢查；註解行略過。"""
    out = []
    for job in (wf.get("jobs") or {}).values():
        for st in ((job or {}).get("steps") or []):
            code = "\n".join(ln for ln in str(st.get("run") or "").splitlines() if not ln.lstrip().startswith("#"))
            # 一個指令可能跨好幾行（行尾 \）：接成一行再比對（`--config \` 換行後才接 p/ 也抓得到）
            calls = [ln for ln in re.sub(r"\\\n\s*", " ", code).splitlines() if _SEMGREP_RUN.match(ln)]
            if not calls:
                continue
            where = f"「{st.get('name') or st.get('id') or '（未命名 step）'}」"
            if any(_REGISTRY_CONFIG.search(ln) for ln in calls):
                out.append(f"{where} 的 semgrep 以 --config p/<名稱>（或 -c p/、r/、auto）讓 semgrep 自己下載 registry 規則集；"
                           "要經 semgrep_registry.py fetch 取得檔案")
            for sub in ("fetch", "annotate"):   # 同一個 step 裡（不是整份 workflow 任一處）
                if f"semgrep_registry.py {sub}" not in code:
                    out.append(f"{where} 沒有以 semgrep_registry.py {sub} 處理 registry 規則集")
            for ln in calls:
                m = re.search(r"(?:^|\s)(?:-j|--jobs)[\s=]+(\d+)", ln)
                if not m or int(m.group(1)) != max_jobs:
                    out.append(f"{where} 的 semgrep 沒有帶 -j {max_jobs}（SEMGREP_MAX_JOBS，#344）：{ln.strip()[:80]}")
    return out


CFG_STEP_NAME = "讀取受信任的 mode"
GATE_SCRIPTS = ("g4_static.py", "g4_review.py", "g5_api_probes.py", "g6_gate.py")   # 不含 gate_verdict.py（阻擋判定可以升級）


def action_mode_reader_problems(action: dict) -> list[str]:
    """受信任設定 action 讀 mode 的步驟（#203）：以 python3 -I import 受信任樹的 vibesec_mode（read_mode、top_scalar），
    不得內嵌 regex 或合法值清單。以前 action 自己寫一份 regex，與閘門讀 mode 的規則可能漂移（ADR 0002）。
    mode 只用來算 shadow，不得經 action 的輸出（不論鍵名）或步驟輸出（不論寫法）交給 workflow（#220）。"""
    steps = [st for st in ((action.get("runs") or {}).get("steps") or [])
             if str(st.get("name", "")).startswith(CFG_STEP_NAME)]
    if len(steps) != 1:
        return [f"受信任設定 action 應恰有一個「{CFG_STEP_NAME}」步驟（得到 {len(steps)} 個）"]
    run, out = str(steps[0].get("run") or ""), []
    if not re.search(r"^\s*from vibesec_mode import .*\bread_mode\b", run, re.M):
        out.append(f"「{CFG_STEP_NAME}」步驟沒有 import vibesec_mode 的 read_mode")
    if re.search(r"^\s*import .*\bre\b|\bre\.(search|match|sub|compile)\(", run, re.M):
        out.append(f"「{CFG_STEP_NAME}」步驟內嵌了自己的 regex（mode 的規則只能在 vibesec_mode）")
    if re.search(r"""[\(\[]\s*["']shadow["']\s*,\s*["']enforce["']""", run):
        out.append(f"「{CFG_STEP_NAME}」步驟寫死了合法值清單（只能用 vibesec_mode 的 MODES）")
    if "python3 -I" not in run:
        out.append(f"「{CFG_STEP_NAME}」步驟沒有以 python3 -I 執行（工作目錄是 PR head，可蓋掉標準函式庫）")
    # mode 只用來算 shadow；阻擋判定自己讀受信任樹，workflow 不得讀 mode（step_mode_decisions），所以也不輸出（#220）
    outputs = action.get("outputs") or {}
    if "mode" in outputs or _MODE_READ.search(repr(outputs)):
        out.append("受信任設定 action 不得輸出 mode（只輸出 shadow；判定由 gate_verdict 讀受信任樹）")
    if re.search(r"(?:(?<![\w.])|(?<=\\n))mode=(?!=)", run):   # print(f"mode=…")、echo "mode=…"、"…\nmode=…" 都算；mode == 比較不算
        out.append(f"「{CFG_STEP_NAME}」步驟把 mode 寫進步驟輸出（只輸出 shadow）")
    return out


CLEANUP_STEP_NAME = "套用受信任的忽略清單並清掉工具輸出"


def action_cleanup_problems(action: dict) -> list[str]:
    """受信任設定 action 清理受測方工具設定的步驟（#569）。這個步驟是「子目錄的 .semgrepignore／trivy.yaml／.checkov.yaml
    不採信」唯一的控制；以前只找一般檔、路徑以換行分隔、根目錄忽略清單直接 cp 覆寫，PR 用 symlink 或名稱含換行的目錄
    就能把設定留下來。行為由 tests/test_trusted_cleanup.py 實際執行步驟驗證；這裡從受信任樹確認寫法沒有被改回去。"""
    steps = [st for st in ((action.get("runs") or {}).get("steps") or []) if st.get("name") == CLEANUP_STEP_NAME]
    if len(steps) != 1:
        return [f"受信任設定 action 應恰有一個「{CLEANUP_STEP_NAME}」步驟（得到 {len(steps)} 個）"]
    code = "\n".join(ln for ln in str(steps[0].get("run") or "").splitlines() if not ln.lstrip().startswith("#"))
    code, out = re.sub(r"\\\n\s*", " ", code), []
    finds = list(re.finditer(r"^\s*find\b.*$", code, re.M))
    if len(finds) != 1:
        return [f"「{CLEANUP_STEP_NAME}」步驟應恰有一個 find（得到 {len(finds)} 個）"]
    find, rest = finds[0].group(0), code[finds[0].end():]
    body = rest[:m.start()] if (m := re.search(r"^\s*done\b", rest, re.M)) else rest   # find … | while … do 的迴圈本體
    if not re.search(r"\\\(\s*-type f\s+-o\s+-type l\s*\\\)", find):
        out.append(f"「{CLEANUP_STEP_NAME}」的 find 沒有同時找一般檔與 symlink（\\( -type f -o -type l \\)）")
    if "-print0" not in find or not re.search(r"read\s+-r\s+-d\s+''", find):
        out.append(f"「{CLEANUP_STEP_NAME}」的 find 沒有以 NUL 分隔路徑（-print0 與 read -r -d ''）")
    if re.search(r"""\becho\b[^\n;]*\$\{?f\b|\bprintf\s+(["'])(?:(?!\1).)*\$\{?f\b""", body):   # printf 的格式字串裡不得有 $f
        out.append(f"「{CLEANUP_STEP_NAME}」逐字印出受測方可控的路徑（用 printf %q）")
    if not re.search(r"^\s*rm\s+-rf\b[^\n]*\s\.cache(?:/)?(?:\s|$)", code, re.M):
        out.append(f"「{CLEANUP_STEP_NAME}」沒有刪除工作區的 .cache（PR 可以提交，#549）")
    for m in re.finditer(r"\bcp\s+([^\s;]+)\s+([^\s;]+)", code):
        if not re.search(r"rm -f -- " + re.escape(m.group(2)) + r"\s*;\s*$", code[:m.start()]):
            out.append(f"「{CLEANUP_STEP_NAME}」複製到 {m.group(2)} 之前沒有先刪除（目的地是 symlink 時 cp 會寫到連結指向的檔）")
    return out


def gate_mode_channels(wf: dict) -> list[str]:
    """呼叫閘門腳本的步驟不得以 --mode 或 VIBESEC_MODE 傳 mode（#203、ADR 0002：mode 只取自受信任政策）。
    阻擋判定（gate_verdict）的 --mode 可以升級，不檢查；所有步驟讀 mode 與否另由 step_mode_decisions 檢查（兩者重疊時會各報一次）。
    job 與 workflow 層級的 env 也會傳進步驟：有呼叫閘門腳本的 job，這兩層也不得有 VIBESEC_MODE。"""
    out = []
    for jname, job in (wf.get("jobs") or {}).items():
        inherited = "VIBESEC_MODE" in (wf.get("env") or {}) or "VIBESEC_MODE" in ((job or {}).get("env") or {})
        for st in (job or {}).get("steps") or []:
            run = str(st.get("run") or "")
            if not any(f"scripts/{g}" in run for g in GATE_SCRIPTS):
                continue
            if inherited or re.search(r"--mode\b", run) or "VIBESEC_MODE" in run or "VIBESEC_MODE" in (st.get("env") or {}):
                out.append(f"{jname}：{st.get('name') or st.get('id') or '（無名步驟）'}")
    return out


_MODE_READ = re.compile(r"VIBESEC_MODE|\boutputs\s*(\.\s*mode\b|\[\s*['\"]mode['\"]\s*\])")


def _mode_read_in(fields: dict) -> bool:
    """fields（步驟、job 或 workflow 的設定）是否讀 mode。run 裡只有註解的行不算（說明文字不是判定），name 不檢查。"""
    fields = dict(fields)
    fields.pop("name", None)
    if isinstance(fields.get("run"), str):
        fields["run"] = "\n".join(ln for ln in fields["run"].splitlines() if not ln.lstrip().startswith("#"))
    return bool(_MODE_READ.search(repr(fields)))


def step_mode_decisions(wf: dict) -> list[str]:
    """阻擋判定一律由 gate_verdict.py 執行（GLOSSARY「阻擋判定」、docs/10 §9.1）：workflow 的步驟（run、env、if 等欄位）不得讀 mode
    （VIBESEC_MODE、steps.<id>.outputs.mode）。以前 G2 的 .env 檢查在 bash 裡依 VIBESEC_MODE 自己擋，是第二份判定（#209）。
    gate_verdict 自己讀受信任樹的 mode，步驟不必傳給它，所以呼叫 gate_verdict 的步驟也不豁免；--mode enforce 這類寫死的升級不算讀 mode。
    job 與 workflow 層級的設定（env、if）會作用到每個步驟，一併檢查。"""
    out = []
    if _mode_read_in({k: v for k, v in wf.items() if k == "env"}):
        out.append("workflow 層級 env")
    for jname, job in (wf.get("jobs") or {}).items():
        if _mode_read_in({k: v for k, v in (job or {}).items() if k != "steps"}):
            out.append(f"{jname}：job 層級設定")
        for st in (job or {}).get("steps") or []:
            if _mode_read_in(st):
                out.append(f"{jname}：{st.get('name') or st.get('id') or '（無名步驟）'}")
    return out


def _sets_pythonutf8(call) -> bool:
    """呼叫自己以 env 明示 PYTHONUTF8（例如測試刻意關掉 UTF-8 模式）：由呼叫端決定，不要求 -X utf8。"""
    for k in call.keywords:
        if k.arg == "env" and isinstance(k.value, ast.Dict):
            if any(isinstance(x, ast.Constant) and x.value == "PYTHONUTF8" for x in k.value.keys):
                return True
    return False


_SUBPROCESS_CALLS = frozenset({"run", "check_output", "Popen", "call", "check_call"})


def subprocess_utf8_problems(src: str) -> list[tuple[int, str]]:
    """子程序的文字輸出一律以 UTF-8 讀寫（#557）：Windows（cp950 等 locale）下，text=True 沒指定 encoding 會以 locale
    解碼，子程序的中文輸出就 UnicodeDecodeError；Python 子程序沒有 -X utf8 時，它自己的 stdout 也以 locale 編碼。

    - subprocess.run／check_output／Popen／call／check_call 帶 text=True 時要同時指定 encoding=。
    - 參數清單以 sys.executable（或 PYTHON）開頭的呼叫，下一個參數要是 "-X", "utf8"；env 明示 PYTHONUTF8 的除外。
    回傳 (行號, 說明)；原始碼無法剖析時回傳一筆（fail closed）。"""
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return [(e.lineno or 0, f"無法剖析，無法確認子程序的編碼設定：{e.msg}")]
    out = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        kws = {k.arg: k for k in n.keywords if k.arg}
        t = kws.get("text")
        fname = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", None)
        if fname in _SUBPROCESS_CALLS and t is not None and not (isinstance(t.value, ast.Constant) and t.value.value is False) and "encoding" not in kws:
            out.append((n.lineno, "text=True 沒有指定 encoding（Windows 會以 locale 解碼，#557）"))
        if n.args and isinstance(n.args[0], ast.List) and n.args[0].elts:
            first, rest = n.args[0].elts[0], n.args[0].elts[1:]
            is_py = (isinstance(first, ast.Attribute) and first.attr == "executable"
                     and isinstance(first.value, ast.Name) and first.value.id == "sys") \
                or (isinstance(first, ast.Name) and first.id == "PYTHON")
            utf8 = len(rest) >= 2 and all(isinstance(x, ast.Constant) for x in rest[:2]) \
                and [rest[0].value, rest[1].value] == ["-X", "utf8"]
            if is_py and not utf8 and not _sets_pythonutf8(n):
                out.append((n.lineno, "Python 子程序沒有 -X utf8（子程序的 stdout 會以 locale 編碼，#557）"))
    return sorted(out)


# G2 的 gitleaks 全域與規則層級 allowlist 不得以 paths 涵蓋下列位置的新檔案（#554）：這些目錄以前整目錄豁免，
# 真金鑰誤貼進文件或靶場時 G2 永遠抓不到。刻意的範例改用 regexes 精準豁免。探測路徑是「之後可能新增」的檔案，
# 不是現有檔案。
GITLEAKS_NO_PATH_EXEMPTION_PROBES = (
    "docs/vibesec-new-file.md", "docs/sub/vibesec-new-file.md", "docs/vibesec-new-file.yaml",
    "examples/vulnapp/vibesec-new-file.md", "examples/vulnapp/app/vibesec-new-file.py",
    "examples/vulnapp/infra/vibesec-new-file.tf", "examples/vulnapp/.env.example",
)


def gitleaks_path_exemption_problems(toml_text: str) -> list[str]:
    """config/gitleaks.toml 的 allowlist paths（全域 [allowlist]／[[allowlists]] 與各規則的）涵蓋
    GITLEAKS_NO_PATH_EXEMPTION_PROBES 任一路徑 → 回報。不是合法 TOML、paths 的樣式不是合法 regex → 回報（fail-closed）。"""
    import tomllib
    try:
        cfg = tomllib.loads(toml_text)
    except Exception as e:
        return [f"gitleaks 設定無法解析：{e}"]
    lists = []

    def collect(where, al):
        for i, a in enumerate(al if isinstance(al, list) else [al]):
            if isinstance(a, dict):
                lists.append((f"{where}[{i}]" if isinstance(al, list) else where, a))
    for key in ("allowlist", "allowlists"):
        if key in cfg:
            collect(key, cfg[key])
    for r in cfg.get("rules") or []:
        for key in ("allowlist", "allowlists"):
            if isinstance(r, dict) and key in r:
                collect(f"rules[{r.get('id', '?')}].{key}", r[key])
    out = []
    for where, al in lists:
        for pat in al.get("paths") or []:
            try:
                rx = re.compile(pat)
            except (re.error, TypeError) as e:
                out.append(f"{where} 的 paths 樣式 {pat!r} 無法解析：{e}")
                continue
            hit = [p for p in GITLEAKS_NO_PATH_EXEMPTION_PROBES if rx.search(p)]
            if hit:
                out.append(f"{where} 的 paths 樣式 {pat!r} 整個豁免了 {hit[0]} 這類新檔案："
                           "docs/ 與 examples/vulnapp/ 的刻意範例改用 regexes 精準豁免（#554）")
    return out


def selftest() -> list[str]:
    fails: list[str] = []
    SP = lambda cond=None: {"uses": SETUP_PYTHON_ACTION + "0" * 40, **({"if": cond} if cond else {})}
    PIP = lambda cond=None: {"name": "安裝", "uses": PIP_INSTALL_ACTION, **({"if": cond} if cond else {})}
    sp_job = lambda *steps: {"jobs": {"j": {"steps": list(steps)}}}
    fails += _lockfile_check_selftest()
    fails += _split_validate_selftest()
    fails += _evals_job_selftest()
    fails += _artifact_digest_selftest()
    fails += _nightly_full_selftest()
    fails += _job_timeouts_selftest()
    fails += _semgrep_and_order_selftest()
    wf_ok = "on: push\npermissions:\n  contents: read\n\njobs:\n  a:\n    permissions:\n      security-events: write\n"
    wf_bad = "on: push\npermissions:\n  contents: read\n  # 說明\n  security-events: write\n  actions: read\njobs: {}\n"
    for label, got, want in [
        ("workflow 層級只有 read", workflow_write_permissions(wf_ok), []),
        ("workflow 層級有 write", workflow_write_permissions(wf_bad), ["security-events: write"]),
        ("write-all", workflow_write_permissions("permissions: write-all\njobs: {}\n"), ["write-all"]),
        ("listComments 未分頁", unpaginated_list_comments(
            "const c = await github.rest.issues.listComments({owner, repo, issue_number});\n"), [1]),
        ("listComments 經 paginate", unpaginated_list_comments(
            "const c = await github.paginate(github.rest.issues.listComments, {owner, repo});\n// issues.listComments( 註解\n"), []),
        ("執行本分支 scripts", untrusted_script_runs(
            "  python3 scripts/g5_api_probes.py\n  S=scripts/g5_api_probes.py\n  python3 -I ./scripts/x.py\n"), [1, 2, 3]),
        ("只用 _trusted", untrusted_script_runs(
            '  python3 _trusted/scripts/g5_api_probes.py\n  S="${X:-_trusted/scripts/g5.py}"\n  # python3 scripts/x.py\n'
            "  sparse-checkout: .github/scripts\n"), []),
        ("sed 代入目標 URL", sed_target_substitution('  sed "s#a#${VIBESEC_TARGET_URL}/chat#" f > g\n'), [1]),
        ("沒有 sed 代入", sed_target_substitution("  python3 x.py --target \"$VIBESEC_TARGET_URL\"\n  sed -n 1p f\n"), []),
        ("pip-install 沒有 setup-python", pip_install_without_setup_python(sp_job(PIP())), ["j「安裝」"]),
        ("setup-python 在 pip-install 之後", pip_install_without_setup_python(sp_job(PIP(), SP())), ["j「安裝」"]),
        ("setup-python 在另一個 job", pip_install_without_setup_python(
            {"jobs": {"a": {"steps": [SP()]}, "j": {"steps": [PIP()]}}}), ["j「安裝」"]),
        ("pip-install 是 always()、setup-python 沒有 if（前面失敗就略過）", pip_install_without_setup_python(
            sp_job(SP(), {"run": "false"}, PIP("always()"))), ["j「安裝」"]),
        ("setup-python 有其他條件", pip_install_without_setup_python(sp_job(SP("github.event_name == 'push'"), PIP())), ["j「安裝」"]),
        ("setup-python 在前、都沒有 if", pip_install_without_setup_python(sp_job(SP(), {"run": "x"}, PIP())), []),
        ("setup-python 與 pip-install 都是 always()", pip_install_without_setup_python(
            sp_job({"run": "false"}, SP("${{ always() }}"), PIP("always()"))), []),
        ("setup-python 是 always()、pip-install 沒有 if", pip_install_without_setup_python(sp_job(SP("always()"), PIP())), []),
        ("python -m 沒有 -I", module_runs_without_isolation(
            "  python3 -m pip install -r r.txt\n  python -m venv .v\n  cd x && python3 -X utf8 -m json.tool f\n"
            "  python3 -u -m pip --version\n  python3.12 -m pip list\n  PIP=1 python3 -m pip check\n  python3 -um pip list\n"), [1, 2, 3, 4, 5, 6, 7]),
        ("python -m 沒有 -I（路徑、引號、續行）", module_runs_without_isolation(
            "  /usr/bin/python3 -m pip list\n  bash -c 'python3 -m pip list'\n  X=`python3 -m site`\n  python3.13t -m pip list\n"
            "  python3 \\\n    -m pip install -r r.txt\n  python3 -I \\\n    -m pip list\n"), [1, 2, 3, 4, 5]),
        ("python -m 帶 -I 或不是 -m", module_runs_without_isolation(
            "  python3 -I -m pip install -r r.txt\n  python3 -IS -m x\n  python3 -X utf8 -I -m y\n"
            "  # python3 -m pip install 註解\n  python3 -I _trusted/scripts/x.py --mode m\n  echo \"-m pip\"\n  python3 -Im pip list\n# python3 -m pip install 行首註解\n"), []),
    ]:
        if got != want:
            fails.append(f"{label}：預期 {want}，得到 {got}")
    up = {"uses": "github/codeql-action/upload-sarif@abc"}
    for label, wf, want in [
        ("job 層級有權限", {"permissions": {"contents": "read"},
                           "jobs": {"a": {"permissions": {"security-events": "write"}, "steps": [up]}}}, []),
        ("job 沒宣告、workflow 層級唯讀", {"permissions": {"contents": "read"}, "jobs": {"a": {"steps": [up]}}}, ["a"]),
        ("job 宣告了但沒有 security-events", {"jobs": {"a": {"permissions": {"contents": "read"}, "steps": [up]}}}, ["a"]),
        ("沒有上傳 SARIF 的 job 不檢查", {"permissions": {"contents": "read"}, "jobs": {"a": {"steps": [{"run": "x"}]}}}, []),
    ]:
        if sarif_jobs_without_permission(wf) != want:
            fails.append(f"sarif_jobs_without_permission「{label}」：預期 {want}，得到 {sarif_jobs_without_permission(wf)}")
    # 自產 SARIF 的上傳步驟要以 hashFiles(<該檔>) 為條件；第三方 SARIF 不檢查
    sup = lambda f, cond=None: {"name": f, "uses": "github/codeql-action/upload-sarif@abc", "with": {"sarif_file": f},
                                **({"if": cond} if cond else {})}
    for label, steps, want in [
        ("自產、有 hashFiles", [sup("reports/g6.sarif", "always() && hashFiles('reports/g6.sarif') != ''")], []),
        ("自產、只有 always()", [sup("reports/g6.sarif", "always()")], ["a：reports/g6.sarif"]),
        ("自產、hashFiles 指向別的檔", [sup("reports/g6.sarif", "always() && hashFiles('reports/x.sarif') != ''")], ["a：reports/g6.sarif"]),
        ("第三方不檢查", [sup("reports/grype.sarif", "always()")], []),
    ]:
        got = self_sarif_uploads_without_hashfiles({"jobs": {"a": {"steps": steps}}})
        if got != want:
            fails.append(f"self_sarif_uploads_without_hashfiles（{label}）：預期 {want}，得到 {got}")
    pr_ok = {"jobs": {"summary": {"steps": [{"name": VERDICT_STEP,
                                             "run": "python3 _trusted/scripts/gate_verdict.py enforce --trusted-root _trusted"}]}}}
    st_ok = {"jobs": {"blackbox": {"outputs": {"blackbox_problems": "${{ steps.verdict.outputs.blackbox_problems }}"},
                                   "steps": [{"id": "verdict", "run": "python3 _trusted/scripts/gate_verdict.py blackbox\n"
                                                                     "python3 _trusted/scripts/gate_verdict.py enforce"}]}}}
    if verdict_wiring(pr_ok, st_ok):
        fails.append(f"verdict_wiring：都接上時不應回報（得到 {verdict_wiring(pr_ok, st_ok)}）")
    inline = {"jobs": {"summary": {"steps": [{"name": VERDICT_STEP, "run": "python3 -I - <<'EOF'"}]}}}
    st_bad = {"jobs": {"blackbox": {"steps": [{"id": "verdict", "run": "python3 _trusted/scripts/gate_verdict.py enforce"}]}}}
    if len(verdict_wiring(inline, st_bad)) != 3:
        fails.append(f"verdict_wiring：inline summary、staging 缺 blackbox 與 outputs 應各回報一項（得到 {verdict_wiring(inline, st_bad)}）")
    if len(verdict_wiring({}, {})) != 4:
        fails.append("verdict_wiring：找不到步驟也要回報")
    for label, extra, want in (("帶 --partial", " --partial x", 1), ("--partial=", " --partial=x", 1), ("續行後帶", " \\\n  --partial x", 1),
                               ("註解裡的 --partial", "\n# 不得帶 --partial", 0), ("其他旗標", " --partial-x", 0)):
        pr = {"jobs": {"summary": {"steps": [{"name": VERDICT_STEP,
                                              "run": "python3 _trusted/scripts/gate_verdict.py enforce --trusted-root _trusted" + extra}]}}}
        got = [m for m in verdict_wiring(pr, st_ok) if "--partial" in m]
        if len(got) != want:
            fails.append(f"verdict_wiring（{label}）：預期 {want} 項 --partial 問題，得到 {got}")
    st = lambda run: {"jobs": {"g4": {"steps": [{"name": "G4 靜態檢查（Unicode / RLS）", "run": run}]}}}
    ok_run = "python3 -I _trusted/scripts/g4_static.py --target . --out reports --commit \"$COMMIT_SHA\"\n"
    for label, wf, want in [
        ("以受信任腳本執行", st(ok_run), 0),
        ("inline heredoc（舊版）", st("python3 -I - <<'EOF'\nimport json\nEOF\n"), 2),
        ("執行 PR head 的 scripts/", st("python3 -I scripts/g4_static.py --target . --out reports\n"), 1),
        ("拿掉 -I", st("python3 _trusted/scripts/g4_static.py --target . --out reports\n"), 1),
        ("步驟缺席", {"jobs": {"g4": {"steps": [{"name": "別的步驟", "run": ok_run}]}}}, 1),
        ("步驟重複", {"jobs": {"a": st(ok_run)["jobs"]["g4"], "b": st(ok_run)["jobs"]["g4"]}}, 1),
    ]:
        if len(g4_static_wiring(wf)) != want:
            fails.append(f"g4_static_wiring「{label}」應回報 {want} 項（得到 {g4_static_wiring(wf)}）")
    # artifact_download_wiring（#478）：先 plan、以 artifact-ids 下載、if 擋住空值、actions: read
    dl_plan = {"id": "artifacts", "run": f"{ARTIFACT_GUARD_LOCAL} plan --name a --out p.json\n"}
    dl_ok = {"uses": DOWNLOAD_ACTION + "abc", "if": "steps.artifacts.outputs.id_a != ''",
             "with": {"artifact-ids": "${{ steps.artifacts.outputs.id_a }}", "path": "r"}}
    dj = lambda steps, perms={"actions": "read"}: {"jobs": {"j": {"permissions": perms, "steps": steps}}}
    for label, wf, want in [
        ("先 plan 再以 ID 下載", dj([dl_plan, dl_ok]), 0),
        ("依名稱下載", dj([dl_plan, {**dl_ok, "with": {"name": "a", "path": "r"}}]), 1),
        ("下載全部", dj([dl_plan, {**dl_ok, "with": {"path": "r"}}]), 1),
        ("if 沒擋空值", dj([dl_plan, {**dl_ok, "if": "always()"}]), 1),
        ("沒有 plan", dj([dl_ok]), 2),
        ("沒有 actions: read", dj([dl_plan, dl_ok], perms={"contents": "read"}), 1),
    ]:
        got = artifact_download_wiring(wf, ARTIFACT_GUARD_LOCAL)
        if len(got) != want:
            fails.append(f"artifact_download_wiring「{label}」應回報 {want} 項（得到 {got}）")
    # artifact_dirs_not_cleaned（#534）：下載目錄要先以 rm -r 清除；有 if、設 working-directory 的清除不算；$RUNNER_TEMP 免清
    rm_r = {"run": "rm -rf r\n"}
    for label, steps, want in [
        ("下載前清除", [rm_r, dl_plan, dl_ok], 0),
        ("沒有清除", [dl_plan, dl_ok], 1),
        ("下載後才清除", [dl_plan, dl_ok, rm_r], 1),
        ("rm 沒有 -r", [{"run": "rm -f r\n"}, dl_plan, dl_ok], 1),
        ("清除有 if", [{**rm_r, "if": "false"}, dl_plan, dl_ok], 1),
        ("清除在別的目錄", [{**rm_r, "working-directory": "sub"}, dl_plan, dl_ok], 1),
        ("下載到 RUNNER_TEMP", [dl_plan, {**dl_ok, "with": {**dl_ok["with"], "path": "${{ runner.temp }}/r"}}], 0),
    ]:
        got = artifact_dirs_not_cleaned(dj(steps))
        if len(got) != want:
            fails.append(f"artifact_dirs_not_cleaned「{label}」應回報 {want} 項（得到 {got}）")
    # artifact_apply_wiring（#478 PR B）：plan 之後、判定之前、always()，--gate 涵蓋 plan 的每個名稱
    ap_plan = {"id": "artifacts", "continue-on-error": True, "run": f"{ARTIFACT_GUARD_TRUSTED} plan --name a --name b --out p.json\n"}
    ap_run = f"{ARTIFACT_GUARD_TRUSTED} apply --plan p.json --gate G1=a --gate G4=b --reports-dir r --commit x\n"
    ap_verdict = {"name": VERDICT_STEP, "run": "python3 _trusted/scripts/gate_verdict.py enforce\n"}
    ap = lambda run=ap_run, cond="always()": {"jobs": {"summary": {"steps": [
        ap_plan, {"name": "apply", "run": run, "continue-on-error": True, **({"if": cond} if cond else {})}, ap_verdict]}}}
    for label, wf, want in [
        ("plan 之後、判定之前、always()", ap(), 0),
        ("沒有 always()", ap(cond=None), 1),
        ("從工作區呼叫", ap(run=ap_run.replace("_trusted/scripts/", "scripts/")), 1),
        ("--gate 漏了 b", ap(run=ap_run.replace(" --gate G4=b", "")), 1),
        ("沒有 apply", {"jobs": {"summary": {"steps": [ap_plan, ap_verdict]}}}, 1),
        ("apply 在 plan 之前", {"jobs": {"summary": {"steps": [ap()["jobs"]["summary"]["steps"][1], ap_plan, ap_verdict]}}}, 1),
        ("apply 在判定之後", {"jobs": {"summary": {"steps": [ap_plan, ap_verdict, ap()["jobs"]["summary"]["steps"][1]]}}}, 1),
        ("!always()", ap(cond="!always()"), 1),
    ]:
        got = artifact_apply_wiring(wf)
        if len(got) != want:
            fails.append(f"artifact_apply_wiring「{label}」應回報 {want} 項（得到 {got}）")
    # semgrep_baseline_env（#480）：baseline 不得以環境變數設定
    sb = lambda env=None, run="semgrep ci ${BASELINE}\n": {"jobs": {"g3": {"steps": [
        {"name": "Semgrep", "run": run, **({"env": env} if env is not None else {})}]}}}
    for label, wf, want in [
        ("只用有保護的 --baseline-commit", sb(env={"BASE_REF": "x"}), 0),
        ("step env 設 SEMGREP_BASELINE_REF", sb(env={"SEMGREP_BASELINE_REF": "origin/x"}), 1),
        ("step env 設 SEMGREP_BASELINE_COMMIT", sb(env={"SEMGREP_BASELINE_COMMIT": "x"}), 1),
        ("run 行內設定", sb(run="SEMGREP_BASELINE_REF=origin/main semgrep ci\n"), 1),
        ("註解不算", sb(run="# SEMGREP_BASELINE_REF（#480）\nsemgrep ci\n"), 0),
    ]:
        got = semgrep_baseline_env(wf)
        if len(got) != want:
            fails.append(f"semgrep_baseline_env「{label}」應回報 {want} 項（得到 {got}）")
    # build_reports_wiring（#318 PR B）：summary 在判定之後以 python3 -I 執行受信任樹的 build_reports.py
    br_ok = "python3 -I _trusted/scripts/build_reports.py --verdict reports/verdict.json --scope diff --out-dir reports\n"
    br = lambda run=br_ok, cond="always()": {"jobs": {"summary": {"steps": [
        {"name": VERDICT_STEP, "run": "python3 _trusted/scripts/gate_verdict.py enforce\n"},
        {"name": "產生報告", "run": run, **({"if": cond} if cond else {})}]}}}
    for label, wf, want in [
        ("受信任腳本、判定之後、always()", br(), 0),
        ("從工作區呼叫", br(run=br_ok.replace("_trusted/scripts/", "scripts/")), 1),
        ("拿掉 -I", br(run=br_ok.replace("python3 -I ", "python3 ")), 1),
        ("--scope full", br(run=br_ok.replace("--scope diff", "--scope full")), 1),
        ("沒有 always()", br(cond=None), 1),
        ("步驟缺席", {"jobs": {"summary": {"steps": []}}}, 1),
    ]:
        if len(build_reports_wiring(wf)) != want:
            fails.append(f"build_reports_wiring「{label}」應回報 {want} 項（得到 {build_reports_wiring(wf)}）")
    # pr_scope_wiring（#163）：PR 的判定只能是 diff 範圍（diff 範圍的 G1／G2 不套用路徑型例外）
    g1_ok = "VIBESEC_PROJECT_ROOT=\"$GITHUB_WORKSPACE\" python3 _trusted/scripts/g1_slopcheck.py --target . \\\n  --changed-files reports/_changed-files.txt \\\n  --base \"$DIFF_BASE\" --gate reports/g1-gate.json\n"
    sg = lambda extra="": f"python3 _trusted/scripts/sarif_gate.py --gate G2 --tool gitleaks=$A/g.sarif {extra}--out reports/g2-gate.json\n"
    scope_wf = lambda g1=g1_ok, gate=sg(): {"jobs": {"g1": {"steps": [{"name": f"{G1_SCREEN_STEP}（scripts/g1_slopcheck.py）", "run": g1}]},
                                                 "summary": {"steps": [{"name": f"{SARIF_GATE_STEP}（scripts/sarif_gate.py）", "run": gate}]}}}
    for label, wf, want in [
        ("現況：G1 diff、sarif_gate 沒給 --scope", scope_wf(), 0),
        ("sarif_gate 明確傳 --scope diff", scope_wf(gate=sg("--scope diff ")), 0),
        ("sarif_gate 傳 --scope full", scope_wf(gate=sg("--scope full ")), 1),
        ("sarif_gate 傳 --scope=full", scope_wf(gate=sg("--scope=full ")), 1),
        ("sarif_gate 以變數傳 scope", scope_wf(gate=sg("--scope \"$S\" ")), 1),
        ("G1 只給 --target（full 掃描）", scope_wf(g1="python3 _trusted/scripts/g1_slopcheck.py --target . --gate reports/g1-gate.json\n"), 1),
        ("G1 步驟缺席", {"jobs": {"summary": scope_wf()["jobs"]["summary"]}}, 1),
        ("G1 步驟沒有呼叫 g1_slopcheck", scope_wf(g1="echo skip --changed-files x\n"), 1),
        ("G2 判定改呼叫 PR head 的 scripts/", scope_wf(gate="python3 scripts/sarif_gate.py --gate G2 --out x\n"), 1),
        ("G2 判定以變數間接呼叫", scope_wf(gate="S=_trusted/scripts/sarif_gate; python3 \"$S.py\" --gate G2 --scope full --out x\n"), 1),
        ("G2 判定步驟缺席", {"jobs": {"g1": scope_wf()["jobs"]["g1"]}}, 1),
    ]:
        if len(pr_scope_wiring(wf)) != want:
            fails.append(f"pr_scope_wiring「{label}」應回報 {want} 項（得到 {pr_scope_wiring(wf)}）")
    pc = ('        args:\n          - "--config=config/semgrep/vibesec-rules.yaml"\n'
          '          - "--config=p/owasp-top-ten"\n          - "--config=p/security-audit"   # 與 CI 一致\n          - "--error"\n')
    rules = ["config/semgrep/vibesec-rules.yaml", "p/owasp-top-ten", "p/security-audit"]
    if precommit_semgrep_drift(pc, rules) != ([], []):
        fails.append(f"pre-commit 與 CI 一致時不應回報差異（得到 {precommit_semgrep_drift(pc, rules)}）")
    if precommit_semgrep_drift(pc.replace('          - "--config=p/security-audit"   # 與 CI 一致\n', ""), rules) != (["p/security-audit"], []):
        fails.append("pre-commit 少了 p/security-audit 應回報")
    # 受信任設定 action 讀 mode：只能 import 受信任樹的 vibesec_mode（不依賴 PyYAML），不得內嵌 regex 或合法值清單
    good_cfg = ("python3 -I - <<'PY' >> \"$GITHUB_OUTPUT\"\nimport sys, pathlib\n"
                "sys.path.insert(0, str(pathlib.Path('_trusted/scripts').resolve()))\n"
                "from vibesec_mode import read_mode, top_scalar\nprint(f\"shadow={'true' if mode == 'shadow' else 'false'}\")\nPY\n")
    act = lambda run, sid="cfg": {"runs": {"steps": [{"name": "讀取受信任的 mode / risk_tier", "id": sid, "run": run}]}}
    for label, a, want in [
        ("以 vibesec_mode 讀", act(good_cfg), 0),
        ("內嵌 regex（舊版）", act("python3 -I - <<'PY'\nimport sys, re, pathlib\nm = re.search(r'^mode', t)\n"
                                  "if mode not in (\"shadow\", \"enforce\"): sys.exit(2)\nPY\n"), 3),
        ("拿掉 -I", act(good_cfg.replace("python3 -I -", "python3 -")), 1),
        ("步驟缺席", {"runs": {"steps": []}}, 1),
        ("輸出 mode（#220 以前）", {**act(good_cfg + 'print(f"mode={mode}")\n'),
                                  "outputs": {"mode": {"value": "${{ steps.cfg.outputs.mode }}"}}}, 2),
        ("換鍵名輸出 mode", {**act(good_cfg), "outputs": {"gate_mode": {"value": "${{ steps.cfg.outputs.mode }}"}}}, 1),
        ("其他寫法輸出 mode", act(good_cfg + 'sys.stdout.write("shadow=x\\nmode=" + mode)\n'), 1),
        ("bash echo 輸出 mode", act(good_cfg + 'echo "mode=$M" >> "$GITHUB_OUTPUT"\n'), 1),
        ("只輸出 shadow", {**act(good_cfg), "outputs": {"shadow": {"value": "${{ steps.cfg.outputs.shadow }}"}}}, 0),
    ]:
        try:
            got = action_mode_reader_problems(a)
        except Exception as e:
            got = None, f"例外 {type(e).__name__}：{e}"
        if isinstance(got, tuple) or len(got) != want:
            fails.append(f"action_mode_reader_problems「{label}」應回報 {want} 項（得到 {got}）")
    # 受信任設定 action 的清理步驟（#569）：symlink、NUL 分隔、先刪再複製
    good_clean = ('for f in .semgrepignore; do\n'
                  '  if [ -f "_trusted/$f" ]; then rm -f -- "$f"; cp "_trusted/$f" "$f"; echo "套用 _trusted/$f"\n  fi\ndone\n'
                  "# find . -type f 的舊寫法只出現在註解\n"
                  "find . \\( -path ./_trusted -o -path ./.git \\) -prune -o \\( -type f -o -type l \\) \\\n"
                  "  \\( -name .semgrepignore \\) \\\n"
                  "  -print0 | while IFS= read -r -d '' f; do\n"
                  "    rm -f -- \"$f\"; printf '::warning::移除 %q\\n' \"$f\"\n  done\n"
                  "rm -rf reports results.sarif .cache\n")
    clean = lambda run: {"runs": {"steps": [{"name": CLEANUP_STEP_NAME, "run": run}]}}
    for label, a, want in [
        ("現行寫法", clean(good_clean), 0),
        ("只找一般檔（舊版）", clean(good_clean.replace("\\( -type f -o -type l \\)", "-type f")), 1),
        ("以換行分隔（舊版）", clean(good_clean.replace("-print0 | while IFS= read -r -d '' f", "-print | while IFS= read -r f")), 1),
        ("逐字印出路徑", clean(good_clean.replace("printf '::warning::移除 %q\\n' \"$f\"", 'echo "::warning::移除 $f"')), 1),
        ("複製前沒有先刪（舊版）", clean(good_clean.replace('rm -f -- "$f"; cp', "cp")), 1),
        ("沒有刪 .cache（#549）", clean(good_clean.replace(" .cache\n", "\n")), 1),
        ("註解裡才有 .cache", clean(good_clean.replace(" .cache\n", "\n# rm -rf .cache\n")), 1),
        ("步驟缺席", {"runs": {"steps": []}}, 1),
        ("沒有 find", clean("rm -rf reports\n"), 1),
    ]:
        try:
            got = action_cleanup_problems(a)
        except Exception as e:
            got = None, f"例外 {type(e).__name__}：{e}"
        if isinstance(got, tuple) or len(got) != want:
            fails.append(f"action_cleanup_problems「{label}」應回報 {want} 項（得到 {got}）")
    # 閘門腳本不得經 --mode／VIBESEC_MODE 收到 mode；阻擋判定（gate_verdict）的 --mode 與不呼叫閘門腳本的步驟不檢查
    step = lambda run, env=None: {"name": "s", "run": run, **({"env": env} if env else {})}
    for label, steps, want in [
        ("沒有 mode 管道", [step("python3 -I _trusted/scripts/g4_static.py --target . --out reports --commit x")], 0),
        ("g4_static 帶 --mode", [step('python3 -I _trusted/scripts/g4_static.py --target . --mode "$M"')], 1),
        ("g6_gate 帶 --mode", [step("python3 _trusted/scripts/g6_gate.py --gate g.json --mode shadow")], 1),
        ("g5 有 VIBESEC_MODE 環境變數", [step("python3 _trusted/scripts/g5_api_probes.py", {"VIBESEC_MODE": "${{ x }}"})], 1),
        ("g4_review gate 帶 --mode", [step("python3 _trusted/scripts/g4_review.py gate --static s --mode \"$VIBESEC_MODE\"")], 1),
        ("阻擋判定的 --mode 不檢查", [step("python3 _trusted/scripts/gate_verdict.py enforce --mode enforce")], 0),
        ("不呼叫閘門腳本的步驟不檢查", [step('if [ "$VIBESEC_MODE" = enforce ]; then exit 1; fi', {"VIBESEC_MODE": "x"})], 0),
    ]:
        try:
            got = gate_mode_channels({"jobs": {"a": {"steps": steps}}})
        except Exception as e:
            got = None, f"例外 {type(e).__name__}：{e}"
        if isinstance(got, tuple) or len(got) != want:
            fails.append(f"gate_mode_channels「{label}」應回報 {want} 項（得到 {got}）")
    # job 或 workflow 層級的 env 也會傳進步驟：有呼叫閘門腳本的 job，這兩層都不得有 VIBESEC_MODE
    g5 = step("python3 _trusted/scripts/g5_api_probes.py")
    for label, wf, want in [
        ("job 層級 env", {"jobs": {"a": {"env": {"VIBESEC_MODE": "x"}, "steps": [g5]}}}, 1),
        ("workflow 層級 env", {"env": {"VIBESEC_MODE": "x"}, "jobs": {"a": {"steps": [g5]}}}, 1),
        ("job 層級 env、但沒有閘門腳本", {"jobs": {"a": {"env": {"VIBESEC_MODE": "x"}, "steps": [step("echo")]}}}, 0),
    ]:
        try:
            got = gate_mode_channels(wf)
        except Exception as e:
            got = None, f"例外 {type(e).__name__}：{e}"
        if isinstance(got, tuple) or len(got) != want:
            fails.append(f"gate_mode_channels「{label}」應回報 {want} 項（得到 {got}）")
    # 步驟不得讀 mode（#209）：G2 .env 檢查以前的寫法、if 條件、job 層級、gate_verdict 步驟裡另寫的判定；
    # 寫死的 --mode enforce、註解、action 的 shadow 輸出不算
    for label, wf, want in [
        ("G2 .env 步驟以前的寫法", {"jobs": {"g2": {"steps": [step(
            'python3 -I "$ROOT/scripts/env_guard.py" --json > r.json\nif [ "${VIBESEC_MODE}" = "enforce" ]; then exit 1; fi',
            {"VIBESEC_MODE": "${{ steps.trusted.outputs.mode }}"})]}}}, 1),
        ("步驟 if 讀 outputs.mode", {"jobs": {"a": {"steps": [{"name": "s", "if": "steps.trusted.outputs.mode == 'enforce'",
                                                            "run": "exit 1"}]}}}, 1),
        ("job 層級 env", {"jobs": {"a": {"env": {"M": "${{ needs.x.outputs.mode }}"}, "steps": [step("echo")]}}}, 1),
        ("workflow 層級 env", {"env": {"VIBESEC_MODE": "x"}, "jobs": {"a": {"steps": [step("echo")]}}}, 1),
        ("gate_verdict 步驟另寫判定", {"jobs": {"a": {"steps": [step(
            'python3 _trusted/scripts/gate_verdict.py enforce --trusted-root _trusted\n'
            'if [ "$VIBESEC_MODE" = enforce ]; then exit 1; fi')]}}}, 1),
        ("outputs['mode'] 寫法", {"jobs": {"a": {"steps": [{"name": "s", "if": "steps.trusted.outputs['mode'] == 'enforce'",
                                                          "run": "exit 1"}]}}}, 1),
        ("寫死升級的 gate_verdict", {"jobs": {"a": {"steps": [step(
            "python3 _trusted/scripts/gate_verdict.py enforce --trusted-root _trusted --mode enforce")]}}}, 0),
        ("只有註解提到", {"jobs": {"a": {"steps": [{"name": "說明 VIBESEC_MODE", "run":
            "# 以前這裡讀 VIBESEC_MODE 自己擋\n  # steps.trusted.outputs.mode\npython3 -I x.py"}]}}}, 0),
        ("shadow 輸出不算", {"jobs": {"a": {"steps": [{"name": "s", "continue-on-error": "${{ steps.trusted.outputs.shadow == 'true' }}",
                                                      "run": "python3 -I _trusted/scripts/env_guard.py --json"}]}}}, 0),
    ]:
        try:
            got = step_mode_decisions(wf)
        except Exception as e:
            got = None, f"例外 {type(e).__name__}：{e}"
        if isinstance(got, tuple) or len(got) != want:
            fails.append(f"step_mode_decisions「{label}」應回報 {want} 項（得到 {got}）")
    # staging 的 G5 api-probes 步驟持有雙帳號 token（#292）：固定執行 _trusted/scripts/g5_api_probes.py，
    # 不得有 VIBESEC_G5_PROBES 覆寫分支、間接變數執行或 inline 程式碼
    g5_ok_run = ("# 探針程式取自 default branch\n"
                 "if [ ! -f _trusted/scripts/g5_api_probes.py ]; then\n"
                 "  exit 1\n"
                 "fi\n"
                 "python3 _trusted/scripts/g5_api_probes.py\n")
    g5_wf = lambda run, env=None, job_env=None, wf_env=None: {
        **({"env": wf_env} if wf_env else {}),
        "jobs": {"blackbox": {
            **({"env": job_env} if job_env else {}),
            "steps": [{"name": "G5 api-probes（雙帳號 BOLA / JWT / SSRF / 設定外溢 / rate-limit）",
                       "run": run, **({"env": env} if env else {})}],
        }},
    }
    for label, wf, want_bad in [
        ("固定執行受信任腳本", g5_wf(g5_ok_run), False),
        ("支援 python3 -I 呼叫", g5_wf("python3 -I _trusted/scripts/g5_api_probes.py\n"), False),
        ("允許標準步驟 env", g5_wf(g5_ok_run, env={"VIBESEC_TARGET_URL": "x", "VIBESEC_CONFIG": "_trusted/vibesec.yaml"}), False),
        ("舊版 VIBESEC_G5_PROBES 覆寫分支", g5_wf(
            'S="${VIBESEC_G5_PROBES:-_trusted/scripts/g5_api_probes.py}"\npython3 "$S"\n'), True),
        ("改名變數覆寫分支", g5_wf(
            'S="${ALT_G5_SCRIPT:-_trusted/scripts/g5_api_probes.py}"\nbash "$S"\n'), True),
        ("步驟 env 含 VIBESEC_G5_PROBES", g5_wf(g5_ok_run, env={"VIBESEC_G5_PROBES": "x"}), True),
        ("步驟 env 含未授權變數", g5_wf(g5_ok_run, env={"ALT_PROBES": "x"}), True),
        ("job env 含 VIBESEC_G5_PROBES", g5_wf(g5_ok_run, job_env={"VIBESEC_G5_PROBES": "x"}), True),
        ("workflow env 含 VIBESEC_G5_PROBES", g5_wf(g5_ok_run, wf_env={"VIBESEC_G5_PROBES": "x"}), True),
        ("改跑 PR head 的 scripts/", g5_wf("python3 scripts/g5_api_probes.py\n"), True),
        ("else 退回本分支腳本", g5_wf(
            "if [ -f _trusted/scripts/g5_api_probes.py ]; then\n"
            "  python3 _trusted/scripts/g5_api_probes.py\n"
            "else\n"
            "  python3 scripts/g5_api_probes.py\n"
            "fi\n"), True),
        ("同行 || 退回本分支腳本", g5_wf("python3 _trusted/scripts/g5_api_probes.py || python3 scripts/g5_api_probes.py\n"), True),
        ("間接變數執行 python3 \"$S\"", g5_wf('S=_trusted/scripts/g5_api_probes.py\npython3 "$S"\n'), True),
        ("直接呼叫外夾帶額外指令", g5_wf(g5_ok_run + 'bash "$EXTRA"\n'), "額外指令"),
        ("只有缺檔守衛、漏掉執行腳本", g5_wf("if [ ! -f _trusted/scripts/g5_api_probes.py ]; then\n  exit 1\nfi\n"), "恰有一行"),
        ("重複呼叫探針腳本兩次", g5_wf(g5_ok_run + "python3 _trusted/scripts/g5_api_probes.py\n"), "恰有一行"),
        ("只有註解提到呼叫、實際未執行", g5_wf("# python3 _trusted/scripts/g5_api_probes.py\necho noop\n"), "恰有一行"),
        ("inline heredoc 判定", g5_wf(g5_ok_run + "python3 -I - <<'EOF'\nprint(1)\nEOF\n"), "inline"),
        ("inline python -c 判定", g5_wf(g5_ok_run + "python3 -c 'print(1)'\n"), "inline"),
        ("pipe 送進 python 判定", g5_wf(g5_ok_run + "echo 'print(1)' | python3\n"), "inline"),
        ("步驟缺席", {"jobs": {"blackbox": {"steps": [{"name": "其他步驟", "run": g5_ok_run}]}}}, "恰有一個"),
        ("步驟重複", {"jobs": {"a": g5_wf(g5_ok_run)["jobs"]["blackbox"],
                              "b": g5_wf(g5_ok_run)["jobs"]["blackbox"]}}, "恰有一個"),
    ]:
        try:
            got = g5_probes_wiring(wf)
        except Exception as e:
            got = None, f"例外 {type(e).__name__}：{e}"
        if isinstance(got, tuple):
            fails.append(f"g5_probes_wiring「{label}」拋出例外：{got}")
        elif want_bad is False and got:
            fails.append(f"g5_probes_wiring「{label}」應通過（得到 {got}）")
        elif want_bad and not got:
            fails.append(f"g5_probes_wiring「{label}」應回報問題（得到 {got}）")
        elif isinstance(want_bad, str) and not any(want_bad in m for m in got):
            fails.append(f"g5_probes_wiring「{label}」應回報含「{want_bad}」的問題（得到 {got}）")

    # #356：redteam 的評分 provider 只能由受信任樹的 g6_redteam_provider.py 依資料分級挑選（規則 7）
    g6_ok_run = ('set +e\nDECISION=$(python3 -I _trusted/scripts/g6_redteam_provider.py --target-kind "$TARGET_KIND" '
                 '--out "$RUNNER_TEMP/promptfoo-redteam.yaml"); rc=$?\nset -e\ncase "$rc:$DECISION" in\n'
                 '  0:provider=*) echo ok ;;\n  *) exit 0 ;;\nesac\n'
                 'timeout 1800 npx --yes "promptfoo@${PROMPTFOO_VERSION}" redteam run -c "$RUNNER_TEMP/promptfoo-redteam.yaml"\n')
    g6_wf = lambda run: {"jobs": {"blackbox": {"steps": [{"name": "G6 promptfoo redteam（選用）", "run": run}]}}}
    old_inline = ("python3 -I - <<'PY'\nprov = yaml.safe_load(open(\"_trusted/config/providers.yaml\"))[\"providers\"]\n"
                  "pid = f\"anthropic:messages:{prov['anthropic-cloud']['model']}\"\nPY\n")
    wiring = globals().get("g6_redteam_wiring")
    for label, wf, want_bad in [
        ("呼叫受信任腳本", g6_wf(g6_ok_run), False),
        ("註解提到 providers.yaml 不算", g6_wf("# 依 config/providers.yaml 的分級挑選\n" + g6_ok_run), False),
        ("改回 inline 選 provider（#356 以前）", g6_wf(old_inline), "inline"),
        ("寫死 anthropic provider ID", g6_wf(g6_ok_run + "PID=anthropic:messages:claude\n"), "寫死"),
        ("寫死 openai provider ID", g6_wf(g6_ok_run + "PID=openai:chat:gpt\n"), "寫死"),
        ("直接讀 providers.yaml", g6_wf(g6_ok_run + "yq .providers _trusted/config/providers.yaml\n"), "providers.yaml"),
        ("呼叫本分支的腳本", g6_wf(g6_ok_run.replace("_trusted/scripts/", "scripts/")), "g6_redteam_provider"),
        ("拿掉 -I", g6_wf(g6_ok_run.replace("python3 -I ", "python3 ")), "g6_redteam_provider"),
        ("步驟缺席", {"jobs": {"blackbox": {"steps": [{"name": "其他", "run": g6_ok_run}]}}}, "恰有一個"),
        ("忽略退出碼直接執行", g6_wf("python3 -I _trusted/scripts/g6_redteam_provider.py --target-kind lab --out x || true\n"
                                 "npx promptfoo redteam run -c x\n"), "退出碼"),
    ]:
        try:
            got = wiring(wf) if wiring else None
        except Exception as e:
            got = f"例外 {type(e).__name__}：{e}"
        if not isinstance(got, list):
            fails.append(f"g6_redteam_wiring「{label}」無法執行（得到 {got!r}）")
        elif want_bad is False and got:
            fails.append(f"g6_redteam_wiring「{label}」應通過（得到 {got}）")
        elif want_bad and not any(want_bad in m for m in got):
            fails.append(f"g6_redteam_wiring「{label}」應回報含「{want_bad}」的問題（得到 {got}）")

    # #366：workflow.md 第 7 步（中英兩段）的本機 gitleaks 必須帶 PR CI G2 用到的掃描旗標
    ci_run = ('"$RUNNER_TEMP/gitleaks" git . --config _trusted/config/gitleaks.toml --gitleaks-ignore-path .gitleaksignore \\\n'
              '  --ignore-gitleaks-allow --log-opts="--text --diff-merges=remerge ${RANGE}" --redact --no-banner --exit-code 0\n')
    pr_wf = lambda run: {"jobs": {"g2": {"steps": [{"id": "gitleaks", "name": "Gitleaks", "run": run}]}}}
    local = ('"$(python3 -I scripts/fetch_gitleaks.py)" git --config /tmp/wt-main/config/gitleaks.toml \\\n'
             '     --gitleaks-ignore-path /tmp/wt-main/.gitleaksignore --ignore-gitleaks-allow \\\n'
             '     --log-opts="--text --diff-merges=remerge origin/main..HEAD" --no-banner --redact .')
    md = lambda zh, en: (f"6. **code review**：…\n7. **本機 gitleaks**：\n   ```bash\n   {zh}\n   ```\n   必須沒有發現。\n8. **開 PR**：…\n"
                         f"\n6. **Code review**: …\n7. **Local gitleaks**:\n   ```bash\n   {en}\n   ```\n   must find nothing.\n8. **Open the PR**: …\n")
    drift = globals().get("local_gitleaks_flag_drift")
    for label, wf, text, want_bad in [
        ("中英兩段都帶三個旗標", pr_wf(ci_run), md(local, local), False),
        ("中文段的 log-opts 少 --diff-merges=remerge（#548 以前）", pr_wf(ci_run),
         md(local.replace(" --diff-merges=remerge", ""), local), "本機 gitleaks**」的 gitleaks --log-opts 少了 --diff-merges=remerge"),
        ("英文段沒有 --log-opts", pr_wf(ci_run),
         md(local, local.replace(' \\\n     --log-opts="--text --diff-merges=remerge origin/main..HEAD"', "")), "Local gitleaks**」的 gitleaks 沒有 --log-opts"),
        ("中文段少 --config", pr_wf(ci_run), md(local.replace("--config /tmp/wt-main/config/gitleaks.toml ", ""), local), "本機 gitleaks"),
        ("英文段少 --ignore-gitleaks-allow", pr_wf(ci_run), md(local, local.replace("--ignore-gitleaks-allow ", "")), "Local gitleaks"),
        ("第 8 步的旗標不算第 7 步的", pr_wf(ci_run),
         md(local.replace(" --ignore-gitleaks-allow", ""), local).replace("8. **開 PR**：…", "8. **開 PR**：--ignore-gitleaks-allow"), "--ignore-gitleaks-allow"),
        ("只有名稱相近的 --config-dir 不算 --config", pr_wf(ci_run),
         md(local.replace("--config /tmp/wt-main/config/gitleaks.toml", "--config-dir /tmp/wt-main/config"), local), "--config"),
        ("舊的第 7 步（#366 以前）", pr_wf(ci_run), md('gitleaks git --log-opts="--text origin/main..HEAD" --no-banner --redact .', local), "--config"),
        ("CI 少帶 --ignore-gitleaks-allow 也回報", pr_wf(ci_run.replace("--ignore-gitleaks-allow ", "")), md(local, local), "pr-gates.yml"),
        ("說明文字提到旗標不算", pr_wf(ci_run),
         md(local.replace(" --ignore-gitleaks-allow", ""), local).replace("   必須沒有發現。", "   必須沒有發現。以前沒帶 --ignore-gitleaks-allow 等旗標。"),
         "--ignore-gitleaks-allow"),
        ("步驟沒有程式碼區塊", pr_wf(ci_run), md(local, local).replace("   ```bash\n   " + local + "\n   ```\n   必須沒有發現。", "   必須沒有發現。", 1),
         "程式碼區塊"),
        ("步驟重新編號（第 6 步）仍找得到", pr_wf(ci_run), md(local, local).replace("7. **本機 gitleaks**", "6. **本機 gitleaks**"), False),
        ("找不到該步驟", pr_wf(ci_run), "6. **code review**：…\n", "步驟"),
        ("pr-gates 找不到 gitleaks step", {"jobs": {"g2": {"steps": [{"id": "other", "run": ci_run}]}}}, md(local, local), "無法比對"),
    ]:
        try:
            got = drift(wf, text) if drift else None
        except Exception as e:
            got = f"例外 {type(e).__name__}：{e}"
        if not isinstance(got, list):
            fails.append(f"local_gitleaks_flag_drift「{label}」無法執行（得到 {got!r}）")
        elif want_bad is False and got:
            fails.append(f"local_gitleaks_flag_drift「{label}」應通過（得到 {got}）")
        elif want_bad and not any(want_bad in m for m in got):
            fails.append(f"local_gitleaks_flag_drift「{label}」應回報含「{want_bad}」的問題（得到 {got}）")

    # #368：pr-gates 不監聽 edited；目標分支改變由 pr-base-changed.yml 以 fail 的 check 提醒
    pr_ok = {"on": {"pull_request": {"types": ["opened", "synchronize", "reopened"]}, "workflow_dispatch": None}}
    bc_ok = {"on": {"pull_request": {"types": ["opened", "synchronize", "reopened", "edited"]}},
             "permissions": {"contents": "read"},
             "jobs": {"base": {"name": "${{ github.event.action == 'edited' && !github.event.changes.base && '目標分支一致性（內文變更，不需重跑）' || '目標分支一致性' }}",
                               "runs-on": "ubuntu-latest", "permissions": {"contents": "read"},
                               "steps": [{"name": "判斷", "env": {"BASE_CHANGED": "${{ github.event.action == 'edited' && github.event.changes.base != null }}"},
                                          "run": 'if [ "$BASE_CHANGED" = "true" ]; then echo "::error::目標分支已變更"; exit 1; fi\n'}]}}}
    def mut(d, f):
        d = copy.deepcopy(d); f(d); return d
    # PyYAML 把 on: 讀成 True：兩種鍵都要認得
    yaml_on = lambda d: {(True if k == "on" else k): v for k, v in d.items()}
    wiring = globals().get("base_change_wiring")
    for label, pr, bc, want_bad in [
        ("正確設定", pr_ok, bc_ok, False),
        ("PyYAML 讀成 True 的 on 鍵", yaml_on(pr_ok), yaml_on(bc_ok), False),
        ("pr-gates 又監聽 edited", mut(pr_ok, lambda d: d["on"]["pull_request"]["types"].append("edited")), bc_ok, "edited"),
        ("pr-gates 沒有列 types（預設含 edited 以外的事件，但無法確認）", mut(pr_ok, lambda d: d["on"]["pull_request"].pop("types")), bc_ok, "types"),
        ("pr-base-changed.yml 缺席", pr_ok, None, "不存在"),
        ("少監聽 reopened", pr_ok, mut(bc_ok, lambda d: d["on"]["pull_request"]["types"].remove("reopened")), "reopened"),
        ("少監聽 edited", pr_ok, mut(bc_ok, lambda d: d["on"]["pull_request"]["types"].remove("edited")), "edited"),
        ("fail 條件沒有 changes.base", pr_ok, mut(bc_ok, lambda d: d["jobs"]["base"]["steps"][0]["env"].update(
            BASE_CHANGED="${{ github.event.action == 'edited' }}")), "changes.base"),
        ("含 actions/checkout", pr_ok, mut(bc_ok, lambda d: d["jobs"]["base"]["steps"].insert(0, {"uses": "actions/checkout@abc"})), "checkout"),
        ("workflow 權限過大", pr_ok, mut(bc_ok, lambda d: d["permissions"].update({"pull-requests": "write"})), "權限"),
        ("多給 pull-requests: read 也算超過", pr_ok, mut(bc_ok, lambda d: d["permissions"].update({"pull-requests": "read"})), "權限"),
        ("允許 checks: read（供 edited 查詢先前狀態）", pr_ok, mut(bc_ok, lambda d: (d["permissions"].update({"checks": "read"}),
                                                                          d["jobs"]["base"]["permissions"].update({"checks": "read"}))), False),
        ("checks: write 算超過", pr_ok, mut(bc_ok, lambda d: d["permissions"].update({"checks": "write"})), "權限"),
        ("job 權限過大", pr_ok, mut(bc_ok, lambda d: d["jobs"]["base"]["permissions"].update({"contents": "write"})), "權限"),
        ("沒有宣告 workflow 權限（預設權限）", pr_ok, mut(bc_ok, lambda d: d.pop("permissions")), "權限"),
        ("權限更小（{} 與 contents: none）", pr_ok, mut(bc_ok, lambda d: (d.update(permissions={}),
                                                                   d["jobs"]["base"].update(permissions={"contents": "none"}))), False),
    ]:
        try:
            got = wiring(pr, bc) if wiring else None
        except Exception as e:
            got = f"例外 {type(e).__name__}：{e}"
        if not isinstance(got, list):
            fails.append(f"base_change_wiring「{label}」無法執行（得到 {got!r}）")
        elif want_bad is False and got:
            fails.append(f"base_change_wiring「{label}」應通過（得到 {got}）")
        elif want_bad and not any(want_bad in m for m in got):
            fails.append(f"base_change_wiring「{label}」應回報含「{want_bad}」的問題（得到 {got}）")

    # #374：workflow 的 semgrep 不得以 --config p/<名稱> 讓 semgrep 自己下載；經 semgrep_registry.py fetch／annotate，帶 -j
    sg_ok = ('CONFIGS=$(python3 -I _trusted/scripts/semgrep_registry.py fetch --out "$RUNNER_TEMP/r" --record reports/semgrep-rulesets.json \\\n'
             '  _trusted/config/semgrep/vibesec-rules.yaml p/owasp-top-ten p/security-audit); rc=$?\n'
             'semgrep ci --disable-nosem -j 4 "${args[@]}" --sarif --output reports/semgrep.sarif || true\n'
             'python3 -I _trusted/scripts/semgrep_registry.py annotate --sarif reports/semgrep.sarif --record reports/semgrep-rulesets.json\n')
    sg_wf = lambda run: {"jobs": {"g3": {"steps": [{"name": "Semgrep", "run": run}]}}}
    wiring = globals().get("semgrep_registry_wiring")
    for label, wf, jobs, want_bad in [
        ("經 fetch／annotate、帶 -j 4", sg_wf(sg_ok), 4, False),
        ("註解提到 --config p/ 不算", sg_wf("# 以前用 --config p/security-audit\n" + sg_ok), 4, False),
        ("又用 --config p/（#374 以前）", sg_wf(sg_ok + "semgrep scan --config p/security-audit -j 4 .\n"), 4, "--config p/"),
        ("--config=r/ 的寫法", sg_wf(sg_ok.replace("semgrep ci --disable-nosem", "semgrep ci --config=r/python.x --disable-nosem")), 4, "--config"),
        ("沒有經 fetch", sg_wf(sg_ok.replace("semgrep_registry.py fetch", "other.py fetch")), 4, "fetch"),
        ("沒有 annotate", sg_wf(sg_ok.replace("semgrep_registry.py annotate", "other.py annotate")), 4, "annotate"),
        ("semgrep 沒有帶 -j", sg_wf(sg_ok.replace(" -j 4", "")), 4, "-j"),
        ("-j 與 SEMGREP_MAX_JOBS 不一致", sg_wf(sg_ok.replace(" -j 4", " -j 8")), 4, "-j"),
        ("沒有 semgrep 的 workflow 不檢查", {"jobs": {"x": {"steps": [{"run": "echo hi\n"}]}}}, 4, False),
        ("註解提到 semgrep_registry.py fetch 不算", sg_wf("# 用 semgrep_registry.py fetch 取得\n" + sg_ok.replace("semgrep_registry.py fetch", "other.py fetch")), 4, "fetch"),
        ("semgrep login 不是掃描（不要求 -j）", {"jobs": {"x": {"steps": [{"run": "semgrep login\n"}]}}}, 4, False),
        ("只是提到 semgrep 的 echo 不算呼叫", {"jobs": {"x": {"steps": [{"run": 'echo "semgrep exit=$code"\n'}]}}}, 4, False),
        ("短旗標 -c p/", sg_wf(sg_ok + "semgrep scan -c p/security-audit -j 4 .\n"), 4, "-c p/"),
        ("--config auto", sg_wf(sg_ok + "semgrep scan --config auto -j 4 .\n"), 4, "auto"),
        ("--config 換行後才接 p/", sg_wf(sg_ok + "semgrep scan -j 4 --config \\\n  p/security-audit .\n"), 4, "--config"),
        ("沒有子命令的舊寫法", sg_wf("semgrep --config p/security-audit -j 4 .\n"), 4, "--config"),
        ("fetch 在別的 step 不算", {"jobs": {"g3": {"steps": [{"name": "取得", "run": "python3 -I _trusted/scripts/semgrep_registry.py fetch --out x --record y a\n"},
                                                         {"name": "Semgrep", "run": sg_ok.replace("semgrep_registry.py fetch", "other.py fetch")}]}}}, 4, "fetch"),
    ]:
        try:
            got = wiring(wf, jobs) if wiring else None
        except Exception as e:
            got = f"例外 {type(e).__name__}：{e}"
        if not isinstance(got, list):
            fails.append(f"semgrep_registry_wiring「{label}」無法執行（得到 {got!r}）")
        elif want_bad is False and got:
            fails.append(f"semgrep_registry_wiring「{label}」應通過（得到 {got}）")
        elif want_bad and not any(want_bad in m for m in got):
            fails.append(f"semgrep_registry_wiring「{label}」應回報含「{want_bad}」的問題（得到 {got}）")

    # #320：G6 promptfoo 只能讀依受測服務宣告產生的設定（決定性測試、redteam），彙整步驟帶略過清單
    render = ('set +e\npython3 -I _trusted/scripts/g6_promptfoo_config.py --root _trusted --template {tpl} \\\n'
              '  --target "$VIBESEC_TARGET_URL" --out {out} --skips reports/g6-profile-skips-{kind}.json; prc=$?\nset -e\n'
              'case "$prc" in\n  0) ;;\n  3) echo "未宣告"; exit 0 ;;\n  *) echo "無效"; exit 0 ;;\nesac\n')
    eval_ok = render.format(tpl="_trusted/config/promptfoo/tests.yaml", out="t.yaml", kind="eval") + \
        'npx --yes "promptfoo@${V}" eval -c t.yaml --no-cache\n'
    red_ok = ('DECISION=$(python3 -I _trusted/scripts/g6_redteam_provider.py --target-kind lab --out p.yaml); rc=$?\n' +
              render.format(tpl="p.yaml", out="r.yaml", kind="redteam") + 'npx --yes "promptfoo@${V}" redteam run -c r.yaml\n')
    gate_ok = ("args=(--eval e.json --profile-skips reports/g6-profile-skips-eval.json --redteam-config r.yaml)\n"
               "[ -f reports/g6-profile-skips-garak.json ] && args+=(--profile-skips reports/g6-profile-skips-garak.json)\n")
    garak_ok = ("if python3 -I _trusted/scripts/garak_config.py --root _trusted --template t --target \"$U\" --out g.yaml \\\n"
                "     --skips reports/g6-profile-skips-garak.json; then config_ok=1; fi\n"
                "  garak --config g.yaml --report_prefix g6-garak\n")

    def pf_wf(eval_run=eval_ok, red_run=red_ok, gate_run=gate_ok, garak_run=garak_ok):
        return {"jobs": {"blackbox": {"steps": [{"name": "G6 promptfoo eval（決定性測試）", "run": eval_run},
                                                {"name": "G6 promptfoo redteam（選用）", "run": red_run},
                                                {"name": "G6 garak（LLM 漏洞掃描）", "run": garak_run},
                                                {"name": "G6 彙整（…）", "run": gate_run}]}}}
    pf_wiring = globals().get("g6_promptfoo_wiring")
    for label, wf, want_bad in [
        ("依宣告產生設定", pf_wf(), False),
        ("鎖定安裝二進位檔", pf_wf(
            eval_run=eval_ok.replace('npx --yes "promptfoo@${V}"', '"$PF_DIR/node_modules/.bin/promptfoo"'),
            red_run=red_ok.replace('npx --yes "promptfoo@${V}"', '"$PF_DIR/node_modules/.bin/promptfoo"'),
        ), False),
        ("直接讀受信任樹的範本", pf_wf(eval_run=eval_ok.replace("eval -c t.yaml", "eval -c _trusted/config/promptfoo/tests.yaml")), "-c"),
        ("沒有產生程式", pf_wf(eval_run='npx --yes "promptfoo@${V}" eval -c t.yaml\n'), "依受測服務宣告產生"),
        ("退出碼 3 也往下執行", pf_wf(eval_run=eval_ok.replace('3) echo "未宣告"; exit 0 ;;', "3) ;;")), "退出碼"),
        ("沒有 *) 分支", pf_wf(eval_run=eval_ok.replace('  *) echo "無效"; exit 0 ;;\n', "")), "退出碼"),
        ("inline 程式碼", pf_wf(eval_run=eval_ok + "python3 - <<'PY'\nprint(1)\nPY\n"), "inline"),
        ("redteam 讀 provider 的原始輸出", pf_wf(red_run=red_ok.replace("redteam run -c r.yaml", "redteam run -c p.yaml")), "-c"),
        ("彙整步驟沒有略過清單", pf_wf(gate_run="args=(--eval e.json --redteam-config r.yaml)\n"), "--profile-skips"),
        ("garak 沒有寫出略過清單", pf_wf(garak_run=garak_ok.replace(" --skips reports/g6-profile-skips-garak.json", "")), "--skips"),
        ("garak 產生程式沒有 -I", pf_wf(garak_run=garak_ok.replace("python3 -I ", "python3 ")), "依受測服務宣告產生 garak 設定"),
        ("garak 產生程式沒有 --root _trusted", pf_wf(garak_run=garak_ok.replace("--root _trusted ", "")), "--root"),
        ("garak 讀的不是產生的設定", pf_wf(garak_run=garak_ok.replace("garak --config g.yaml", "garak --config t")), "--config"),
        ("彙整步驟沒有 garak 的略過清單",
         pf_wf(gate_run=gate_ok.replace("[ -f reports/g6-profile-skips-garak.json ] && args+=(--profile-skips reports/g6-profile-skips-garak.json)\n", "")),
         "garak 的略過清單"),
        ("彙整步驟只把 garak 的略過清單寫在 echo",
         pf_wf(gate_run=gate_ok.replace("&& args+=(--profile-skips reports/g6-profile-skips-garak.json)",
                                        "&& echo args+=(--profile-skips reports/g6-profile-skips-garak.json)")),
         "garak 的略過清單"),
        ("彙整步驟比對受信任樹的 redteam 範本",
         pf_wf(gate_run=gate_ok.replace("--redteam-config r.yaml", "--redteam-config _trusted/config/promptfoo/promptfooconfig.yaml")),
         "--redteam-config"),
    ]:
        try:
            got = pf_wiring(wf) if pf_wiring else None
        except Exception as e:
            got = f"例外 {type(e).__name__}：{e}"
        if not isinstance(got, list):
            fails.append(f"g6_promptfoo_wiring「{label}」無法執行（得到 {got!r}）")
        elif want_bad is False and got:
            fails.append(f"g6_promptfoo_wiring「{label}」應通過（得到 {got}）")
        elif want_bad and not got:
            fails.append(f"g6_promptfoo_wiring「{label}」應回報問題（得到 {got}）")
        elif isinstance(want_bad, str) and not any(want_bad in m for m in got):
            fails.append(f"g6_promptfoo_wiring「{label}」應回報含「{want_bad}」的問題（得到 {got}）")

    # #505：第三方工具只能打授權目標（ZAP -O、promptfoo／garak 經出口代理、g6_gate 讀代理紀錄）
    zap_ok = ('docker run --rm --network=host -v "$W:/zap/wrk/:rw" "$ZAP_IMAGE" \\\n'
              '  zap-api-scan.py -t "${VIBESEC_TARGET_URL%/}/openapi.json" -f openapi -J report_json.json -c rules.conf \\\n'
              '  -I -O "${VIBESEC_TARGET_URL%/}"\n')
    serve = lambda log, extra="": (f'python3 -I _trusted/scripts/egress_proxy.py serve --allow "$VIBESEC_TARGET_URL" \\\n'
                                   f'  --log {log} --port-file "$PORT_FILE"{extra} &\n')
    pf_ok = (serve("reports/g6-egress-promptfoo.jsonl", " --expected-refusal r.promptfoo.app") +
             'HTTP_PROXY="$PROXY" HTTPS_PROXY="$PROXY" NO_PROXY="" \\\n'
             '  npm_config_offline=true npx --yes "promptfoo@${V}" eval -c t.yaml --no-cache\n')
    gk_ok = (serve("reports/g6-egress-garak.jsonl") +
             'python3 -I _trusted/scripts/garak_config.py --root _trusted --out g.yaml --proxy "http://127.0.0.1:$(cat "$PORT_FILE")"\n'
             'garak --config g.yaml\n')
    gate_eg = ("args=(--eval e.json --egress-log promptfoo=reports/g6-egress-promptfoo.jsonl "
               "--egress-log garak=reports/g6-egress-garak.jsonl)\npython3 _trusted/scripts/g6_gate.py \"${args[@]}\"\n")

    def eg_wf(zap=zap_ok, pf=pf_ok, gk=gk_ok, gate=gate_eg, extra=()):
        return {"jobs": {"blackbox": {"steps": [
            {"name": "ZAP API Scan（OpenAPI）", "run": zap}, {"name": "G6 promptfoo eval（決定性）", "run": pf},
            {"name": "G6 garak（LLM）", "run": gk}, {"name": "G6 彙整（x）", "run": gate}, *extra]}}}
    fails += _wiring_cases("blackbox_egress_wiring", blackbox_egress_wiring, [
        ("接線正確", eg_wf(), False),
        ("promptfoo 鎖定安裝二進位檔且前有 notice", eg_wf(
            pf='echo "::notice::G6 promptfoo eval 未執行"\n'
               + pf_ok.replace('npx --yes "promptfoo@${V}"', '"$PF_DIR/node_modules/.bin/promptfoo"'),
        ), False),
        ("ZAP API Scan 沒有 -O", eg_wf(zap=zap_ok.replace(' -O "${VIBESEC_TARGET_URL%/}"', "")), "-O"),
        ("-O 只在註解裡", eg_wf(zap=zap_ok.replace(' -O "${VIBESEC_TARGET_URL%/}"', "") + "# -O x\n"), "-O"),
        ("改回 ZAP action", eg_wf(extra=[{"name": "ZAP Baseline", "uses": "zaproxy/action-baseline@" + "0" * 40}]),
         "zaproxy/action-baseline"),
        ("ZAP API Scan 不見了", eg_wf(zap="echo skip\n"), "zap-api-scan.py"),
        ("promptfoo 沒有出口代理", eg_wf(pf=pf_ok.split("&\n", 1)[1]), "啟動出口代理"),
        ("promptfoo 那一行沒有 HTTPS_PROXY", eg_wf(pf=pf_ok.replace('HTTPS_PROXY="$PROXY" ', "")), "HTTP_PROXY／HTTPS_PROXY"),
        ("promptfoo 不是只讀快取", eg_wf(pf=pf_ok.replace("npm_config_offline=true ", "")), "npm_config_offline"),
        ("代理允許的不是授權目標", eg_wf(pf=pf_ok.replace('--allow "$VIBESEC_TARGET_URL"', "--allow http://evil.example")), "--allow"),
        ("promptfoo 代理紀錄寫到別處", eg_wf(pf=pf_ok.replace("g6-egress-promptfoo.jsonl", "x.jsonl")), "--log"),
        ("garak 沒有 --proxy", eg_wf(gk=gk_ok.replace(' --proxy "http://127.0.0.1:$(cat "$PORT_FILE")"', "")), "--proxy"),
        ("garak 沒有出口代理", eg_wf(gk=gk_ok.split("&\n", 1)[1]), "G6 garak"),
        ("彙整步驟沒有 garak 的代理紀錄", eg_wf(gate=gate_eg.replace(" --egress-log garak=reports/g6-egress-garak.jsonl", "")),
         "--egress-log garak="),
        ("彙整步驟不見了", {"jobs": {"blackbox": {"steps": eg_wf()["jobs"]["blackbox"]["steps"][:3]}}}, "G6 彙整"),
    ])

    # #510：外部目標的 artifact 只有閘門結果
    up = lambda cond, path: {"name": "Upload", "uses": "actions/upload-artifact@" + "0" * 40, "if": cond, "with": {"path": path}}
    ext_paths = "reports/g5-gate.json\nreports/g6-gate.json\nreports/g5-api-probes.sarif\nreports/g6.sarif\nreports/blackbox-status.md\n"
    ext_if = "always() && steps.target.outputs.is_vulnapp != 'true'"
    art = lambda *steps: {"jobs": {"blackbox": {"steps": list(steps)}}}
    fails += _wiring_cases("semgrep_sarif_redaction", semgrep_sarif_redaction, _redaction_cases())
    fails += _merge_diff_and_suppression_selftest()
    fails += _issue557_selftest()
    fails += _wiring_cases("blackbox_artifact_scope", blackbox_artifact_scope, [
        ("靶場完整、外部只有閘門結果", art(up(LAB_UPLOAD_IF, "reports/"), up(ext_if, ext_paths)), False),
        ("外部只上傳部分閘門結果", art(up(ext_if, "reports/g6-gate.json")), False),
        ("外部也上傳整個 reports/", art(up(LAB_UPLOAD_IF, "reports/"), up(ext_if, "reports/")), "reports/"),
        ("外部多了 promptfoo 原始輸出", art(up(ext_if, ext_paths + "reports/g6-promptfoo.json")), "g6-promptfoo.json"),
        ("外部用萬用字元", art(up(ext_if, "reports/*.json")), "reports/*.json"),
        ("只有一個不分目標的完整上傳", art(up("always()", "reports/")), "reports/"),
        ("靶場條件被放寬（|| 也會在外部執行）",
         art(up("always() || steps.target.outputs.is_vulnapp == 'true'", "reports/"), up(ext_if, ext_paths)), "reports/"),
        ("外部沒有指定 path", art(up(ext_if, "")), "未指定"),
        ("沒有外部目標的上傳", art(up(LAB_UPLOAD_IF, "reports/")), "沒有外部目標"),
    ])
    return fails



def _issue557_selftest() -> list[str]:
    cases = [
        ("text=True 沒有 encoding", 'subprocess.run(["git"], text=True)\n', 1),
        ("text=True 有 encoding", 'subprocess.run(["git"], text=True, encoding="utf-8")\n', 0),
        ("text=False 不管", 'subprocess.run(["git"], text=False)\n', 0),
        ("text=變數也要 encoding", 'subprocess.run(["git"], text=t)\n', 1),
        ("sys.executable 沒有 -X utf8", 'subprocess.run([sys.executable, "-I", "x.py"], capture_output=True)\n', 1),
        ("sys.executable 有 -X utf8", 'subprocess.run([sys.executable, "-X", "utf8", "-I", "x.py"])\n', 0),
        ("-X 放在後面不算", 'subprocess.run([sys.executable, "-I", "-X", "utf8"])\n', 1),
        ("PYTHON 常數", 'subprocess.run([PYTHON, "-c", "1"])\n', 1),
        ("env 明示 PYTHONUTF8", 'subprocess.run([sys.executable, "-c", "1"], env={**os.environ, "PYTHONUTF8": "0"})\n', 0),
        ("兩項都缺", 'subprocess.run([sys.executable, "x.py"], text=True)\n', 2),
        ("不是子程序的 text= 參數", 'self.write_override(text=text)\n', 0),
        ("check_output 也算", 'subprocess.check_output(["git"], text=True)\n', 1),
        ("非 Python 指令", 'subprocess.run(["semgrep", "--version"])\n', 0),
        ("無法剖析", 'subprocess.run(\n', 1),
    ]
    fails = []
    for label, src, want in cases:
        got = subprocess_utf8_problems(src)
        if len(got) != want:
            fails.append(f"subprocess_utf8_problems（{label}）：預期 {want} 筆，得到 {got}")
    return fails


def _merge_diff_and_suppression_selftest() -> list[str]:
    """#548：gitleaks 的 --log-opts、行內抑制標記清單、g3_sast.py 的標記、checkov skip-path。"""
    gl = lambda run: {"jobs": {"g2": {"steps": [{"name": "Gitleaks", "run": run}]}}}
    ok = ('"$RUNNER_TEMP/gitleaks" git . --config c.toml \\\n'
          '  --ignore-gitleaks-allow --log-opts="--text --diff-merges=remerge ${RANGE}" \\\n  --redact --exit-code 0\n')
    fails = _wiring_cases("gitleaks_log_opts", gitleaks_log_opts, [
        ("帶 --text 與 --diff-merges=remerge", gl(ok), False),
        ("nightly 的全歷史寫法", gl('"$RUNNER_TEMP/gitleaks" git --log-opts="--text --all --full-history --diff-merges=remerge" .\n'), False),
        ("下載 gitleaks 的步驟不算", gl('curl -o "$RUNNER_TEMP/gitleaks.tgz" https://x/gitleaks/gitleaks/releases\n'), False),
        ("少 --diff-merges=remerge（#548 以前）", gl(ok.replace(" --diff-merges=remerge", "")), "少了 --diff-merges=remerge"),
        ("少 --text", gl(ok.replace("--text ", "")), "少了 --text"),
        ("first-parent 不算", gl(ok.replace("remerge", "first-parent")), "少了 --diff-merges=remerge"),
        ("沒有 --log-opts", gl('"$RUNNER_TEMP/gitleaks" git . --config c.toml --redact\n'), "沒有 --log-opts"),
        ("--log-opts 只寫在註解", gl('# --log-opts="--text --diff-merges=remerge"\n"$RUNNER_TEMP/gitleaks" git . --redact\n'), "沒有 --log-opts"),
        ("PATH 上的 gitleaks 也檢查", gl("gitleaks git --log-opts=--text .\n"), "少了 --diff-merges=remerge"),
    ])
    sed = ("LC_ALL=C sed -i -E 's/checkov:skip/checkov-skip-disabled-by-vibesec/g; s/bridgecrew:skip/bridgecrew-skip-x/g; "
           "s/trivy:ignore/trivy-ignore-x/g; s/tfsec:ignore/tfsec-ignore-x/g' -- \"$f\"\n")
    pat = "'checkov:skip|bridgecrew:skip|trivy:ignore|tfsec:ignore'"
    good = (f"git grep -lzaE {pat} -- . > \"$L\"\nwhile read f; do\n  {sed}done < \"$L\"\n"
            f"git grep -qaE {pat} -- .\n")
    sup = lambda run, name="S": {"jobs": {"j": {"steps": [{"name": name, "run": run}]}}}
    check = lambda wf: inline_suppression_wiring(wf, "j", "S")
    fails += _wiring_cases("inline_suppression_wiring", check, [
        ("四個標記都找、都改寫", sup(good), False),
        ("找不到步驟", sup(good, name="其他"), "應恰有一個「S」步驟"),
        ("改寫前的 git grep 少 tfsec:ignore", sup(good.replace("|tfsec:ignore'", "'", 1)), "少了 tfsec:ignore"),
        ("改寫後的複查少 bridgecrew:skip", sup(good[::-1].replace("|bridgecrew:skip"[::-1], "", 1)[::-1]), "少了 bridgecrew:skip"),
        ("只有兩個標記（#548 以前）", sup(good.replace("|bridgecrew:skip", "").replace("|tfsec:ignore", "")), "少了 bridgecrew:skip、tfsec:ignore"),
        ("沒有改寫後的複查", sup(good.rsplit("git grep", 1)[0]), "各一個 git grep"),
        ("sed 沒有改寫 bridgecrew:skip", sup(good.replace(" s/bridgecrew:skip/bridgecrew-skip-x/g;", "")), "sed 沒有改寫 bridgecrew:skip"),
        ("改寫成仍含冒號的字串", sup(good.replace("tfsec-ignore-x", "tfsec:ignore-x")), "不得含冒號"),
        ("sed 只寫在註解", sup(good.replace("  LC_ALL", "  # LC_ALL")), "沒有 sed 改寫"),
    ])
    src = lambda v: f'# 說明\nINLINE_SUPPRESSIONS = r"{v}"\n'
    fails += _wiring_cases("g3_inline_marker_drift", g3_inline_marker_drift, [
        ("與清單一致", src("checkov:skip=|bridgecrew:skip=|trivy:ignore|tfsec:ignore"), False),
        ("少兩個舊寫法（#548 以前）", src("checkov:skip=|trivy:ignore"), "少了 bridgecrew:skip"),
        ("多出清單外的標記", src("checkov:skip=|bridgecrew:skip=|trivy:ignore|tfsec:ignore|kics-scan ignore"), "清單外"),
        ("找不到常數", "X = 1\n", "找不到 INLINE_SUPPRESSIONS"),
    ])
    fails += _wiring_cases("checkov_skip_paths", checkov_skip_paths, [
        ("錨定的目錄名", {"skip-path": ["(^|/)dist(/|$)", "(^|/)\\.venv(/|$)", "(^|/)node_modules(/|$)"]}, False),
        ("沒有 skip-path", {}, False),
        ("子字串（#548 以前）", {"skip-path": ["dist"]}, "'dist' 不是錨定"),
        ("只錨定開頭", {"skip-path": ["(^|/)build"]}, "不是錨定"),
        (". 沒跳脫", {"skip-path": ["(^|/).venv(/|$)"]}, "不是錨定"),
        ("多層路徑", {"skip-path": ["(^|/)examples/vulnapp/infra(/|$)"]}, "不是錨定"),
        ("不是清單", {"skip-path": "dist"}, "應是清單"),
    ])
    fails += _wiring_cases("node_runtime_pinned", node_runtime_pinned, _node_pin_cases())
    pr = {"types": ["opened", "synchronize", "reopened"]}
    fails += _wiring_cases("pr_gates_triggers", pr_gates_triggers, [
        ("只有 pull_request", {True: {"pull_request": pr}}, False),
        ("字串鍵 on", {"on": {"pull_request": pr}}, False),
        ("加回 workflow_dispatch", {True: {"pull_request": pr, "workflow_dispatch": None}}, "workflow_dispatch"),
        ("push", {True: {"pull_request": pr, "push": {"branches": ["main"]}}}, "push"),
        ("pull_request_target", {True: {"pull_request_target": pr}}, "pull_request_target"),
        ("清單形式", {True: ["pull_request", "workflow_dispatch"]}, "無法確認"),
        ("缺 on", {}, "無法確認"),
    ])
    rev = "const r = await github.paginate(github.rest.pulls.listReviews, {});\n"
    perm = "await github.rest.repos.getCollaboratorPermissionLevel({username: u});\n"
    step = lambda script: {"jobs": {"j": {"steps": [{"name": "s", "with": {"script": script}}, {"run": "echo listReviews"}]}}}
    fails += _wiring_cases("approval_permission_wiring", approval_permission_wiring, [
        ("有權限 API", step(rev + perm), False),
        ("不讀 review", step("core.info('x')"), False),
        ("只看 author_association", step(rev + "if (TRUSTED.has(r.author_association)) ok.push(r);"), "getCollaboratorPermissionLevel"),
        ("呼叫名打錯（只出現在字串裡）", step(rev + "await github.rest.repos.getCollaboratorPermissionLevelX({username: u});\n"),
         "getCollaboratorPermissionLevel"),
        ("只出現在註解", step(rev + "// getCollaboratorPermissionLevel\n"), "getCollaboratorPermissionLevel"),
    ])
    fails += _issue549_selftest()
    fails += _issue554_selftest()
    fails += _issue362_330_selftest()
    fails += _enrichment_wiring_selftest()
    fails += _nightly_reports_wiring_selftest()
    return fails


def _nightly_reports_wiring_selftest() -> list[str]:
    ok = {"jobs": {"nightly-reports": {"if": "always()", "steps": [
        {"name": "reports", "run": f"{NIGHTLY_BUILD_REPORTS_CALL} --out-dir reports/nightly\n"},
        {"name": "upload", "uses": "actions/upload-artifact@0" * 1, "with": {"name": "vibesec-nightly-reports"}},
    ]}}}
    bad_inline = {"jobs": {"nightly-reports": {"if": "always()", "steps": [
        {"name": "reports", "run": "python3 -I - <<'EOF'\n# build_reports.py\nEOF\n"},
        {"name": "upload", "with": {"name": "vibesec-nightly-reports"}},
    ]}}}
    bad_coe = {"jobs": {"nightly-reports": {"if": "always()", "steps": [
        {"name": "reports", "continue-on-error": True, "run": f"{NIGHTLY_BUILD_REPORTS_CALL} --out-dir reports/nightly\n"},
        {"name": "upload", "with": {"name": "vibesec-nightly-reports"}},
    ]}}}
    bad_missing = {"jobs": {"g1-full": {"steps": []}}}
    fails = []
    if nightly_reports_wiring(ok):
        fails.append(f"nightly_reports_wiring 合法接線應通過：{nightly_reports_wiring(ok)}")
    if not any("inline" in m for m in nightly_reports_wiring(bad_inline)):
        fails.append("nightly_reports_wiring 應擋下 inline Python")
    if not any("continue-on-error" in m for m in nightly_reports_wiring(bad_coe)):
        fails.append("nightly_reports_wiring 應擋下 continue-on-error")
    if not any("build_reports.py" in m for m in nightly_reports_wiring(bad_missing)):
        fails.append("nightly_reports_wiring 應擋下缺少 build_reports.py")
    return fails


def _enrichment_wiring_selftest() -> list[str]:
    ok_pr = {"jobs": {"g1-supply-chain": {"steps": [{"name": "EPSS", "run": f"{ENRICH_TRUSTED_CALL} --out reports/enrichment.json --online\n"}]}}}
    ok_ng = {"jobs": {"g1-full": {"steps": [{"name": "EPSS", "run": f"{ENRICH_LOCAL_CALL} --out reports/enrichment.json --online\n"}]}}}
    bad_inline = {"jobs": {"g1-full": {"steps": [{"name": "EPSS", "run": "python3 -I - <<'EOF'\nopen('reports/enrichment.json','w')\nEOF\n"}]}}}
    bad_coe = {"jobs": {"g1-full": {"steps": [{"name": "EPSS", "continue-on-error": True, "run": f"{ENRICH_LOCAL_CALL} --out reports/enrichment.json\n"}]}}}
    bad_untrusted = {"jobs": {"g1-supply-chain": {"steps": [{"name": "EPSS", "run": f"{ENRICH_LOCAL_CALL} --out reports/enrichment.json\n"}]}}}
    fails = []
    if enrichment_wiring(ok_pr, ok_ng):
        fails.append(f"enrichment_wiring 合法接線應通過：{enrichment_wiring(ok_pr, ok_ng)}")
    if not any("inline" in m for m in enrichment_wiring(ok_pr, bad_inline)):
        fails.append("enrichment_wiring 應擋下 inline Python")
    if not any("continue-on-error" in m for m in enrichment_wiring(ok_pr, bad_coe)):
        fails.append("enrichment_wiring 應擋下 continue-on-error")
    if not any(ENRICH_TRUSTED_CALL in m for m in enrichment_wiring(bad_untrusted, ok_ng)):
        fails.append("enrichment_wiring 應擋下 PR 呼叫非 _trusted/ 腳本")
    return fails


def _issue362_330_selftest() -> list[str]:
    """ruling_trust_wiring／inline_ruling_checks（#362）、unpinned_containers（#330）。"""
    fails = []
    call = ('VIBESEC_PROJECT_ROOT="$GITHUB_WORKSPACE" python3 -I _trusted/scripts/ruling.py trust \\\n'
            '  --base "$B" --head "$H" --pr-author "$A" \\\n  --reviews r.json --commits c.json $FLAG\n')
    probe = "if ! python3 -I _trusted/scripts/ruling.py trust --help > /dev/null 2>&1; then exit 1; fi\n"

    def rt(run=probe + call, on=("pull_request", "pull_request_review"), **extra):
        return {"on": {t: None for t in on}, "jobs": {"j": {"steps": [{"name": "s", "run": run, **extra}]}}}
    fails += _wiring_cases("ruling_trust_wiring", ruling_trust_wiring, [
        ("正確", rt(), False),
        ("缺 review 觸發", rt(on=("pull_request",)), "pull_request_review"),
        ("只有 --help 探測", rt(run=probe), "沒有以 python3 -I"),
        ("沒有 -I", rt(run=call.replace(" -I ", " ")), "沒有以 python3 -I"),
        ("執行受驗樹的 ruling.py", rt(run=call.replace("_trusted/scripts", "scripts")), "沒有以 python3 -I"),
        ("缺 --commits", rt(run=call.replace("--commits c.json", "")), "--commits"),
        ("缺 --reviews", rt(run=call.replace("--reviews r.json", "")), "--reviews"),
        ("呼叫在註解裡", rt(run="# " + call.replace("\\\n", " ")), "沒有以 python3 -I"),
        ("continue-on-error", rt(**{"continue-on-error": True}), "continue-on-error"),
    ])

    def grr(types=("submitted", "dismissed"), trusted=True, static_cmd="python3 -I _trusted/scripts/g4_static.py --target . --out reports",
            gate_cmd="python3 -I _trusted/scripts/g4_review.py gate --static a --head b --base c --pr-author d --approvers e --commits f",
            extra_on=None):
        steps = []
        if trusted:
            steps.append({"uses": "./_trusted/.github/actions/vibesec-trusted"})
        if static_cmd:
            steps.append({"run": static_cmd})
        if gate_cmd:
            steps.append({"run": gate_cmd})
        on = {"pull_request_review": {"types": list(types)}}
        if extra_on:
            on.update(extra_on)
        return {"on": on, "jobs": {"rerun": {"steps": steps}}}
    fails += _wiring_cases("g4_review_rerun_wiring", g4_review_rerun_wiring, [
        ("正確", grr(), False),
        ("缺檔", None, "不存在"),
        ("少 dismissed", grr(types=("submitted",)), "dismissed"),
        ("含 pull_request_target", grr(extra_on={"pull_request_target": {}}), "pull_request_target"),
        ("缺 vibesec-trusted", grr(trusted=False), "vibesec-trusted"),
        ("缺 g4_static", grr(static_cmd=""), "g4_static"),
        ("缺 --commits", grr(gate_cmd="python3 -I _trusted/scripts/g4_review.py gate --static a --head b --base c --pr-author d --approvers e"), "--commits"),
    ])

    def wf(run=None, script=None):
        st = {"name": "s"}
        if run is not None:
            st["run"] = run
        if script is not None:
            st["with"] = {"script": script}
        return {"jobs": {"j": {"steps": [st]}}}
    fails += _wiring_cases("inline_ruling_checks", inline_ruling_checks, [
        ("受信任樹 -I", wf(run=call), False),
        ("--help 探測", wf(run=probe), False),
        ("inline python 判定 decided_by", wf(run="python3 -I - <<'PY'\nh = d['decided_by']['handle']\nPY\n"), "decided_by"),
        ("github-script 判定 decided_by", wf(script="if (doc.decided_by.handle === author) core.setFailed('x');"), "decided_by"),
        ("受驗樹的 ruling.py", wf(run=call.replace("_trusted/scripts", "scripts")), "只能用受信任樹"),
        ("不帶 -I", wf(run=call.replace(" -I ", " ")), "沒有 -I"),
        ("註解裡的 decided_by 不算", wf(run="# decided_by 由 trust 判定\n" + call), False),
    ])
    digest = "sha256:" + "0" * 64
    signing = {"permissions": {"attestations": "write"}}
    fails += _wiring_cases("attestation_ref_problems", attestation_ref_problems, [
        ("僅 main", {"jobs": {"sign": {**signing, "if": "always() && github.ref == 'refs/heads/main'"}}}, False),
        ("任意 ref", {"jobs": {"sign": signing}}, "attestations: write"),
    ])
    fails += _wiring_cases("unpinned_containers", unpinned_containers, [
        ("digest", {"jobs": {"j": {"container": {"image": f"semgrep/semgrep:1.187.0@{digest}"}}}}, False),
        ("字串寫法 digest", {"jobs": {"j": {"container": f"semgrep/semgrep@{digest}"}}}, False),
        ("沒有 container", {"jobs": {"j": {"steps": []}}}, False),
        ("只釘 tag", {"jobs": {"j": {"container": {"image": "semgrep/semgrep:1.187.0"}}}}, "沒有釘 sha256 digest"),
        ("字串寫法只釘 tag", {"jobs": {"j": {"container": "semgrep/semgrep:1.187.0"}}}, "沒有釘 sha256 digest"),
        ("digest 長度不對", {"jobs": {"j": {"container": {"image": "x@sha256:abc"}}}}, "沒有釘 sha256 digest"),
        ("docker run 只釘 tag", {"jobs": {"j": {"steps": [{"run": "docker run --rm example:stable"}]}}}, "docker run"),
        ("services 只釘 tag", {"jobs": {"j": {"services": {"db": {"image": "postgres:17"}}}}}, "services.db"),
        ("container 沒有 image", {"jobs": {"j": {"container": {"options": "--user root"}}}}, "沒有釘 sha256 digest"),
    ])
    # 輕量契約（CODING_STANDARDS §4）；邊界與繞過寫法在 tests/test_dockerfile_pins.py
    h = "c" * 64
    fails += _wiring_cases("dockerfile_pin_problems", dockerfile_pin_problems, [
        ("釘 digest、下載後以 ARG 的雜湊核對", f"FROM debian@{digest}\nARG S={h}\nRUN curl -fsSLo /t https://x.example/t \\\n"
                                          " && echo \"${S}  /t\" | sha256sum -c -\n", False),
        ("FROM 只釘 tag", "FROM debian:bookworm-slim\n", "沒有釘 sha256 digest"),
        ("curl | sh", "FROM scratch\nRUN curl -fsSL https://x.example/i | sh\n", "交給直譯器執行"),
        ("下載後沒有核對", "FROM scratch\nRUN curl -fsSLo /t https://x.example/t && tar -xf /t\n", "沒有以寫死的 SHA-256 核對"),
    ])
    return fails


def _issue549_selftest() -> list[str]:
    """#549：workflow 層級 permissions（flow 寫法、缺席）、uses 釘 SHA、pre-commit rev 釘 SHA、PR workflow 依 job 的
    scripts/ 檢查（含 -m 與 cd 寫法）、KEV feed 不沿用快取。各一正一反以上。"""
    fails = []
    for label, text, want in (
            ("block 唯讀", "on: push\npermissions:\n  contents: read\njobs: {}\n", []),
            ("空 mapping", "on: push\npermissions: {}\njobs: {}\n", []),
            ("block write", "on: push\npermissions:\n  contents: write\njobs: {}\n", ["contents: write"]),
            ("flow write", "on: push\npermissions: {contents: write, issues: read}\njobs: {}\n", ["contents: write"]),
            ("write-all", "on: push\npermissions: write-all\njobs: {}\n", ["write-all"]),
            ("缺 permissions", "on: push\njobs: {}\n", ["沒有宣告"]),
            ("job 層級的 write 不算", "on: push\npermissions: {}\njobs:\n  a:\n    permissions: {issues: write}\n", [])):
        got = workflow_write_permissions(text)
        if (want == [] and got) or (want and not (len(got) == 1 and want[0] in got[0])):
            fails.append(f"workflow_write_permissions（{label}）：預期 {want}，得到 {got}")
    sha = "a" * 40
    fails += _wiring_cases("unpinned_uses", unpinned_uses, [
        ("釘 SHA", {"jobs": {"a": {"steps": [{"uses": f"actions/checkout@{sha}"}]}}}, False),
        ("本地 action", {"jobs": {"a": {"steps": [{"uses": "./.github/actions/x"}]}}}, False),
        ("docker digest", {"jobs": {"a": {"steps": [{"uses": "docker://img@sha256:" + "b" * 64}]}}}, False),
        ("tag", {"jobs": {"a": {"steps": [{"uses": "actions/checkout@v4"}]}}}, "actions/checkout@v4"),
        ("短 SHA", {"jobs": {"a": {"steps": [{"uses": "actions/checkout@" + "a" * 7}]}}}, "沒有釘"),
        ("沒有 ref", {"jobs": {"a": {"steps": [{"uses": "actions/checkout"}]}}}, "沒有釘"),
        ("docker tag", {"jobs": {"a": {"steps": [{"uses": "docker://img:1.0"}]}}}, "docker://img:1.0"),
        ("reusable workflow", {"jobs": {"a": {"uses": "o/r/.github/workflows/x.yml@main"}}}, "x.yml@main"),
        ("composite action", {"runs": {"steps": [{"uses": "actions/setup-python@v5"}]}}, "setup-python@v5"),
    ])
    for label, text, n in (("都釘 SHA", f"repos:\n  - repo: https://x/a\n    rev: {sha}\n  - repo: local\n    hooks: []\n", 0),
                           ("tag", "repos:\n  - repo: https://x/a\n    rev: v1.0.0\n", 1),
                           ("缺 rev", "repos:\n  - repo: https://x/a\n", 1)):
        if len(precommit_unpinned_revs(text)) != n:
            fails.append(f"precommit_unpinned_revs（{label}）：預期 {n} 項，得到 {precommit_unpinned_revs(text)}")
    for label, line, hit in (("python3 scripts/x.py", "python3 scripts/x.py", True), ("python3 -I -m scripts.x", "python3 -I -m scripts.x", True),
                             ("python3 -Im scripts.x", "python3 -Im scripts.x", True), ("cd scripts && python3 x.py", "cd scripts && python3 x.py", True),
                             ("cd ./scripts/", "cd ./scripts/; ls", True), ("_trusted", "python3 -I _trusted/scripts/x.py", False),
                             ("cd _trusted/scripts", "cd _trusted/scripts && ls", False), ("-m pip", "python3 -I -m pip install x", False),
                             ("註解", "# python3 scripts/x.py", False), ("scripts_dir 變數名", "cd scripts_dir", False)):
        if bool(untrusted_script_runs(line)) is not hit:
            fails.append(f"untrusted_script_runs（{label}）：應為 {hit}")
    pr_wf = lambda jid, run, on=None: {True: on or {"pull_request": None}, "jobs": {jid: {"steps": [{"name": "s", "run": run}]}}}
    fails += _wiring_cases("pr_workflow_script_runs", pr_workflow_script_runs, [
        ("受信任樹", pr_wf("g1", "python3 -I _trusted/scripts/x.py"), False),
        ("repo-validate 可以", pr_wf("repo-validate", "python3 scripts/validate.py"), False),
        ("lockfile-check 可以", pr_wf("lockfile-check", "python3 -I scripts/lockfile_check.py check"), False),
        ("不是 PR 觸發", pr_wf("g1", "python3 scripts/x.py", {"schedule": [{"cron": "0 0 * * *"}]}), False),
        ("閘門 job 跑本分支", pr_wf("g1", "python3 scripts/x.py"), "job g1"),
        ("-m 寫法", pr_wf("summary", "python3 -I -m scripts.gate_verdict"), "job summary"),
        ("cd 寫法、續行", pr_wf("summary", "cd scripts \\\n && python3 x.py"), "job summary"),
        ("pull_request_target", pr_wf("t", "python3 scripts/x.py", {"pull_request_target": None}), "job t"),
        ("on 是清單", pr_wf("t", "python3 scripts/x.py", ["pull_request"]), "job t"),
    ])
    rt = "$RUNNER_TEMP/vibesec-kev/kev.json"
    kev = lambda out, feed, extra=(): {"jobs": {"g1": {"steps": [*extra,
        {"name": "f", "run": f"python3 _trusted/scripts/fetch_kev.py --out {out} --meta reports/k.json"},
        {"name": "k", "run": f"python3 _trusted/scripts/g1_kev.py --grype r.json --kev-feed {feed} --sarif s"}]}}}
    fails += _wiring_cases("kev_feed_wiring", kev_feed_wiring, [
        ("RUNNER_TEMP", kev(f'"{rt}"', f'"{rt}"'), False),
        ("工作區 .cache", kev(".cache/kev.json", ".cache/kev.json"), "不在工作區之外"),
        ("兩個路徑不同", kev(f'"{rt}"', '"$RUNNER_TEMP/other.json"'), "不是 fetch_kev.py --out"),
        ("actions/cache", kev(f'"{rt}"', f'"{rt}"', [{"name": "c", "uses": "actions/cache/restore@" + sha}]), "actions/cache"),
        ("沒有 KEV 步驟", {"jobs": {}}, "應恰有一個"),
    ])
    return fails

def _issue554_selftest() -> list[str]:
    """#554：gitleaks allowlist 的 paths 不得整個豁免 docs/ 與 examples/vulnapp/。全域、[[allowlists]]、規則層級各有正反例。"""
    fails = []
    q = "'" * 3
    base = f"[allowlist]\npaths = [{q}^evals/cases/.*\\.yaml${q}, {q}(^|/)uv\\.lock${q}]\nregexes = [{q}VIBESEC-FAKE{q}]\n"
    add = lambda pat: base.replace("paths = [", f"paths = [{q}{pat}{q}, ")
    for label, text, want in (
            ("只豁免 evals 與 lockfile", base, None),
            ("沒有 allowlist", "title = 'x'\n", None),
            ("全域整目錄豁免靶場（#554 以前）", add("^examples/vulnapp/.*"), "examples/vulnapp"),
            ("全域豁免 docs 的 md（#554 以前）", add("^docs/.*\\.md$"), "docs/"),
            ("只豁免 docs 的子目錄也不行", add("^docs/sub/"), "docs/sub/"),
            ("[[allowlists]] 寫法", f"[[allowlists]]\npaths = [{q}^examples/{q}]\n", "examples/vulnapp"),
            ("規則層級", f"[[rules]]\nid = 'x'\nregex = 'y'\n[rules.allowlist]\npaths = [{q}^docs/{q}]\n", "rules[x]"),
            ("壞掉的 regex", f"[allowlist]\npaths = [{q}^docs/({q}]\n", "無法解析"),
            ("不是 TOML", "[allowlist\n", "無法解析")):
        got = gitleaks_path_exemption_problems(text)
        if (want is None and got) or (want is not None and not (got and want in got[0])):
            fails.append(f"gitleaks_path_exemption_problems（{label}）：預期 {want}，得到 {got}")
    return fails



def _node_pin_cases() -> list:
    sha = "actions/setup-node@" + "0" * 40
    setup = lambda **w: {"name": "Setup Node.js", "uses": sha,
                         "with": {"node-version": "24.24.0", "package-manager-cache": False, **w}}
    run = lambda code, name="跑 Node": {"name": name, "run": code}
    wf = lambda *steps: {"jobs": {"j": {"steps": list(steps)}}}
    return [
        ("先 setup-node 再 node --test", wf(setup(), run("node --version\nnode --test a.test.js\n")), False),
        ("沒有 Node 的 job 不需要", wf(run("python3 -I x.py\necho node\n")), False),
        ("名稱只是含 node 的字", wf(run("cat nodes.txt; ./node_modules/.bin/x --flag\n")), False),
        ("github-script 不算", wf({"uses": "actions/github-script@" + "0" * 40, "with": {"script": "node"}}), False),
        ("沒有 setup-node（#613 以前）", wf(run("node --test a.test.js\n")), "之前沒有 actions/setup-node"),
        ("setup-node 在之後", wf(run("node --test a.test.js\n"), setup()), "之前沒有 actions/setup-node"),
        ("VAR=… 前綴的 npx", wf(run('npm_config_offline=true npx --yes "p@1" eval\n')), "執行 npx"),
        ("if ! npx", wf(run("if ! npx --yes -p p@1 true; then exit 1; fi\n")), "執行 npx"),
        ("timeout 前置的 npx", wf(run("timeout 1800 npx --yes p@1 redteam run\n")), "執行 npx"),
        ("&& 之後的 node", wf(run("cd x && node y.js\n")), "執行 node"),
        ("註解裡的 npm 不算", wf(run("# npm ci\necho ok\n")), False),
        ("tag 而不是 SHA", wf({**setup(), "uses": "actions/setup-node@v7"}, run("node x.js\n")), "沒有釘到 40 碼 commit SHA"),
        ("版本只寫主版號", wf(setup(**{"node-version": "24"}), run("node x.js\n")), "不是完整版本號"),
        ("lts/* 不算釘選", wf(setup(**{"node-version": "lts/*"}), run("node x.js\n")), "不是完整版本號"),
        ("沒關套件快取", wf({**setup(), "with": {"node-version": "24.24.0"}}, run("npm ci\n")), "package-manager-cache: false"),
        ("另一個 job 的 setup-node 不算", {"jobs": {"a": {"steps": [setup()]}, "b": {"steps": [run("node x.js\n")]}}},
         "b「跑 Node」執行 node"),
    ]


def _redaction_cases() -> list:
    def wf(run):
        return {"jobs": {"g3": {"steps": [{"name": "Semgrep", "run": run}]}}}
    ok = ('RAW="$RUNNER_TEMP/semgrep.raw.sarif"\nsemgrep ci --config x \\\n  --sarif --output "$RAW" || true\n'
          'python3 -I _trusted/scripts/sarif_redact.py --in "$RAW" --out reports/semgrep.sarif\n')
    return [
        ("原始 SARIF 寫在 $RUNNER_TEMP、之後改寫進 reports/", wf(ok), False),
        ("直接寫 $RUNNER_TEMP 路徑", wf('semgrep scan --sarif --output "$RUNNER_TEMP/r.sarif"\n'
                                       'python3 scripts/sarif_redact.py --in "$RUNNER_TEMP/r.sarif" --out reports/s.sarif\n'), False),
        ("沒有 semgrep 的步驟不檢查", wf("echo semgrep-ish\n"), False),
        ("--output 在 reports/（#564 以前的寫法）", wf("semgrep ci --sarif --output reports/semgrep.sarif\n"), "不在 $RUNNER_TEMP"),
        ("變數指到 reports/", wf('RAW=reports/x.sarif\nsemgrep ci --sarif --output "$RAW"\n'
                                'python3 sarif_redact.py --in "$RAW" --out reports/y.sarif\n'), "不在 $RUNNER_TEMP"),
        ("拿掉改寫步驟", wf(ok.rsplit("python3", 1)[0]), "沒有以 sarif_redact.py"),
        ("改寫步驟只寫在註解", wf(ok.replace("python3 -I", "# python3 -I")), "沒有以 sarif_redact.py"),
        ("改寫在 semgrep 之前", wf(ok.split("\n", 1)[0] + "\n" + ok.split("\n")[3] + "\nsemgrep ci --sarif --output \"$RAW\"\n"),
         "沒有以 sarif_redact.py"),
        ("改寫的 --in 不是 semgrep 的輸出", wf(ok.replace('--in "$RAW"', "--in other.sarif")), "沒有以 sarif_redact.py"),
        ("--out 與 --in 相同", wf(ok.replace("--out reports/semgrep.sarif", '--out "$RAW"')), "--out 與 --in 相同"),
        ("semgrep 沒有 --output", wf("semgrep ci --sarif > reports/s.sarif\n"), "沒有 --output"),
    ]


def _wiring_cases(label: str, check, cases) -> list[str]:
    """(說明, workflow, 預期) 逐一比對：預期 False = 不應回報；字串 = 應回報含該字串的問題。例外也記成 FAIL，不讓 selftest 崩潰。"""
    fails = []
    for what, wf, want in cases:
        try:
            got = check(wf)
        except Exception as e:
            fails.append(f"{label}「{what}」拋出 {type(e).__name__}：{e}")
            continue
        if want is False and got:
            fails.append(f"{label}「{what}」應通過（得到 {got}）")
        elif want is not False and not any(want in m for m in got):
            fails.append(f"{label}「{what}」應回報含「{want}」的問題（得到 {got}）")
    return fails


def _lockfile_check_selftest() -> list[str]:
    def wf(mut=None):
        job = {"permissions": {}, "steps": [
            {"uses": "actions/checkout@" + "0" * 40, "with": {"fetch-depth": 0, "persist-credentials": False}},
            {"uses": SETUP_PYTHON_ACTION + "0" * 40},
            {"name": "偵測", "id": "diff", "env": {"BASE_REF": "${{ github.base_ref }}"}, "run": "git diff > x\n"},
            {"name": "檢查", "env": {"CHECK_ALL": "${{ steps.diff.outputs.all }}", "DEFAULT_BRANCH": DEFAULT_BRANCH_EXPR,
                                     "LOCKFILE_DRIVER": LOCKFILE_DRIVER},
             "run": f'{LOCKFILE_TRUSTED_FETCH}\nif [ "$CHECK_ALL" = false ]; then\n  {LOCKFILE_CHECK_CALL} --changed-files c.txt --workdir w\nelse\n'
                    f"  {LOCKFILE_CHECK_CALL} --all --workdir w\nfi\n"}]}
        doc = {"jobs": {"lockfile-check": job, "other": {"steps": [{"run": "echo hi"}]}}}
        if mut:
            mut(doc, job)
        return doc
    step = lambda j, i: j["steps"][i]
    return _wiring_cases("lockfile_check_wiring", lockfile_check_wiring, [
        ("接好的 job", wf(), False),
        ("沒有這個 job", wf(lambda d, j: d["jobs"].pop("lockfile-check")), "應恰有一個 job"),
        ("permissions: contents: read", wf(lambda d, j: j.update(permissions={"contents": "read"})), "permissions 必須是 {}"),
        ("沒有宣告 permissions（繼承 workflow 層級）", wf(lambda d, j: j.pop("permissions")), "permissions 必須是 {}"),
        ("job 有 if", wf(lambda d, j: j.update({"if": "github.event_name == 'pull_request'"})), "job 有 if"),
        ("job 有 continue-on-error", wf(lambda d, j: j.update({"continue-on-error": True})), "job 有 continue-on-error"),
        ("檢查步驟有 continue-on-error", wf(lambda d, j: step(j, 3).update({"continue-on-error": True})), "有 continue-on-error"),
        ("檢查步驟有 if", wf(lambda d, j: step(j, 3).update({"if": "steps.diff.outputs.all == 'false'"})), "有 if，可能被略過"),
        ("引用 secrets", wf(lambda d, j: step(j, 3)["env"].update(T="${{ secrets.X }}")), "secrets 或 github.token"),
        ("引用 github.token", wf(lambda d, j: step(j, 3)["env"].update(T="${{ github.token }}")), "secrets 或 github.token"),
        ("checkout 留下憑證", wf(lambda d, j: step(j, 0)["with"].pop("persist-credentials")), "persist-credentials: false"),
        ("用 vibesec-pip-install", wf(lambda d, j: j["steps"].insert(2, {"uses": PIP_INSTALL_ACTION})), "vibesec-pip-install"),
        ("沒帶 -I", wf(lambda d, j: step(j, 3).update(run="python3 scripts/lockfile_check.py check --all --workdir w\n")),
         "應恰有一個 job"),
        ("另一個呼叫沒帶 -I", wf(lambda d, j: step(j, 3).update(
            run=step(j, 3)["run"] + "python3 scripts/lockfile_check.py check --all --workdir w\n")), "沒有以"),
        ("沒有 --changed-files／--all", wf(lambda d, j: step(j, 3).update(
            run=f"{LOCKFILE_TRUSTED_FETCH}\n{LOCKFILE_CHECK_CALL} --workdir w\n")), "沒有 --changed-files 或 --all"),
        ("執行 PR 版的 lockfile_check.py（沒有先換成 default branch 版）", wf(lambda d, j: step(j, 3).update(
            run=step(j, 3)["run"].replace(LOCKFILE_TRUSTED_FETCH + "\n", ""))), "default branch 的版本"),
        ("換版本在呼叫之後", wf(lambda d, j: step(j, 3).update(
            run=step(j, 3)["run"].replace(LOCKFILE_TRUSTED_FETCH + "\n", "") + LOCKFILE_TRUSTED_FETCH + "\n")), "default branch 的版本"),
        ("換版本的那行被註解掉", wf(lambda d, j: step(j, 3).update(
            run=step(j, 3)["run"].replace(LOCKFILE_TRUSTED_FETCH, "# " + LOCKFILE_TRUSTED_FETCH))), "default branch 的版本"),
        ("DEFAULT_BRANCH 取自 PR 的 base", wf(lambda d, j: step(j, 3)["env"].update(DEFAULT_BRANCH="${{ github.base_ref }}")),
         "env.DEFAULT_BRANCH"),
        ("沒有 DEFAULT_BRANCH", wf(lambda d, j: step(j, 3)["env"].pop("DEFAULT_BRANCH")), "env.DEFAULT_BRANCH"),
        ("換掉的是別的檔案", wf(lambda d, j: step(j, 3)["env"].update(LOCKFILE_DRIVER="scripts/other.py")), "env.LOCKFILE_DRIVER"),
    ])



def _evals_job_selftest() -> list[str]:
    import copy
    co = {"uses": "actions/checkout@" + "0" * 40, "with": {"persist-credentials": False}}
    run = lambda name, lines: {"name": name, "run": "\n".join(lines)}
    base = {"jobs": {EVALS_JOB: {"permissions": {"contents": "read"}, "steps": [
        co, copy.deepcopy(co), run("樹", EVALS_REQUIRED_LINES[:4]), run("main", EVALS_REQUIRED_LINES[4:5]),
        run("pr", EVALS_REQUIRED_LINES[5:6]), run("比對", EVALS_REQUIRED_LINES[6:])]}}}

    def wf(mutate):
        doc = copy.deepcopy(base)
        mutate(doc, doc["jobs"].get(EVALS_JOB))
        return doc

    def line(i, old, new):
        return lambda d, j: j["steps"][i].update(run=j["steps"][i]["run"].replace(old, new))

    return _wiring_cases("evals_job_wiring", evals_job_wiring, [
        ("接線正確", base, False),
        ("沒有 evals job", wf(lambda d, j: d["jobs"].pop(EVALS_JOB)), "沒有評測 job"),
        ("有寫入權限", wf(lambda d, j: j.update(permissions={"contents": "write"})), "permissions"),
        ("job 有 if", wf(lambda d, j: j.update({"if": "false"})), "job 有 if"),
        ("job continue-on-error", wf(lambda d, j: j.update({"continue-on-error": True})), "continue-on-error"),
        ("引用 secrets", wf(lambda d, j: j.update(env={"T": "${{ secrets.X }}"})), "secrets 或 github.token"),
        ("checkout 留下憑證", wf(lambda d, j: j["steps"][0]["with"].pop("persist-credentials")), "persist-credentials"),
        ("步驟有 if", wf(lambda d, j: j["steps"][5].update({"if": "false"})), "有 if"),
        ("步驟 continue-on-error", wf(lambda d, j: j["steps"][5].update({"continue-on-error": True})), "continue-on-error"),
        ("用 PR 版的 run_evals", wf(line(2, "cp _trusted/scripts/run_evals.py", "echo")), "缺少指令"),
        ("用 PR 版的案例", wf(line(2, "cp -R _trusted/evals/.", "echo")), "缺少指令"),
        ("用 PR 版的 compare_evals", wf(line(5, "_trusted/scripts/compare_evals.py", "scripts/compare_evals.py")), "缺少指令"),
        ("比對結果被吞掉", wf(line(5, 'exit "$rc"', "exit 0")), "缺少指令"),
        ("比對接了 || true", wf(line(5, 'compare.txt"', 'compare.txt" || true')), "缺少指令"),
        ("沒跑 PR head", wf(line(4, "../pr.json", "../main.json")), "缺少指令"),
        ("順序顛倒", wf(lambda d, j: j["steps"].insert(2, j["steps"].pop(4))), "順序不對"),
    ])


def _split_validate_selftest() -> list[str]:
    def wf(mut=None):
        job = {"permissions": {"contents": "read"}, "steps": [
            {"uses": "actions/checkout@" + "0" * 40, "with": {"persist-credentials": False}},
            {"uses": "actions/checkout@" + "0" * 40, "with": {"path": "_trusted", "ref": TRUSTED_REF_EXPR,
                                                             "persist-credentials": False}},
            {"uses": SETUP_PYTHON_ACTION + "0" * 40},
            {"uses": TRUSTED_PIP_INSTALL_ACTION, "with": {"requirements": "requirements-ci.txt"}},
            {"name": "驗證", "env": {NO_TARGET_CODE_ENV: "1"},
             "run": "# 過渡說明 python3 scripts/x.py\nif ! grep -q X _trusted/scripts/validate.py; then echo w; fi\n"
                    f'VIBESEC_PROJECT_ROOT="$GITHUB_WORKSPACE" python3 -I {TRUSTED_VALIDATE_SCRIPT}\n'},
            {"name": "裁決", "if": "github.event_name == 'pull_request'",
             "run": "git fetch --no-tags --depth=1 origin \"$BASE_SHA\"\npython3 -I - a.txt <<'PY'\nimport os, sys\n"
                    "print(open(sys.argv[1]).read())\nPY\n"}]}
        doc = {"jobs": {TRUSTED_VALIDATE_JOB: job, "repo-validate": {"steps": [{"run": "python3 scripts/validate.py"}]}}}
        if mut:
            mut(doc, job)
        return doc
    step = lambda j, i: j["steps"][i]
    add = lambda cmd: lambda d, j: step(j, 4).update(run=step(j, 4)["run"] + cmd + "\n")
    return _wiring_cases("trusted_validate_wiring", trusted_validate_wiring, [
        ("接好的 job", wf(), False),
        ("沒有這個 job（受信任版與 PR 版同一個 job）", wf(lambda d, j: d["jobs"].pop(TRUSTED_VALIDATE_JOB)), "沒有受信任驗證 job"),
        ("執行 PR 的 scripts/", wf(add("python3 scripts/validate.py")), "執行 PR 的 scripts/"),
        ("帶 -I 也不行", wf(add("python3 -I scripts/validate.py")), "執行 PR 的 scripts/"),
        ("以 ./ 執行", wf(add("./scripts/run.sh")), "執行工作區的程式"),
        ("bash scripts/", wf(add("bash scripts/x.sh")), "執行 PR 的 scripts/"),
        ("node 測試", wf(add("node --test .github/scripts/a.test.js")), "執行工作區的程式"),
        ("npm", wf(add("npm test")), "執行工作區的程式"),
        ("source", wf(add("source tests/env.sh")), "執行工作區的程式"),
        ("python 沒有 -I", wf(lambda d, j: step(j, 4).update(
            run=f'VIBESEC_PROJECT_ROOT="$GITHUB_WORKSPACE" python3 {TRUSTED_VALIDATE_SCRIPT}\n')), "沒有帶 -I"),
        ("stdin 沒有 -I", wf(lambda d, j: step(j, 5).update(run="python3 - a.txt <<'PY'\nprint(1)\nPY\n")), "沒有帶 -I"),
        ("python -m 執行工作區的模組", wf(add("python3 -I -m tests.helper")), "不是 _trusted/"),
        ("python 執行工作區的其他檔案", wf(add("python3 -I tools/x.py")), "不是 _trusted/"),
        ("沒有 VIBESEC_VALIDATE_NO_TARGET_CODE", wf(lambda d, j: step(j, 4).pop("env")), NO_TARGET_CODE_ENV),
        ("VIBESEC_VALIDATE_NO_TARGET_CODE 不是 1", wf(lambda d, j: step(j, 4).update(env={NO_TARGET_CODE_ENV: "0"})),
         NO_TARGET_CODE_ENV),
        ("沒有執行受信任的 validate", wf(lambda d, j: j["steps"].pop(4)), "沒有以 python3 -I 執行"),
        ("用工作區的其他 action", wf(lambda d, j: j["steps"].insert(3, {"uses": "./_trusted/.github/actions/vibesec-trusted"})),
         "使用工作區的 action"),
        ("用 PR head 的 vibesec-pip-install", wf(lambda d, j: step(j, 3).update(uses=PIP_INSTALL_ACTION)), "使用工作區的 action"),
        ("_trusted 取 PR 的 base", wf(lambda d, j: step(j, 1)["with"].update(ref="${{ github.base_ref }}")),
         "ref 不是 default branch"),
        ("_trusted 沒指定 ref（取 PR head）", wf(lambda d, j: step(j, 1)["with"].pop("ref")), "ref 不是 default branch"),
        ("PR 版 validate 也帶 VIBESEC_VALIDATE_NO_TARGET_CODE", wf(lambda d, j: d["jobs"]["repo-validate"]["steps"][0].update(
            env={NO_TARGET_CODE_ENV: "1"})), "repo-validate：設定了"),
        ("permissions 有寫入", wf(lambda d, j: j.update(permissions={"contents": "write"})), "permissions 必須是"),
        ("沒宣告 permissions", wf(lambda d, j: j.pop("permissions")), "permissions 必須是"),
        ("job 有 if", wf(lambda d, j: j.update({"if": "false"})), "job 有 if"),
        ("步驟 continue-on-error", wf(lambda d, j: step(j, 4).update({"continue-on-error": True})), "continue-on-error"),
        ("checkout 留下憑證", wf(lambda d, j: step(j, 0)["with"].pop("persist-credentials")), "persist-credentials: false"),
        ("引用 secrets", wf(lambda d, j: step(j, 4)["env"].update(T="${{ secrets.X }}")), "secrets 或 github.token"),
        ("heredoc 內容不當成指令（內文提到 node、scripts/）", wf(lambda d, j: step(j, 5).update(
            run="python3 -I - <<'PY'\nprint('node x; python3 scripts/a.py')\nPY\n")), False),
    ])


def _artifact_digest_selftest() -> list[str]:
    names = {"vibesec-g1-reports": ("g1", "G1_DIGEST"), "vibesec-g4-reports": ("g4", "G4_DIGEST")}

    def wf(mut=None, *, run=None):
        gate = lambda n: {"outputs": {"reports_digest": "${{ steps.upload-reports.outputs.artifact-digest }}"}, "steps": [
            {"run": "echo scan"},
            {"id": "upload-reports", "if": "always()", "uses": UPLOAD_ACTION + "0" * 40, "with": {"name": n, "path": "reports/"}}]}
        default_run = ("EXPECT=(\n" + "".join(f'  --expect-digest "{n}=${v}"\n' for n, (_, v) in names.items()) + ")\n"
                       + DIGEST_FALLBACK_GUARD + "\n  echo warn\n  EXPECT=()\nfi\n"
                       + f"{ARTIFACT_GUARD_TRUSTED} plan --repo r --run-id 1 \\\n"
                       + "".join(f"  --name {n} \\\n" for n in names) + '  "${EXPECT[@]}" \\\n  --out p.json\n')
        plan = {"name": "檢查", "id": "artifacts", "run": run or default_run,
                "env": {v: f"${{{{ needs.{j}.outputs.reports_digest }}}}" for j, v in names.values()}}
        doc = {"jobs": {**{j: gate(n) for n, (j, _) in names.items()},
                        "repo-validate": {"steps": [{"run": "python3 scripts/validate.py"}]},
                        "summary": {"needs": [j for j, _ in names.values()], "steps": [{"run": "rm -rf _artifacts"}, plan]}}}
        if mut:
            mut(doc, plan)
        return doc
    direct = (f"{ARTIFACT_GUARD_TRUSTED} plan --name vibesec-g1-reports --name vibesec-g4-reports "
              '--expect-digest "vibesec-g1-reports=$G1_DIGEST" --expect-digest "vibesec-g4-reports=${G4_DIGEST}" --out p.json\n')
    up = lambda d, j: d["jobs"][j]["steps"][1]
    return _wiring_cases("artifact_digest_wiring", artifact_digest_wiring, [
        ("接好的 workflow（陣列加過渡判斷）", wf(), False),
        ("--expect-digest 直接寫在 plan 指令上", wf(run=direct), False),
        ("沒有 plan 步驟", wf(lambda d, p: d["jobs"]["summary"]["steps"].pop()), "無法檢查 digest"),
        ("少一個 --expect-digest", wf(run=direct.replace('--expect-digest "vibesec-g4-reports=${G4_DIGEST}" ', "")),
         "vibesec-g4-reports 沒有 --expect-digest"),
        ("變數是寫死的值", wf(lambda d, p: p["env"].update(G1_DIGEST="1" * 64)), "不是 ${{ needs.<job>.outputs.<key> }}"),
        ("變數沒有在 env", wf(lambda d, p: p["env"].pop("G1_DIGEST")), "不是 ${{ needs.<job>.outputs.<key> }}"),
        ("來源 job 不在 needs", wf(lambda d, p: d["jobs"]["summary"].update(needs=["g4"])), "不在 summary 的 needs 裡"),
        ("來源是執行 PR 程式的 job", wf(lambda d, p: (p["env"].update(G1_DIGEST="${{ needs.repo-validate.outputs.reports_digest }}"),
                                                    d["jobs"]["summary"]["needs"].append("repo-validate"))), "不是 ${{ steps.<id>.outputs.artifact-digest }}"),
        ("job 的 output 不是上傳步驟的 digest", wf(lambda d, p: d["jobs"]["g1"]["outputs"].update(
            reports_digest="${{ steps.scan.outputs.digest }}")), "不是 ${{ steps.<id>.outputs.artifact-digest }}"),
        ("job 沒有 outputs", wf(lambda d, p: d["jobs"]["g1"].pop("outputs")), "不是 ${{ steps.<id>.outputs.artifact-digest }}"),
        ("digest 來自上傳別的 artifact 的步驟", wf(lambda d, p: up(d, "g1")["with"].update(name="vibesec-other")),
         "不是上傳 vibesec-g1-reports 的 upload-artifact"),
        ("id 指向的不是 upload-artifact", wf(lambda d, p: up(d, "g1").update(uses="actions/cache@" + "0" * 40)),
         "不是上傳 vibesec-g1-reports 的 upload-artifact"),
        ("陣列沒有交給 plan", wf(lambda d, p: p.update(run=p["run"].replace('  "${EXPECT[@]}" \\\n', ""))), "卻沒有以"),
        ("無條件清空陣列", wf(lambda d, p: p.update(run=p["run"].replace(DIGEST_FALLBACK_GUARD, "if true; then"))),
         "清空了 --expect-digest 的陣列"),
        ("判斷結束後又清空一次", wf(lambda d, p: p.update(run=p["run"].replace("fi\n", "fi\nEXPECT=()\n", 1))),
         "清空了 --expect-digest 的陣列"),
    ])



def _nightly_full_selftest() -> list[str]:
    verdict = lambda gate, label: {"name": f"{label} 判定", "if": "always()", "shell": "bash", "run": (
        "rc=0\n"
        f"{NIGHTLY_VERDICT_CALL} --trusted-root . --mode enforce --title t \\\n"
        f"  --gate {gate}=reports/x.json --json-out v.json || rc=$?\n"
        'exit "$rc"\n')}

    def wf(mut=None):
        doc = {"jobs": {
            "g1-full": {"steps": [
                {"name": "Trivy 全庫", "id": "trivy-full", "continue-on-error": True, "uses": SCAN_ACTIONS[0] + "0" * 40},
                {"name": "KEV", "run": "python3 scripts/g1_kev.py"},
                {"name": "Trivy 檢查", "if": "always()", "env": {"TRIVY_OUTCOME": "${{ steps.trivy-full.outcome }}"},
                 "run": f'{REQUIRE_CALL} --tool trivy=reports/trivy-full.sarif --outcome "trivy=$TRIVY_OUTCOME"\n'}]},
            "g3-full": {"needs": ["g1-full"], "if": "always()", "steps": [
                {**verdict("G3", "G3"), "run": (
                    'python3 scripts/sarif_gate.py --gate G3 --tool "semgrep=$S" --tool "checkov=$C" --tool "trivy=$T" \\\n'
                    "  --scope full --out reports/x.json\n") + verdict("G3", "G3")["run"]},
                {"name": "G3 比對", "if": "always()", "run": (
                    f"{NIGHTLY_EXPECTED_CALL} \\\n  --gate reports/x.json \\\n"
                    '  --sarif "semgrep=$S" --sarif "checkov=$C" --sarif "trivy=$T"\n')}]},
            "g4-static-full": {"steps": [
                {"name": "G4 靜態", "run": 'python3 -I scripts/g4_static.py --target . --out reports --commit "$C"\n'},
                verdict("G4", "G4"),
                {"name": "G4 比對", "if": "always()", "run": f"{NIGHTLY_EXPECTED_CALL} --gate reports/x.json\n"}]},
            "g1-attest": {"needs": ["g1-full"], "if": "always() && github.ref == 'refs/heads/main'",
                          "permissions": {"contents": "read", "id-token": "write", "attestations": "write"},
                          "steps": [{"run": 'python3 scripts/g1_provenance.py --sbom s --repo "$R" --signer-workflow w '
                                            "--source-ref refs/heads/main --sarif x --json y\n"}]},
            "notify": {"needs": ["g1-full", "g1-attest", "g3-full", "g4-static-full"], "if": "always() && github.ref == 'refs/heads/main'",
                       "steps": [{"run": "echo"}]}}}
        if mut:
            mut(doc["jobs"])
        return doc
    g1 = lambda j, i: j["g1-full"]["steps"][i]
    g3 = lambda j: j["g3-full"]["steps"][0]
    g4 = lambda j: j["g4-static-full"]["steps"][1]
    sub = lambda st, a, b: st.update(run=st["run"].replace(a, b))
    return _wiring_cases("nightly_full_wiring", nightly_full_wiring, [
        ("接好的 nightly", wf(), False),
        ("掃描步驟不是 continue-on-error 就不必另外檢查", wf(lambda j: (g1(j, 0).pop("continue-on-error"), j["g1-full"]["steps"].pop(2))), False),
        ("Trivy 沒有檢查步驟", wf(lambda j: j["g1-full"]["steps"].pop(2)), "卻沒有後續步驟"),
        ("Trivy 沒有 id", wf(lambda j: g1(j, 0).pop("id")), "卻沒有後續步驟"),
        ("檢查步驟沒有傳入 outcome", wf(lambda j: g1(j, 2).pop("env")), "卻沒有後續步驟"),
        ("檢查步驟傳入別的步驟的 outcome", wf(lambda j: g1(j, 2).update(env={"TRIVY_OUTCOME": "${{ steps.other.outcome }}"})),
         "卻沒有後續步驟"),
        ("檢查步驟沒有 always()", wf(lambda j: g1(j, 2).pop("if")), "卻沒有後續步驟"),
        ("檢查步驟有 continue-on-error", wf(lambda j: g1(j, 2).update({"continue-on-error": True})), "卻沒有後續步驟"),
        ("檢查步驟在掃描之前", wf(lambda j: j["g1-full"]["steps"].insert(0, j["g1-full"]["steps"].pop(2))), "卻沒有後續步驟"),
        ("檢查步驟不是 require", wf(lambda j: g1(j, 2).update(run="test -f reports/trivy-full.sarif || true\n")), "卻沒有後續步驟"),
        ("Checkov 也要檢查", wf(lambda j: j["g1-full"]["steps"].insert(0, {
            "name": "Checkov", "id": "checkov", "continue-on-error": True, "uses": SCAN_ACTIONS[1] + "0" * 40})), "「Checkov」是 continue-on-error"),
        ("沒有 G3 判定", wf(lambda j: sub(g3(j), "--gate G3=", "--gate G2=")), "判定 G3 全量（得到 0 個）"),
        ("沒有 G4 判定", wf(lambda j: j["g4-static-full"]["steps"].pop(1)), "判定 G4 全量（得到 0 個）"),
        ("G3 判定沒有 --mode enforce", wf(lambda j: sub(g3(j), " --mode enforce", "")), "沒有 --mode enforce"),
        ("G4 判定是 --mode shadow", wf(lambda j: sub(g4(j), "--mode enforce", "--mode shadow")), "沒有 --mode enforce"),
        ("判定帶 --report-only", wf(lambda j: sub(g4(j), "--title t", "--report-only nightly")), "--report-only"),
        ("判定取別處的政策", wf(lambda j: sub(g4(j), "--trusted-root .", "--trusted-root _other")), "沒有 --trusted-root ."),
        ("判定步驟有 continue-on-error", wf(lambda j: g3(j).update({"continue-on-error": True})), "有 continue-on-error"),
        ("判定步驟沒有 always()", wf(lambda j: g4(j).pop("if")), "if 沒有 always()"),
        ("判定的退出碼被吞掉", wf(lambda j: sub(g3(j), 'exit "$rc"', "exit 0")), '沒有以 exit "$rc"'),
        ("判定以 || true 執行", wf(lambda j: sub(g4(j), NIGHTLY_VERDICT_CALL, "true || " + NIGHTLY_VERDICT_CALL)), "開頭執行判定"),
        ("G3 不是 --scope full", wf(lambda j: sub(g3(j), "--scope full", "--scope diff")), "沒有 --scope full"),
        ("G3 少了 checkov", wf(lambda j: sub(g3(j), ' --tool "checkov=$C"', "")), "沒有 --tool checkov="),
        ("G4 沒有執行 g4_static.py", wf(lambda j: j["g4-static-full"]["steps"].pop(0)), "產生 G4 的閘門結果"),
        ("job 有 continue-on-error", wf(lambda j: j["g3-full"].update({"continue-on-error": True})), "job 有 continue-on-error"),
        ("notify 的 needs 少一個 job", wf(lambda j: j["notify"]["needs"].remove("g4-static-full")), "沒有涵蓋 g4-static-full"),
        ("notify 沒有 always()", wf(lambda j: j["notify"].update({"if": "github.ref == 'refs/heads/main'"})), "notify 的 if 沒有 always()"),
        ("沒有 notify", wf(lambda j: j.pop("notify")), "沒有 notify job"),
        ("G4 沒有比對未完成原因（#597）", wf(lambda j: j["g4-static-full"]["steps"].pop()), "比對 G4 的未完成原因"),
        ("G3 沒有比對未完成原因（#597）", wf(lambda j: j["g3-full"]["steps"].pop()), "比對 G3 的未完成原因"),
        ("比對的是別份閘門結果", wf(lambda j: sub(j["g4-static-full"]["steps"][2], "reports/x.json", "reports/other.json")),
         "不是同一份"),
        ("比對步驟有 continue-on-error", wf(lambda j: j["g3-full"]["steps"][1].update({"continue-on-error": True})),
         "預期外的未完成原因不會讓 nightly 轉紅"),
        ("比對步驟沒有 always()", wf(lambda j: j["g4-static-full"]["steps"][2].pop("if")), "判定步驟轉紅時就不比對"),
        ("G3 比對少了 trivy 的 SARIF", wf(lambda j: sub(j["g3-full"]["steps"][1], ' --sarif "trivy=$T"', "")), "沒有 --sarif trivy="),
        ("簽章 job 沒有限定 main（#509）", wf(lambda j: j["g1-attest"].update({"if": "always()"})), "沒有限定 github.ref"),
        ("簽章 job 限定成別的分支", wf(lambda j: j["g1-attest"].update({"if": "github.ref == 'refs/heads/dev'"})),
         "沒有限定 github.ref"),
        ("驗證的 --source-ref 不是 main", wf(lambda j: j["g1-attest"]["steps"][0].update(
            run=j["g1-attest"]["steps"][0]["run"].replace("refs/heads/main", "refs/heads/dev"))), "--source-ref 不是 refs/heads/main"),
        ("比對以 || true 執行", wf(lambda j: sub(j["g4-static-full"]["steps"][2], NIGHTLY_EXPECTED_CALL, "true || " + NIGHTLY_EXPECTED_CALL)),
         "比對 G4 的未完成原因"),
    ])


if __name__ == "__main__":
    if sys.argv[1:2] == ["selftest"]:
        _fails = selftest()
        for f in _fails:
            print(f"FAIL {f}")
        print("selftest 通過" if not _fails else f"selftest 失敗 {len(_fails)} 項")
        sys.exit(1 if _fails else 0)
    print(__doc__.strip()); sys.exit(4)
